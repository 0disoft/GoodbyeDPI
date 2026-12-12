#include <stdio.h>
#include <string.h>
#include "control-status.h"
#include "diagnostics.h"
#include "json.h"
#include "service-state.h"

enum process_identity { PROCESS_DIFFERENT, PROCESS_VERIFIED, PROCESS_QUERY_DENIED };

static enum process_identity process_started_at(DWORD pid, uint64_t started_at) {
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!process)
        return GetLastError() == ERROR_ACCESS_DENIED ? PROCESS_QUERY_DENIED : PROCESS_DIFFERENT;
    FILETIME created, exited, kernel, user;
    BOOL read = GetProcessTimes(process, &created, &exited, &kernel, &user);
    DWORD error = read ? ERROR_SUCCESS : GetLastError();
    CloseHandle(process);
    if (error == ERROR_ACCESS_DENIED)
        return PROCESS_QUERY_DENIED;
    return read && started_at == (((uint64_t)created.dwHighDateTime << 32) | created.dwLowDateTime)
        ? PROCESS_VERIFIED : PROCESS_DIFFERENT;
}

static bool activation_matches(const struct control_status *view, const struct activation_status *activation) {
    return activation->pid == view->record.pid && activation->started_at == view->record.started_at &&
        deployment_matches(&activation->request, &view->configured);
}

static void read_activation(struct control_status *view) {
    struct activation_report report;
    DWORD size = sizeof(report);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, GOODBYEDPI_ACTIVATION_REPORT_VALUE,
        RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, &report, &size) == ERROR_SUCCESS &&
        size == sizeof(report) && activation_matches(view, &report.status)) {
        view->activation = report.status.result;
        view->activation_metrics = report.metrics;
        view->has_activation_metrics = true;
        return;
    }
    struct activation_status activation;
    size = sizeof(activation);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, GOODBYEDPI_ACTIVATION_STATUS_VALUE,
        RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, &activation, &size) == ERROR_SUCCESS &&
        size == sizeof(activation) && activation_matches(view, &activation))
        view->activation = activation.result;
}

static void read_managed_status(struct control_status *view) {
    struct status_snapshot *snapshot = &view->managed;
    DWORD size = sizeof(*snapshot);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, GOODBYEDPI_MANAGED_STATUS_VALUE,
        RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, snapshot, &size) != ERROR_SUCCESS ||
        size != sizeof(*snapshot) || snapshot->schema != 3 ||
        !snapshot->deployment.generation || snapshot->deployment.generation > view->configured.generation ||
        memcmp(snapshot->deployment.build, view->configured.build, sizeof(snapshot->deployment.build)) ||
        !status_record_valid(&snapshot->status))
        return;
    bool configured = deployment_matches(&snapshot->deployment, &view->configured);
    if (view->service.dwCurrentState == SERVICE_STOPPED) {
        if (!configured || (snapshot->status.phase != STATUS_STOPPED && snapshot->status.phase != STATUS_FAILED) ||
            snapshot->status.result != view->service.dwServiceSpecificExitCode)
            return;
    } else {
        // Only a running process may report an older, still-applied policy.
        if (!configured && (view->service.dwCurrentState != SERVICE_RUNNING ||
                            snapshot->deployment.generation == view->configured.generation))
            return;
        if (snapshot->status.pid != view->service.dwProcessId)
            return;
        enum process_identity identity = process_started_at(snapshot->status.pid, snapshot->status.started_at);
        if (identity == PROCESS_DIFFERENT)
            return;
        view->managed_identity_verified = identity == PROCESS_VERIFIED;
    }
    view->has_record = true;
    view->record = snapshot->status;
    view->has_tls = tls_status_matches(&snapshot->tls, &snapshot->status);
    if (view->has_tls)
        view->tls = snapshot->tls;
    if (view->service.dwCurrentState == SERVICE_RUNNING && snapshot->status.phase == STATUS_READY)
        read_activation(view);
}

static bool legacy_matches_service(const char *text, const SERVICE_STATUS_PROCESS *service) {
    char expected[40];
    if (service->dwCurrentState == SERVICE_STOPPED) {
        snprintf(expected, sizeof(expected), GOODBYEDPI_STATUS_EXIT_FIELD "%lu" GOODBYEDPI_STATUS_LINE_END,
                 (unsigned long)service->dwServiceSpecificExitCode);
        return (strstr(text, GOODBYEDPI_STATUS_ENGINE_FIELD GOODBYEDPI_STATUS_STOPPED GOODBYEDPI_STATUS_LINE_END) ||
                strstr(text, GOODBYEDPI_STATUS_ENGINE_FIELD GOODBYEDPI_STATUS_FAILED GOODBYEDPI_STATUS_LINE_END)) &&
            strstr(text, expected);
    }
    snprintf(expected, sizeof(expected), GOODBYEDPI_STATUS_PID_FIELD "%lu" GOODBYEDPI_STATUS_LINE_END,
             (unsigned long)service->dwProcessId);
    return service->dwProcessId && strstr(text, expected);
}

void control_status_read(struct control_status *view) {
    *view = (struct control_status){0};
    view->error = query_service_status(GOODBYEDPI_SERVICE_NAME, &view->service);
    if (view->error)
        return;
    if (deployment_read(&view->configured)) {
        read_managed_status(view);
        return;
    }

    DWORD size = sizeof(view->legacy);
    LSTATUS result = RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, GOODBYEDPI_STATUS_VALUE,
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, view->legacy, &size);
    if (result != ERROR_SUCCESS || !legacy_matches_service(view->legacy, &view->service))
        return;

    view->has_legacy = true;
    size = sizeof(view->record);
    result = RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, GOODBYEDPI_STATUS_RECORD_VALUE,
        RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, &view->record, &size);
    if (result != ERROR_SUCCESS || size != sizeof(view->record) || !status_record_valid(&view->record))
        return;

    // A legacy engine or a partial write can leave V1 and V2 from different snapshots.
    char expected[GOODBYEDPI_STATUS_TEXT_CAPACITY];
    int length = status_format_text(expected, sizeof(expected), &view->record);
    if (length < 0 || (size_t)length >= sizeof(expected) || strcmp(view->legacy, expected))
        return;
    view->has_record = true;
    size = sizeof(view->tls);
    result = RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, GOODBYEDPI_TLS_RECORD_VALUE,
        RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, &view->tls, &size);
    view->has_tls = result == ERROR_SUCCESS && size == sizeof(view->tls) &&
        tls_status_matches(&view->tls, &view->record);
}

void control_status_format(const struct control_status *view, char *text, size_t capacity) {
    if (view->error) {
        if (view->error == ERROR_SERVICE_DOES_NOT_EXIST)
            snprintf(text, capacity, "Service: not installed\r\n");
        else
            snprintf(text, capacity, "Cannot query service (Windows error %lu).\r\n", (unsigned long)view->error);
        return;
    }
    const SERVICE_STATUS_PROCESS *service = &view->service;
    const char *state = service_state_name(service_state_from_query(ERROR_SUCCESS, service->dwCurrentState));
    if (view->configured.generation) {
        int length = snprintf(text, capacity, "Service: %s\r\nPolicy generation: %llu\r\nEngine: %s\r\n"
            "Last error stage: %s\r\nLast Windows error: %lu\r\nPackets received: %llu\r\nPackets sent: %llu\r\n",
            state, (unsigned long long)view->configured.generation,
            view->has_record && (view->managed_identity_verified || service->dwCurrentState == SERVICE_STOPPED)
                ? status_phase_name(view->record.phase) : "unconfirmed",
            status_error_stage_name(view->record.error_stage), (unsigned long)view->record.last_error,
            (unsigned long long)view->record.received, (unsigned long long)view->record.sent);
        const char *activation = activation_result_name(view->activation);
        if (activation && length >= 0 && (size_t)length < capacity)
            length += snprintf(text + length, capacity - (size_t)length,
                               "Policy activation: %s\r\n", activation);
        if (view->has_tls && length >= 0 && (size_t)length < capacity)
            status_format_tls(text + length, capacity - (size_t)length, &view->tls.counts);
        return;
    }
    const char *scope = view->has_legacy && service->dwCurrentState == SERVICE_STOPPED ? "Last run\r\n" : "";
    int length = snprintf(text, capacity, "Service: %s\r\nService Windows exit code: %lu\r\n"
             "Application exit code: %lu\r\n\r\n%s%s", state,
             (unsigned long)service->dwWin32ExitCode, (unsigned long)service->dwServiceSpecificExitCode,
             scope, view->has_legacy ? view->legacy : "No engine diagnostics for this service state.\r\n");
    if (view->has_tls && length >= 0 && (size_t)length < capacity)
        status_format_tls(text + length, capacity - (size_t)length, &view->tls.counts);
}

void control_status_write_tls_json(const struct tls_observation *counts) {
    printf("{\"named\":%llu,\"missing\":%llu,\"incomplete\":%llu,\"invalid\":%llu,"
           "\"ech\":%llu,\"reassembled\":%llu,\"expired\":%llu,\"limited\":%llu,\"capacity\":%llu,"
           "\"excluded\":%llu,\"not_included\":%llu,\"unresolved\":%llu}",
           (unsigned long long)counts->named, (unsigned long long)counts->missing,
           (unsigned long long)counts->incomplete, (unsigned long long)counts->invalid,
           (unsigned long long)counts->ech, (unsigned long long)counts->reassembled,
           (unsigned long long)counts->expired, (unsigned long long)counts->limited,
           (unsigned long long)counts->capacity, (unsigned long long)counts->excluded,
           (unsigned long long)counts->not_included, (unsigned long long)counts->unresolved);
}

static void write_activation_metrics(const struct activation_metrics *metrics) {
    printf(",\"metrics\":{\"processing_us\":%llu,\"prepare_us\":%llu,"
           "\"lock_wait_us\":%llu,\"lock_held_us\":%llu}",
           (unsigned long long)metrics->processing_us, (unsigned long long)metrics->prepare_us,
           (unsigned long long)metrics->lock_wait_us, (unsigned long long)metrics->lock_held_us);
}

static void write_status_json(const struct control_status *view, bool managed) {
    const SERVICE_STATUS_PROCESS *service = &view->service;
    const char *state = service_state_name(service_state_from_query(view->error, service->dwCurrentState));
    printf("{\"schema_version\":%u,\"service_state\":\"%s\",\"query_error\":%lu,"
           "\"service_pid\":%lu,\"service_windows_exit_code\":%lu,\"service_application_exit_code\":%lu,"
           "\"diagnostics_scope\":\"%s\",\"diagnostics_source\":\"%s\",\"engine\":",
           managed ? 3u : 1u, state, (unsigned long)view->error, (unsigned long)service->dwProcessId,
           (unsigned long)service->dwWin32ExitCode, (unsigned long)service->dwServiceSpecificExitCode,
           !view->has_record && !view->has_legacy ? "none" : service->dwCurrentState == SERVICE_STOPPED ? "last_run" : "current",
           view->has_record ? (managed ? "managed_v3" : "v2") : view->has_legacy ? "v1" : "none");
    if (view->has_record) {
        const struct status_record *record = &view->record;
        printf("{\"run_id\":\"%lu-%016llx\",\"pid\":%lu,\"phase\":\"%s\",\"version\":",
               (unsigned long)record->pid, (unsigned long long)record->started_at,
               (unsigned long)record->pid, status_phase_name(record->phase));
        json_write_string(record->app_version);
        if (managed) {
            printf(",\"policy_generation\":\"%llu\",\"policy_rule_count\":%u,\"process_identity_verified\":%s",
                   (unsigned long long)view->managed.deployment.generation, view->managed.rule_count,
                   json_bool(view->managed_identity_verified));
        } else {
            fputs(",\"profile\":", stdout);
            json_write_string(record->profile);
        }
        printf(",\"exit_code\":%lu,\"last_windows_error\":%lu,\"last_error_stage\":\"%s\","
               "\"packets_received\":%llu,\"packets_sent\":%llu,\"packets_consumed\":%llu,\"send_failures\":%llu",
               (unsigned long)record->result, (unsigned long)record->last_error,
               status_error_stage_name(record->error_stage), (unsigned long long)record->received,
               (unsigned long long)record->sent, (unsigned long long)record->consumed,
               (unsigned long long)record->send_failures);
        if (view->has_tls) {
            fputs(",\"tls_observation\":", stdout);
            control_status_write_tls_json(&view->tls.counts);
        }
        putchar('}');
    } else {
        fputs("null", stdout);
    }
    if (managed) {
        printf(",\"policy\":{\"activation_model\":\"next-evaluation\",\"configured_generation\":\"%llu\","
               "\"active_generation\":", (unsigned long long)view->configured.generation);
        bool ready = view->has_record && view->managed_identity_verified &&
            service->dwCurrentState == SERVICE_RUNNING && view->record.phase == STATUS_READY;
        if (ready)
            printf("\"%llu\"", (unsigned long long)view->managed.deployment.generation);
        else
            fputs("null", stdout);
        // The packet loop and snapshot swap take the same exclusive lock. A matching
        // ready snapshot proves that evaluations of the preceding policy have drained.
        bool converged = ready && deployment_matches(&view->configured, &view->managed.deployment);
        const char *state_name = converged ? "converged" :
            view->activation == ACTIVATION_APPLIED ? "active" :
            view->activation ? "rejected" : ready ? "pending" : "unconfirmed";
        printf(",\"state\":\"%s\",\"converged\":%s,\"expires_at_unix_ms\":",
               state_name, json_bool(converged));
        uint64_t deadline = deployment_trial_deadline(&view->configured);
        if (deadline >= UINT64_C(116444736000000000))
            printf("%llu", (unsigned long long)((deadline - UINT64_C(116444736000000000)) / 10000));
        else
            fputs("null", stdout);
        printf("},\"configured_deployment\":{\"generation\":\"%llu\",\"build_id\":",
               (unsigned long long)view->configured.generation);
        json_write_string(view->configured.build);
        fputs(",\"policy_id\":", stdout);
        json_write_string(view->configured.policy);
        putchar('}');
        const char *activation = activation_result_name(view->activation);
        if (activation) {
            printf(",\"policy_activation\":{\"generation\":\"%llu\",\"result\":",
                   (unsigned long long)view->configured.generation);
            json_write_string(activation);
            if (view->has_activation_metrics)
                write_activation_metrics(&view->activation_metrics);
            putchar('}');
        }
    }
    fputs(",\"legacy_text\":", stdout);
    json_write_string(view->has_legacy && !view->has_record ? view->legacy : NULL);
    putchar('}');
}

bool control_status_engine_ready(const struct control_status *view) {
    if (!view->has_record || view->service.dwCurrentState != SERVICE_RUNNING ||
        view->record.phase != STATUS_READY || view->record.pid != view->service.dwProcessId)
        return false;
    return process_started_at(view->record.pid, view->record.started_at) == PROCESS_VERIFIED;
}

void control_status_write_json(const struct control_status *view) {
    write_status_json(view, view->configured.generation != 0);
}

bool control_status_write_legacy_json(const struct control_status *view) {
    if (view->configured.generation &&
        (!view->has_record || !view->record.profile[0] || view->managed.rule_count != 1))
        return false;
    write_status_json(view, false);
    return true;
}
