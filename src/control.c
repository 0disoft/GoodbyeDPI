#include "config.h"
#include <windows.h>
#include <shellapi.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "diagnostics.h"
#include "json.h"
#include "managed-profiles.h"
#include "policy.h"
#include "probe.h"
#include "setup.h"
#include "status.h"
#include "version.h"

enum {
    TRAY_EVENT = WM_APP + 1,
    SHOW_SETUP = WM_APP + 2,
    MENU_STATUS = 1,
    MENU_SETUP,
    MENU_PROBE,
    MENU_START,
    MENU_STOP,
    MENU_POLICY,
    MENU_ROLLBACK,
    MENU_EXIT,
    MENU_PROFILE_FIRST,
    PROFILE_SWITCH_TIMER = 1
};

static UINT taskbar_created;
static HANDLE profile_switch;
static bool policy_operation;

static const char *service_state(DWORD state) {
    switch (state) {
        case SERVICE_STOPPED: return "stopped";
        case SERVICE_START_PENDING: return "starting";
        case SERVICE_STOP_PENDING: return "stopping";
        case SERVICE_RUNNING: return "running";
        case SERVICE_PAUSED: return "paused";
        default: return "transitioning";
    }
}

static const char *queried_state(DWORD error, DWORD state) {
    if (error == ERROR_SERVICE_DOES_NOT_EXIST)
        return "not_installed";
    return error ? "unknown" : service_state(state);
}

struct control_status {
    SERVICE_STATUS_PROCESS service;
    DWORD error;
    bool has_legacy;
    bool has_record;
    bool has_tls;
    bool managed_identity_verified;
    struct status_record record;
    struct tls_status_record tls;
    struct deployment configured;
    struct status_snapshot managed;
    uint32_t activation;
    bool has_activation_metrics;
    struct activation_metrics activation_metrics;
    char legacy[GOODBYEDPI_STATUS_TEXT_CAPACITY];
};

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
        size != sizeof(*snapshot) || snapshot->schema != 2 ||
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

static void read_status(struct control_status *view) {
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

static void format_status(const struct control_status *view, char *text, size_t capacity) {
    if (view->error) {
        if (view->error == ERROR_SERVICE_DOES_NOT_EXIST)
            snprintf(text, capacity, "Service: not installed\r\n");
        else
            snprintf(text, capacity, "Cannot query service (Windows error %lu).\r\n", (unsigned long)view->error);
        return;
    }
    const SERVICE_STATUS_PROCESS *service = &view->service;
    if (view->configured.generation) {
        int length = snprintf(text, capacity, "Service: %s\r\nPolicy generation: %llu\r\nEngine: %s\r\n"
            "Last error stage: %s\r\nLast Windows error: %lu\r\nPackets received: %llu\r\nPackets sent: %llu\r\n",
            service_state(service->dwCurrentState), (unsigned long long)view->configured.generation,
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
             "Application exit code: %lu\r\n\r\n%s%s", service_state(service->dwCurrentState),
             (unsigned long)service->dwWin32ExitCode, (unsigned long)service->dwServiceSpecificExitCode,
             scope, view->has_legacy ? view->legacy : "No engine diagnostics for this service state.\r\n");
    if (view->has_tls && length >= 0 && (size_t)length < capacity)
        status_format_tls(text + length, capacity - (size_t)length, &view->tls.counts);
}

static void write_tls_json(const struct tls_observation *counts) {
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
           "\"lock_wait_us\":%llu,\"lock_held_us\":%llu,\"slots_in_use\":%u,\"slot_capacity\":%u,"
           "\"tracker_capacity\":%u,\"tracker_scan_entries\":%u,\"tracker_store_failures\":%llu}",
           (unsigned long long)metrics->processing_us, (unsigned long long)metrics->prepare_us,
           (unsigned long long)metrics->lock_wait_us, (unsigned long long)metrics->lock_held_us,
           metrics->slots_in_use, metrics->slot_capacity, metrics->tracker_capacity, metrics->tracker_scan_entries,
           (unsigned long long)metrics->tracker_store_failures);
}

static void write_status_json(const struct control_status *view) {
    const SERVICE_STATUS_PROCESS *service = &view->service;
    const char *state = queried_state(view->error, service->dwCurrentState);
    bool managed = view->configured.generation != 0;
    printf("{\"schema_version\":%u,\"service_state\":\"%s\",\"query_error\":%lu,"
           "\"service_pid\":%lu,\"service_windows_exit_code\":%lu,\"service_application_exit_code\":%lu,"
           "\"diagnostics_scope\":\"%s\",\"diagnostics_source\":\"%s\",\"engine\":",
           managed ? 2u : 1u, state, (unsigned long)view->error, (unsigned long)service->dwProcessId,
           (unsigned long)service->dwWin32ExitCode, (unsigned long)service->dwServiceSpecificExitCode,
           !view->has_record && !view->has_legacy ? "none" : service->dwCurrentState == SERVICE_STOPPED ? "last_run" : "current",
           view->has_record ? (managed ? "managed_v2" : "v2") : view->has_legacy ? "v1" : "none");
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
            write_tls_json(&view->tls.counts);
        }
        putchar('}');
    } else {
        fputs("null", stdout);
    }
    if (managed) {
        printf(",\"configured_deployment\":{\"generation\":\"%llu\",\"build_id\":",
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

static bool current_engine_ready(const struct control_status *view) {
    if (!view->has_record || view->service.dwCurrentState != SERVICE_RUNNING ||
        view->record.phase != STATUS_READY || view->record.pid != view->service.dwProcessId)
        return false;
    return process_started_at(view->record.pid, view->record.started_at) == PROCESS_VERIFIED;
}

static void read_probe_context(struct probe_context *context) {
    struct control_status view;
    read_status(&view);
    *context = (struct probe_context){
        .service_state = queried_state(view.error, view.service.dwCurrentState),
        .service_pid = view.service.dwProcessId,
        .configured_generation = view.configured.generation,
        .activation = activation_result_name(view.activation) ? view.activation : 0,
        .driver = view.error == ERROR_SERVICE_DOES_NOT_EXIST ||
            (!view.error && (view.service.dwCurrentState == SERVICE_STOPPED ||
             (view.has_record && view.record.phase != STATUS_READY))) ? PROBE_DRIVER_NOT_READY : PROBE_DRIVER_UNKNOWN
    };
    if (current_engine_ready(&view)) {
        context->driver = PROBE_DRIVER_READY;
        context->run_id = view.record.started_at;
        context->profile_source = "running";
        context->applied_generation = view.managed.deployment.generation;
        if (!view.configured.generation)
            memcpy(context->profile, view.record.profile, sizeof(context->profile));
    } else if (!view.error && !view.configured.generation) {
        struct managed_profiles profiles;
        if (!managed_profiles_read(&profiles)) {
            context->profile_source = "configured";
            memcpy(context->profile, profiles.active, sizeof(context->profile));
        }
    }
}

static int print_compatibility_report(const wchar_t *url) {
    if (!probe_valid_url(url)) {
        fputs("Enter one HTTP or HTTPS URL without credentials or a fragment.\n", stderr);
        return ERROR_INVALID_PARAMETER;
    }

    struct control_status view;
    read_status(&view);
    bool ready = current_engine_ready(&view);
    struct compatibility_record configuration;
    DWORD size = sizeof(configuration);
    bool managed = view.configured.generation != 0;
    bool has_settings = ready && !managed &&
        RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, GOODBYEDPI_COMPATIBILITY_VALUE,
            RRF_RT_REG_BINARY | RRF_SUBKEY_WOW6464KEY, NULL, &configuration, &size) == ERROR_SUCCESS &&
        size == sizeof(configuration) && !configuration.reserved &&
        configuration.pid == view.record.pid && configuration.started_at == view.record.started_at;

    struct probe_report probe;
    probe_run(url, NULL, read_probe_context, &probe);
    bool matched_run = ready && probe_context_stable(&probe) &&
        probe.before.service_pid == view.record.pid && probe.before.run_id == view.record.started_at &&
        probe.before.applied_generation == (managed ? view.configured.generation : 0);
    char build[16] = {0};
    size = sizeof(build);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber",
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, build, &size) != ERROR_SUCCESS ||
        build[strspn(build, "0123456789")])
        build[0] = '\0';

    struct local_diagnostics local;
    read_local_diagnostics(&local);
    bool managed_probe = managed || probe.before.configured_generation || probe.after.configured_generation;
    printf("{\"schema_version\":%u,\"controller_version\":\"%s\",\"windows\":{\"build\":",
           managed_probe ? 2u : 1u, GOODBYEDPI_VERSION);
    json_write_string(build[0] ? build : NULL);
    fputs(",\"native_architecture\":", stdout);
    json_write_string(local.architecture);
    fputs("},\"target\":{\"scheme\":", stdout);
    json_write_string(probe.scheme);
    fputs(",\"address_kind\":", stdout);
    json_write_string(probe.target_kind);
    fputs("},\"service_state_before\":", stdout);
    json_write_string(probe.before.service_state);
    fputs(",\"service_state_after\":", stdout);
    json_write_string(probe.after.service_state);
    fputs(",\"engine\":", stdout);
    if (matched_run) {
        fputs("{\"version\":", stdout);
        json_write_string(view.record.app_version);
        fputs(",\"effective_settings\":", stdout);
        if (managed && view.managed.settings_valid)
            compatibility_write_json(&view.managed.settings);
        else if (has_settings)
            compatibility_write_json(&configuration.settings);
        else
            fputs("null", stdout);
        if (managed)
            printf(",\"policy_generation\":\"%llu\",\"policy_rule_count\":%u",
                   (unsigned long long)view.managed.deployment.generation, view.managed.rule_count);
        fputs(",\"tls_observation_before\":", stdout);
        if (view.has_tls)
            write_tls_json(&view.tls.counts);
        else
            fputs("null", stdout);
        putchar('}');
    } else {
        fputs("null", stdout);
    }
    fputs(",\"connection\":{", stdout);
    probe_write_result_json(&probe);
    puts("}}");
    return probe.error ? 1 : 0;
}

static void write_file_check(const struct file_check *file) {
    printf("{\"state\":\"%s\",\"windows_error\":%lu}", file->state, (unsigned long)file->error);
}

static void write_service_check(const struct service_check *service) {
    printf("{\"state\":\"%s\",\"windows_error\":%lu}",
           queried_state(service->error, service->status.dwCurrentState), (unsigned long)service->error);
}

static void print_diagnostics(bool json) {
    struct control_status view;
    struct local_diagnostics report;
    read_status(&view);
    read_local_diagnostics(&report);
    bool ready = current_engine_ready(&view);
    if (json) {
        printf("{\"schema_version\":1,\"version\":\"%s\",\"native_architecture\":\"%s\","
               "\"elevated\":%s,\"elevation_error\":%lu,\"bundle\":{\"engine\":",
               GOODBYEDPI_VERSION, report.architecture, report.elevation_error ? "null" : json_bool(report.elevated),
               (unsigned long)report.elevation_error);
        write_file_check(&report.engine);
        fputs(",\"windivert_dll\":", stdout);
        write_file_check(&report.dll);
        fputs(",\"native_driver_file\":", stdout);
        json_write_string(report.driver_name);
        fputs(",\"native_driver\":", stdout);
        write_file_check(&report.driver);
        fputs("},\"bfe\":", stdout);
        write_service_check(&report.bfe);
        fputs(",\"windivert_service\":", stdout);
        write_service_check(&report.windivert);
        printf(",\"filter_readiness\":\"%s\",\"managed_service\":",
               ready ? "managed_engine_reported_ready" : "unconfirmed");
        write_status_json(&view);
        puts("}");
        return;
    }
    printf("GoodbyeDPI %s local diagnostics\nNative architecture: %s\nElevated: %s\n"
           "Beside the controller:\n  goodbyedpi.exe: %s\n  WinDivert.dll: %s\n  %s: %s\n"
           "Base Filtering Engine: %s (Windows error %lu)\n"
           "WinDivert service: %s (Windows error %lu)\nFilter readiness: %s\n\n",
           GOODBYEDPI_VERSION, report.architecture, report.elevation_error ? "unknown" : report.elevated ? "yes" : "no",
           report.engine.state, report.dll.state, report.driver_name ? report.driver_name : "Native driver",
           report.driver.state, queried_state(report.bfe.error, report.bfe.status.dwCurrentState),
           (unsigned long)report.bfe.error, queried_state(report.windivert.error, report.windivert.status.dwCurrentState),
           (unsigned long)report.windivert.error, ready ? "current managed engine reports ready" : "unconfirmed");
    char status[960];
    format_status(&view, status, sizeof(status));
    fputs(status, stdout);
}

static DWORD control_service(bool start) {
    SC_HANDLE manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager)
        return GetLastError();
    SC_HANDLE service = OpenServiceA(manager, GOODBYEDPI_SERVICE_NAME, start ? SERVICE_START : SERVICE_STOP);
    DWORD result;
    if (service) {
        SERVICE_STATUS status;
        BOOL success = start ? StartServiceA(service, 0, NULL) : ControlService(service, SERVICE_CONTROL_STOP, &status);
        result = success ? 0 : GetLastError();
        if (result == (start ? ERROR_SERVICE_ALREADY_RUNNING : ERROR_SERVICE_NOT_ACTIVE))
            result = 0;
        CloseServiceHandle(service);
    } else {
        result = GetLastError();
    }
    CloseServiceHandle(manager);
    return result;
}

static void control_from_tray(HWND window, bool start, bool allow_elevation) {
    DWORD result = control_service(start);
    if (result == ERROR_ACCESS_DENIED && allow_elevation) {
        char path[MAX_PATH];
        DWORD length = GetModuleFileNameA(NULL, path, MAX_PATH);
        if (length && length < MAX_PATH) {
            SHELLEXECUTEINFOA request = {
                .cbSize = sizeof(request), .hwnd = window, .lpVerb = "runas", .lpFile = path,
                .lpParameters = start ? "--start-dialog" : "--stop-dialog", .nShow = SW_SHOWNORMAL
            };
            if (ShellExecuteExA(&request) || GetLastError() == ERROR_CANCELLED)
                return;
            result = GetLastError();
        }
    }
    if (result) {
        char message[160];
        snprintf(message, sizeof(message), "Could not %s the service (Windows error %lu).",
                 start ? "start" : "stop", (unsigned long)result);
        MessageBoxA(window, message, "GoodbyeDPI", MB_OK | MB_ICONERROR);
    }
}

static bool set_icon(HWND window, bool show) {
    NOTIFYICONDATAA icon = {
        .cbSize = sizeof(icon), .hWnd = window, .uID = 1, .uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP,
        .uCallbackMessage = TRAY_EVENT, .szTip = "GoodbyeDPI Control"
    };
    if (!show)
        return Shell_NotifyIconA(NIM_DELETE, &icon) != FALSE;
    icon.hIcon = LoadIconA(GetModuleHandleA(NULL), MAKEINTRESOURCEA(1));
    if (!Shell_NotifyIconA(NIM_ADD, &icon))
        return false;
    icon.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconA(NIM_SETVERSION, &icon);
    return true;
}

static void show_status(HWND window) {
    char text[960];
    struct control_status view;
    read_status(&view);
    format_status(&view, text, sizeof(text));
    if (view.has_record && view.record.error_stage != STATUS_ERROR_NONE) {
        size_t length = strlen(text);
        snprintf(text + length, sizeof(text) - length, "Last error stage: %s\r\n",
                 status_error_stage_name(view.record.error_stage));
    }
    MessageBoxA(window, text, "GoodbyeDPI status", MB_OK | (view.error ? MB_ICONWARNING : MB_ICONINFORMATION));
}

static void profile_error(HWND window, DWORD error) {
    char text[160];
    snprintf(text, sizeof(text), "Could not switch profiles (error %lu). Refresh the profile list or check the settings.",
             (unsigned long)error);
    MessageBoxA(window, text, "GoodbyeDPI", MB_OK | MB_ICONERROR);
}

static void switch_from_tray(HWND window, const struct managed_profiles *profiles, size_t index) {
    struct control_status status;
    read_status(&status);
    if (status.error) {
        profile_error(window, status.error);
        return;
    }
    if (status.service.dwCurrentState != SERVICE_RUNNING && status.service.dwCurrentState != SERVICE_STOPPED) {
        MessageBoxA(window, "Wait for the service to finish changing state before switching profiles.",
                    "GoodbyeDPI", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (!profiles->review_dialog) {
        const char *effect = status.service.dwCurrentState == SERVICE_RUNNING
            ? "The service will restart briefly to apply the profile."
            : "A stopped service stays stopped.";
        char text[272];
        snprintf(text, sizeof(text), "Current profile: %s\r\nNew profile: %s\r\n\r\n%s",
                 profiles->active, profiles->names[index], effect);
        if (MessageBoxA(window, text, "Switch GoodbyeDPI profile", MB_OKCANCEL | MB_DEFBUTTON2 | MB_ICONQUESTION) != IDOK)
            return;
    }
    if (!SetTimer(window, PROFILE_SWITCH_TIMER, 250, NULL)) {
        profile_error(window, ERROR_NO_SYSTEM_RESOURCES);
        return;
    }
    DWORD result = managed_profile_launch(window, profiles, index, &profile_switch);
    if (result) {
        KillTimer(window, PROFILE_SWITCH_TIMER);
        if (result != ERROR_CANCELLED)
            profile_error(window, result);
    }
}

static DWORD profile_switch_result(HANDLE process, DWORD timeout) {
    DWORD wait = WaitForSingleObject(process, timeout), result;
    if (wait == WAIT_TIMEOUT)
        return WAIT_TIMEOUT;
    if (wait != WAIT_OBJECT_0 || !GetExitCodeProcess(process, &result))
        result = GetLastError();
    return result;
}

static void policy_error(HWND window, DWORD error) {
    wchar_t text[180];
    _snwprintf(text, _countof(text) - 1,
        L"Could not open policy management (Windows error %lu). Check the service status and try again.",
        (unsigned long)error);
    text[_countof(text) - 1] = L'\0';
    MessageBoxW(window, text, L"GoodbyeDPI", MB_OK | MB_ICONERROR);
}

static void policy_from_tray(HWND window, const struct managed_policy *policy, bool rollback) {
    if (!SetTimer(window, PROFILE_SWITCH_TIMER, 250, NULL)) {
        policy_error(window, ERROR_NO_SYSTEM_RESOURCES);
        return;
    }
    DWORD result = managed_policy_launch(window, policy, rollback, &profile_switch);
    if (result) {
        KillTimer(window, PROFILE_SWITCH_TIMER);
        if (result != ERROR_CANCELLED)
            policy_error(window, result);
        return;
    }
    policy_operation = true;
}

static void tray_menu(HWND window) {
    HMENU menu = CreatePopupMenu();
    if (!menu)
        return;
    AppendMenuA(menu, MF_STRING, MENU_STATUS, "Status");
    AppendMenuA(menu, MF_STRING, MENU_SETUP, "Setup");
    AppendMenuA(menu, MF_STRING, MENU_PROBE, "Check connection...");
    AppendMenuA(menu, MF_STRING, MENU_START, "Start service");
    AppendMenuA(menu, MF_STRING, MENU_STOP, "Stop service");
    struct managed_policy policy;
    DWORD policy_status = profile_switch ? ERROR_BUSY : managed_policy_read(&policy);
    struct managed_profiles profiles;
    DWORD profile_status = !policy_status ? ERROR_NOT_SUPPORTED :
        profile_switch ? ERROR_BUSY : managed_profiles_read(&profiles);
    HMENU choices = profile_status ? NULL : CreatePopupMenu();
    if (choices) {
        for (size_t i = 0; i < profiles.count; ++i) {
            bool active = !strcmp(profiles.names[i], profiles.active);
            AppendMenuA(choices, MF_STRING | (active ? MF_CHECKED | MF_GRAYED : 0), MENU_PROFILE_FIRST + i, profiles.names[i]);
        }
        if (!AppendMenuA(menu, MF_POPUP, (UINT_PTR)choices, "Profiles"))
            DestroyMenu(choices);
    } else if (!policy_status) {
        AppendMenuA(menu, MF_STRING, MENU_POLICY, "Review and apply policy...");
        AppendMenuA(menu, MF_STRING, MENU_ROLLBACK, "Review rollback...");
    } else if (profile_switch) {
        AppendMenuA(menu, MF_STRING | MF_GRAYED, 0, "Management in progress...");
    } else if (policy_status == ERROR_REVISION_MISMATCH) {
        AppendMenuA(menu, MF_STRING | MF_GRAYED, 0, "Update the installed service to manage policy here");
    }
    AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuA(menu, MF_STRING, MENU_EXIT, "Exit tray");
    POINT point;
    GetCursorPos(&point);
    SetForegroundWindow(window);
    UINT command = (UINT)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, 0, window, NULL);
    DestroyMenu(menu);
    PostMessageA(window, WM_NULL, 0, 0);
    switch (command) {
        case MENU_STATUS: show_status(window); break;
        case MENU_SETUP: setup_show(window); break;
        case MENU_PROBE: probe_show(window, read_probe_context); break;
        case MENU_START: control_from_tray(window, true, true); break;
        case MENU_STOP: control_from_tray(window, false, true); break;
        case MENU_POLICY:
        case MENU_ROLLBACK:
            if (!policy_status && !profile_switch)
                policy_from_tray(window, &policy, command == MENU_ROLLBACK);
            break;
        case MENU_EXIT: DestroyWindow(window); break;
        default:
            if (!profile_status && command >= MENU_PROFILE_FIRST && command - MENU_PROFILE_FIRST < profiles.count)
                switch_from_tray(window, &profiles, command - MENU_PROFILE_FIRST);
            break;
    }
}

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == taskbar_created && taskbar_created) {
        set_icon(window, true);
        return 0;
    }
    switch (message) {
        case SHOW_SETUP:
            setup_show(window);
            return 0;
        case TRAY_EVENT:
            switch (LOWORD(lparam)) {
                case NIN_SELECT:
                case NIN_KEYSELECT: show_status(window); break;
                case WM_CONTEXTMENU: tray_menu(window); break;
            }
            return 0;
        case WM_TIMER:
            if (wparam == PROFILE_SWITCH_TIMER && profile_switch &&
                WaitForSingleObject(profile_switch, 0) != WAIT_TIMEOUT) {
                DWORD result = profile_switch_result(profile_switch, 0);
                CloseHandle(profile_switch);
                profile_switch = NULL;
                KillTimer(window, PROFILE_SWITCH_TIMER);
                if (policy_operation) {
                    policy_operation = false;
                    // Exit 2 means the manager displayed its own structured failure result.
                    if (result && result != 2)
                        policy_error(window, result);
                } else if (result) {
                    profile_error(window, result);
                }
            }
            return 0;
        case WM_DESTROY:
            if (profile_switch)
                CloseHandle(profile_switch);
            set_icon(window, false);
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcA(window, message, wparam, lparam);
    }
}

static int profile_command(const char *target) {
    struct managed_profiles profiles;
    DWORD result = managed_profiles_read(&profiles);
    if (result) {
        fprintf(stderr, "Installed profiles are unavailable (Windows error %lu).\n", (unsigned long)result);
        return (int)result;
    }
    if (!target) {
        for (size_t i = 0; i < profiles.count; ++i)
            printf("%s %s\n", !strcmp(profiles.names[i], profiles.active) ? "*" : " ", profiles.names[i]);
        return 0;
    }

    size_t index = 0;
    while (index < profiles.count && strcmp(profiles.names[index], target))
        ++index;
    if (index == profiles.count) {
        fputs("Profile is not available in the active revision.\n", stderr);
        return ERROR_NOT_FOUND;
    }
    if (!strcmp(target, profiles.active))
        return 0;
    HANDLE process;
    result = managed_profile_launch(NULL, &profiles, index, &process);
    if (!result) {
        result = profile_switch_result(process, INFINITE);
        CloseHandle(process);
    }
    if (result)
        fprintf(stderr, "Could not switch profiles (error %lu).\n", (unsigned long)result);
    return (int)result;
}

int main(int argc, char **argv) {
    SetDllDirectoryA("");
    if (argc > 1 && policy_is_command(argv[1])) {
        if (!divert_load())
            return ERROR_DRIVER_OPEN;
        return policy_check_command(argc, argv);
    }
    bool json = argc == 3 && !strcmp(argv[2], "--json");
    bool compatibility_report = argc > 1 && !strcmp(argv[1], "--compat-report");
    if (compatibility_report || (argc > 1 && !strcmp(argv[1], "--probe"))) {
        if (argc != 3 && (compatibility_report || argc != 4 || strcmp(argv[3], "--json"))) {
            fputs(compatibility_report ? "Usage: goodbyedpi-control.exe --compat-report URL\n" :
                  "Usage: goodbyedpi-control.exe --probe URL [--json]\n", stderr);
            return ERROR_INVALID_PARAMETER;
        }
        int count;
        wchar_t **arguments = CommandLineToArgvW(GetCommandLineW(), &count);
        if (!arguments)
            return (int)GetLastError();
        int result = ERROR_INVALID_PARAMETER;
        if (count == argc)
            result = compatibility_report ? print_compatibility_report(arguments[2]) :
                probe_print(arguments[2], argc == 4, read_probe_context);
        LocalFree(arguments);
        return result;
    }
    if (argc > 1 && (!strcmp(argv[1], CONFIG_PREVIEW_OPTION) || !strcmp(argv[1], CONFIG_PREVIEW_JSON_OPTION)))
        return setup_preview_config(argc, argv);
    if ((argc == 2 || json) && !strcmp(argv[1], "--setup")) {
        if (json)
            setup_print_json();
        else
            setup_show(NULL);
        return 0;
    }
    if ((argc == 2 || json) && !strcmp(argv[1], "--diagnose")) {
        print_diagnostics(json);
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--status") && !strcmp(argv[2], "--json-v1")) {
        struct control_status view;
        read_status(&view);
        if (view.configured.generation) {
            if (!view.has_record || !view.record.profile[0] || view.managed.rule_count != 1) {
                fputs("This deployment has no single-profile status projection. Use --status --json.\n", stderr);
                return ERROR_NOT_SUPPORTED;
            }
            view.configured.generation = 0;
        }
        write_status_json(&view);
        putchar('\n');
        return (int)view.error;
    }
    if ((argc == 2 || json) && !strcmp(argv[1], "--status")) {
        struct control_status view;
        read_status(&view);
        if (json) {
            write_status_json(&view);
            putchar('\n');
        } else {
            char text[960];
            format_status(&view, text, sizeof(text));
            fputs(text, stdout);
        }
        return (int)view.error;
    }
    if (argc >= 2 && (!strcmp(argv[1], "--setup-run") || !strcmp(argv[1], "--setup-install"))) {
        bool install = !strcmp(argv[1], "--setup-install"), allow_unsigned = false;
        enum builtin_profile_id profile = BUILTIN_DEFAULT;
        for (int i = 2; i < argc; ++i) {
            if (profile == BUILTIN_DEFAULT && !strcmp(argv[i], builtin_profiles[BUILTIN_KEEP_HTTP3].arguments[1]))
                profile = BUILTIN_KEEP_HTTP3;
            else if (install && !allow_unsigned && !strcmp(argv[i], "--allow-unsigned"))
                allow_unsigned = true;
            else {
                fputs("Usage: goodbyedpi-control.exe --setup-run [--keep-quic] or "
                      "--setup-install [--keep-quic] [--allow-unsigned]\n", stderr);
                return ERROR_INVALID_PARAMETER;
            }
        }
        DWORD result = setup_launch(NULL, install, false, profile, allow_unsigned);
        if (result)
            fprintf(stderr, "Setup action failed (error %lu).\n", (unsigned long)result);
        return (int)result;
    }
    if (argc == 2) {
        if (!strcmp(argv[1], "--probe-dialog")) {
            probe_show(NULL, read_probe_context);
            return 0;
        }
        if (!strcmp(argv[1], "--list-profiles"))
            return profile_command(NULL);
        if (!strcmp(argv[1], "--start") || !strcmp(argv[1], "--stop")) {
            DWORD result = control_service(!strcmp(argv[1], "--start"));
            if (result)
                fprintf(stderr, "Service control failed (Windows error %lu).\n", (unsigned long)result);
            return (int)result;
        }
        if (!strcmp(argv[1], "--start-dialog") || !strcmp(argv[1], "--stop-dialog")) {
            control_from_tray(NULL, !strcmp(argv[1], "--start-dialog"), false);
            return 0;
        }
    }
    if (argc == 3 && !strcmp(argv[1], "--switch-profile"))
        return profile_command(argv[2]);
    if (argc != 1)
        return ERROR_INVALID_PARAMETER;

    HANDLE instance_lock = CreateMutexA(NULL, FALSE, "Local\\GoodbyeDPI.Control");
    if (!instance_lock)
        return (int)GetLastError();
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(instance_lock);
        return 0;
    }
    HINSTANCE instance = GetModuleHandleA(NULL);
    WNDCLASSA type = {
        .lpfnWndProc = window_proc, .hInstance = instance, .lpszClassName = "GoodbyeDPI.Control"
    };
    taskbar_created = RegisterWindowMessageA("TaskbarCreated");
    if (RegisterClassA(&type)) {
        HWND window = CreateWindowExA(0, type.lpszClassName, "GoodbyeDPI Control", WS_OVERLAPPED,
                                      0, 0, 0, 0, NULL, NULL, instance, NULL);
        if (window && set_icon(window, true)) {
            if (setup_first_run())
                PostMessageW(window, SHOW_SETUP, 0, 0);
            MSG message;
            while (GetMessageA(&message, NULL, 0, 0) > 0) {
                TranslateMessage(&message);
                DispatchMessageA(&message);
            }
            CloseHandle(instance_lock);
            return 0;
        }
    }
    MessageBoxA(NULL, "Cannot open the GoodbyeDPI tray icon.", "GoodbyeDPI", MB_OK | MB_ICONERROR);
    CloseHandle(instance_lock);
    return 1;
}
