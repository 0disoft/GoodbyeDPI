#include <stdio.h>
#include <string.h>
#include "status.h"

const char *activation_result_name(uint32_t result) {
    switch (result) {
        case ACTIVATION_APPLIED: return "applied";
        case ACTIVATION_LOAD_FAILED: return "policy_load_failed";
        case ACTIVATION_RESTART_REQUIRED: return "restart_required";
        case ACTIVATION_SLOTS_FULL: return "policy_slots_full";
        case ACTIVATION_NO_MEMORY: return "out_of_memory";
        default: return NULL;
    }
}

const char *status_phase_name(uint32_t phase) {
    static const char *const names[] = {
        [STATUS_STARTING] = "starting", [STATUS_READY] = "ready",
        [STATUS_STOPPED] = GOODBYEDPI_STATUS_STOPPED, [STATUS_FAILED] = GOODBYEDPI_STATUS_FAILED
    };
    return phase >= STATUS_STARTING && phase <= STATUS_FAILED ? names[phase] : "unknown";
}

const char *status_error_stage_name(uint32_t stage) {
    static const char *const names[] = {
        [STATUS_ERROR_NONE] = "none", [STATUS_ERROR_CONFIG] = "config",
        [STATUS_ERROR_TRACKER] = "tracker_init", [STATUS_ERROR_FILTER] = "filter_open",
        [STATUS_ERROR_RECEIVE] = "receive", [STATUS_ERROR_SEND] = "send"
    };
    return stage <= STATUS_ERROR_SEND ? names[stage] : "unknown";
}

bool status_record_valid(const struct status_record *record) {
    return record->schema == STATUS_RECORD_VERSION && record->pid && record->started_at &&
        record->phase >= STATUS_STARTING && record->phase <= STATUS_FAILED &&
        record->error_stage <= STATUS_ERROR_SEND && record->app_version[0] &&
        memchr(record->app_version, '\0', sizeof(record->app_version)) &&
        memchr(record->profile, '\0', sizeof(record->profile));
}

bool tls_status_matches(const struct tls_status_record *tls, const struct status_record *status) {
    return tls->pid == status->pid && tls->started_at == status->started_at &&
        tls->phase == status->phase && tls->received == status->received;
}

int status_format_tls(char *text, size_t capacity, const struct tls_observation *counts) {
    return snprintf(text, capacity, "TLS observation: named=%llu missing=%llu incomplete=%llu invalid=%llu "
        "ech=%llu reassembled=%llu expired=%llu limited=%llu capacity=%llu excluded=%llu not-included=%llu unresolved=%llu\r\n",
        (unsigned long long)counts->named, (unsigned long long)counts->missing,
        (unsigned long long)counts->incomplete, (unsigned long long)counts->invalid,
        (unsigned long long)counts->ech, (unsigned long long)counts->reassembled,
        (unsigned long long)counts->expired, (unsigned long long)counts->limited,
        (unsigned long long)counts->capacity, (unsigned long long)counts->excluded,
        (unsigned long long)counts->not_included, (unsigned long long)counts->unresolved);
}

int status_format_text(char *text, size_t capacity, const struct status_record *record) {
    return snprintf(text, capacity, "Version: %s\r\nProfile: %s"
        GOODBYEDPI_STATUS_ENGINE_FIELD "%s" GOODBYEDPI_STATUS_PID_FIELD "%lu"
        GOODBYEDPI_STATUS_EXIT_FIELD "%lu" GOODBYEDPI_STATUS_LINE_END
        "Last Windows error: %lu\r\nPackets received: %llu\r\nPackets sent: %llu\r\n"
        "Original packets consumed: %llu\r\nSend failures: %llu\r\n",
        record->app_version, record->profile[0] ? record->profile : "(CLI/default)",
        status_phase_name(record->phase), (unsigned long)record->pid, (unsigned long)record->result,
        (unsigned long)record->last_error, (unsigned long long)record->received,
        (unsigned long long)record->sent, (unsigned long long)record->consumed,
        (unsigned long long)record->send_failures);
}
