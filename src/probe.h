#ifndef GOODBYEDPI_PROBE_H
#define GOODBYEDPI_PROBE_H

#include <stdbool.h>
#include <stdint.h>
#include <windows.h>
#include "service-state.h"

enum { PROBE_URL_CAPACITY = 2048, PROBE_TIMEOUT_MS = 10000 };
enum probe_stage { PROBE_DNS, PROBE_TCP, PROBE_TLS, PROBE_HTTP, PROBE_STAGE_COUNT };
enum probe_stage_result { PROBE_UNOBSERVED, PROBE_OK, PROBE_FAILED, PROBE_NOT_APPLICABLE, PROBE_UNCONFIRMED };
enum probe_driver { PROBE_DRIVER_UNKNOWN, PROBE_DRIVER_NOT_READY, PROBE_DRIVER_READY };

struct probe_context {
    enum service_state service_state;
    const char *profile_source;
    DWORD service_pid;
    uint64_t run_id;
    uint64_t configured_generation, applied_generation;
    enum probe_driver driver;
    uint32_t activation;
    char profile[64];
};

struct probe_report {
    enum probe_stage_result stages[PROBE_STAGE_COUNT];
    DWORD error, tls_error_flags, http_status;
    uint64_t elapsed_ms;
    const char *target_kind, *scheme;
    struct probe_context before, after;
};

typedef void (*probe_read_context)(struct probe_context *context);

bool probe_valid_url(const wchar_t *url);
void probe_run(const wchar_t *url, HANDLE cancel, probe_read_context read_context, struct probe_report *report);
bool probe_context_stable(const struct probe_report *report);
const char *probe_stage_name(enum probe_stage stage);
const char *probe_result_name(enum probe_stage_result result);
const char *probe_outcome(const enum probe_stage_result *stages, DWORD status, DWORD error);
const char *probe_explanation(const enum probe_stage_result *stages, DWORD status, DWORD error);
int probe_batch(int count, wchar_t **urls, probe_read_context read_context);
int probe_print(const wchar_t *url, bool json, probe_read_context read_context);
void probe_write_result_json(const struct probe_report *report);
void probe_show(HWND parent, probe_read_context read_context);

#endif
