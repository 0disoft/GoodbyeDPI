#ifndef GOODBYEDPI_PROBE_REPORT_H
#define GOODBYEDPI_PROBE_REPORT_H

#include "probe.h"

struct probe_service_summary {
    uint64_t configured_generation, applied_generation;
    enum service_state state;
    enum probe_driver driver;
    uint32_t activation;
};

struct probe_sample {
    bool present, stable;
    uint64_t elapsed_ms;
    DWORD http_status, error, tls_error_flags;
    enum probe_stage_result stages[PROBE_STAGE_COUNT];
    struct probe_service_summary before, after;
    char profile[64];
};

struct probe_comparison {
    wchar_t url[PROBE_URL_CAPACITY];
    struct probe_sample baseline, latest;
};

struct probe_sample probe_summarize(const struct probe_report *report);
const char *probe_driver_name(enum probe_driver driver);
bool probe_comparable(const struct probe_comparison *comparison);
DWORD probe_comparison_open(const wchar_t *path, struct probe_comparison *comparison);
DWORD probe_comparison_save(const wchar_t *path, const struct probe_comparison *comparison);
DWORD probe_report_export(const wchar_t *path, const struct probe_comparison *comparison);

#endif
