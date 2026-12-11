#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "probe-report.h"
#include "status.h"

struct cancellation_probe {
    wchar_t url[64];
    HANDLE cancel;
    struct probe_report report;
};

static void read_test_context(struct probe_context *context) {
    *context = (struct probe_context){.service_state = SERVICE_STATE_NOT_INSTALLED, .driver = PROBE_DRIVER_NOT_READY};
}

static DWORD WINAPI run_cancellation_probe(void *argument) {
    struct cancellation_probe *probe = argument;
    probe_run(probe->url, probe->cancel, read_test_context, &probe->report);
    return 0;
}

static void check_cancellation(const char *port_text) {
    char *end;
    unsigned long port = strtoul(port_text, &end, 10);
    assert(!*end && port > 0 && port <= 65535);
    struct cancellation_probe probe = {0};
    assert(swprintf(probe.url, _countof(probe.url), L"http://127.0.0.1:%lu/cancel", port) > 0);
    probe.cancel = CreateEventW(NULL, TRUE, FALSE, NULL);
    assert(probe.cancel);
    HANDLE worker = CreateThread(NULL, 0, run_cancellation_probe, &probe, 0, NULL);
    assert(worker);
    assert(getchar() == 'c');
    assert(SetEvent(probe.cancel));
    assert(WaitForSingleObject(worker, PROBE_TIMEOUT_MS + 2000) == WAIT_OBJECT_0);
    assert(probe.report.error == ERROR_CANCELLED && !probe.report.http_status);
    assert(!probe_summarize(&probe.report).present);
    CloseHandle(worker);
    CloseHandle(probe.cancel);
}

static DWORD save_long_name(const struct probe_comparison *comparison, bool export_report) {
    enum { BASENAME_LENGTH = 230, PREFIX_LENGTH = 4 };
    wchar_t name[BASENAME_LENGTH + sizeof(L".json") / sizeof(wchar_t)];
    wmemset(name, L'a', BASENAME_LENGTH);
    wcscpy(name + BASENAME_LENGTH, export_report ? L".json" : L".gdc");

    wchar_t path[MAX_PATH + _countof(name)] = L"\\\\?\\";
    DWORD capacity = _countof(path) - PREFIX_LENGTH;
    DWORD length = GetFullPathNameW(name, capacity, path + PREFIX_LENGTH, NULL);
    assert(length && length < capacity);

    HANDLE destination = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    assert(destination != INVALID_HANDLE_VALUE);
    assert(CloseHandle(destination));

    DWORD error = export_report ? probe_report_export(path, comparison) : probe_comparison_save(path, comparison);
    if (!error && !export_report) {
        struct probe_comparison reopened;
        assert(!probe_comparison_open(path, &reopened));
        assert(!wcscmp(reopened.url, comparison->url));
    }
    assert(DeleteFileW(path));
    return error;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "cancel")) {
        check_cancellation(argv[2]);
        return 0;
    }
    const wchar_t comparison_path[] = L"local-\xacf5\xac1c.gdc";
    if (argc == 2 && !strcmp(argv[1], "open")) {
        struct probe_comparison comparison;
        DWORD error = probe_comparison_open(comparison_path, &comparison);
        return (int)(error ? error : probe_report_export(L"reopened.json", &comparison));
    }
    assert(argc == 1);
    struct probe_context ready = {
        .service_state = SERVICE_STATE_RUNNING, .service_pid = 314159, .run_id = 271828,
        .driver = PROBE_DRIVER_READY, .activation = ACTIVATION_APPLIED,
        .applied_generation = UINT64_MAX - 1, .configured_generation = UINT64_MAX - 1,
        .profile = "private-test-profile"
    };
    struct probe_report result = {
        .before = ready, .after = ready, .http_status = 204, .elapsed_ms = 5,
        .stages = {PROBE_NOT_APPLICABLE, PROBE_OK, PROBE_NOT_APPLICABLE, PROBE_OK}
    };
    struct probe_comparison comparison = {.url = L"http://127.0.0.1:9797/private-test-path?private-test-key=1"};
    comparison.baseline = probe_summarize(&result);
    assert(comparison.baseline.stable && !probe_comparable(&comparison));
    assert(!probe_report_export(L"baseline.json", &comparison));

    result.before.applied_generation = result.before.configured_generation = UINT64_MAX;
    result.after = result.before;
    result.http_status = 403;
    comparison.latest = probe_summarize(&result);
    assert(probe_comparable(&comparison));
    assert(!probe_comparison_save(comparison_path, &comparison));
    assert(!probe_report_export(L"stable.json", &comparison));

    DWORD long_comparison_error = save_long_name(&comparison, false);
    DWORD long_report_error = save_long_name(&comparison, true);
    if (long_comparison_error || long_report_error)
        fprintf(stderr, "Saving long filenames: comparison=%lu report=%lu\n",
                (unsigned long)long_comparison_error, (unsigned long)long_report_error);
    assert(!long_comparison_error && !long_report_error);

    struct probe_comparison reopened;
    assert(!probe_comparison_open(comparison_path, &reopened));
    assert(!wcscmp(reopened.url, comparison.url));
    assert(reopened.baseline.before.configured_generation == UINT64_MAX - 1);
    assert(reopened.latest.after.applied_generation == UINT64_MAX);
    assert(!probe_report_export(L"reopened.json", &reopened));

    result.after.service_pid++;
    result.after.run_id++;
    result.after.applied_generation--;
    result.after.activation = ACTIVATION_SLOTS_FULL;
    comparison.latest = probe_summarize(&result);
    assert(comparison.latest.present && !probe_comparable(&comparison));
    assert(!probe_report_export(L"changed.json", &comparison));

    result.after = result.before;
    result.after.run_id++;
    assert(!probe_summarize(&result).stable);
    result.after = result.before;
    result.after.configured_generation--;
    assert(!probe_summarize(&result).stable);

    result.before.run_id = result.after.run_id = 0;
    result.before.driver = result.after.driver = PROBE_DRIVER_UNKNOWN;
    result.after = result.before;
    assert(!probe_summarize(&result).stable);
    result.before = result.after = (struct probe_context){.service_state = SERVICE_STATE_NOT_INSTALLED, .driver = PROBE_DRIVER_NOT_READY};
    assert(probe_summarize(&result).stable);
    result.error = ERROR_CANCELLED;
    assert(!probe_summarize(&result).present);
    return 0;
}
