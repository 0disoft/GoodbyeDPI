#include <process.h>
#include <stdio.h>
#include "probe-report.h"
#include "json.h"

enum { MAX_TARGETS = 12, WORKERS = 3 };
struct batch {
    int count;
    volatile LONG next;
    wchar_t **urls;
    probe_read_context read_context;
    HANDLE cancel;
    struct probe_report reports[MAX_TARGETS];
};

// This command owns the process until exit, including the console handler's event.
static HANDLE interrupt;

static BOOL WINAPI cancel_batch(DWORD event) {
    if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT)
        return FALSE;
    SetEvent(interrupt);
    return TRUE;
}

static unsigned __stdcall check_targets(void *data) {
    struct batch *batch = data;
    while (WaitForSingleObject(batch->cancel, 0) == WAIT_TIMEOUT) {
        LONG index = InterlockedIncrement(&batch->next) - 1;
        if (index >= batch->count)
            break;
        probe_run(batch->urls[index], batch->cancel, batch->read_context, &batch->reports[index]);
    }
    return 0;
}

int probe_batch(int count, wchar_t **urls, probe_read_context read_context) {
    if (count < 1 || count > MAX_TARGETS) {
        fputs("Usage: goodbyedpi-control.exe --probe-batch URL [URL ...] (1-12 targets)\n", stderr);
        return ERROR_INVALID_PARAMETER;
    }
    for (int i = 0; i < count; ++i) {
        if (!probe_valid_url(urls[i]) || wcschr(urls[i], L'"')) {
            fprintf(stderr, "Invalid HTTP(S) target at position %d.\n", i + 1);
            return ERROR_INVALID_PARAMETER;
        }
    }
    // The controller is linked as a GUI application even for CLI invocations.
    AttachConsole(ATTACH_PARENT_PROCESS);
    interrupt = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!interrupt || !SetConsoleCtrlHandler(cancel_batch, TRUE))
        return (int)GetLastError();
    struct batch batch = {.count = count, .urls = urls, .read_context = read_context, .cancel = interrupt};
    HANDLE threads[WORKERS];
    DWORD workers = 0;
    while (workers < WORKERS && workers < (DWORD)count) {
        HANDLE worker = (HANDLE)_beginthreadex(NULL, 0, check_targets, &batch, 0, NULL);
        if (!worker)
            break;
        threads[workers++] = worker;
    }
    if (!workers)
        return ERROR_NOT_ENOUGH_MEMORY;
    for (DWORD i = 0; i < workers; ++i) {
        WaitForSingleObject(threads[i], INFINITE);
        CloseHandle(threads[i]);
    }
    if (WaitForSingleObject(interrupt, 0) != WAIT_TIMEOUT)
        return ERROR_CANCELLED;

    const struct probe_context *initial = &batch.reports[0].before;
    bool stable = true;
    for (int i = 0; i < count; ++i) {
        const struct probe_report *report = &batch.reports[i];
        const struct probe_context *start = &report->before;
        if (!probe_summarize(report).stable || start->service_state != initial->service_state ||
            start->service_pid != initial->service_pid || start->run_id != initial->run_id ||
            start->configured_generation != initial->configured_generation ||
            start->applied_generation != initial->applied_generation)
            stable = false;
    }
    printf("{\"schema_version\":1,\"stable\":%s,\"generation\":", json_bool(stable));
    if (stable && initial->applied_generation)
        printf("\"%llu\"", (unsigned long long)initial->applied_generation);
    else
        fputs("null", stdout);
    fputs(",\"results\":[", stdout);
    for (int i = 0; i < count; ++i) {
        const struct probe_report *r = &batch.reports[i];
        printf("%s{\"index\":%d,\"outcome\":", i ? "," : "", i + 1);
        json_write_string(probe_outcome(r->stages, r->http_status, r->error));
        fputs(",\"explanation\":", stdout);
        json_write_string(probe_explanation(r->stages, r->http_status, r->error));
        putchar(',');
        probe_write_result_json(r);
        putchar('}');
    }
    puts("]}");
    return 0;
}
