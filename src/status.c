#include <stdio.h>
#include <string.h>
#include <process.h>
#include "runtime.h"
#include "status.h"
#include "version.h"

static void report_storage_error(struct runtime *runtime, const char *phase, LSTATUS error,
                                 bool writing) {
    bool duplicate = error == runtime->status_store_error && writing == runtime->status_store_writing;
    runtime->status_store_error = error;
    runtime->status_store_writing = writing;
    if (error == ERROR_SUCCESS || duplicate)
        return;

    char message[192];
    snprintf(message, sizeof(message), "Service diagnostics %s failed during %s (Windows error %lu).",
             writing ? "write" : "registry open", phase, (unsigned long)error);
    fprintf(stderr, "%s\n", message);

    HANDLE log = RegisterEventSourceA(NULL, GOODBYEDPI_SERVICE_NAME);
    if (!log) {
        fprintf(stderr, "Cannot open the Windows event log (Windows error %lu).\n",
                (unsigned long)GetLastError());
        return;
    }
    const char *strings[] = {message};
    if (!ReportEventA(log, EVENTLOG_WARNING_TYPE, 0, 1, NULL, 1, 0, strings, NULL))
        fprintf(stderr, "Cannot write to the Windows event log (Windows error %lu).\n",
                (unsigned long)GetLastError());
    DeregisterEventSource(log);
}

static struct status_record capture_status(struct runtime *runtime, enum status_phase phase, int result) {

    if (!runtime->status_started_at) {
        FILETIME start, end, kernel, user;
        if (!GetProcessTimes(GetCurrentProcess(), &start, &end, &kernel, &user))
            GetSystemTimeAsFileTime(&start);
        runtime->status_started_at = ((uint64_t)start.dwHighDateTime << 32) | start.dwLowDateTime;
    }
    struct status_record record = {
        .started_at = runtime->status_started_at, .received = runtime->received,
        .sent = runtime->sent, .consumed = runtime->consumed, .send_failures = runtime->send_failures,
        .schema = STATUS_RECORD_VERSION, .pid = GetCurrentProcessId(), .result = (uint32_t)result,
        .last_error = runtime->last_error, .phase = phase, .error_stage = runtime->error_stage,
        .app_version = GOODBYEDPI_VERSION
    };
    _Static_assert(sizeof(record.profile) == sizeof(runtime->profile), "Status profile size");
    memcpy(record.profile, runtime->profile, sizeof(record.profile));
    return record;
}

static struct status_snapshot capture_snapshot(struct runtime *runtime, enum status_phase phase, int result) {
    struct status_snapshot snapshot = {
        .status = capture_status(runtime, phase, result), .deployment = runtime->deployment,
        .settings = runtime->policy_settings, .schema = 3, .rule_count = runtime->policy_rules,
        .settings_valid = runtime->policy_valid
    };
    if (runtime->tls_observation) {
        snapshot.tls = (struct tls_status_record){
            .started_at = snapshot.status.started_at, .received = snapshot.status.received,
            .pid = snapshot.status.pid, .phase = snapshot.status.phase, .counts = *runtime->tls_observation
        };
    }
    return snapshot;
}

static void store_status(struct runtime *runtime, const struct status_snapshot *snapshot) {
    const struct status_record *record = &snapshot->status;
    if (snapshot->deployment.generation) {
        HKEY key;
        LSTATUS error = RegCreateKeyExA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, 0, NULL, 0,
                                       KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &key, NULL);
        bool opened = error == ERROR_SUCCESS;
        if (opened) {
            error = RegSetValueExA(key, GOODBYEDPI_MANAGED_STATUS_VALUE, 0, REG_BINARY,
                                  (const BYTE *)snapshot, sizeof(*snapshot));
            RegCloseKey(key);
        }
        report_storage_error(runtime, status_phase_name(record->phase), error, opened);
        return;
    }
    char text[GOODBYEDPI_STATUS_TEXT_CAPACITY];
    int size = status_format_text(text, sizeof(text), record);
    if (size < 0 || (size_t)size >= sizeof(text))
        return;

    HKEY key;
    LSTATUS error = RegCreateKeyExA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, 0, NULL, 0,
                                  KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &key, NULL);
    bool writing = error == ERROR_SUCCESS;
    if (writing) {
        error = RegSetValueExA(key, GOODBYEDPI_STATUS_VALUE, 0, REG_SZ, (const BYTE *)text, (DWORD)size + 1);
        if (error == ERROR_SUCCESS)
            error = RegSetValueExA(key, GOODBYEDPI_STATUS_RECORD_VALUE, 0, REG_BINARY,
                                   (const BYTE *)record, sizeof(*record));
        if (error == ERROR_SUCCESS && snapshot->tls.pid)
            error = RegSetValueExA(key, GOODBYEDPI_TLS_RECORD_VALUE, 0, REG_BINARY,
                                   (const BYTE *)&snapshot->tls, sizeof(snapshot->tls));
        RegCloseKey(key);
    }
    report_storage_error(runtime, status_phase_name(record->phase), error, writing);
}

void status_publish(struct runtime *runtime, enum status_phase phase, int result) {
    if (runtime->publish_status) {
        struct status_snapshot snapshot = capture_snapshot(runtime, phase, result);
        store_status(runtime, &snapshot);
    }
}

void status_publish_compatibility(struct runtime *runtime, const struct app_config *config) {
    if (!runtime->publish_status || !runtime->status_started_at)
        return;
    struct compatibility_record record = {
        .started_at = runtime->status_started_at, .pid = GetCurrentProcessId(),
        .settings = compatibility_capture(config)
    };
    HKEY key;
    LSTATUS error = RegCreateKeyExA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, 0, NULL, 0,
                                  KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &key, NULL);
    bool writing = error == ERROR_SUCCESS;
    if (writing) {
        error = RegSetValueExA(key, GOODBYEDPI_COMPATIBILITY_VALUE, 0, REG_BINARY,
                               (const BYTE *)&record, sizeof(record));
        RegCloseKey(key);
    }
    report_storage_error(runtime, "compatibility snapshot", error, writing);
}

void status_publish_activation(uint64_t started_at, const struct deployment *request,
                               enum activation_result result, const struct activation_metrics *metrics) {
    struct activation_report report = {
        .status = {.request = *request, .started_at = started_at, .pid = GetCurrentProcessId(), .result = result},
        .metrics = *metrics
    };
    HKEY key;
    LSTATUS error = RegCreateKeyExA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, 0, NULL, 0,
                                   KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &key, NULL);
    if (error == ERROR_SUCCESS) {
        LSTATUS measured = RegSetValueExA(key, GOODBYEDPI_ACTIVATION_REPORT_VALUE, 0, REG_BINARY,
                                         (const BYTE *)&report, sizeof(report));
        if (measured != ERROR_SUCCESS)
            fprintf(stderr, "Cannot store policy activation metrics (Windows error %lu).\n", (unsigned long)measured);
        error = RegSetValueExA(key, GOODBYEDPI_ACTIVATION_STATUS_VALUE, 0, REG_BINARY,
                              (const BYTE *)&report.status, sizeof(report.status));
        RegCloseKey(key);
    }
    if (error != ERROR_SUCCESS)
        fprintf(stderr, "Cannot store policy activation result (Windows error %lu).\n", (unsigned long)error);
}

static unsigned int __stdcall write_snapshots(void *context) {
    struct runtime *runtime = context;
    struct status_writer *writer = &runtime->writer;
    AcquireSRWLockExclusive(&writer->lock);
    while (!writer->stopping) {
        if (!writer->pending) {
            SleepConditionVariableSRW(&writer->available, &writer->lock, INFINITE, 0);
            continue;
        }
        struct status_snapshot snapshot = writer->latest;
        writer->pending = false;
        ReleaseSRWLockExclusive(&writer->lock);
        store_status(runtime, &snapshot);
        AcquireSRWLockExclusive(&writer->lock);
    }
    ReleaseSRWLockExclusive(&writer->lock);
    return 0;
}

bool status_writer_start(struct runtime *runtime) {
    if (!runtime->publish_status)
        return false;
    struct status_writer *writer = &runtime->writer;
    *writer = (struct status_writer){.lock = SRWLOCK_INIT, .available = CONDITION_VARIABLE_INIT};
    writer->thread = (HANDLE)_beginthreadex(NULL, 0, write_snapshots, runtime, 0, NULL);
    if (!writer->thread)
        perror("Cannot start the service diagnostics writer");
    return writer->thread != NULL;
}

void status_writer_offer(struct runtime *runtime) {
    struct status_snapshot snapshot = capture_snapshot(runtime, STATUS_READY, 0);
    struct status_writer *writer = &runtime->writer;
    AcquireSRWLockExclusive(&writer->lock);
    writer->latest = snapshot;
    writer->pending = true;
    WakeConditionVariable(&writer->available);
    ReleaseSRWLockExclusive(&writer->lock);
}

void status_writer_stop(struct runtime *runtime) {
    struct status_writer *writer = &runtime->writer;
    if (!writer->thread)
        return;
    AcquireSRWLockExclusive(&writer->lock);
    writer->stopping = true;
    WakeConditionVariable(&writer->available);
    ReleaseSRWLockExclusive(&writer->lock);
    // Join the in-flight write before storing the terminal record.
    WaitForSingleObject(writer->thread, INFINITE);
    CloseHandle(writer->thread);
    writer->thread = NULL;
}
