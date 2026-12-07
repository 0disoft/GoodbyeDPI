#include <stdio.h>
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

void status_publish(struct runtime *runtime, const char *phase, int result) {
    if (!runtime->publish_status)
        return;

    char text[GOODBYEDPI_STATUS_TEXT_CAPACITY];
    int size = snprintf(text, sizeof(text),
        "Version: " GOODBYEDPI_VERSION "\r\nProfile: %s"
        GOODBYEDPI_STATUS_ENGINE_FIELD "%s" GOODBYEDPI_STATUS_PID_FIELD "%lu"
        GOODBYEDPI_STATUS_EXIT_FIELD "%d" GOODBYEDPI_STATUS_LINE_END
        "Last Windows error: %lu\r\n"
        "Packets received: %llu\r\nPackets sent: %llu\r\n"
        "Original packets consumed: %llu\r\nSend failures: %llu\r\n",
        runtime->profile[0] ? runtime->profile : "(CLI/default)", phase,
        (unsigned long)GetCurrentProcessId(), result, (unsigned long)runtime->last_error,
        runtime->received, runtime->sent, runtime->consumed, runtime->send_failures);
    if (size < 0 || (size_t)size >= sizeof(text))
        return;

    HKEY key;
    LSTATUS error = RegCreateKeyExA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, 0, NULL, 0,
                                  KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &key, NULL);
    bool writing = error == ERROR_SUCCESS;
    if (writing) {
        error = RegSetValueExA(key, GOODBYEDPI_STATUS_VALUE, 0, REG_SZ, (const BYTE *)text, (DWORD)size + 1);
        RegCloseKey(key);
    }
    report_storage_error(runtime, phase, error, writing);
}
