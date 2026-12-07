#include <stdio.h>
#include "runtime.h"
#include "status.h"
#include "version.h"

void status_publish(const struct runtime *runtime, const char *phase, int result) {
    if (!runtime->publish_status)
        return;

    char text[640];
    int size = snprintf(text, sizeof(text),
        "Version: " GOODBYEDPI_VERSION "\r\nProfile: %s\r\n"
        "Engine: %s\r\nPID: %lu\r\nExit code: %d\r\nLast Windows error: %lu\r\n"
        "Packets received: %llu\r\nPackets sent: %llu\r\n"
        "Original packets consumed: %llu\r\nSend failures: %llu\r\n",
        runtime->profile[0] ? runtime->profile : "(CLI/default)", phase,
        (unsigned long)GetCurrentProcessId(), result, (unsigned long)runtime->last_error,
        runtime->received, runtime->sent, runtime->consumed, runtime->send_failures);
    if (size < 0 || (size_t)size >= sizeof(text))
        return;

    HKEY key;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, 0, NULL, 0,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, NULL, &key, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(key, GOODBYEDPI_STATUS_VALUE, 0, REG_SZ, (const BYTE *)text, (DWORD)size + 1);
        RegCloseKey(key);
    }
}
