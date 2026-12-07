#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "windows-stubs.h"

static unsigned int opens;
static unsigned int reads;
static LPHANDLER_FUNCTION_EX service_control;
static void *service_context;
static const char *capture_filter;

void stub_flush_dns_cache(void);

static const char *scenario(void) {
    const char *value = getenv("GOODBYEDPI_TEST_SCENARIO");
    return value ? value : "";
}

static void trace(const char *event, unsigned long detail) {
    fprintf(stderr, "stub %s %lu\n", event, detail);
}

void stub_flush_dns_cache(void) {
    trace("dns-flush", 0);
}

// Minimal ordinary TCP ACK packets with no application data.
static const unsigned char ipv4[] = {
    0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0,
    192, 0, 2, 1, 198, 51, 100, 2,
    0xc0, 0, 1, 0xbb, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0
};
static const unsigned char ipv6[] = {
    0x60, 0, 0, 0, 0, 20, 6, 64,
    0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    0xc0, 0, 1, 0xbb, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0
};

HANDLE stub_open(const char *filter, WINDIVERT_LAYER layer, INT16 priority, UINT64 flags) {
    (void)layer;
    (void)priority;
    trace("open", ++opens);
    if (opens == 2 && strstr(scenario(), "partial")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    if (!flags)
        capture_filter = filter;
    return (HANDLE)(uintptr_t)opens;
}

BOOL stub_recv(HANDLE handle, void *packet, UINT capacity, UINT *length,
               WINDIVERT_ADDRESS *address) {
    (void)handle;
    if (!strcmp(scenario(), "service-stop")) {
        service_control(SERVICE_CONTROL_STOP, 0, NULL, service_context);
        SetLastError(ERROR_NO_DATA);
        return FALSE;
    }

    trace("recv", ++reads);
    if (reads <= 2 && (!strcmp(scenario(), "packets") || !strcmp(scenario(), "send-error"))) {
        const unsigned char *data = reads == 1 ? ipv4 : ipv6;
        UINT size = reads == 1 ? sizeof(ipv4) : sizeof(ipv6);
        memset(address, 0, sizeof(*address));
        address->Layer = WINDIVERT_LAYER_NETWORK;
        address->Outbound = 1;
        address->IPv6 = reads == 2;
        if (size > capacity ||
            !WinDivertHelperEvalFilter(capture_filter, data, size, address)) {
            trace("fixture-rejected", reads);
            SetLastError(ERROR_INVALID_DATA);
            return FALSE;
        }
        memcpy(packet, data, size);
        *length = size;
        return TRUE;
    }
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
}

BOOL stub_send(HANDLE handle, const void *packet, UINT length, UINT *sent,
               const WINDIVERT_ADDRESS *address) {
    (void)handle;
    const unsigned char *expected = reads == 1 ? ipv4 : ipv6;
    UINT size = reads == 1 ? sizeof(ipv4) : sizeof(ipv6);
    if (length != size || memcmp(packet, expected, size) || address->IPv6 != (reads == 2)) {
        trace("packet-changed", reads);
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }
    trace("send", length);
    if (!strcmp(scenario(), "send-error")) {
        SetLastError(ERROR_NETWORK_UNREACHABLE);
        return FALSE;
    }
    if (sent)
        *sent = length;
    return TRUE;
}

BOOL stub_shutdown(HANDLE handle, WINDIVERT_SHUTDOWN how) {
    (void)how;
    trace("shutdown", (unsigned long)(uintptr_t)handle);
    return TRUE;
}

BOOL stub_close(HANDLE handle) {
    trace("close", (unsigned long)(uintptr_t)handle);
    return TRUE;
}

BOOL WINAPI stub_start_dispatcher(const SERVICE_TABLE_ENTRYA *table) {
    if (strncmp(scenario(), "service-", 8)) {
        SetLastError(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT);
        return FALSE;
    }
    table[0].lpServiceProc(0, NULL);
    return TRUE;
}

SERVICE_STATUS_HANDLE WINAPI stub_register_handler(const char *name,
    LPHANDLER_FUNCTION_EX handler, void *context) {
    (void)name;
    service_control = handler;
    service_context = context;
    return (SERVICE_STATUS_HANDLE)(uintptr_t)1;
}

BOOL WINAPI stub_set_service_status(SERVICE_STATUS_HANDLE handle, SERVICE_STATUS *status) {
    (void)handle;
    trace("state", status->dwCurrentState);
    if (status->dwCurrentState == SERVICE_STOPPED)
        trace("service-exit", status->dwServiceSpecificExitCode);
    return TRUE;
}
