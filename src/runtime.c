#include <stdio.h>
#include "config.h"
#include "runtime.h"
#include "windows-library.h"

bool runtime_stopping(struct runtime *runtime) {
    return InterlockedCompareExchange(&runtime->stopping, 0, 0) != 0;
}

void runtime_request_stop(struct runtime *runtime) {
    AcquireSRWLockExclusive(&runtime->lock);
    if (!InterlockedExchange(&runtime->stopping, 1) && runtime->receive &&
        !divert.shutdown(runtime->receive, WINDIVERT_SHUTDOWN_RECV)) {
        DWORD error = GetLastError();
        if (!CancelIoEx(runtime->receive, NULL) && GetLastError() != ERROR_NOT_FOUND)
            fprintf(stderr, "WinDivert shutdown failed (Windows error %lu).\n",
                    (unsigned long)error);
    }
    ReleaseSRWLockExclusive(&runtime->lock);
}

static HANDLE open_filter(struct runtime *runtime, const char *name, const char *filter,
                          UINT64 flags) {
    HANDLE handle = divert.open(filter, WINDIVERT_LAYER_NETWORK, 0, flags);
    if (handle == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        runtime->last_error = error;
        fprintf(stderr, "Cannot open the %s filter (Windows error %lu).\n",
                name, (unsigned long)error);
        switch (error) {
            case ERROR_FILE_NOT_FOUND:
                fputs("Keep the WinDivert driver files beside goodbyedpi.exe.\n", stderr);
                break;
            case ERROR_ACCESS_DENIED:
                fputs("Start the filter from an administrator session.\n", stderr);
                break;
            case ERROR_DRIVER_FAILED_PRIOR_UNLOAD:
                fputs("An incompatible WinDivert driver is already loaded.\n", stderr);
                break;
            case ERROR_INVALID_IMAGE_HASH:
                fputs("Windows rejected the WinDivert driver signature.\n", stderr);
                break;
            case ERROR_DRIVER_BLOCKED:
                fputs("Windows or security software blocked the WinDivert driver.\n", stderr);
                break;
            case EPT_S_NOT_REGISTERED:
                fputs("Check that the Windows Base Filtering Engine service is running.\n", stderr);
                break;
        }
        return NULL;
    }

    runtime->filters[runtime->filter_count++] = handle;
    return handle;
}

int runtime_open(struct runtime *runtime, const struct app_config *config) {
    if (runtime_stopping(runtime))
        return 0;
    if (config->do_passivedpi &&
        !open_filter(runtime, "passive", config->filters.passive, WINDIVERT_FLAG_DROP))
        return ERROR_DRIVER_OPEN;
    if (config->do_block_quic &&
        !open_filter(runtime, "QUIC", capture_quic_drop_filter, WINDIVERT_FLAG_DROP))
        return ERROR_DRIVER_OPEN;

#ifdef GOODBYEDPI_LOAD_FIXTURE
    // The disposable VM workload uses two local TCP listeners on the same reserved test port.
    const char *packet_filter = "outbound and loopback and !impostor and tcp and "
        "(tcp.SrcPort == 17616 or tcp.DstPort == 17616)";
#else
    const char *packet_filter = config->filters.packet;
#endif
    HANDLE receive = open_filter(runtime, "packet", packet_filter, 0);
    if (!receive)
        return ERROR_DRIVER_OPEN;
    AcquireSRWLockExclusive(&runtime->lock);
    runtime->receive = receive;
    ReleaseSRWLockExclusive(&runtime->lock);
    return 0;
}

void runtime_close(struct runtime *runtime) {
    AcquireSRWLockExclusive(&runtime->lock);
    runtime->receive = NULL;
    ReleaseSRWLockExclusive(&runtime->lock);
    while (runtime->filter_count) {
        HANDLE handle = runtime->filters[--runtime->filter_count];
        if (!divert.close(handle))
            fprintf(stderr, "WinDivert close failed (Windows error %lu).\n",
                    (unsigned long)GetLastError());
    }

    if (runtime->send_failures)
        fprintf(stderr, "WinDivert send failures: %llu (last Windows error %lu).\n",
                runtime->send_failures, (unsigned long)runtime->last_send_error);
}

BOOL runtime_recv(struct runtime *runtime, void *packet, UINT capacity, UINT *length,
                  WINDIVERT_ADDRESS *address) {
    return divert.recv(runtime->receive, packet, capacity, length, address);
}

BOOL runtime_send(struct runtime *runtime, const void *packet, UINT length,
                  const WINDIVERT_ADDRESS *address) {
    return runtime_record_send(runtime, runtime_transmit(runtime, packet, length, address));
}

struct send_result runtime_transmit(struct runtime *runtime, const void *packet, UINT length,
                                    const WINDIVERT_ADDRESS *address) {
    UINT sent = 0;
    BOOL ok = divert.send(runtime->receive, packet, length, &sent, address);
    if (!ok)
        return (struct send_result){FALSE, GetLastError()};
    return (struct send_result){sent == length, sent == length ? ERROR_SUCCESS : ERROR_WRITE_FAULT};
}

BOOL runtime_record_send(struct runtime *runtime, struct send_result result) {
    if (result.complete) {
        if (runtime->publish_status)
            ++runtime->sent;
        return TRUE;
    }
    DWORD error = result.error;
    if (!runtime->send_failures)
        fprintf(stderr, "WinDivert send failed (Windows error %lu).\n", (unsigned long)error);
    ++runtime->send_failures;
    runtime->last_send_error = error;
    runtime->last_error = error;
    runtime->error_stage = STATUS_ERROR_SEND;
    return FALSE;
}

void flush_dns_cache(void) {
    HMODULE dnsapi = load_system_library(L"dnsapi.dll");
    if (!dnsapi) {
        fputs("Cannot load dnsapi.dll to flush the DNS cache.\n", stderr);
        return;
    }
    typedef BOOL (WINAPI *flush_cache_fn)(void);
    FARPROC procedure = GetProcAddress(dnsapi, "DnsFlushResolverCache");
    // FARPROC is the generic function-pointer type returned by GetProcAddress.
    flush_cache_fn flush = (flush_cache_fn)(void (*)(void))procedure;
    if (!flush || !flush())
        fputs("Cannot flush the DNS cache.\n", stderr);
    FreeLibrary(dnsapi);
}
