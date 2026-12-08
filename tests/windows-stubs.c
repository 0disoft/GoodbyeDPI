#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "windows-stubs.h"
#include "../src/config.h"
#include "../src/runtime.h"
#include "../src/status.h"
#include "../src/windows-library.h"

static unsigned int opens;
static unsigned int reads;
static unsigned int fragments_sent;
static unsigned int status_key_opens;
static unsigned int status_writes;
static LPHANDLER_FUNCTION_EX service_control;
static void *service_context;
static HANDLE receive_shutdown;
static HANDLE status_entered;
static HANDLE status_release;
static HANDLE status_coalesced;
static unsigned int live_status_writes;
enum { STATUS_BENCH_PACKETS = 128 };
static LARGE_INTEGER receive_times[STATUS_BENCH_PACKETS + 1];
static const char *capture_filter;
static __typeof__(&WinDivertHelperEvalFilter) eval_filter;

void stub_flush_dns_cache(void);
void stubbed_status_publish(struct runtime *runtime, enum status_phase phase, int result);

bool stub_divert_load(void) {
    if (!divert_load())
        return false;

    HMODULE module = GetModuleHandleW(L"WinDivert.dll");
    if (!module)
        return false;
    eval_filter = (__typeof__(eval_filter))(void (*)(void))GetProcAddress(module, "WinDivertHelperEvalFilter");
    if (!eval_filter)
        return false;

    divert.open = stub_open;
    divert.recv = stub_recv;
    divert.send = stub_send;
    divert.shutdown = stub_shutdown;
    divert.close = stub_close;
    return true;
}

static const char *scenario(void) {
    const char *value = getenv("GOODBYEDPI_TEST_SCENARIO");
    return value ? value : "";
}

static void trace(const char *event, unsigned long detail) {
    fprintf(stderr, "stub %s %lu\n", event, detail);
}

static bool status_coalesce_case(void) {
    return !strcmp(scenario(), "service-status-coalesce");
}

static bool status_latency_case(void) {
    return !strcmp(scenario(), "service-status-latency");
}

ULONGLONG WINAPI stub_status_tick_count(void) {
    if (!strcmp(scenario(), "service-status-storage"))
        return 0;
    return status_entered ? (ULONGLONG)reads * 1000 : GetTickCount64();
}

static void require_signal(HANDLE event) {
    if (WaitForSingleObject(event, 3000) != WAIT_OBJECT_0) {
        fputs("A diagnostics test barrier was not reached.\n", stderr);
        ExitProcess(ERROR_TIMEOUT);
    }
}

void status_publish(struct runtime *runtime, enum status_phase phase, int result) {
    if (!runtime->publish_status)
        return;
    if (status_entered || !strcmp(scenario(), "service-status-storage")) {
        stubbed_status_publish(runtime, phase, result);
        return;
    }
    if (strcmp(scenario(), "service-diagnostics"))
        return;
    trace(status_phase_name(phase), (unsigned long)result);
    if (result)
        trace("last-error", runtime->last_error);
}

LSTATUS WINAPI stub_status_open_key(HKEY key, LPCSTR subkey, DWORD reserved, LPSTR class_name,
                                  DWORD options, REGSAM access, LPSECURITY_ATTRIBUTES security,
                                  PHKEY result, LPDWORD disposition) {
    if (key != HKEY_LOCAL_MACHINE || strcmp(subkey, GOODBYEDPI_STATUS_KEY) ||
        reserved || class_name || options || access != (KEY_SET_VALUE | KEY_WOW64_64KEY) ||
        security || !result || disposition)
        return ERROR_INVALID_PARAMETER;
    if (!status_entered && ++status_key_opens == 1)
        return ERROR_ACCESS_DENIED;
    *result = (HKEY)(uintptr_t)1;
    return ERROR_SUCCESS;
}

static LSTATUS check_delayed_record(const struct status_record *record) {
    if (record->consumed || record->send_failures || record->sent != record->received)
        return ERROR_INVALID_DATA;
    if (record->phase == STATUS_STARTING || (record->phase == STATUS_READY && !record->received))
        return ERROR_SUCCESS;
    if (record->phase == STATUS_READY) {
        ++live_status_writes;
        if (status_coalesce_case()) {
            trace("live-snapshot", (unsigned long)record->received);
            if (live_status_writes == 1 && record->received == 1) {
                SetEvent(status_entered);
                require_signal(status_release);
            } else if (live_status_writes == 2 && record->received == 3) {
                SetEvent(status_coalesced);
            } else {
                return ERROR_INVALID_DATA;
            }
        } else {
            SetEvent(status_entered);
            Sleep(15);
        }
        return ERROR_SUCCESS;
    }
    bool stopped = status_coalesce_case();
    uint64_t total = stopped ? 3 : STATUS_BENCH_PACKETS;
    if (record->phase != (stopped ? STATUS_STOPPED : STATUS_FAILED) ||
        record->result != (stopped ? 0u : ERROR_DRIVER_RECV) ||
        record->last_error != (stopped ? 0u : ERROR_GEN_FAILURE) ||
        record->error_stage != (stopped ? STATUS_ERROR_NONE : STATUS_ERROR_RECEIVE) ||
        record->received != total || !live_status_writes)
        return ERROR_INVALID_DATA;
    trace("final-snapshot", (unsigned long)total);
    return ERROR_SUCCESS;
}

LSTATUS WINAPI stub_status_write_key(HKEY key, LPCSTR name, DWORD reserved, DWORD type,
                                    const BYTE *data, DWORD size) {
    if (key != (HKEY)(uintptr_t)1 || reserved || !data)
        return ERROR_INVALID_PARAMETER;
    if (!strcmp(name, GOODBYEDPI_COMPATIBILITY_VALUE)) {
        struct compatibility_record record;
        if (type != REG_BINARY || size != sizeof(record))
            return ERROR_INVALID_DATA;
        memcpy(&record, data, sizeof(record));
        return record.pid == GetCurrentProcessId() && record.started_at && !record.reserved
            ? ERROR_SUCCESS : ERROR_INVALID_DATA;
    }
    if (!strcmp(name, GOODBYEDPI_STATUS_RECORD_VALUE)) {
        struct status_record record;
        if (type != REG_BINARY || size != sizeof(record))
            return ERROR_INVALID_PARAMETER;
        memcpy(&record, data, sizeof(record));
        if (!status_record_valid(&record) || record.pid != GetCurrentProcessId())
            return ERROR_INVALID_DATA;
        if (status_entered)
            return check_delayed_record(&record);
        if (record.phase != STATUS_FAILED || record.result != ERROR_DRIVER_RECV ||
            record.error_stage != STATUS_ERROR_RECEIVE || record.last_error != ERROR_GEN_FAILURE ||
            record.received != 1 || record.sent != 1 || record.consumed || record.send_failures)
            return ERROR_INVALID_DATA;
        trace("status-record-written", record.schema);
        return ERROR_SUCCESS;
    }
    if (strcmp(name, GOODBYEDPI_STATUS_VALUE) || type != REG_SZ || !size || data[size - 1])
        return ERROR_INVALID_PARAMETER;
    if (status_entered)
        return ERROR_SUCCESS;
    if (++status_writes == 1)
        return ERROR_WRITE_FAULT;
    trace("status-written", status_writes);
    return ERROR_SUCCESS;
}

LSTATUS WINAPI stub_status_close_key(HKEY key) {
    return key == (HKEY)(uintptr_t)1 ? ERROR_SUCCESS : ERROR_INVALID_HANDLE;
}

HANDLE WINAPI stub_status_open_log(LPCSTR server, LPCSTR source) {
    if (server || strcmp(source, GOODBYEDPI_SERVICE_NAME))
        return NULL;
    return (HANDLE)(uintptr_t)2;
}

BOOL WINAPI stub_status_report_event(HANDLE log, WORD type, WORD category, DWORD event, PSID user,
                                    WORD count, DWORD size, LPCSTR *strings, LPVOID data) {
    if (log != (HANDLE)(uintptr_t)2 || type != EVENTLOG_WARNING_TYPE || category || event != 1 ||
        user || count != 1 || size || !strings || !strings[0] || data)
        return FALSE;
    fprintf(stderr, "stub status-event %s\n", strings[0]);
    return TRUE;
}

BOOL WINAPI stub_status_close_log(HANDLE log) {
    return log == (HANDLE)(uintptr_t)2;
}

void stub_flush_dns_cache(void) {
    if (!strcmp(scenario(), "dns-library")) {
        HMODULE module = load_system_library(L"dnsapi.dll");
        if (!module) {
            trace("dns-library-failed", GetLastError());
            return;
        }
        wchar_t path[MAX_PATH], system[MAX_PATH];
        DWORD length = GetModuleFileNameW(module, path, MAX_PATH);
        wchar_t *filename = length && length < MAX_PATH ? wcsrchr(path, L'\\') : NULL;
        bool system_path = false;
        if (filename) {
            *filename = L'\0';
            UINT directory_length = GetSystemDirectoryW(system, MAX_PATH);
            system_path = directory_length && directory_length < MAX_PATH && !_wcsicmp(path, system);
            if (!system_path) {
                directory_length = GetSystemWow64DirectoryW(system, MAX_PATH);
                system_path = directory_length && directory_length < MAX_PATH && !_wcsicmp(path, system);
            }
        }
        bool loaded = system_path && GetProcAddress(module, "DnsFlushResolverCache");
        FreeLibrary(module);
        trace("dns-system-library", loaded);
    }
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

enum { MAX_FIXTURE = 160 };

static unsigned int dns_fixture(unsigned char packet[MAX_FIXTURE], bool v6,
                                unsigned int index, bool sent) {
    static const struct {
        unsigned char id;
        unsigned char original_address;
        bool reply;
    } packets[] = {
        {1, 11, false}, {2, 12, false}, {3, 0, true}, {2, 12, true}, {1, 11, true},
    };
    bool reply = packets[index].reply;
    bool mapped = packets[index].original_address != 0;
    bool redirected = reply ? !sent || !mapped : sent;
    unsigned char remote = redirected ? 53 : packets[index].original_address;
    unsigned char dns[] = {0x12, packets[index].id, reply ? 0x81 : 0x01, reply ? 0x80 : 0,
        0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1};
    unsigned int udp_length = 8 + sizeof(dns);
    unsigned int ip_length = v6 ? 40 : 20;
    unsigned int length = ip_length + udp_length;

    memset(packet, 0, length);
    if (v6) {
        memcpy(packet, ipv6, ip_length);
        packet[5] = (unsigned char)udp_length;
        packet[6] = 17;
        packet[23] = reply ? remote : 1;
        packet[39] = reply ? 1 : remote;
    } else {
        memcpy(packet, ipv4, ip_length);
        packet[3] = (unsigned char)length;
        packet[9] = 17;
        packet[15] = reply ? remote : 1;
        packet[19] = reply ? 1 : remote;
        memcpy(packet + 16, packet + 12, 3);
    }
    static const unsigned char client_port[] = {0xc0, 0};
    static const unsigned char original_port[] = {0, 53};
    static const unsigned char resolver_port[] = {0x14, 0xe9}; // 5353
    const unsigned char *remote_port = redirected ? resolver_port : original_port;
    unsigned char *udp = packet + ip_length;
    memcpy(udp, reply ? remote_port : client_port, 2);
    memcpy(udp + 2, reply ? client_port : remote_port, 2);
    udp[5] = (unsigned char)udp_length;
    memcpy(udp + 8, dns, sizeof(dns));
    if (sent && mapped) {
        WINDIVERT_ADDRESS address = {0};
        divert.calc_checksums(packet, length, &address, 0);
    }
    return length;
}

static unsigned int http_fixture(unsigned char packet[MAX_FIXTURE], unsigned int index, bool sent) {
    static const char *const requests[] = {
        "GET / HTTP/1.1\r\nHost: Sub.Example.Test.:80\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: exempt.example.test\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: otherexample.test\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 22\r\n\r\nHost: sub.example.test",
        "HEAD / HTTP/1.1\r\nHost: example.test\r\n\r\n",
        "HEAD /x HTTP/1.1\r\nHost: example.test\r\n\r\n",
    };
    const char *request = requests[index];
    unsigned int length = sizeof(ipv4) + (unsigned int)strlen(request);
    memcpy(packet, ipv4, sizeof(ipv4));
    packet[3] = (unsigned char)length;
    packet[22] = 0;
    packet[23] = 80;
    memcpy(packet + sizeof(ipv4), request, length - sizeof(ipv4));
    if (sent && (index == 0 || index == 4)) {
        size_t host_offset = strcspn(request, "\r") + 2;
        memcpy(packet + sizeof(ipv4) + host_offset, "hoSt", 4);
        WINDIVERT_ADDRESS address = {0};
        divert.calc_checksums(packet, length, &address, 0);
    }
    return length;
}

enum { HTTP_SPLIT_SIZE = 8 };

static unsigned int failed_http_fragment(void) {
    if (!strcmp(scenario(), "http-fragment-fail-first"))
        return 1;
    if (!strcmp(scenario(), "http-fragment-fail-second"))
        return 2;
    return 0;
}

static bool is_http_fragment_scenario(void) {
    return !strcmp(scenario(), "http-fin") || !strcmp(scenario(), "http-fin-reverse") ||
           !strcmp(scenario(), "http-persistent") || failed_http_fragment();
}

static unsigned int http_fragment_request(unsigned char packet[MAX_FIXTURE], unsigned int request_index) {
    unsigned int length = http_fixture(packet, 0, false);
    if (!strcmp(scenario(), "http-persistent")) {
        packet[27] += (unsigned char)(request_index * (length - sizeof(ipv4)));
    } else {
        packet[33] |= 1; // ACK and FIN with a final HTTP request.
    }
    return length;
}

static unsigned int http_fragment_fixture(unsigned char packet[MAX_FIXTURE],
                                          unsigned int request_index, unsigned int fragment_index) {
    unsigned int length = http_fragment_request(packet, request_index);
    bool reverse = !strcmp(scenario(), "http-fin-reverse") || failed_http_fragment() == 2;
    bool tail = fragment_index == (reverse ? 0u : 1u);
    if (tail) {
        memmove(packet + sizeof(ipv4), packet + sizeof(ipv4) + HTTP_SPLIT_SIZE,
                length - sizeof(ipv4) - HTTP_SPLIT_SIZE);
        length -= HTTP_SPLIT_SIZE;
        packet[27] += HTTP_SPLIT_SIZE; // TCP sequence number in this fixture.
    } else {
        length = sizeof(ipv4) + HTTP_SPLIT_SIZE;
        packet[33] &= (unsigned char)~1u; // FIN belongs at the end of the original payload.
    }
    packet[3] = (unsigned char)length;
    WINDIVERT_ADDRESS address = {0};
    divert.calc_checksums(packet, length, &address, 0);
    return length;
}

enum tls_packet_part { TLS_PACKET_WHOLE, TLS_PACKET_FIRST, TLS_PACKET_LAST };
enum { TLS_EMPTY_HELLO_LENGTH = 50, TLS_HOST_OFFSET = 61, TLS_FIXED_SPLIT = 7 };

static void fixture_set_u16(unsigned char *field, unsigned int value) {
    field[0] = (unsigned char)(value >> 8);
    field[1] = (unsigned char)value;
}

static unsigned int tls_ipv6_fixture(unsigned char packet[MAX_FIXTURE], const char *hostname,
                                     enum tls_packet_part part) {
    unsigned char hello[96] = {
        [0] = 22, [1] = 3, [2] = 3, [5] = 1, [9] = 3, [10] = 3,
        [45] = 2, [46] = 0x13, [47] = 1, [48] = 1,
    };
    unsigned int length = TLS_EMPTY_HELLO_LENGTH;
    if (hostname) {
        unsigned int host_length = (unsigned int)strlen(hostname);
        length = TLS_HOST_OFFSET + host_length;
        fixture_set_u16(hello + 50, 9 + host_length);
        fixture_set_u16(hello + 54, 5 + host_length);
        fixture_set_u16(hello + 56, 3 + host_length);
        fixture_set_u16(hello + 59, host_length);
        memcpy(hello + TLS_HOST_OFFSET, hostname, host_length);
    }
    fixture_set_u16(hello + 3, length - 5);
    fixture_set_u16(hello + 7, length - 9);

    unsigned int offset = hostname ? TLS_HOST_OFFSET : TLS_FIXED_SPLIT;
    unsigned int start = part == TLS_PACKET_LAST ? offset : 0;
    unsigned int end = part == TLS_PACKET_FIRST ? offset : length;
    unsigned int data_length = end - start;
    unsigned int packet_length = sizeof(ipv6) + data_length;
    memcpy(packet, ipv6, sizeof(ipv6));
    fixture_set_u16(packet + 4, 20 + data_length);
    packet[47] += (unsigned char)start; // Low byte of the TCP sequence.
    memcpy(packet + sizeof(ipv6), hello + start, data_length);
    if (part != TLS_PACKET_WHOLE) {
        WINDIVERT_ADDRESS address = {.IPv6 = 1};
        divert.calc_checksums(packet, packet_length, &address, 0);
    }
    return packet_length;
}

static const char *tls_fixture_hostname(unsigned int request) {
    static const char *const hosts[] = {"Sub.Example.Test", "exempt.example.test", "otherexample.test", NULL};
    return !strcmp(scenario(), "tls-ipv6-scope") ? hosts[request] : NULL;
}

static unsigned int tls_fixture_count(void) {
    if (!strcmp(scenario(), "tls-ipv6-scope"))
        return 4;
    return !strcmp(scenario(), "tls-ipv6-no-sni") || !strcmp(scenario(), "tls-ipv6-allow-no-sni");
}

static bool tls_observation_scenario(void) {
    return !strcmp(scenario(), "tls-observe-ipv4") || !strcmp(scenario(), "tls-observe-ipv6") ||
        !strcmp(scenario(), "tls-unresolved");
}

static unsigned int tls_observation_fixture(unsigned char packet[MAX_FIXTURE], unsigned int index, bool *v6) {
    bool unresolved = !strcmp(scenario(), "tls-unresolved");
    enum tls_packet_part part = unresolved
        ? (index == 2 ? TLS_PACKET_FIRST : TLS_PACKET_WHOLE)
        : (index == 0 ? TLS_PACKET_FIRST : TLS_PACKET_LAST);
    unsigned int size = tls_ipv6_fixture(packet, "Sub.Example.Test", part);
    *v6 = strcmp(scenario(), "tls-observe-ipv4") != 0;
    if (unresolved) {
        unsigned char *hello = packet + sizeof(ipv6);
        packet[41] += (unsigned char)index;
        if (index == 0) {
            const unsigned char ech[] = {0xfe, 0x0d, 0, 10, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0};
            memcpy(packet + size, ech, sizeof(ech));
            size += sizeof(ech);
            unsigned int length = size - sizeof(ipv6);
            fixture_set_u16(hello + 3, length - 5);
            fixture_set_u16(hello + 7, length - 9);
            fixture_set_u16(hello + 50, length - 52);
            fixture_set_u16(packet + 4, size - 40);
        } else if (index == 1) {
            ++hello[60];
        }
    } else if (!*v6) {
        memmove(packet + 20, packet + 40, size - 40);
        memcpy(packet, ipv4, 20);
        size -= 20;
        fixture_set_u16(packet + 2, size);
    }
    WINDIVERT_ADDRESS address = {.IPv6 = *v6};
    divert.calc_checksums(packet, size, &address, 0);
    return size;
}

static bool is_dns_scenario(void) {
    return !strcmp(scenario(), "dns4") || !strcmp(scenario(), "dns6");
}

static BOOL capture_fixture(const unsigned char *data, UINT size, void *packet, UINT capacity,
                            UINT *length, const WINDIVERT_ADDRESS *address) {
    if (size > capacity || !eval_filter(capture_filter, data, size, address)) {
        trace("fixture-rejected", reads);
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }
    memcpy(packet, data, size);
    *length = size;
    return TRUE;
}

static bool check_quic_drop_filter(const char *filter) {
    enum { OUTBOUND, INBOUND, LOOPBACK, IMPOSTOR };
    static const struct {
        unsigned int payload_length;
        unsigned int port;
        uint8_t first_byte;
        uint8_t version;
        int direction;
        bool ipv6;
        bool dropped;
    } cases[] = {
        {1200, 443, 0xc0, 1, OUTBOUND, false, true},
        {1200, 443, 0xc0, 1, OUTBOUND, true,  true},
        {1199, 443, 0xc0, 1, OUTBOUND, false, false},
        {1200,  53, 0xc0, 1, OUTBOUND, false, false},
        {1200, 443, 0x40, 1, OUTBOUND, false, false},
        {1200, 443, 0xc0, 2, OUTBOUND, false, false},
        {1200, 443, 0xc0, 1, INBOUND,  false, false},
        {1200, 443, 0xc0, 1, LOOPBACK, false, false},
        {1200, 443, 0xc0, 1, IMPOSTOR, false, false},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        unsigned char packet[40 + 8 + 1200] = {0};
        unsigned int ip_length = cases[i].ipv6 ? 40 : 20;
        unsigned int udp_length = 8 + cases[i].payload_length;
        unsigned int length = ip_length + udp_length;
        if (cases[i].ipv6) {
            memcpy(packet, ipv6, ip_length);
            packet[4] = (unsigned char)(udp_length >> 8);
            packet[5] = (unsigned char)udp_length;
            packet[6] = 17;
        } else {
            memcpy(packet, ipv4, ip_length);
            packet[2] = (unsigned char)(length >> 8);
            packet[3] = (unsigned char)length;
            packet[9] = 17;
        }
        unsigned char *udp = packet + ip_length;
        udp[0] = 0xc0;
        udp[2] = (unsigned char)(cases[i].port >> 8);
        udp[3] = (unsigned char)cases[i].port;
        udp[4] = (unsigned char)(udp_length >> 8);
        udp[5] = (unsigned char)udp_length;
        udp[8] = cases[i].first_byte;
        udp[12] = cases[i].version;
        const WINDIVERT_ADDRESS address = {
            .Layer = WINDIVERT_LAYER_NETWORK,
            .Outbound = cases[i].direction != INBOUND,
            .Loopback = cases[i].direction == LOOPBACK,
            .Impostor = cases[i].direction == IMPOSTOR,
            .IPv6 = cases[i].ipv6,
        };
        if ((eval_filter(filter, packet, length, &address) != FALSE) != cases[i].dropped) {
            trace("quic-filter-case-failed", (unsigned long)(i + 1));
            return false;
        }
    }
    trace("quic-filter-cases", sizeof(cases) / sizeof(*cases));
    return true;
}

HANDLE stub_open(const char *filter, WINDIVERT_LAYER layer, INT16 priority, UINT64 flags) {
    trace("open", ++opens);
    if (flags && !strcmp(scenario(), "quic-filter") &&
        (layer != WINDIVERT_LAYER_NETWORK || priority != 0 || flags != WINDIVERT_FLAG_DROP ||
         !check_quic_drop_filter(filter))) {
        SetLastError(ERROR_INVALID_DATA);
        return INVALID_HANDLE_VALUE;
    }
    if (opens == 2 && (strstr(scenario(), "partial") || !strcmp(scenario(), "service-diagnostics"))) {
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    if (!flags)
        capture_filter = filter;
    return (HANDLE)(uintptr_t)opens;
}

static DWORD WINAPI request_service_stop(void *context) {
    DWORD result = service_control(SERVICE_CONTROL_STOP, 0, NULL, context);
    if (result)
        return result;
    return service_control(SERVICE_CONTROL_STOP, 0, NULL, context);
}

static BOOL wait_for_receive_shutdown(HANDLE handle) {
    receive_shutdown = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!receive_shutdown)
        return FALSE;

    trace("recv-wait", (unsigned long)(uintptr_t)handle);
    HANDLE thread = CreateThread(NULL, 0, request_service_stop, service_context, 0, NULL);
    if (!thread) {
        CloseHandle(receive_shutdown);
        receive_shutdown = NULL;
        return FALSE;
    }

    DWORD result;
    if (WaitForSingleObject(receive_shutdown, 5000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(thread, 5000) != WAIT_OBJECT_0 ||
        !GetExitCodeThread(thread, &result) || result != NO_ERROR) {
        fputs("The service stop callback did not release the receive operation.\n", stderr);
        ExitProcess(ERROR_OPERATION_ABORTED);
    }
    CloseHandle(thread);
    CloseHandle(receive_shutdown);
    receive_shutdown = NULL;
    trace("recv-released", (unsigned long)(uintptr_t)handle);
    SetLastError(ERROR_NO_DATA);
    return FALSE;
}

static int compare_intervals(const void *left, const void *right) {
    LONGLONG a = *(const LONGLONG *)left, b = *(const LONGLONG *)right;
    return (a > b) - (a < b);
}

static void report_receive_latency(void) {
    LARGE_INTEGER frequency;
    QueryPerformanceFrequency(&frequency);
    LONGLONG intervals[STATUS_BENCH_PACKETS];
    for (size_t i = 0; i < STATUS_BENCH_PACKETS; ++i)
        intervals[i] = receive_times[i + 1].QuadPart - receive_times[i].QuadPart;
    qsort(intervals, STATUS_BENCH_PACKETS, sizeof(*intervals), compare_intervals);
    double total = (double)(receive_times[STATUS_BENCH_PACKETS].QuadPart - receive_times[0].QuadPart);
    size_t p95 = (STATUS_BENCH_PACKETS * 95 + 99) / 100 - 1;
    printf("mode=status workload=registry-delay packets=%u receive_ms=%.4f p95_us_per_packet=%.4f\n",
           (unsigned int)STATUS_BENCH_PACKETS, total * 1000.0 / (double)frequency.QuadPart,
           (double)intervals[p95] * 1000000.0 / (double)frequency.QuadPart);
}

BOOL stub_recv(HANDLE handle, void *packet, UINT capacity, UINT *length,
               WINDIVERT_ADDRESS *address) {
    if (!strcmp(scenario(), "service-stop"))
        return wait_for_receive_shutdown(handle);

    ++reads;
    memset(address, 0, sizeof(*address));
    address->Layer = WINDIVERT_LAYER_NETWORK;
    address->Outbound = 1;
    if (status_entered) {
        if (reads == 2)
            require_signal(status_entered);
        if (status_coalesce_case()) {
            if (reads <= 3)
                return capture_fixture(ipv4, sizeof(ipv4), packet, capacity, length, address);
            trace("producer-progress", reads - 1);
            SetEvent(status_release);
            require_signal(status_coalesced);
            if (service_control(SERVICE_CONTROL_STOP, 0, NULL, service_context) != NO_ERROR)
                ExitProcess(ERROR_OPERATION_ABORTED);
            SetLastError(ERROR_NO_DATA);
            return FALSE;
        } else {
            QueryPerformanceCounter(&receive_times[reads - 1]);
            if (reads <= STATUS_BENCH_PACKETS)
                return capture_fixture(ipv4, sizeof(ipv4), packet, capacity, length, address);
            report_receive_latency();
        }
        SetLastError(ERROR_GEN_FAILURE);
        return FALSE;
    }
    trace("recv", reads);
    unsigned char fixture[MAX_FIXTURE];
    if (tls_observation_scenario() && reads <= (!strcmp(scenario(), "tls-unresolved") ? 3u : 2u)) {
        bool v6;
        UINT size = tls_observation_fixture(fixture, reads - 1, &v6);
        address->IPv6 = v6;
        return capture_fixture(fixture, size, packet, capacity, length, address);
    }
    if (reads <= tls_fixture_count()) {
        address->IPv6 = 1;
        fragments_sent = 0;
        UINT size = tls_ipv6_fixture(fixture, tls_fixture_hostname(reads - 1), TLS_PACKET_WHOLE);
        return capture_fixture(fixture, size, packet, capacity, length, address);
    }
    if (reads <= 5 && is_dns_scenario()) {
        address->Outbound = reads <= 2;
        address->IPv6 = !strcmp(scenario(), "dns6");
        UINT size = dns_fixture(fixture, address->IPv6, reads - 1, false);
        return capture_fixture(fixture, size, packet, capacity, length, address);
    }
    if (reads <= 4 && !strcmp(scenario(), "scoped-http")) {
        UINT size = http_fixture(fixture, reads - 1, false);
        return capture_fixture(fixture, size, packet, capacity, length, address);
    }
    if (reads <= 2 && !strcmp(scenario(), "payload-limit")) {
        UINT size = http_fixture(fixture, reads + 3, false);
        if (reads == 1)
            return capture_fixture(fixture, size, packet, capacity, length, address);
        if (eval_filter(capture_filter, fixture, size, address))
            trace("fixture-accepted", reads);
    }
    unsigned int http_requests = !strcmp(scenario(), "http-persistent") ? 2 : 1;
    if (reads <= http_requests && is_http_fragment_scenario()) {
        fragments_sent = 0;
        UINT size = http_fragment_request(fixture, reads - 1);
        return capture_fixture(fixture, size, packet, capacity, length, address);
    }
    if (reads <= 2 && (!strcmp(scenario(), "packets") || !strcmp(scenario(), "send-error"))) {
        const unsigned char *data = reads == 1 ? ipv4 : ipv6;
        UINT size = reads == 1 ? sizeof(ipv4) : sizeof(ipv6);
        address->IPv6 = reads == 2;
        return capture_fixture(data, size, packet, capacity, length, address);
    }
    if (reads == 1 && !strcmp(scenario(), "service-status-storage"))
        return capture_fixture(ipv4, sizeof(ipv4), packet, capacity, length, address);
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
}

BOOL stub_send(HANDLE handle, const void *packet, UINT length, UINT *sent,
               const WINDIVERT_ADDRESS *address) {
    (void)handle;
    const unsigned char *expected = reads == 1 ? ipv4 : ipv6;
    UINT size = reads == 1 ? sizeof(ipv4) : sizeof(ipv6);
    bool v6 = reads == 2;
    bool outbound = true;
    unsigned int failed_fragment = failed_http_fragment();
    unsigned char fixture[MAX_FIXTURE];
    if (status_entered) {
        expected = ipv4;
        size = sizeof(ipv4);
        v6 = false;
    } else if (tls_observation_scenario()) {
        size = tls_observation_fixture(fixture, reads - 1, &v6);
        expected = fixture;
    } else if (reads <= tls_fixture_count()) {
        v6 = true;
        bool split = (reads == 1 && !strcmp(scenario(), "tls-ipv6-scope")) ||
                     !strcmp(scenario(), "tls-ipv6-allow-no-sni");
        enum tls_packet_part part = TLS_PACKET_WHOLE;
        if (split)
            part = fragments_sent++ == 0 ? TLS_PACKET_FIRST : TLS_PACKET_LAST;
        size = tls_ipv6_fixture(fixture, tls_fixture_hostname(reads - 1), part);
        expected = fixture;
    } else if (is_dns_scenario()) {
        v6 = !strcmp(scenario(), "dns6");
        outbound = reads <= 2;
        size = dns_fixture(fixture, v6, reads - 1, true);
        expected = fixture;
    } else if (!strcmp(scenario(), "scoped-http")) {
        v6 = false;
        size = http_fixture(fixture, reads - 1, true);
        expected = fixture;
    } else if (!strcmp(scenario(), "payload-limit")) {
        v6 = false;
        size = http_fixture(fixture, 4, true);
        expected = fixture;
    } else if (is_http_fragment_scenario()) {
        v6 = false;
        ++fragments_sent;
        if (failed_fragment && fragments_sent == failed_fragment + 1) {
            size = http_fragment_request(fixture, reads - 1);
            WINDIVERT_ADDRESS fixture_address = {0};
            divert.calc_checksums(fixture, size, &fixture_address, 0);
        } else {
            size = http_fragment_fixture(fixture, reads - 1, fragments_sent - 1);
        }
        expected = fixture;
    }
    if (length != size || memcmp(packet, expected, size) || address->IPv6 != v6 ||
        address->Outbound != outbound) {
        trace("packet-changed", reads);
        SetLastError(ERROR_INVALID_DATA);
        return FALSE;
    }
    if (!status_entered)
        trace("send", length);
    if (failed_fragment && fragments_sent == failed_fragment) {
        if (failed_fragment == 2 && sent) {
            *sent = length - 1;
            return TRUE;
        }
        SetLastError(ERROR_NETWORK_UNREACHABLE);
        return FALSE;
    }
    if (!strcmp(scenario(), "send-error")) {
        SetLastError(ERROR_NETWORK_UNREACHABLE);
        return FALSE;
    }
    if (sent)
        *sent = length;
    return TRUE;
}

BOOL stub_shutdown(HANDLE handle, WINDIVERT_SHUTDOWN how) {
    trace("shutdown", (unsigned long)(uintptr_t)handle);
    if (receive_shutdown)
        return how == WINDIVERT_SHUTDOWN_RECV && SetEvent(receive_shutdown);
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
    if (status_coalesce_case() || status_latency_case()) {
        status_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        status_release = CreateEventW(NULL, TRUE, FALSE, NULL);
        status_coalesced = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!status_entered || !status_release || !status_coalesced)
            ExitProcess(ERROR_NOT_ENOUGH_MEMORY);
    }
    table[0].lpServiceProc(0, NULL);
    if (status_entered) {
        CloseHandle(status_entered);
        CloseHandle(status_release);
        CloseHandle(status_coalesced);
    }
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
