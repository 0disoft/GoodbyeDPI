#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "packet.h"
#include <psapi.h>

enum { BATCH = 128, BATCHES = 16384, WARMUP_BATCHES = 64, SAMPLE_EVERY = 17, FIXTURE_COUNT = 16 };

struct fixture {
    unsigned char input[160], expected[160];
    UINT length;
    WINDIVERT_ADDRESS direction;
    enum packet_decision decision;
};

enum workload { HTTP, DNS4, DNS6, MIXED };

static const unsigned char client4[] = {192, 0, 2, 1};
static const unsigned char original4[] = {192, 0, 2, 2};
static const unsigned char resolver4[] = {192, 0, 2, 53};
static const unsigned char client6[16] = {0x20, 1, 0x0d, 0xb8, [15] = 1};
static const unsigned char original6[16] = {0x20, 1, 0x0d, 0xb8, [15] = 2};
static const unsigned char resolver6[16] = {0x20, 1, 0x0d, 0xb8, [15] = 53};

static void put_u16(unsigned char *field, unsigned int value) {
    field[0] = (unsigned char)(value >> 8);
    field[1] = (unsigned char)value;
}

static unsigned char *make_ip(unsigned char *packet, bool ipv6, bool reply, const unsigned char *remote,
                              unsigned char protocol, unsigned int payload_length) {
    const unsigned char *client = ipv6 ? client6 : client4;
    unsigned int ip_size = ipv6 ? 40 : 20;
    if (ipv6) {
        packet[0] = 0x60;
        put_u16(packet + 4, payload_length);
        packet[6] = protocol;
        packet[7] = 64;
        memcpy(packet + 8, reply ? remote : client, 16);
        memcpy(packet + 24, reply ? client : remote, 16);
    } else {
        packet[0] = 0x45;
        put_u16(packet + 2, ip_size + payload_length);
        packet[8] = 64;
        packet[9] = protocol;
        memcpy(packet + 12, reply ? remote : client, 4);
        memcpy(packet + 16, reply ? client : remote, 4);
    }
    return packet + ip_size;
}

static void make_dns(struct fixture *fixture, bool ipv6, bool reply, unsigned int id) {
    static const unsigned char question[] = {
        0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        7, 'E', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1
    };
    const unsigned char *original = ipv6 ? original6 : original4;
    const unsigned char *resolver = ipv6 ? resolver6 : resolver4;
    unsigned int udp_size = 8 + sizeof(question);
    unsigned char *udp = make_ip(fixture->input, ipv6, reply, reply ? resolver : original, 17, udp_size);
    put_u16(udp, reply ? 5353 : 49152 + id);
    put_u16(udp + 2, reply ? 49152 + id : 53);
    put_u16(udp + 4, udp_size);
    memcpy(udp + 8, question, sizeof(question));
    put_u16(udp + 8, id);
    if (reply)
        udp[10] = 0x81;
    fixture->length = (ipv6 ? 40 : 20) + udp_size;
    fixture->direction.Outbound = !reply;
    fixture->decision = PACKET_FORWARD_UPDATED;
    memcpy(fixture->expected, fixture->input, fixture->length);
    unsigned char *rewritten = make_ip(fixture->expected, ipv6, reply, reply ? original : resolver, 17, udp_size);
    put_u16(rewritten + (reply ? 0 : 2), reply ? 53 : 5353);
    WINDIVERT_ADDRESS address = fixture->direction;
    divert.calc_checksums(fixture->expected, fixture->length, &address, 0);
}

static void make_tcp(struct fixture *fixture, bool http) {
    static const char request[] = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    unsigned int size = http ? sizeof(request) - 1 : 0;
    unsigned char *tcp = make_ip(fixture->input, !http, false, http ? original4 : original6, 6, 20 + size);
    put_u16(tcp, 49152);
    put_u16(tcp + 2, http ? 80 : 443);
    tcp[12] = 0x50;
    tcp[13] = 0x10;
    if (http)
        memcpy(tcp + 20, request, size);
    fixture->length = (http ? 20u : 40u) + 20 + size;
    fixture->direction.Outbound = 1;
    fixture->decision = http ? PACKET_FORWARD_UPDATED : PACKET_FORWARD;
    memcpy(fixture->expected, fixture->input, fixture->length);
    if (http) {
        memcpy(fixture->expected + 40 + sizeof("GET / HTTP/1.1\r\n") - 1, "hoSt", 4);
        WINDIVERT_ADDRESS address = fixture->direction;
        divert.calc_checksums(fixture->expected, fixture->length, &address, 0);
    }
}

static enum packet_decision replay(struct packet_engine *engine, const struct fixture *fixture, uint64_t now,
                                    unsigned char packet[160]) {
    memcpy(packet, fixture->input, fixture->length);
    WINDIVERT_ADDRESS address = fixture->direction;
    enum packet_decision decision = packet_process(engine, NULL, packet, fixture->length, &address, now);
    if (decision == PACKET_FORWARD_UPDATED)
        divert.calc_checksums(packet, fixture->length, &address, 0);
    return decision;
}

static int compare_ticks(const void *left, const void *right) {
    LONGLONG first = *(const LONGLONG *)left;
    LONGLONG second = *(const LONGLONG *)right;
    return (first > second) - (first < second);
}

static uint64_t process_cpu_ticks(void) {
    FILETIME create, exit, kernel, user;
    GetProcessTimes(GetCurrentProcess(), &create, &exit, &kernel, &user);
    ULARGE_INTEGER k = {.LowPart = kernel.dwLowDateTime, .HighPart = kernel.dwHighDateTime};
    ULARGE_INTEGER u = {.LowPart = user.dwLowDateTime, .HighPart = user.dwHighDateTime};
    return k.QuadPart + u.QuadPart;
}

union socket_address {
    struct sockaddr generic;
    struct sockaddr_in ipv4;
};

static bool bind_loopback(SOCKET socket, union socket_address *address) {
    address->ipv4 = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
    int size = sizeof(address->ipv4);
    return !bind(socket, &address->generic, size) &&
        !getsockname(socket, &address->generic, &size);
}

static int benchmark_driver(void) {
    enum { PACKETS = 8192, INTERVAL = 8 };
    __typeof__(&WinDivertRecvEx) receive =
        (__typeof__(&WinDivertRecvEx))(void (*)(void))GetProcAddress(GetModuleHandleW(L"WinDivert.dll"), "WinDivertRecvEx");
    WSADATA ws;
    if (!receive || WSAStartup(MAKEWORD(2, 2), &ws))
        return 1;
    SOCKET sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET receiver = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    HANDLE filter = INVALID_HANDLE_VALUE;
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    int result = 1;
    union socket_address source, destination;
    DWORD timeout = 2000;
    if (!event || sender == INVALID_SOCKET || receiver == INVALID_SOCKET ||
        !bind_loopback(sender, &source) || !bind_loopback(receiver, &destination) ||
        setsockopt(receiver, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout)))
        goto done;

    char expression[160];
    snprintf(expression, sizeof(expression), "outbound and loopback and ip and udp and udp.SrcPort == %u and udp.DstPort == %u",
             (unsigned int)ntohs(source.ipv4.sin_port), (unsigned int)ntohs(destination.ipv4.sin_port));
    filter = divert.open(expression, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (filter == INVALID_HANDLE_VALUE)
        goto done;
    struct app_config config = {0};
    struct packet_engine engine;
    if (!packet_engine_init(&engine, &config))
        goto done;

    LARGE_INTEGER frequency, start, finish;
    QueryPerformanceFrequency(&frequency);
    LONGLONG samples[PACKETS / INTERVAL];
    uint64_t cpu_start = process_cpu_ticks();
    QueryPerformanceCounter(&start);
    for (unsigned int i = 0; i < PACKETS; ++i) {
        char packet[160];
        unsigned int echo;
        DWORD length;
        UINT address_size = sizeof(WINDIVERT_ADDRESS), sent;
        WINDIVERT_ADDRESS address;
        OVERLAPPED request = {.hEvent = event};
        LARGE_INTEGER first, last;
        bool sampled = i % INTERVAL == 0;
        if (sampled)
            QueryPerformanceCounter(&first);
        if (sendto(sender, (const char *)&i, sizeof(i), 0, &destination.generic,
                   sizeof(destination.ipv4)) != sizeof(i))
            goto release_engine;
        ResetEvent(event);
        if (!receive(filter, packet, sizeof(packet), NULL, 0, &address, &address_size, &request)) {
            if (GetLastError() != ERROR_IO_PENDING)
                goto release_engine;
            if (WaitForSingleObject(event, timeout) != WAIT_OBJECT_0) {
                CancelIoEx(filter, &request);
                GetOverlappedResult(filter, &request, &length, TRUE);
                goto release_engine;
            }
        }
        if (!GetOverlappedResult(filter, &request, &length, FALSE) ||
            packet_process(&engine, NULL, packet, (UINT)length, &address, 0) != PACKET_FORWARD ||
            !divert.send(filter, packet, (UINT)length, &sent, &address) || sent != length ||
            recv(receiver, (char *)&echo, sizeof(echo), 0) != sizeof(echo) || echo != i)
            goto release_engine;
        if (sampled) {
            QueryPerformanceCounter(&last);
            samples[i / INTERVAL] = last.QuadPart - first.QuadPart;
        }
    }
    QueryPerformanceCounter(&finish);
    uint64_t cpu = process_cpu_ticks() - cpu_start;
    PROCESS_MEMORY_COUNTERS memory = {.cb = sizeof(memory)};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory)))
        goto release_engine;
    size_t count = sizeof(samples) / sizeof(*samples);
    qsort(samples, count, sizeof(*samples), compare_ticks);
    printf("mode=driver workload=udp-loopback packets=%u cpu_ns_per_packet=%.2f wall_ms=%.2f peak_kib=%zu p95_us_per_packet=%.4f\n",
           (unsigned int)PACKETS, (double)cpu * 100.0 / PACKETS,
           (double)(finish.QuadPart - start.QuadPart) * 1000.0 / (double)frequency.QuadPart,
           (size_t)(memory.PeakWorkingSetSize / 1024),
           (double)samples[(count * 95 + 99) / 100 - 1] * 1000000.0 / (double)frequency.QuadPart);
    result = 0;
release_engine:
    packet_engine_release(&engine);
done:
    if (result)
        fprintf(stderr, "Driver loopback replay failed (Win32 %lu, Winsock %d).\n",
                (unsigned long)GetLastError(), WSAGetLastError());
    if (filter != INVALID_HANDLE_VALUE)
        divert.close(filter);
    if (event)
        CloseHandle(event);
    if (receiver != INVALID_SOCKET)
        closesocket(receiver);
    if (sender != INVALID_SOCKET)
        closesocket(sender);
    WSACleanup();
    return result;
}

int main(int argc, char **argv) {
    static const char *const names[] = {"http", "dns4", "dns6", "mixed"};
    const char *name = argc == 2 ? argv[1] : "mixed";
    if (argc > 2 || !divert_load()) {
        fputs("Use [http|dns4|dns6|mixed|driver] with WinDivert.dll beside the benchmark.\n", stderr);
        return 1;
    }
    if (!strcmp(name, "driver"))
        return benchmark_driver();
    size_t workload = 0;
    while (workload < sizeof(names) / sizeof(*names) && strcmp(name, names[workload]))
        ++workload;
    if (workload == sizeof(names) / sizeof(*names))
        return 1;

    struct fixture fixtures[FIXTURE_COUNT] = {0};
    for (unsigned int i = 0; i < FIXTURE_COUNT; ++i) {
        unsigned int pair = i / 2;
        if (workload == HTTP || (workload == MIXED && pair % 4 >= 2))
            make_tcp(&fixtures[i], i % 4 == 0);
        else
            make_dns(&fixtures[i], workload == DNS6 || (workload == MIXED && pair % 4 == 1), i % 2 != 0, pair);
    }
    struct app_config config = {
        .do_host = 1, .do_dnsv4_redirect = workload == DNS4 || workload == MIXED,
        .do_dnsv6_redirect = workload == DNS6 || workload == MIXED,
        .dnsv4_port = htons(5353), .dnsv6_port = htons(5353)
    };
    memcpy(&config.dnsv4_addr, resolver4, sizeof(resolver4));
    memcpy(&config.dnsv6_addr, resolver6, sizeof(resolver6));
    struct packet_engine engine;
    if (!packet_engine_init(&engine, &config))
        return 1;
    unsigned int expected_counts[3] = {0}, counts[3] = {0};
    unsigned char packet[160];
    for (size_t i = 0; i < FIXTURE_COUNT; ++i) {
        const struct fixture *fixture = &fixtures[i];
        if (replay(&engine, fixture, 0, packet) != fixture->decision ||
            memcmp(packet, fixture->expected, fixture->length)) {
            fprintf(stderr, "%s fixture %zu changed.\n", name, i);
            packet_engine_release(&engine);
            return 1;
        }
        expected_counts[fixture->decision] += BATCHES * BATCH / FIXTURE_COUNT;
    }

    LARGE_INTEGER frequency, start, finish;
    QueryPerformanceFrequency(&frequency);
    LONGLONG samples[(BATCHES + SAMPLE_EVERY - 1) / SAMPLE_EVERY];
    uint64_t cpu_start = 0;
    for (unsigned int batch = 0; batch < BATCHES + WARMUP_BATCHES; ++batch) {
        bool measured = batch >= WARMUP_BATCHES;
        if (batch == WARMUP_BATCHES) {
            cpu_start = process_cpu_ticks();
            QueryPerformanceCounter(&start);
        }
        unsigned int index = measured ? batch - WARMUP_BATCHES : batch;
        bool sample = measured && index % SAMPLE_EVERY == 0;
        LARGE_INTEGER first, last;
        if (sample)
            QueryPerformanceCounter(&first);
        for (unsigned int i = 0; i < BATCH; ++i) {
            enum packet_decision result = replay(&engine, &fixtures[i % FIXTURE_COUNT], batch, packet);
            if (measured)
                ++counts[result];
        }
        if (sample) {
            QueryPerformanceCounter(&last);
            samples[index / SAMPLE_EVERY] = last.QuadPart - first.QuadPart;
        }
    }
    QueryPerformanceCounter(&finish);
    uint64_t cpu = process_cpu_ticks() - cpu_start;
    PROCESS_MEMORY_COUNTERS memory = {.cb = sizeof(memory)};
    BOOL memory_ok = GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory));
    packet_engine_release(&engine);
    size_t count = sizeof(samples) / sizeof(*samples);
    qsort(samples, count, sizeof(*samples), compare_ticks);
    double wall_ms = (double)(finish.QuadPart - start.QuadPart) * 1000.0 / (double)frequency.QuadPart;
    double p95_us = (double)samples[(count * 95 + 99) / 100 - 1] * 1000000.0 / (double)frequency.QuadPart / BATCH;
    printf("mode=engine workload=%s packets=%u updated=%u consumed=%u cpu_ns_per_packet=%.2f "
           "wall_ms=%.2f peak_kib=%zu p95_us_per_packet=%.4f\n", name, (unsigned int)(BATCHES * BATCH), counts[PACKET_FORWARD_UPDATED],
           counts[PACKET_CONSUMED], (double)cpu * 100.0 / (BATCHES * BATCH), wall_ms,
           (size_t)(memory.PeakWorkingSetSize / 1024), p95_us);
    return !memory_ok || memcmp(counts, expected_counts, sizeof(counts));
}
