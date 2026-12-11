#include <stdio.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "packet.h"
#include "policy.h"
#include "policy-flows.h"
#include <psapi.h>

enum { BATCH = 128, BATCHES = 16384, WARMUP_BATCHES = 64, SAMPLE_EVERY = 17, FIXTURE_COUNT = 16 };

struct fixture {
    unsigned char input[160], expected[160];
    UINT length;
    WINDIVERT_ADDRESS direction;
    enum packet_decision decision;
};

enum workload { HTTP, DNS4, DNS6, MIXED, DEFAULT, TLS4, TLS6, POLICY, PASS };
enum { DOMAIN_RULES = 32768, EXCLUDED_RULES = 4096 };

// Output fingerprints from the v0.11.0 engine with these same fixtures.
static const struct {
    const char *name;
    uint64_t signature;
} workloads[] = {
    [HTTP] = {"http", UINT64_C(0x4b6c3d0af8f1dd85)},
    [DNS4] = {"dns4", UINT64_C(0x7df9d99aac3c5e10)},
    [DNS6] = {"dns6", UINT64_C(0x8ffb6cf477642f15)},
    [MIXED] = {"mixed", UINT64_C(0x6c0e3b79ea2c9310)},
    [DEFAULT] = {"default", UINT64_C(0x1cc1905c0c6f062d)},
    [TLS4] = {"tls4", UINT64_C(0x81071cf618e6207b)},
    [TLS6] = {"tls6", UINT64_C(0xeb7b0d84e25587b0)},
    [POLICY] = {"policy", UINT64_C(0xef994f9aaaa3eae5)},
    [PASS] = {"pass", UINT64_C(0x6b150f02a828b56d)}
};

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

static void make_stream(struct fixture *fixture, bool ipv6, unsigned int port,
                        const void *payload, unsigned int size, bool matched) {
    unsigned char *tcp = make_ip(fixture->input, ipv6, false, ipv6 ? original6 : original4, 6, 20 + size);
    put_u16(tcp, 49152);
    put_u16(tcp + 2, port);
    tcp[7] = 1;
    tcp[11] = 1;
    tcp[12] = 0x50;
    tcp[13] = 0x10;
    put_u16(tcp + 14, 8192);
    if (size)
        memcpy(tcp + 20, payload, size);
    fixture->length = (ipv6 ? 40u : 20u) + 20 + size;
    fixture->direction.Outbound = 1;
    fixture->direction.IPv6 = ipv6;
    fixture->decision = matched ? PACKET_CONSUMED : PACKET_FORWARD;
    memcpy(fixture->expected, fixture->input, fixture->length);
}

static void make_tls(struct fixture *fixture, bool ipv6, const char *hostname, bool matched) {
    unsigned char hello[96] = {[0] = 22, [1] = 3, [2] = 3, [5] = 1, [9] = 3, [10] = 3,
        [45] = 2, [46] = 0x13, [47] = 1, [48] = 1};
    unsigned int host_size = (unsigned int)strlen(hostname), length = 61 + host_size;
    put_u16(hello + 3, length - 5);
    put_u16(hello + 7, length - 9);
    put_u16(hello + 50, 9 + host_size);
    put_u16(hello + 54, 5 + host_size);
    put_u16(hello + 56, 3 + host_size);
    put_u16(hello + 59, host_size);
    memcpy(hello + 61, hostname, host_size);
    make_stream(fixture, ipv6, 443, hello, length, matched);
}

static void make_http_stream(struct fixture *fixture, bool ipv6, const char *host, bool matched) {
    char request[80];
    int size = snprintf(request, sizeof(request), "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", host);
    make_stream(fixture, ipv6, 80, request, (unsigned int)size, matched);
}

static bool load_rules(struct domain_list *list, size_t count) {
    list->names = calloc(count, sizeof(*list->names));
    if (!list->names)
        return false;
    list->capacity = count;
    for (size_t i = 0; i < count; ++i) {
        char name[32];
        snprintf(name, sizeof(name), "node%05u.example.test", (unsigned int)i);
        char *copy = malloc(strlen(name) + 1);
        if (!copy)
            return false;
        strcpy(copy, name);
        list->names[list->count++] = copy;
    }
    return true;
}

static void make_workload_fixture(struct fixture *fixture, size_t workload, unsigned int index) {
    if (workload <= MIXED) {
        unsigned int pair = index / 2;
        if (workload == HTTP || (workload == MIXED && pair % 4 >= 2))
            make_tcp(fixture, index % 4 == 0);
        else
            make_dns(fixture, workload == DNS6 || (workload == MIXED && pair % 4 == 1), index % 2 != 0, pair);
        return;
    }
    if (workload == PASS) {
        static const unsigned char application_record[] = {23, 3, 3, 0, 4, 1, 2, 3, 4};
        bool data = index % 4 >= 2;
        make_stream(fixture, index % 2 != 0, 443, application_record, data ? sizeof(application_record) : 0, false);
        return;
    }
    if (workload == DEFAULT) {
        switch (index % 4) {
            case 0: make_http_stream(fixture, false, "example.test", true); break;
            case 1: make_tls(fixture, false, "example.test", true); break;
            case 2: make_tls(fixture, true, "example.test", true); break;
            case 3: make_stream(fixture, true, 443, NULL, 0, false); break;
        }
        return;
    }

    char host[32];
    bool matched = index % 4 == 0 || index % 4 == 3;
    if (index % 4 == 1)
        snprintf(host, sizeof(host), "miss%02u.example.test", index);
    else if (index % 4 == 2)
        snprintf(host, sizeof(host), "node%05u.example.test", index);
    else
        snprintf(host, sizeof(host), "%snode%05u.example.test", index % 4 == 3 ? "Sub." : "", 20000 + index * 127);
    if (workload == POLICY)
        make_http_stream(fixture, index % 2 != 0, host, matched);
    else
        make_tls(fixture, workload == TLS6, host, matched);
}

struct replay_output {
    uint64_t signature;
    unsigned int emitted;
    bool verify;
};

static void hash_bytes(struct replay_output *output, const void *buffer, size_t length) {
    const unsigned char *bytes = buffer;
    for (size_t i = 0; i < length; ++i) {
        output->signature ^= bytes[i];
        output->signature *= UINT64_C(1099511628211);
    }
}

static void hash_packet(struct replay_output *output, const void *buffer, UINT length, const WINDIVERT_ADDRESS *address) {
    unsigned char metadata[] = {(unsigned char)length, (unsigned char)(length >> 8),
        (unsigned char)address->Outbound, (unsigned char)address->IPv6};
    hash_bytes(output, metadata, sizeof(metadata));
    hash_bytes(output, buffer, length);
}

static bool record_output(void *context, const void *buffer, UINT length, const WINDIVERT_ADDRESS *address) {
    struct replay_output *output = context;
    ++output->emitted;
    if (output->verify)
        hash_packet(output, buffer, length, address);
    return true;
}

static enum packet_decision replay(struct packet_engine *engine, const struct fixture *fixture, uint64_t now,
                                    unsigned char packet[160], struct replay_output *output) {
    memcpy(packet, fixture->input, fixture->length);
    WINDIVERT_ADDRESS address = fixture->direction;
    const struct packet_sink sink = {.context = output, .send = record_output};
    enum packet_decision decision = packet_process(engine, &sink, packet, fixture->length, &address, now);
    if (decision == PACKET_FORWARD_UPDATED)
        divert.calc_checksums(packet, fixture->length, &address, 0);
    if (output->verify) {
        unsigned char marker = (unsigned char)decision;
        hash_bytes(output, &marker, sizeof(marker));
        hash_packet(output, packet, fixture->length, &address);
    }
    return decision;
}

static bool verify_fixtures(struct packet_engine *engine, const struct fixture *fixtures, uint64_t now,
                            const char *name, struct replay_output *output) {
    *output = (struct replay_output){.signature = UINT64_C(14695981039346656037), .verify = true};
    unsigned char packet[160];
    for (size_t i = 0; i < FIXTURE_COUNT; ++i) {
        const struct fixture *fixture = &fixtures[i];
        unsigned int before = output->emitted;
        enum packet_decision decision = replay(engine, fixture, now, packet, output);
        if (decision != fixture->decision || memcmp(packet, fixture->expected, fixture->length) ||
            output->emitted - before != (fixture->decision == PACKET_CONSUMED ? 4u : 0u)) {
            fprintf(stderr, "%s fixture %zu changed.\n", name, i);
            return false;
        }
    }
    return true;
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

int tcp_driver_benchmark(const char *name);
int live_policy_benchmark(const char *before, const char *after);

static int verify_managed_policy(const char *path) {
    struct policy_set policy;
    int result = policy_load(&policy, path);
    if (result) {
        policy_release(&policy);
        return result;
    }
    struct packet_engine engine, legacy;
    if (!packet_engine_init(&engine, &policy.base)) {
        policy_release(&policy);
        return 1;
    }
    if (!packet_engine_init(&legacy, &policy.base)) {
        packet_engine_release(&engine);
        policy_release(&policy);
        return 1;
    }
    engine.policy = &policy;
    const struct {
        const char *method;
        const char *host;
        bool changes_host;
    } requests[] = {
        {"GET", "example.test", true},
        {"GET", "pass.example.test", false},
        {"GET", "excluded.example.test", false},
        {"GET", "unmatched.test", false},
        {"PATCH", "example.test", true},
        {"TRACE", "example.test", true},
        {"PATCH", "pass.example.test", false}
    };
    for (size_t i = 0; i < _countof(requests); ++i) {
        char payload[100];
        int length = snprintf(payload, sizeof(payload), "%s / HTTP/1.1\r\nHost: %s\r\n\r\n",
                              requests[i].method, requests[i].host);
        struct fixture fixture = {0};
        bool ipv6 = (i & 1) != 0;
        make_stream(&fixture, ipv6, 80, payload, (unsigned)length, false);
        const struct packet_sink unused = {0};
        enum packet_decision observed = packet_process(&engine, &unused, fixture.input, fixture.length, &fixture.direction, 0);
        enum packet_decision expected = PACKET_FORWARD;
        if (policy.imported_profile[0]) {
            expected = packet_process(&legacy, &unused, fixture.expected, fixture.length, &fixture.direction, 0);
        } else if (requests[i].changes_host) {
            size_t header = (ipv6 ? 60u : 40u) + strlen(requests[i].method) + sizeof(" / HTTP/1.1\r\n") - 1;
            memcpy(fixture.expected + header, "hoSt", 4);
            expected = PACKET_FORWARD_UPDATED;
        }
        if (observed != expected || memcmp(fixture.input, fixture.expected, fixture.length)) {
            fprintf(stderr, "Policy packet fixture %s %s failed.\n", requests[i].method, requests[i].host);
            result = 1;
        }
    }
    packet_engine_release(&engine);
    packet_engine_release(&legacy);
    policy_release(&policy);
    return result;
}


static int verify_policy_flows(void) {
    static const char ids[][33] = {
        "00000000000000000000000000000000", "11111111111111111111111111111111",
        "22222222222222222222222222222222", "33333333333333333333333333333333",
        "44444444444444444444444444444444", "55555555555555555555555555555555"
    };
    struct policy_set startup = {0};
    struct policy_flows flows;
    const uint8_t address[] = {192, 0, 2, 1};
    struct endpoint server = endpoint_make(address, htons(443), false);
    struct endpoint client = endpoint_make(address, htons(55000), false);
    bool pass = policy_flows_init(&flows, &startup, ids[0]);
    if (!pass)
        return 1;
    const struct policy_set *retained[4] = {&startup};
    pass = policy_flows_select(&flows, &server, &client, false, true, true, false, 900, 10, NULL) == &startup;
    uint16_t initial_port = client.port;
    for (size_t i = 1; i < 5 && pass; ++i) {
        struct policy_set *candidate = calloc(1, sizeof(*candidate)), *release = NULL;
        if (!candidate) {
            pass = false;
            break;
        }
        bool applied = policy_flows_activate(&flows, candidate, ids[i], 20 + i, &release);
        if (i < 4) {
            pass = applied && !release && !flows.last_scan_entries;
            client.port = htons((uint16_t)(55000 + i));
            retained[i] = policy_flows_select(&flows, &client, &server, false, true, false, false, 100, 20 + i, NULL);
            pass = pass && retained[i] == candidate;
            if (i == 2) {
                client.port = htons(55102);
                pass = pass && policy_flows_select(&flows, &client, &server, false, true, false, false, 200,
                                                   20 + i, NULL) == candidate;
            }
        } else {
            pass = !applied && release == candidate && flows.last_scan_entries &&
                flows.last_scan_entries <= flows.bindings.capacity;
        }
        free(release);
    }
    client.port = initial_port;
    pass = pass && policy_flows_select(&flows, &server, &client, false, true, true, false, 900, 42, NULL) == &startup;
    pass = pass && policy_flows_select(&flows, &server, &client, false, true, true, false, 901, 43, NULL) == retained[3];
    struct policy_set *release = NULL;
    pass = pass && policy_flows_activate(&flows, NULL, ids[1], 44, &release) && !release;
    pass = pass && policy_flows_select(&flows, &client, &server, false, false, true, false, 0, 45, NULL) == retained[3];
    client.port = htons(55003);
    pass = pass && policy_flows_select(&flows, &client, &server, false, true, false, false, 100, 46, NULL) == retained[3];
    struct policy_set *early = calloc(1, sizeof(*early));
    if (early && pass) {
        client.port = htons(55002);
        pass = policy_flows_select(&flows, &client, &server, false, false, true, true, 0, 47, NULL) == retained[2];
        bool applied = policy_flows_activate(&flows, early, ids[5], 48, &release);
        pass = pass && !applied && release == early;
        if (!applied) {
            client.port = htons(55102);
            pass = pass && policy_flows_select(&flows, &client, &server, false, false, true, true, 0, 49, NULL) == retained[2];
            applied = policy_flows_activate(&flows, early, ids[5], 50, &release);
            pass = pass && applied && release == retained[2] && flows.last_scan_entries == flows.bindings.capacity;
        }
        free(release);
        client.port = htons(55003);
        pass = pass && policy_flows_select(&flows, &client, &server, false, false, true, false, 0, 51, NULL) == retained[3];
    } else {
        pass = false;
        free(early);
    }
    struct policy_set *candidate = calloc(1, sizeof(*candidate));
    uint64_t after_idle = POLICY_FLOW_IDLE_MS + UINT64_C(52);
    if (candidate && pass) {
        pass = policy_flows_activate(&flows, candidate, ids[4], after_idle, &release);
        free(release);
        pass = pass && policy_flows_select(&flows, &client, &server, false, false, true, false, 0, after_idle, NULL) == &startup;
        pass = pass && policy_flows_select(&flows, &client, &server, false, true, false, false, 101, after_idle, NULL) == candidate;
        bool rejected = false;
        for (size_t i = 0; pass && i <= flows.bindings.capacity; ++i) {
            client.port = htons((uint16_t)(1000 + i));
            uint64_t failures = flows.store_failures;
            const struct policy_set *selected = policy_flows_select(&flows, &client, &server, false, true, false,
                                                                   false, 102, after_idle, NULL);
            if (selected == &startup) {
                pass = flows.store_failures == failures + 1;
                rejected = true;
                break;
            }
            pass = selected == candidate && flows.store_failures == failures;
        }
        pass = pass && rejected;
    } else {
        pass = false;
        free(candidate);
    }
    policy_flows_release(&flows);
    if (pass)
        puts("TCP policy pinning, rollback, capacity, reset and idle retirement passed.");
    return pass ? 0 : 1;
}

static int verify_policy_sharing(const char *before, const char *after) {
    struct policy_set first = {0}, *second = calloc(1, sizeof(*second));
    struct policy_flows flows = {0};
    struct domain_pool pool = {0};
    bool active = false, passed = false;
    if (!second || policy_load(&first, before) || policy_load(second, after) ||
        first.count != 1 || second->count != 1 ||
        !policy_flows_init(&flows, &first, "00000000000000000000000000000000"))
        goto finished;
    policy_share_domains(&first, &pool);
    policy_share_domains(second, &pool);
    if (first.rules[0].domains.include.names != second->rules[0].domains.include.names ||
        first.rules[0].domains.exclude.names == second->rules[0].domains.exclude.names)
        goto finished;
    policy_flows_enable_cache(&flows);

    const struct text_span host = {"Child.Example.Test.:80", sizeof("Child.Example.Test.:80") - 1};
    const struct text_span different = {"excluded.example.test", sizeof("excluded.example.test") - 1};
    const struct text_span invalid = {"example.test:invalid", sizeof("example.test:invalid") - 1};
    const struct text_span literal = {"example.test", sizeof("example.test") - 1};
    const uint8_t address[] = {192, 0, 2, 1};
    struct endpoint client = endpoint_make(address, htons(55000), false);
    struct endpoint server = endpoint_make(address, htons(80), false);
    struct policy_decision *cache;
    const struct policy_set *policy = policy_flows_select(&flows, &client, &server, false, true, false, false, 1, 1, &cache);
    if (policy != &first || !cache || policy_decide(policy, POLICY_HTTP, host, cache) != POLICY_HTTP_HOST_CASE ||
        cache->length != host.length || policy_decide(policy, POLICY_HTTP, host, cache) != POLICY_HTTP_HOST_CASE ||
        policy_decide(policy, POLICY_HTTP, different, cache) != POLICY_PASS ||
        policy_decide(policy, POLICY_HTTP, host, cache) != POLICY_HTTP_HOST_CASE ||
        policy_decide(policy, POLICY_HTTP, invalid, cache) != POLICY_PASS || cache->length != host.length ||
        policy_decide(policy, POLICY_HTTP, (struct text_span){0}, cache) != POLICY_PASS ||
        policy_decide(policy, POLICY_HTTP, literal, cache) != POLICY_HTTP_HOST_CASE ||
        policy_decide(policy, POLICY_TLS, literal, cache) != POLICY_PASS)
        goto finished;
    if (policy_decide(policy, POLICY_HTTP, host, cache) != POLICY_HTTP_HOST_CASE)
        goto finished;

    struct policy_set *retired = NULL;
    active = policy_flows_activate(&flows, second, "11111111111111111111111111111111", 2, &retired);
    if (!active || retired)
        goto finished;
    policy = policy_flows_select(&flows, &client, &server, false, false, true, false, 0, 3, &cache);
    if (policy != &first || !cache || cache->length != host.length ||
        policy_decide(policy, POLICY_HTTP, host, cache) != POLICY_HTTP_HOST_CASE)
        goto finished;
    policy = policy_flows_select(&flows, &client, &server, false, true, false, false, 2, 4, &cache);
    if (policy != second || !cache || cache->length || policy_decide(policy, POLICY_HTTP, host, cache) != POLICY_PASS)
        goto finished;
    policy_flows_select(&flows, &client, &server, false, false, true, true, 0, 5, &cache);
    if (cache)
        goto finished;
    policy = policy_flows_select(&flows, &client, &server, false, true, false, false, 2, 6, &cache);
    if (policy != second || !cache || cache->length || policy_decide(policy, POLICY_HTTP, host, cache) != POLICY_PASS)
        goto finished;
    uint64_t expired = POLICY_FLOW_IDLE_MS + UINT64_C(6);
    policy = policy_flows_select(&flows, &client, &server, false, false, true, false, 0, expired, &cache);
    if (policy != &first || cache)
        goto finished;
    policy = policy_flows_select(&flows, &client, &server, false, true, false, false, 3, expired, &cache);
    if (policy != second || !cache || cache->length)
        goto finished;
    passed = true;
finished:
    if (!active && second) {
        policy_release(second);
        free(second);
    }
    policy_flows_release(&flows);
    passed = passed && pool.lists &&
        policy_select(&first, POLICY_HTTP, (struct text_span){"example.test", sizeof("example.test") - 1}) == POLICY_HTTP_HOST_CASE;
    policy_release(&first);
    return passed && !pool.lists ? 0 : 1;
}

static void set_fixture_port(struct fixture *fixture, bool ipv6, unsigned int port) {
    unsigned int offset = ipv6 ? 40 : 20;
    put_u16(fixture->input + offset, port);
    memcpy(fixture->expected, fixture->input, fixture->length);
}

static bool prepare_generation(struct policy_set *policy, size_t generation) {
    policy->unmatched = POLICY_PASS;
    for (size_t i = 0; i < 7; ++i) {
        struct policy_rule *rule = &policy->rules[policy->count++];
        rule->protocol = POLICY_HTTP;
        rule->mode = POLICY_PASS;
        if (!load_rules(&rule->domains.include, i == 6 ? DOMAIN_RULES : 512 + 2048 * i))
            return false;
    }
    struct policy_rule *last = &policy->rules[policy->count - 1];
    last->mode = generation % 2 ? POLICY_PASS : POLICY_HTTP_HOST_CASE;
    return load_rules(&last->domains.exclude, EXCLUDED_RULES);
}

static void generation_request(struct fixture *fixture, bool ipv6, unsigned int port, bool matched, bool rename) {
    *fixture = (struct fixture){0};
    make_http_stream(fixture, ipv6, matched ? "Sub.Node20000.EXAMPLE.test.:80" : "node99999.example.test", false);
    set_fixture_port(fixture, ipv6, port);
    if (rename && matched) {
        fixture->decision = PACKET_FORWARD_UPDATED;
        memcpy(fixture->expected + (ipv6 ? 60 : 40) + sizeof("GET / HTTP/1.1\r\n") - 1, "hoSt", 4);
        WINDIVERT_ADDRESS address = fixture->direction;
        divert.calc_checksums(fixture->expected, fixture->length, &address, 0);
    }
}

static void flow_boundary(struct packet_engine *engine, bool ipv6, unsigned int port, uint8_t flags,
                          uint64_t now, struct replay_output *output) {
    struct fixture control = {0};
    make_stream(&control, ipv6, 80, NULL, 0, false);
    set_fixture_port(&control, ipv6, port);
    control.input[(ipv6 ? 40 : 20) + 13] = flags;
    unsigned char packet[160];
    replay(engine, &control, now, packet, output);
}

static bool replay_short_connection(struct packet_engine *engine, unsigned int batch, uint64_t now,
                                    size_t generation, struct replay_output *output) {
    const unsigned int port = 61000 + batch % 512;
    bool ipv6 = batch % 2 != 0;
    struct fixture request;
    generation_request(&request, ipv6, port, batch % 4 != 0, generation % 2 == 0);
    flow_boundary(engine, ipv6, port, 2, now, output);
    unsigned char packet[160];
    enum packet_decision decision = replay(engine, &request, now, packet, output);
    flow_boundary(engine, ipv6, port, 0x14, now, output);
    return decision == request.decision && !memcmp(packet, request.expected, request.length);
}

static int benchmark_policy_generations(bool optimized, bool transition) {
    enum { GENERATION_BATCHES = 4096, SWITCH_INTERVAL = 32, SWITCH_SAMPLES = GENERATION_BATCHES / SWITCH_INTERVAL };
    struct domain_pool pool = {0};
    struct policy_set startup = {0};
    struct policy_flows flows = {0};
    struct packet_engine engine = {0};
    struct fixture fixtures[FIXTURE_COUNT] = {0};
    struct fixture alternate[FIXTURE_COUNT];
    char ids[POLICY_GENERATION_SLOTS][33];
    struct replay_output output = {0};
    struct policy_set *overflow = NULL;
    int result = 1;
    if (!prepare_generation(&startup, 0) || !policy_flows_init(&flows, &startup, "00000000000000000000000000000000") ||
        !packet_engine_init(&engine, &startup.base))
        goto finished;
    if (optimized) {
        policy_share_domains(&startup, &pool);
        policy_flows_enable_cache(&flows);
        if (!flows.decisions)
            goto finished;
    }
    engine.policy_flows = &flows;
    for (unsigned int generation = 0; generation < POLICY_GENERATION_SLOTS; ++generation) {
        snprintf(ids[generation], sizeof(ids[generation]), "%032u", generation);
        if (generation) {
            struct policy_set *policy = calloc(1, sizeof(*policy));
            if (!policy)
                goto finished;
            if (!prepare_generation(policy, generation)) {
                policy_release(policy);
                free(policy);
                goto finished;
            }
            if (optimized)
                policy_share_domains(policy, &pool);
            struct policy_set *retired;
            if (!policy_flows_activate(&flows, policy, ids[generation], 1, &retired) || retired) {
                if (retired) {
                    policy_release(retired);
                    free(retired);
                }
                goto finished;
            }
            if ((policy->rules[6].domains.include.names == startup.rules[6].domains.include.names) != optimized ||
                (policy->rules[6].domains.exclude.names == startup.rules[6].domains.exclude.names) != optimized)
                goto finished;
        }
        unsigned int group = FIXTURE_COUNT / POLICY_GENERATION_SLOTS;
        for (unsigned int j = 0; j < group; ++j) {
            unsigned int index = generation * group + j;
            bool ipv6 = index % 2 != 0;
            unsigned int port = 49152 + index;
            flow_boundary(&engine, ipv6, port, 2, 1, &output);
            generation_request(&fixtures[index], ipv6, port, index % 4 != 2, generation % 2 == 0);
            if (transition)
                generation_request(&alternate[index], ipv6, port, index % 4 == 2, generation % 2 == 0);
        }
    }

    struct replay_output verified;
    if (!verify_fixtures(&engine, fixtures, 2, "concurrent policies", &verified))
        goto finished;
    if (transition) {
        overflow = calloc(1, sizeof(*overflow));
        if (!overflow)
            goto finished;
    }
    LARGE_INTEGER frequency, first, last;
    QueryPerformanceFrequency(&frequency);
    LONGLONG samples[GENERATION_BATCHES];
    LONGLONG pressure[SWITCH_SAMPLES];
    unsigned char packet[160];
    size_t current = POLICY_GENERATION_SLOTS - 1;
    uint64_t start = process_cpu_ticks();
    for (unsigned int batch = 0; batch < GENERATION_BATCHES; ++batch) {
        uint64_t now = UINT64_C(3) + batch;
        if (transition) {
            if (batch % SWITCH_INTERVAL == 0) {
                struct policy_set *retired = NULL;
                QueryPerformanceCounter(&first);
                bool allocated = policy_flows_activate(&flows, overflow, "ffffffffffffffffffffffffffffffff", now, &retired);
                QueryPerformanceCounter(&last);
                if (allocated) {
                    overflow = NULL;
                    if (retired) {
                        policy_release(retired);
                        free(retired);
                    }
                    goto finished;
                }
                if (retired != overflow)
                    goto finished;
                pressure[batch / SWITCH_INTERVAL] = last.QuadPart - first.QuadPart;

                current = (current + 1) % POLICY_GENERATION_SLOTS;
                if (!policy_flows_activate(&flows, NULL, ids[current], now, &retired) || retired)
                    goto finished;
            }
            if (!replay_short_connection(&engine, batch, now, current, &output))
                goto finished;
        }
        unsigned int sample = batch % FIXTURE_COUNT;
        for (unsigned int i = 0; i < BATCH; ++i) {
            const struct fixture *fixture = transition && (batch + i / FIXTURE_COUNT) % 3
                ? &alternate[i % FIXTURE_COUNT] : &fixtures[i % FIXTURE_COUNT];
            if (i == sample)
                QueryPerformanceCounter(&first);
            enum packet_decision decision = replay(&engine, fixture, now, packet, &output);
            if (i == sample) {
                QueryPerformanceCounter(&last);
                samples[batch] = last.QuadPart - first.QuadPart;
            }
            if (decision != fixture->decision || (i == sample && memcmp(packet, fixture->expected, fixture->length)))
                goto finished;
        }
    }
    uint64_t cpu = process_cpu_ticks() - start;
    PROCESS_MEMORY_COUNTERS_EX memory = {.cb = sizeof(memory)};
    if (!GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&memory, sizeof(memory)))
        goto finished;
    struct replay_output checked;
    if (!verify_fixtures(&engine, fixtures, 3 + GENERATION_BATCHES, "concurrent policies", &checked) ||
        checked.signature != verified.signature || output.emitted)
        goto finished;
    struct replay_output alternate_result = {0};
    if (transition && !verify_fixtures(&engine, alternate, 3 + GENERATION_BATCHES, "changing hosts", &alternate_result))
        goto finished;
    qsort(samples, GENERATION_BATCHES, sizeof(*samples), compare_ticks);
    double p95 = (double)samples[(GENERATION_BATCHES * 95 + 99) / 100 - 1] * 1000000.0 / (double)frequency.QuadPart;
    unsigned int packets = GENERATION_BATCHES * (BATCH + (transition ? 3u : 0u));
    printf("mode=generations evaluator=%s packets=%u signature=%016" PRIx64
           " cpu_ns_per_packet=%.2f private_kib=%zu p95_us_per_packet=%.4f",
           transition ? "transition" : optimized ? "optimized" : "reference",
           packets, verified.signature ^ alternate_result.signature,
           (double)cpu * 100.0 / packets, (size_t)(memory.PrivateUsage / 1024), p95);
    if (transition) {
        qsort(pressure, SWITCH_SAMPLES, sizeof(*pressure), compare_ticks);
        LONGLONG pressure_p95 = pressure[(SWITCH_SAMPLES * 95 + 99) / 100 - 1];
        printf(" p95_full_slots_us=%.4f", (double)pressure_p95 * 1000000.0 / (double)frequency.QuadPart);
    }
    putchar('\n');
    result = 0;
finished:
    free(overflow);
    packet_engine_release(&engine);
    policy_flows_release(&flows);
    policy_release(&startup);
    if (pool.lists)
        result = 1;
    return result;
}

static const struct policy_rule *reference_rule(const struct policy_set *policy, enum policy_protocol protocol,
                                                struct text_span host) {
    // The previous packet path validates TLS names before using the HTTP domain matcher.
    if (!host.length || (protocol == POLICY_TLS && !domain_hostname_valid(host)))
        return NULL;
    for (size_t i = 0; i < policy->count; ++i) {
        const struct policy_rule *rule = &policy->rules[i];
        if ((rule->protocol & protocol) && domain_policy_http_matches(&rule->domains, host))
            return rule;
    }
    return NULL;
}

static enum policy_mode reference_select(const struct policy_set *policy, enum policy_protocol protocol,
                                         struct text_span host) {
    const struct policy_rule *rule = reference_rule(policy, protocol, host);
    return rule ? rule->mode : policy->unmatched;
}

static int verify_policy_evaluator(const char *path) {
    struct policy_set policy;
    int result = policy_load(&policy, path);
    if (result)
        goto done;
    static const char *const hosts[] = {
        "", "EXAMPLE.test.", " Sub.Example.Test.:443\t", "pass.example.test",
        "excluded.example.test", "child.excluded.example.test", "example.test.evil",
        "example.test:0", "example.test:65535", "example.test:65536", "example.test:",
        "example.test:abc", "example.test..", "-example.test", "example-.test",
        "bad_host.test", "unmatched.test", "a.b.example.test", "child.pass.example.test",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.test",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.test"
    };
    struct policy_decision cache = {0};
    for (size_t i = 0; i < sizeof(hosts) / sizeof(hosts[0]); ++i) {
        const struct text_span host = {hosts[i], strlen(hosts[i])};
        for (enum policy_protocol protocol = POLICY_HTTP; protocol <= POLICY_TLS; ++protocol) {
            enum policy_mode expected = reference_select(&policy, protocol, host);
            if (policy_select(&policy, protocol, host) != expected ||
                policy_decide(&policy, protocol, host, &cache) != expected ||
                policy_decide(&policy, protocol, host, &cache) != expected) {
                fprintf(stderr, "Policy evaluator diverged at input %zu, protocol %u.\n", i, (unsigned)protocol);
                result = 1;
                goto done;
            }
        }
    }
done:
    policy_release(&policy);
    return result;
}

static bool prepare_lookup_rules(struct policy_set *policy, unsigned count) {
    enum { LOOKUP_DOMAINS = 64 };
    policy->unmatched = POLICY_PASS;
    for (unsigned i = 0; i < count; ++i) {
        struct policy_rule *rule = &policy->rules[policy->count++];
        *rule = (struct policy_rule){.priority = i + 1, .mode = POLICY_HTTP_HOST_CASE, .protocol = POLICY_HTTP};
        struct domain_list *list = &rule->domains.include;
        list->names = calloc(LOOKUP_DOMAINS, sizeof(*list->names));
        if (!list->names)
            return false;
        list->capacity = LOOKUP_DOMAINS;
        for (unsigned j = 0; j < LOOKUP_DOMAINS; ++j) {
            char name[64];
            snprintf(name, sizeof(name), "node%02u.rule-%02u.example.test", j, i);
            char *entry = strdup(name);
            if (!entry)
                return false;
            list->names[list->count++] = entry;
        }
        domain_policy_sort(&rule->domains);
    }
    return true;
}

static int benchmark_policy_lookup(bool current) {
    enum { LOOKUP_ITERATIONS = 65536, LOOKUP_HOSTS = 8 };
    static const char *const scenarios[] = {"first", "last", "miss"};
    const unsigned counts[] = {1, 8, POLICY_LIMIT};
    LARGE_INTEGER frequency;
    if (!QueryPerformanceFrequency(&frequency))
        return 1;
    enum policy_mode (*select_rule)(const struct policy_set *, enum policy_protocol, struct text_span) =
        current ? policy_select : reference_select;
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i) {
        struct policy_set policy = {0};
        unsigned count = counts[i];
        if (!prepare_lookup_rules(&policy, count)) {
            policy_release(&policy);
            return 1;
        }
        for (size_t k = 0; k < sizeof(scenarios) / sizeof(scenarios[0]); ++k) {
            unsigned target = k == 0 ? 0 : k == 1 ? count - 1 : count;
            char names[LOOKUP_HOSTS][80];
            struct text_span hosts[LOOKUP_HOSTS];
            for (unsigned j = 0; j < LOOKUP_HOSTS; ++j) {
                snprintf(names[j], sizeof(names[j]), "DEEP.Sub.Node%02u.Rule-%02u.Example.test.:443", j, target);
                hosts[j] = (struct text_span){names[j], strlen(names[j])};
            }
            enum policy_mode expected = target == count ? POLICY_PASS : POLICY_HTTP_HOST_CASE;
            LARGE_INTEGER start, end;
            uint64_t signature = 0;
            QueryPerformanceCounter(&start);
            for (unsigned j = 0; j < LOOKUP_ITERATIONS; ++j)
                signature += (unsigned)select_rule(&policy, POLICY_HTTP, hosts[j % LOOKUP_HOSTS]);
            QueryPerformanceCounter(&end);
            if (signature != (uint64_t)LOOKUP_ITERATIONS * (unsigned)expected) {
                fprintf(stderr, "Unexpected %s-match result with %u rules.\n", scenarios[k], count);
                policy_release(&policy);
                return 1;
            }
            double ns_per_lookup = (double)(end.QuadPart - start.QuadPart) * 1e9 /
                ((double)frequency.QuadPart * LOOKUP_ITERATIONS);
            printf("evaluator=%s rules=%u case=%s checks=%u signature=%" PRIu64 " ns_per_lookup=%.2f\n",
                   current ? "current" : "reference", count, scenarios[k], LOOKUP_ITERATIONS, signature,
                   ns_per_lookup);
        }
        policy_release(&policy);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "verify-policy-flows"))
        return verify_policy_flows();
    if (argc == 4 && !strcmp(argv[1], "verify-policy-sharing") && divert_load())
        return verify_policy_sharing(argv[2], argv[3]);
    if (argc == 3 && !strcmp(argv[1], "policy-generations") && divert_load()) {
        bool transition = !strcmp(argv[2], "transition");
        if (transition || !strcmp(argv[2], "optimized") || !strcmp(argv[2], "reference"))
            return benchmark_policy_generations(transition || !strcmp(argv[2], "optimized"), transition);
        return 1;
    }
    if (argc == 4 && !strcmp(argv[1], "verify-live-policy") && divert_load())
        return live_policy_benchmark(argv[2], argv[3]);
    if (argc == 3 && !strcmp(argv[1], "driver-tcp") && divert_load())
        return tcp_driver_benchmark(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "verify-managed-policy") && divert_load())
        return verify_managed_policy(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "verify-policy-evaluator") && divert_load())
        return verify_policy_evaluator(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "policy-lookup") &&
        (!strcmp(argv[2], "reference") || !strcmp(argv[2], "current")))
        return benchmark_policy_lookup(!strcmp(argv[2], "current"));
    const char *name = argc == 2 ? argv[1] : "mixed";
    if (argc > 2 || !divert_load()) {
        fputs("Use [http|dns4|dns6|mixed|default|tls4|tls6|policy|pass|driver] or "
              "driver-tcp [direct|single|batch] with WinDivert.dll beside the benchmark.\n", stderr);
        return 1;
    }
    if (!strcmp(name, "driver"))
        return benchmark_driver();
    size_t workload = 0;
    while (workload < sizeof(workloads) / sizeof(*workloads) && strcmp(name, workloads[workload].name))
        ++workload;
    if (workload == sizeof(workloads) / sizeof(*workloads))
        return 1;

    struct fixture fixtures[FIXTURE_COUNT] = {0};
    for (unsigned int i = 0; i < FIXTURE_COUNT; ++i)
        make_workload_fixture(&fixtures[i], workload, i);
    struct app_config config = {
        .do_host = 1, .do_dnsv4_redirect = workload == DNS4 || workload == MIXED,
        .do_dnsv6_redirect = workload == DNS6 || workload == MIXED,
        .dnsv4_port = htons(5353), .dnsv6_port = htons(5353)
    };
    memcpy(&config.dnsv4_addr, resolver4, sizeof(resolver4));
    memcpy(&config.dnsv6_addr, resolver6, sizeof(resolver6));
    int result = 1;
    if (workload >= DEFAULT) {
        char *preset[] = {"packet-benchmark", "-9", NULL};
        if (config_load(&config, 2, preset))
            goto release_config;
        if (workload == TLS4 || workload == TLS6 || workload == POLICY) {
            if (!load_rules(&config.domains.include, DOMAIN_RULES) ||
                !load_rules(&config.domains.exclude, EXCLUDED_RULES))
                goto release_config;
            domain_policy_sort(&config.domains);
        }
    }
    struct packet_engine engine;
    if (!packet_engine_init(&engine, &config))
        goto release_config;
    unsigned int expected_counts[3] = {0}, counts[3] = {0};
    struct replay_output verified, output = {0};
    if (!verify_fixtures(&engine, fixtures, 0, name, &verified))
        goto release_engine;
    if (verified.signature != workloads[workload].signature) {
        fprintf(stderr, "%s output differs from the reference fixture bytes (signature %016" PRIx64 ").\n",
                name, verified.signature);
        goto release_engine;
    }
    unsigned char packet[160];
    for (size_t i = 0; i < FIXTURE_COUNT; ++i)
        expected_counts[fixtures[i].decision] += BATCHES * BATCH / FIXTURE_COUNT;

    LARGE_INTEGER frequency, start, finish;
    QueryPerformanceFrequency(&frequency);
    LONGLONG samples[(BATCHES + SAMPLE_EVERY - 1) / SAMPLE_EVERY];
    uint64_t cpu_start = 0;
    for (unsigned int batch = 0; batch < BATCHES + WARMUP_BATCHES; ++batch) {
        bool measured = batch >= WARMUP_BATCHES;
        if (batch == WARMUP_BATCHES) {
            output.emitted = 0;
            cpu_start = process_cpu_ticks();
            QueryPerformanceCounter(&start);
        }
        unsigned int index = measured ? batch - WARMUP_BATCHES : batch;
        unsigned int sample = measured && index % SAMPLE_EVERY == 0 ? index / SAMPLE_EVERY % FIXTURE_COUNT : BATCH;
        for (unsigned int i = 0; i < BATCH; ++i) {
            LARGE_INTEGER first, last;
            if (i == sample)
                QueryPerformanceCounter(&first);
            enum packet_decision decision = replay(&engine, &fixtures[i % FIXTURE_COUNT], batch, packet, &output);
            if (i == sample) {
                QueryPerformanceCounter(&last);
                samples[index / SAMPLE_EVERY] = last.QuadPart - first.QuadPart;
            }
            if (measured)
                ++counts[decision];
        }
    }
    QueryPerformanceCounter(&finish);
    uint64_t cpu = process_cpu_ticks() - cpu_start;
    PROCESS_MEMORY_COUNTERS memory = {.cb = sizeof(memory)};
    BOOL memory_ok = GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory));
    struct replay_output checked;
    if (!verify_fixtures(&engine, fixtures, BATCHES + WARMUP_BATCHES, name, &checked))
        goto release_engine;
    if (checked.signature != verified.signature ||
        output.emitted != verified.emitted * (BATCHES * BATCH / FIXTURE_COUNT) ||
        memcmp(counts, expected_counts, sizeof(counts))) {
        fprintf(stderr, "%s output or packet decisions changed after replay.\n", name);
        goto release_engine;
    }
    size_t count = sizeof(samples) / sizeof(*samples);
    qsort(samples, count, sizeof(*samples), compare_ticks);
    double wall_ms = (double)(finish.QuadPart - start.QuadPart) * 1000.0 / (double)frequency.QuadPart;
    double p95_us = (double)samples[(count * 95 + 99) / 100 - 1] * 1000000.0 / (double)frequency.QuadPart;
    printf("mode=engine workload=%s packets=%u updated=%u consumed=%u emitted=%u signature=%016" PRIx64 " cpu_ns_per_packet=%.2f "
           "wall_ms=%.2f peak_kib=%zu p95_us_per_packet=%.4f\n", name, (unsigned int)(BATCHES * BATCH), counts[PACKET_FORWARD_UPDATED],
           counts[PACKET_CONSUMED], output.emitted, verified.signature, (double)cpu * 100.0 / (BATCHES * BATCH), wall_ms,
           (size_t)(memory.PeakWorkingSetSize / 1024), p95_us);
    result = !memory_ok;
release_engine:
    packet_engine_release(&engine);
release_config:
    config_release(&config);
    return result;
}
