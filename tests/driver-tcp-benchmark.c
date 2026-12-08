/* Controlled loopback comparison. This filter is used only by the benchmark. */
#include <stdio.h>
#include <stdlib.h>
#include <ws2tcpip.h>
#include "config.h"
#include "goodbyedpi.h"
#include "packet.h"
#include "policy.h"
#include "policy-flows.h"
#include "runtime.h"
#include "version.h"

enum { WORKERS = 8, CONNECTIONS = 48, EXCHANGES = 4, BLOCK_SIZE = 4096,
       SOCKET_TIMEOUT = 5000, WORKLOAD_TIMEOUT = 60000, BATCH_PACKETS = 8 };
enum driver_mode { DIRECT, SINGLE, BATCHED };

struct listener {
    SOCKET socket;
    SOCKADDR_STORAGE endpoint;
    int size;
    unsigned int port;
};

struct tcp_job {
    const struct listener *listener;
    HANDLE start;
    volatile LONG *cancelled;
    unsigned int id, completed;
    int error;
    LONGLONG connect_ticks[CONNECTIONS], exchange_ticks[CONNECTIONS];
};

struct driver_job {
    struct runtime runtime;
    struct packet_engine engine;
    enum driver_mode mode;
    __typeof__(&WinDivertRecvEx) recv_ex;
    __typeof__(&WinDivertSendEx) send_ex;
    unsigned int ipv4, ipv6, reinjected, receive_calls, send_calls;
    DWORD error;
};

static bool open_listener(struct listener *listener, int family) {
    listener->socket = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (listener->socket == INVALID_SOCKET)
        return false;
    if (family == AF_INET) {
        SOCKADDR_IN address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        memcpy(&listener->endpoint, &address, sizeof(address));
        listener->size = sizeof(address);
    } else {
        SOCKADDR_IN6 address = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
        DWORD only = 1;
        if (setsockopt(listener->socket, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&only, sizeof(only)))
            return false;
        memcpy(&listener->endpoint, &address, sizeof(address));
        listener->size = sizeof(address);
    }
    struct sockaddr *address = (struct sockaddr *)&listener->endpoint;
    if (bind(listener->socket, address, listener->size) || listen(listener->socket, WORKERS) ||
        getsockname(listener->socket, address, &listener->size))
        return false;
    if (family == AF_INET) {
        SOCKADDR_IN bound;
        memcpy(&bound, address, sizeof(bound));
        listener->port = ntohs(bound.sin_port);
    } else {
        SOCKADDR_IN6 bound;
        memcpy(&bound, address, sizeof(bound));
        listener->port = ntohs(bound.sin6_port);
    }
    return true;
}

static bool set_socket_options(SOCKET socket) {
    DWORD timeout = SOCKET_TIMEOUT, enabled = 1;
    return !setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout)) &&
        !setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout)) &&
        !setsockopt(socket, IPPROTO_TCP, TCP_NODELAY, (const char *)&enabled, sizeof(enabled));
}

static bool transfer(SOCKET socket, char *bytes, bool sending) {
    for (int done = 0; done < BLOCK_SIZE;) {
        int moved = sending ? send(socket, bytes + done, BLOCK_SIZE - done, 0)
                            : recv(socket, bytes + done, BLOCK_SIZE - done, 0);
        if (!moved)
            WSASetLastError(WSAECONNRESET);
        if (moved <= 0)
            return false;
        done += moved;
    }
    return true;
}

static bool connect_bounded(SOCKET socket, const struct listener *listener) {
    u_long nonblocking = 1;
    if (ioctlsocket(socket, FIONBIO, &nonblocking))
        return false;
    if (connect(socket, (const struct sockaddr *)&listener->endpoint, listener->size)) {
        if (WSAGetLastError() != WSAEWOULDBLOCK)
            return false;
        WSAPOLLFD pending = {.fd = socket, .events = POLLWRNORM};
        int ready = WSAPoll(&pending, 1, SOCKET_TIMEOUT);
        int error = 0, size = sizeof(error);
        if (ready <= 0 || getsockopt(socket, SOL_SOCKET, SO_ERROR, (char *)&error, &size) || error) {
            if (!ready || error)
                WSASetLastError(error ? error : WSAETIMEDOUT);
            return false;
        }
    }
    nonblocking = 0;
    return !ioctlsocket(socket, FIONBIO, &nonblocking);
}

static DWORD WINAPI run_tcp_server(void *argument) {
    struct tcp_job *job = argument;
    WaitForSingleObject(job->start, INFINITE);
    for (unsigned int i = 0; i < CONNECTIONS && !InterlockedCompareExchange(job->cancelled, 0, 0); ++i) {
        SOCKET peer = accept(job->listener->socket, NULL, NULL);
        if (peer == INVALID_SOCKET) {
            job->error = WSAGetLastError();
            break;
        }
        char bytes[BLOCK_SIZE];
        bool ok = set_socket_options(peer);
        for (unsigned int round = 0; ok && round < EXCHANGES; ++round)
            ok = transfer(peer, bytes, false) && transfer(peer, bytes, true);
        job->error = ok ? 0 : WSAGetLastError();
        closesocket(peer);
        if (!ok)
            break;
        ++job->completed;
    }
    return job->completed == CONNECTIONS ? 0 : 1;
}

static DWORD WINAPI run_tcp_client(void *argument) {
    struct tcp_job *job = argument;
    WaitForSingleObject(job->start, INFINITE);
    for (unsigned int i = 0; i < CONNECTIONS && !InterlockedCompareExchange(job->cancelled, 0, 0); ++i) {
        SOCKET peer = socket(job->listener->endpoint.ss_family, SOCK_STREAM, IPPROTO_TCP);
        if (peer == INVALID_SOCKET) {
            job->error = WSAGetLastError();
            break;
        }
        LARGE_INTEGER start, connected, finish;
        QueryPerformanceCounter(&start);
        bool ok = set_socket_options(peer) && connect_bounded(peer, job->listener);
        QueryPerformanceCounter(&connected);
        for (unsigned int round = 0; ok && round < EXCHANGES; ++round) {
            char bytes[BLOCK_SIZE], echo[BLOCK_SIZE];
            memset(bytes, 0x5a, sizeof(bytes));
            // Tag every block so a duplicate or misplaced echo cannot pass.
            bytes[0] = (char)job->id;
            bytes[1] = (char)i;
            bytes[2] = (char)round;
            ok = transfer(peer, bytes, true) && transfer(peer, echo, false);
            if (ok && memcmp(bytes, echo, sizeof(bytes))) {
                WSASetLastError(WSAEINVAL);
                ok = false;
            }
        }
        QueryPerformanceCounter(&finish);
        job->error = ok ? 0 : WSAGetLastError();
        closesocket(peer);
        if (!ok)
            break;
        job->connect_ticks[i] = connected.QuadPart - start.QuadPart;
        job->exchange_ticks[i] = finish.QuadPart - connected.QuadPart;
        ++job->completed;
    }
    return job->completed == CONNECTIONS ? 0 : 1;
}

static UINT ip_packet_length(const unsigned char *packet, UINT available, bool ipv6) {
    UINT header = ipv6 ? 40 : 20;
    if (available < header || (packet[0] >> 4) != (ipv6 ? 6 : 4))
        return 0;
    UINT length = ipv6 ? header + ((UINT)packet[4] << 8) + packet[5]
                       : ((UINT)packet[2] << 8) + packet[3];
    return length >= header && length <= available ? length : 0;
}

static bool run_batch(struct driver_job *job, unsigned char *packets, UINT length,
                      const WINDIVERT_ADDRESS *addresses, UINT count) {
    UINT offset = 0;
    for (UINT i = 0; i < count; ++i) {
        const WINDIVERT_ADDRESS *address = &addresses[i];
        UINT size = ip_packet_length(packets + offset, length - offset, address->IPv6 != 0);
        if (!size || packet_process(&job->engine, NULL, packets + offset, size, address, 0) != PACKET_FORWARD) {
            job->error = ERROR_INVALID_DATA;
            return false;
        }
        job->ipv4 += !address->IPv6;
        job->ipv6 += address->IPv6;
        offset += size;
    }
    if (offset != length) {
        job->error = ERROR_INVALID_DATA;
        return false;
    }
    ++job->send_calls;
    bool sent;
    if (job->mode == BATCHED) {
        UINT bytes = 0;
        sent = job->send_ex(job->runtime.receive, packets, length, &bytes, 0, addresses,
                            (UINT)(count * sizeof(*addresses)), NULL) && bytes == length;
    } else {
        sent = runtime_send(&job->runtime, packets, length, addresses);
    }
    if (!sent) {
        job->error = GetLastError();
        if (!job->error)
            job->error = ERROR_WRITE_FAULT;
        return false;
    }
    job->reinjected += count;
    return true;
}

static DWORD WINAPI run_driver(void *argument) {
    struct driver_job *job = argument;
    unsigned char packets[BATCH_PACKETS * MAX_PACKET_SIZE];
    for (;;) {
        WINDIVERT_ADDRESS addresses[BATCH_PACKETS];
        UINT length = 0, address_bytes = sizeof(addresses), count = 1;
        BOOL received;
        if (job->mode == BATCHED) {
            received = job->recv_ex(job->runtime.receive, packets, sizeof(packets), &length, 0,
                                    addresses, &address_bytes, NULL);
            count = address_bytes / (UINT)sizeof(addresses[0]);
        } else {
            received = runtime_recv(&job->runtime, packets, MAX_PACKET_SIZE, &length, addresses);
        }
        if (!received) {
            job->error = GetLastError();
            if (job->error == ERROR_NO_DATA && runtime_stopping(&job->runtime))
                job->error = 0;
            break;
        }
        ++job->receive_calls;
        if (!count || count > BATCH_PACKETS || address_bytes % sizeof(addresses[0]) ||
            !run_batch(job, packets, length, addresses, count)) {
            if (!job->error)
                job->error = ERROR_INVALID_DATA;
            break;
        }
    }
    return job->error;
}

static double cpu_ms(HANDLE thread) {
    FILETIME create, exit, kernel, user;
    BOOL available = thread ? GetThreadTimes(thread, &create, &exit, &kernel, &user) :
        GetProcessTimes(GetCurrentProcess(), &create, &exit, &kernel, &user);
    if (!available)
        return -1;
    ULARGE_INTEGER k = {.LowPart = kernel.dwLowDateTime, .HighPart = kernel.dwHighDateTime};
    ULARGE_INTEGER u = {.LowPart = user.dwLowDateTime, .HighPart = user.dwHighDateTime};
    return (double)(k.QuadPart + u.QuadPart) / 10000.0;
}

static int compare_sample(const void *left, const void *right) {
    LONGLONG a = *(const LONGLONG *)left, b = *(const LONGLONG *)right;
    return (a > b) - (a < b);
}

static double percentile(LONGLONG *samples, size_t count, LONGLONG frequency) {
    qsort(samples, count, sizeof(*samples), compare_sample);
    return (double)samples[(count * 95 + 99) / 100 - 1] * 1000.0 / (double)frequency;
}

static int report_result(const char *mode, const struct tcp_job *clients, const struct tcp_job *servers,
                         const struct driver_job *driver, DWORD wait, double elapsed, double process_cpu,
                         double driver_cpu, LONGLONG frequency) {
    unsigned int count = 0, received = 0;
    LONGLONG connect[WORKERS * CONNECTIONS], exchange[WORKERS * CONNECTIONS];
    for (unsigned int i = 0; i < WORKERS; ++i) {
        memcpy(connect + count, clients[i].connect_ticks, clients[i].completed * sizeof(*connect));
        memcpy(exchange + count, clients[i].exchange_ticks, clients[i].completed * sizeof(*exchange));
        count += clients[i].completed;
        received += servers[i].completed;
        if (clients[i].error || servers[i].error)
            fprintf(stderr, "Worker %u socket errors: client %d, server %d.\n", i, clients[i].error, servers[i].error);
    }
    const unsigned int expected = WORKERS * CONNECTIONS;
    bool passed = wait == WAIT_OBJECT_0 && count == expected && received == expected && !driver->error &&
        process_cpu >= 0 && driver_cpu >= 0 &&
        (driver->mode == DIRECT || (driver->ipv4 && driver->ipv6 &&
                                   driver->ipv4 + driver->ipv6 == driver->reinjected));
    unsigned int bytes = count * EXCHANGES * BLOCK_SIZE;
    printf("{\"schema_version\":1,\"engine_version\":\"%s\",\"architecture\":\"%s\",\"workload\":\"dual_stack_tcp_loopback\","
           "\"mode\":\"%s\",\"workers\":%u,\"connections\":%u,\"completed\":%u,\"failed\":%u,"
           "\"server_completed\":%u,\"bytes_verified_each_direction\":%u,\"goodput_mib_s\":%.3f,"
           "\"elapsed_ms\":%.3f,\"process_cpu_ms\":%.3f,\"driver_cpu_ms\":%.3f,\"connect_p95_ms\":%.3f,"
           "\"exchange_p95_ms\":%.3f,\"ipv4_packets\":%u,\"ipv6_packets\":%u,\"reinjected\":%u,"
           "\"receive_calls\":%u,\"send_calls\":%u,\"driver_error\":%lu,\"passed\":%s}\n",
           GOODBYEDPI_VERSION, sizeof(void *) == 8 ? "x64" : "x86", mode,
           (unsigned)WORKERS, expected, count, expected - count, received, bytes,
           elapsed > 0 ? (double)bytes / 1048576.0 * 1000.0 / elapsed : 0.0,
           elapsed, process_cpu, driver_cpu, count ? percentile(connect, count, frequency) : 0,
           count ? percentile(exchange, count, frequency) : 0, driver->ipv4, driver->ipv6, driver->reinjected,
           driver->receive_calls, driver->send_calls, (unsigned long)driver->error, passed ? "true" : "false");
    return passed ? 0 : 1;
}

int tcp_driver_benchmark(const char *name) {
    enum driver_mode mode = !strcmp(name, "direct") ? DIRECT : !strcmp(name, "single") ? SINGLE : BATCHED;
    if (mode == BATCHED && strcmp(name, "batch"))
        return 1;
    WSADATA ws;
    if (WSAStartup(MAKEWORD(2, 2), &ws))
        return 1;
    struct listener listeners[2] = {{.socket = INVALID_SOCKET}, {.socket = INVALID_SOCKET}};
    struct tcp_job clients[WORKERS] = {0}, servers[WORKERS] = {0};
    struct driver_job driver = {.runtime.lock = SRWLOCK_INIT, .mode = mode};
    struct app_config config = {0};
    HANDLE filter = INVALID_HANDLE_VALUE, driver_thread = NULL;
    HANDLE gate = CreateEventW(NULL, TRUE, FALSE, NULL), workers[2 * WORKERS];
    size_t started = 0;
    volatile LONG cancelled = 0;
    bool measured = false;
    DWORD wait = WAIT_FAILED;
    LARGE_INTEGER frequency = {0}, first, last;
    double elapsed = 0, process_cpu = 0;
    if (!gate || !open_listener(&listeners[0], AF_INET) || !open_listener(&listeners[1], AF_INET6) ||
        !QueryPerformanceFrequency(&frequency))
        goto done;
    if (mode != DIRECT) {
        char expression[256];
        snprintf(expression, sizeof(expression), "outbound and loopback and !impostor and tcp and "
                 "((ip and (tcp.SrcPort == %u or tcp.DstPort == %u)) or "
                 "(ipv6 and (tcp.SrcPort == %u or tcp.DstPort == %u)))",
                 listeners[0].port, listeners[0].port, listeners[1].port, listeners[1].port);
        if (mode == BATCHED) {
            HMODULE dll = GetModuleHandleW(L"WinDivert.dll");
            driver.recv_ex = (__typeof__(driver.recv_ex))(void (*)(void))GetProcAddress(dll, "WinDivertRecvEx");
            driver.send_ex = (__typeof__(driver.send_ex))(void (*)(void))GetProcAddress(dll, "WinDivertSendEx");
            if (!driver.recv_ex || !driver.send_ex)
                goto done;
        }
        filter = divert.open(expression, WINDIVERT_LAYER_NETWORK, 0, 0);
        if (filter == INVALID_HANDLE_VALUE || !packet_engine_init(&driver.engine, &config))
            goto done;
        driver.runtime.receive = filter;
        driver_thread = CreateThread(NULL, 0, run_driver, &driver, 0, NULL);
        if (!driver_thread)
            goto done;
    }
    for (unsigned int i = 0; i < WORKERS; ++i) {
        clients[i] = servers[i] = (struct tcp_job){.listener = &listeners[i % 2], .start = gate,
                                                 .cancelled = &cancelled, .id = i};
        HANDLE worker = CreateThread(NULL, 0, run_tcp_server, &servers[i], 0, NULL);
        if (!worker)
            goto done;
        workers[started++] = worker;
        worker = CreateThread(NULL, 0, run_tcp_client, &clients[i], 0, NULL);
        if (!worker)
            goto done;
        workers[started++] = worker;
    }
    double initial_cpu = cpu_ms(NULL);
    QueryPerformanceCounter(&first);
    SetEvent(gate);
    wait = WaitForMultipleObjects((DWORD)started, workers, TRUE, WORKLOAD_TIMEOUT);
    QueryPerformanceCounter(&last);
    elapsed = (double)(last.QuadPart - first.QuadPart) * 1000.0 / (double)frequency.QuadPart;
    double final_cpu = cpu_ms(NULL);
    process_cpu = initial_cpu < 0 || final_cpu < 0 ? -1 : final_cpu - initial_cpu;
    measured = true;

done:
    if (!measured)
        fprintf(stderr, "TCP benchmark setup failed (Windows %lu, Winsock %d).\n",
                (unsigned long)GetLastError(), WSAGetLastError());
    InterlockedExchange(&cancelled, 1);
    if (gate)
        SetEvent(gate);
    for (size_t i = 0; i < sizeof(listeners) / sizeof(listeners[0]); ++i)
        if (listeners[i].socket != INVALID_SOCKET)
            closesocket(listeners[i].socket);
    if (driver_thread) {
        runtime_request_stop(&driver.runtime);
        WaitForSingleObject(driver_thread, INFINITE);
    }
    double driver_cpu = driver_thread ? cpu_ms(driver_thread) : 0;
    if (driver_thread)
        CloseHandle(driver_thread);
    if (filter != INVALID_HANDLE_VALUE)
        divert.close(filter);
    for (size_t i = 0; i < started; ++i) {
        WaitForSingleObject(workers[i], INFINITE);
        CloseHandle(workers[i]);
    }
    packet_engine_release(&driver.engine);
    if (gate)
        CloseHandle(gate);
    WSACleanup();
    return measured ? report_result(name, clients, servers, &driver, wait, elapsed, process_cpu, driver_cpu,
                                    frequency.QuadPart) : 1;
}

/* Uses the controlled loopback ports and socket helpers above. */
struct policy_driver_job {
    struct runtime runtime;
    struct packet_engine engine;
    SRWLOCK lock;
    DWORD error;
};

static bool policy_driver_send(void *context, const void *packet, UINT length, const WINDIVERT_ADDRESS *address) {
    return runtime_send(context, packet, length, address);
}

static DWORD WINAPI run_policy_driver(void *context) {
    struct policy_driver_job *job = context;
    const struct packet_sink sink = {.context = &job->runtime, .send = policy_driver_send};
    char packet[MAX_PACKET_SIZE];
    WINDIVERT_ADDRESS address;
    UINT length;
    while (runtime_recv(&job->runtime, packet, sizeof(packet), &length, &address)) {
        AcquireSRWLockExclusive(&job->lock);
        enum packet_decision decision = packet_process(&job->engine, &sink, packet, length, &address, GetTickCount64());
        ReleaseSRWLockExclusive(&job->lock);
        if (decision == PACKET_FORWARD_UPDATED)
            divert.calc_checksums(packet, length, &address, 0);
        if (decision != PACKET_CONSUMED && !runtime_send(&job->runtime, packet, length, &address)) {
            job->error = job->runtime.last_send_error;
            return job->error;
        }
    }
    DWORD error = GetLastError();
    if (error != ERROR_NO_DATA || !runtime_stopping(&job->runtime))
        job->error = error;
    return job->error;
}

struct socket_pair { SOCKET client, server; };

static bool open_pair(const struct listener *listener, struct socket_pair *pair) {
    pair->client = socket(listener->endpoint.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (pair->client == INVALID_SOCKET || !set_socket_options(pair->client) || !connect_bounded(pair->client, listener))
        return false;
    pair->server = accept(listener->socket, NULL, NULL);
    return pair->server != INVALID_SOCKET && set_socket_options(pair->server);
}

static bool check_http_policy(const struct socket_pair *pair, bool renamed) {
    static const char original[] = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    static const char expected[] = "GET / HTTP/1.1\r\nhoSt: example.test\r\n\r\n";
    enum { length = sizeof(original) - 1 };
    if (send(pair->client, original, length, 0) != length)
        return false;
    char response[length];
    int offset = 0;
    while (offset < length) {
        int count = recv(pair->server, response + offset, length - offset, 0);
        if (count <= 0)
            return false;
        offset += count;
    }
    return !memcmp(response, renamed ? expected : original, length);
}

static void close_pair(struct socket_pair *pair) {
    if (pair->server != INVALID_SOCKET)
        closesocket(pair->server);
    if (pair->client != INVALID_SOCKET)
        closesocket(pair->client);
}

int live_policy_benchmark(const char *before, const char *after) {
    static const char original_id[] = "00000000000000000000000000000000";
    static const char candidate_id[] = "11111111111111111111111111111111";
    struct policy_set startup = {0};
    struct domain_pool pool = {0};
    struct policy_set *candidate = calloc(1, sizeof(*candidate));
    struct policy_flows flows = {0};
    struct policy_driver_job job = {.runtime.lock = SRWLOCK_INIT, .lock = SRWLOCK_INIT};
    struct listener listeners[] = {{.socket = INVALID_SOCKET}, {.socket = INVALID_SOCKET}};
    struct socket_pair existing[2] = {{INVALID_SOCKET, INVALID_SOCKET}, {INVALID_SOCKET, INVALID_SOCKET}};
    struct socket_pair replacement[2] = {{INVALID_SOCKET, INVALID_SOCKET}, {INVALID_SOCKET, INVALID_SOCKET}};
    struct socket_pair restored[2] = {{INVALID_SOCKET, INVALID_SOCKET}, {INVALID_SOCKET, INVALID_SOCKET}};
    HANDLE filter = INVALID_HANDLE_VALUE, thread = NULL;
    WSADATA ws;
    bool winsock = WSAStartup(MAKEWORD(2, 2), &ws) == 0;
    const char *stage = "setup";
    bool passed = false;
    if (!winsock || !candidate || policy_load(&startup, before) || policy_load(candidate, after) ||
        !policy_reload_compatible(&startup, candidate) || !policy_flows_init(&flows, &startup, original_id) ||
        !packet_engine_init(&job.engine, &startup.base) ||
        !open_listener(&listeners[0], AF_INET) || !open_listener(&listeners[1], AF_INET6))
        goto done;
    policy_share_domains(&startup, &pool);
    policy_share_domains(candidate, &pool);
    policy_flows_enable_cache(&flows);
    if (!flows.decisions)
        goto done;
    job.engine.policy_flows = &flows;
    char expression[256];
    snprintf(expression, sizeof(expression), "outbound and loopback and !impostor and tcp and "
             "((ip and (tcp.SrcPort == %u or tcp.DstPort == %u)) or (ipv6 and (tcp.SrcPort == %u or tcp.DstPort == %u)))",
             listeners[0].port, listeners[0].port, listeners[1].port, listeners[1].port);
    filter = divert.open(expression, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (filter == INVALID_HANDLE_VALUE)
        goto done;
    job.runtime.receive = filter;
    thread = CreateThread(NULL, 0, run_policy_driver, &job, 0, NULL);
    if (!thread)
        goto done;
    stage = "initial flows";
    for (size_t i = 0; i < 2; ++i)
        if (!open_pair(&listeners[i], &existing[i]) || !check_http_policy(&existing[i], true))
            goto done;
    stage = "apply";
    AcquireSRWLockExclusive(&job.lock);
    struct policy_set *release;
    bool activated = policy_flows_activate(&flows, candidate, candidate_id, GetTickCount64(), &release);
    ReleaseSRWLockExclusive(&job.lock);
    candidate = release;
    if (!activated)
        goto done;
    stage = "existing and new flows";
    for (size_t i = 0; i < 2; ++i)
        if (!check_http_policy(&existing[i], true) || !open_pair(&listeners[i], &replacement[i]) ||
            !check_http_policy(&replacement[i], false))
            goto done;
    stage = "rollback";
    AcquireSRWLockExclusive(&job.lock);
    activated = policy_flows_activate(&flows, NULL, original_id, GetTickCount64(), &release);
    ReleaseSRWLockExclusive(&job.lock);
    if (!activated || release)
        goto done;
    for (size_t i = 0; i < 2; ++i)
        if (!check_http_policy(&existing[i], true) || !check_http_policy(&replacement[i], false) ||
            !open_pair(&listeners[i], &restored[i]) || !check_http_policy(&restored[i], true))
            goto done;
    passed = true;
done:
    for (size_t i = 0; i < 2; ++i) {
        close_pair(&existing[i]);
        close_pair(&replacement[i]);
        close_pair(&restored[i]);
        if (listeners[i].socket != INVALID_SOCKET)
            closesocket(listeners[i].socket);
    }
    if (thread) {
        runtime_request_stop(&job.runtime);
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
    }
    if (filter != INVALID_HANDLE_VALUE)
        divert.close(filter);
    packet_engine_release(&job.engine);
    policy_flows_release(&flows);
    policy_release(&startup);
    if (candidate) {
        policy_release(candidate);
        free(candidate);
    }
    if (winsock)
        WSACleanup();
    if (!passed || job.error) {
        fprintf(stderr, "Live policy workload failed at %s (driver %lu, Windows %lu, Winsock %d).\n",
                stage, (unsigned long)job.error, (unsigned long)GetLastError(), WSAGetLastError());
        return 1;
    }
    puts("Live WinDivert IPv4 and IPv6 connections kept their policy across apply and rollback.");
    return 0;
}
