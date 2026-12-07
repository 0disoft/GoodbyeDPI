#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "packet.h"
#include <psapi.h>

enum { PACKETS = 2000000, SAMPLE_EVERY = 67, WARMUP = 10000 };

static const unsigned char header[] = {
    0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0,
    192, 0, 2, 1, 198, 51, 100, 2,
    0xc0, 0, 0, 80, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0
};
static const unsigned char request[] = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";

static int compare_ticks(const void *left, const void *right) {
    LONGLONG first = *(const LONGLONG *)left;
    LONGLONG second = *(const LONGLONG *)right;
    return (first > second) - (first < second);
}

static double cpu_milliseconds(FILETIME kernel, FILETIME user) {
    ULARGE_INTEGER k = {.LowPart = kernel.dwLowDateTime, .HighPart = kernel.dwHighDateTime};
    ULARGE_INTEGER u = {.LowPart = user.dwLowDateTime, .HighPart = user.dwHighDateTime};
    return (double)(k.QuadPart + u.QuadPart) / 10000.0;
}

int main(void) {
    if (!divert_load()) {
        fputs("Cannot load a compatible WinDivert.dll beside the benchmark.\n", stderr);
        return 1;
    }
    struct app_config config = {.do_host = 1};
    struct packet_engine engine;
    if (!packet_engine_init(&engine, &config))
        return 1;

    static LONGLONG samples[(PACKETS + SAMPLE_EVERY - 1) / SAMPLE_EVERY];
    unsigned char fixture[sizeof(header) + sizeof(request) - 1];
    memcpy(fixture, header, sizeof(header));
    memcpy(fixture + sizeof(header), request, sizeof(request) - 1);
    fixture[3] = (unsigned char)sizeof(fixture);
    HANDLE process = GetCurrentProcess();
    FILETIME create, exit, kernel, user;
    LARGE_INTEGER frequency, start, finish;
    QueryPerformanceFrequency(&frequency);
    GetProcessTimes(process, &create, &exit, &kernel, &user);
    double cpu_start = cpu_milliseconds(kernel, user);
    QueryPerformanceCounter(&start);
    unsigned int forwarded = 0, updated = 0, consumed = 0;
    for (unsigned int i = 0; i < PACKETS + WARMUP; ++i) {
        bool measured = i >= WARMUP;
        if (i == WARMUP) {
            GetProcessTimes(process, &create, &exit, &kernel, &user);
            cpu_start = cpu_milliseconds(kernel, user);
            QueryPerformanceCounter(&start);
        }
        unsigned int index = measured ? i - WARMUP : i;
        bool sample = measured && index % SAMPLE_EVERY == 0;
        bool is_http = index % 4 == 0;
        UINT length = is_http ? sizeof(fixture) : sizeof(header);
        unsigned char packet[sizeof(fixture)];
        memcpy(packet, is_http ? fixture : header, length);
        if (!is_http)
            packet[3] = (unsigned char)length;
        WINDIVERT_ADDRESS address = {.Outbound = 1};
        LARGE_INTEGER first, last;
        if (sample)
            QueryPerformanceCounter(&first);
        enum packet_decision result = packet_process(&engine, NULL, packet, length, &address, 0);
        if (result == PACKET_FORWARD_UPDATED)
            divert.calc_checksums(packet, length, &address, 0);
        if (sample) {
            QueryPerformanceCounter(&last);
            samples[index / SAMPLE_EVERY] = last.QuadPart - first.QuadPart;
        }
        if (measured) {
            forwarded += result == PACKET_FORWARD;
            updated += result == PACKET_FORWARD_UPDATED;
            consumed += result == PACKET_CONSUMED;
        }
    }
    QueryPerformanceCounter(&finish);
    GetProcessTimes(process, &create, &exit, &kernel, &user);
    double cpu = cpu_milliseconds(kernel, user) - cpu_start;
    PROCESS_MEMORY_COUNTERS memory = {.cb = sizeof(memory)};
    if (!GetProcessMemoryInfo(process, &memory, sizeof(memory)))
        return 1;
    packet_engine_release(&engine);
    size_t count = sizeof(samples) / sizeof(*samples);
    qsort(samples, count, sizeof(*samples), compare_ticks);
    double elapsed = (double)(finish.QuadPart - start.QuadPart) / (double)frequency.QuadPart;
    double p95_us = (double)samples[(count * 95 + 99) / 100 - 1] * 1000000.0 / (double)frequency.QuadPart;
    printf("packets=%u updated=%u consumed=%u cpu_ms=%.1f wall_ms=%.1f peak_kib=%zu p95_us=%.2f\n",
           forwarded + updated + consumed, updated, consumed, cpu, elapsed * 1000.0,
           (size_t)(memory.PeakWorkingSetSize / 1024), p95_us);
    return forwarded != PACKETS * 3 / 4 || updated != PACKETS / 4 || consumed != 0;
}
