#include <process.h>
#include <stdlib.h>
#include "policy.h"
#include "policy-reload.h"
#include "runtime.h"

static void release_policy(struct policy_set *policy) {
    if (policy) {
        policy_release(policy);
        free(policy);
    }
}

static enum activation_result prepare_policy(const struct deployment *request, const struct policy_set *startup,
                                              struct domain_pool *domains, struct policy_set **candidate) {
    char path[MAX_PATH];
    if (!deployment_policy_path(request, path, sizeof(path)))
        return ACTIVATION_LOAD_FAILED;
    *candidate = calloc(1, sizeof(**candidate));
    if (!*candidate)
        return ACTIVATION_NO_MEMORY;
    if (policy_load(*candidate, path))
        return ACTIVATION_LOAD_FAILED;
    if (!policy_reload_compatible(startup, *candidate))
        return ACTIVATION_RESTART_REQUIRED;
    policy_share_domains(*candidate, domains);
    return ACTIVATION_APPLIED;
}

static uint64_t elapsed_us(LARGE_INTEGER start, LARGE_INTEGER end, LARGE_INTEGER frequency) {
    return frequency.QuadPart > 0 && end.QuadPart >= start.QuadPart
        ? (uint64_t)((double)(end.QuadPart - start.QuadPart) * 1000000.0 / (double)frequency.QuadPart) : 0;
}

static unsigned __stdcall monitor_deployment(void *context) {
    struct policy_reload *reload = context;
    struct runtime *runtime = reload->runtime;
    const struct policy_set *startup = reload->flows.active;
    struct policy_set *owned = NULL;
    uint64_t observed = runtime->deployment.generation;
    LARGE_INTEGER frequency = {0};
    QueryPerformanceFrequency(&frequency);
    HANDLE events[] = {reload->stop, CreateEventW(NULL, FALSE, FALSE, NULL)};
    HKEY watch = NULL;
    DWORD delay = 0;
    for (;;) {
        DWORD wake = WaitForMultipleObjects(watch ? 2 : 1, events, FALSE, delay);
        if (wake == WAIT_OBJECT_0 || wake == WAIT_FAILED)
            break;
        // Re-arm before reading. A change during preparation wakes the next iteration.
        if (wake == WAIT_OBJECT_0 + 1) {
            RegCloseKey(watch);
            watch = NULL;
        }
        if (!watch)
            watch = deployment_watch(events[1]);
        delay = watch ? 5000 : 250;
        struct deployment proposed;
        if (!deployment_read_service(&proposed, &delay)) {
            delay = 250;
            continue;
        }
        if (proposed.generation <= observed ||
            strcmp(proposed.build, runtime->deployment.build))
            continue;
        observed = proposed.generation;
        LARGE_INTEGER detected = {0}, prepared = {0}, locked = {0}, finished = {0};
        QueryPerformanceCounter(&detected);
        struct policy_set *candidate = NULL;
        enum activation_result result = prepare_policy(&proposed, startup, reload->domains, &candidate);
        struct compatibility_settings settings = {0};
        uint32_t rule_count = 0;
        if (result == ACTIVATION_APPLIED) {
            settings = compatibility_capture(&candidate->base);
            rule_count = (uint32_t)candidate->count;
        }
        struct deployment latest;
        struct policy_set *release = candidate;
        struct activation_metrics metrics = {0};
        QueryPerformanceCounter(&prepared);
        AcquireSRWLockExclusive(&reload->lock);
        QueryPerformanceCounter(&locked);
        bool current = !runtime_stopping(runtime) && deployment_read(&latest) && deployment_matches(&proposed, &latest);
        if (current && result == ACTIVATION_APPLIED) {
            release = owned;
            owned = candidate;
            policy_flows_activate(&reload->flows, candidate);
            runtime->deployment = proposed;
            runtime->policy_settings = settings;
            runtime->policy_rules = rule_count;
            status_writer_offer(runtime);
        }
        QueryPerformanceCounter(&finished);
        ReleaseSRWLockExclusive(&reload->lock);
        if (current) {
            metrics.processing_us = elapsed_us(detected, finished, frequency);
            metrics.prepare_us = elapsed_us(detected, prepared, frequency);
            metrics.lock_wait_us = elapsed_us(prepared, locked, frequency);
            metrics.lock_held_us = elapsed_us(locked, finished, frequency);
            status_publish_activation(runtime->status_started_at, &proposed, result, &metrics);
        }
        release_policy(release);
    }
    if (watch)
        RegCloseKey(watch);
    if (events[1])
        CloseHandle(events[1]);
    release_policy(owned);
    return 0;
}

bool policy_reload_start(struct policy_reload *reload, struct runtime *runtime, struct policy_set *startup,
                         struct domain_pool *domains) {
    *reload = (struct policy_reload){.runtime = runtime, .domains = domains, .lock = SRWLOCK_INIT};
    if (!policy_flows_init(&reload->flows, startup))
        return false;
    policy_share_domains(startup, domains);
    policy_flows_enable_cache(&reload->flows);
    reload->stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (reload->stop)
        reload->worker = (HANDLE)_beginthreadex(NULL, 0, monitor_deployment, reload, 0, NULL);
    if (reload->worker)
        return true;
    policy_reload_stop(reload);
    return false;
}

void policy_reload_stop(struct policy_reload *reload) {
    if (reload->worker) {
        SetEvent(reload->stop);
        WaitForSingleObject(reload->worker, INFINITE);
        CloseHandle(reload->worker);
    }
    if (reload->stop)
        CloseHandle(reload->stop);
    policy_flows_release(&reload->flows);
    *reload = (struct policy_reload){0};
}
