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

static unsigned __stdcall monitor_deployment(void *context) {
    struct policy_reload *reload = context;
    struct runtime *runtime = reload->runtime;
    const struct policy_set *startup = reload->flows.generations[0].policy;
    uint64_t observed = runtime->deployment.generation;
    while (WaitForSingleObject(reload->stop, 250) == WAIT_TIMEOUT) {
        struct deployment proposed;
        if (!deployment_read(&proposed) || proposed.generation <= observed ||
            strcmp(proposed.build, runtime->deployment.build))
            continue;
        observed = proposed.generation;
        char path[MAX_PATH];
        if (!deployment_policy_path(&proposed, path, sizeof(path)))
            continue;
        struct policy_set *candidate = calloc(1, sizeof(*candidate));
        if (!candidate)
            continue;
        if (policy_load(candidate, path) || !policy_reload_compatible(startup, candidate)) {
            release_policy(candidate);
            continue;
        }
        struct compatibility_settings settings = compatibility_capture(&candidate->base);
        uint32_t rule_count = (uint32_t)candidate->count;
        struct deployment latest;
        struct policy_set *release = candidate;
        AcquireSRWLockExclusive(&reload->lock);
        if (!runtime_stopping(runtime) && deployment_read(&latest) && deployment_matches(&proposed, &latest) &&
            policy_flows_activate(&reload->flows, candidate, proposed.policy, GetTickCount64(), &release)) {
            runtime->deployment = proposed;
            runtime->policy_settings = settings;
            runtime->policy_rules = rule_count;
            status_writer_offer(runtime);
        }
        ReleaseSRWLockExclusive(&reload->lock);
        release_policy(release);
    }
    return 0;
}

bool policy_reload_start(struct policy_reload *reload, struct runtime *runtime, const struct policy_set *startup) {
    *reload = (struct policy_reload){.runtime = runtime, .lock = SRWLOCK_INIT};
    if (!policy_flows_init(&reload->flows, startup, runtime->deployment.policy))
        return false;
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
