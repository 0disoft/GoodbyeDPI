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
        AcquireSRWLockExclusive(&reload->lock);
        bool current = !runtime_stopping(runtime) && deployment_read(&latest) && deployment_matches(&proposed, &latest);
        if (current && result == ACTIVATION_APPLIED) {
            if (policy_flows_activate(&reload->flows, candidate, proposed.policy, GetTickCount64(), &release)) {
                runtime->deployment = proposed;
                runtime->policy_settings = settings;
                runtime->policy_rules = rule_count;
                status_writer_offer(runtime);
            } else {
                result = ACTIVATION_SLOTS_FULL;
            }
        }
        ReleaseSRWLockExclusive(&reload->lock);
        if (current)
            status_publish_activation(runtime->status_started_at, &proposed, result);
        release_policy(release);
    }
    return 0;
}

bool policy_reload_start(struct policy_reload *reload, struct runtime *runtime, struct policy_set *startup,
                         struct domain_pool *domains) {
    *reload = (struct policy_reload){.runtime = runtime, .domains = domains, .lock = SRWLOCK_INIT};
    if (!policy_flows_init(&reload->flows, startup, runtime->deployment.policy))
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
