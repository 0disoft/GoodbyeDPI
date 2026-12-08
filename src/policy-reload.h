#ifndef GOODBYEDPI_POLICY_RELOAD_H
#define GOODBYEDPI_POLICY_RELOAD_H

#include "policy-flows.h"
#include <windows.h>

struct runtime;
struct domain_pool;

struct policy_reload {
    struct runtime *runtime;
    struct domain_pool *domains;
    struct policy_flows flows;
    SRWLOCK lock;
    HANDLE stop, worker;
};

bool policy_reload_start(struct policy_reload *reload, struct runtime *runtime, struct policy_set *startup,
                         struct domain_pool *domains);
void policy_reload_stop(struct policy_reload *reload);

#endif
