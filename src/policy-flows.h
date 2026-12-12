#ifndef GOODBYEDPI_POLICY_FLOWS_H
#define GOODBYEDPI_POLICY_FLOWS_H

#include "endpoints.h"
#include "tracker.h"

struct policy_set;
struct policy_decision;

enum { POLICY_FLOW_IDLE_MS = 120000, POLICY_FLOW_CAPACITY = 16384 };

struct policy_flows {
    struct tracker bindings;
    struct policy_decision *decisions;
    const struct policy_set *active;
    uint64_t generation;
};

bool policy_flows_init(struct policy_flows *flows, const struct policy_set *startup);
void policy_flows_enable_cache(struct policy_flows *flows);
void policy_flows_release(struct policy_flows *flows);
void policy_flows_activate(struct policy_flows *flows, const struct policy_set *candidate);
const struct policy_set *policy_flows_select(struct policy_flows *flows, const struct endpoint *source,
                                            const struct endpoint *target, bool ipv6,
                                            bool syn, bool ack, bool reset, uint32_t sequence, uint64_t now,
                                            struct policy_decision **decision);

#endif
