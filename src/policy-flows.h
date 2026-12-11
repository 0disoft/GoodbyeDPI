#ifndef GOODBYEDPI_POLICY_FLOWS_H
#define GOODBYEDPI_POLICY_FLOWS_H

#include "endpoints.h"
#include "tracker.h"

struct policy_set;
struct policy_decision;

enum { POLICY_GENERATION_SLOTS = 4, POLICY_FLOW_IDLE_MS = 120000, POLICY_FLOW_CAPACITY = 16384 };

struct policy_generation {
    const struct policy_set *policy;
    char id[33];
    uint64_t last_seen;
    bool used;
};

struct policy_flows {
    struct tracker bindings;
    struct policy_decision *decisions;
    struct policy_generation generations[POLICY_GENERATION_SLOTS];
    size_t current;
    size_t last_scan_entries;
    uint64_t store_failures;
};

bool policy_flows_init(struct policy_flows *flows, const struct policy_set *startup, const char *id);
void policy_flows_enable_cache(struct policy_flows *flows);
void policy_flows_release(struct policy_flows *flows);
bool policy_flows_activate(struct policy_flows *flows, struct policy_set *candidate, const char *id,
                           uint64_t now, struct policy_set **release);
const struct policy_set *policy_flows_select(struct policy_flows *flows, const struct endpoint *source,
                                            const struct endpoint *target, bool ipv6,
                                            bool syn, bool ack, bool reset, uint32_t sequence, uint64_t now,
                                            struct policy_decision **decision);

#endif
