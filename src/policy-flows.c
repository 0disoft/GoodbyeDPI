#include <stdlib.h>
#include "policy-flows.h"
#include "policy.h"

struct binding {
    uint64_t generation;
    uint32_t initiator_sequence, responder_sequence;
    bool have_initiator, have_responder;
};

bool policy_flows_init(struct policy_flows *flows, const struct policy_set *startup) {
    *flows = (struct policy_flows){.active = startup, .generation = 1};
    return tracker_init(&flows->bindings, POLICY_FLOW_CAPACITY, FLOW_KEY_SIZE, sizeof(struct binding));
}

void policy_flows_enable_cache(struct policy_flows *flows) {
    flows->decisions = calloc(flows->bindings.capacity, sizeof(*flows->decisions));
}

void policy_flows_release(struct policy_flows *flows) {
    free(flows->decisions);
    tracker_release(&flows->bindings);
}

// The caller owns the snapshot and serializes publication with packet evaluation.
void policy_flows_activate(struct policy_flows *flows, const struct policy_set *candidate) {
    flows->active = candidate;
    ++flows->generation;
}

const struct policy_set *policy_flows_select(struct policy_flows *flows, const struct endpoint *source,
                                            const struct endpoint *target, bool ipv6,
                                            bool syn, bool ack, bool reset, uint32_t sequence, uint64_t now,
                                            struct policy_decision **decision) {
    // Use endpoints so both directions share a key even on different interfaces.
    uint8_t key[FLOW_KEY_SIZE];
    int order = memcmp(source->address, target->address, sizeof(source->address));
    if (!order)
        order = (source->port > target->port) - (source->port < target->port);
    flow_key(key, ipv6, order <= 0 ? source : target, order <= 0 ? target : source);

    struct binding binding = {0};
    struct tracker_slot slot = tracker_probe(&flows->bindings, key, sizeof(key), now, &binding);
    if (decision)
        *decision = NULL;
    if (reset) {
        tracker_consume_slot(&flows->bindings, slot);
        return flows->active;
    }
    bool fresh = !slot.found;
    if (syn) {
        bool reused = ack ? binding.have_responder && binding.responder_sequence != sequence :
                            binding.have_initiator && binding.initiator_sequence != sequence;
        fresh = fresh || reused;
        if (fresh)
            binding = (struct binding){0};
        if (ack) {
            binding.have_responder = true;
            binding.responder_sequence = sequence;
        } else {
            binding.have_initiator = true;
            binding.initiator_sequence = sequence;
        }
    } else if (!slot.found) {
        return flows->active;
    }
    bool invalidate = fresh || binding.generation != flows->generation;
    binding.generation = flows->generation;
    if (!tracker_store_slot(&flows->bindings, slot, key, sizeof(key), now, POLICY_FLOW_IDLE_MS, &binding)) {
        return flows->active;
    }
    if (flows->decisions) {
        struct policy_decision *cached = &flows->decisions[slot.index];
        if (invalidate)
            cached->length = 0;
        if (decision)
            *decision = cached;
    }
    return flows->active;
}
