#include <stdlib.h>
#include "policy-flows.h"
#include "policy.h"

struct binding {
    size_t generation;
    uint32_t initiator_sequence, responder_sequence;
    bool have_initiator, have_responder;
};

bool policy_flows_init(struct policy_flows *flows, const struct policy_set *startup, const char *id) {
    *flows = (struct policy_flows){0};
    flows->generations[0].policy = startup;
    memcpy(flows->generations[0].id, id, sizeof(flows->generations[0].id));
    return tracker_init(&flows->bindings, POLICY_FLOW_CAPACITY, FLOW_KEY_SIZE, sizeof(struct binding));
}

void policy_flows_enable_cache(struct policy_flows *flows) {
    flows->decisions = calloc(flows->bindings.capacity, sizeof(*flows->decisions));
}

void policy_flows_release(struct policy_flows *flows) {
    free(flows->decisions);
    tracker_release(&flows->bindings);
    for (size_t i = 1; i < POLICY_GENERATION_SLOTS; ++i) {
        struct policy_set *policy = (struct policy_set *)flows->generations[i].policy;
        if (policy) {
            policy_release(policy);
            free(policy);
        }
    }
}

static size_t find_unbound_generation(struct policy_flows *flows, uint64_t now) {
    unsigned eligible = ((1u << POLICY_GENERATION_SLOTS) - 1u) & ~(1u | (1u << flows->current));
    // Scan only during a full-slot activation. The packet path keeps its fixed bucket access.
    size_t next = 0;
    struct binding binding;
    while (eligible) {
        if (!tracker_next_active(&flows->bindings, &next, now, &binding)) {
            next = flows->bindings.capacity;
            break;
        }
        eligible &= ~(1u << binding.generation);
    }
    flows->last_scan_entries = next;
    for (size_t i = 1; i < POLICY_GENERATION_SLOTS; ++i)
        if (eligible & (1u << i))
            return i;
    return POLICY_GENERATION_SLOTS;
}

bool policy_flows_activate(struct policy_flows *flows, struct policy_set *candidate, const char *id,
                           uint64_t now, struct policy_set **release) {
    // The startup policy is the fallback for traffic whose handshake was not seen.
    // Keep the current generation as well so an interrupted activation can be restored.
    size_t vacant = POLICY_GENERATION_SLOTS;
    flows->last_scan_entries = 0;
    for (size_t i = 0; i < POLICY_GENERATION_SLOTS; ++i) {
        struct policy_generation *generation = &flows->generations[i];
        if (generation->policy && !strcmp(generation->id, id)) {
            *release = candidate;
            flows->current = i;
            return true;
        }
        if (vacant == POLICY_GENERATION_SLOTS && i && i != flows->current &&
            (!generation->used || now - generation->last_seen >= POLICY_FLOW_IDLE_MS))
            vacant = i;
    }
    if (candidate && vacant == POLICY_GENERATION_SLOTS)
        vacant = find_unbound_generation(flows, now);
    if (vacant == POLICY_GENERATION_SLOTS || !candidate) {
        *release = candidate;
        return false;
    }
    struct policy_generation *generation = &flows->generations[vacant];
    *release = (struct policy_set *)generation->policy;
    *generation = (struct policy_generation){.policy = candidate};
    memcpy(generation->id, id, sizeof(generation->id));
    flows->current = vacant;
    return true;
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
        return flows->generations[binding.generation].policy;
    }
    bool fresh = !slot.found;
    if (syn) {
        bool reused = ack ? binding.have_responder && binding.responder_sequence != sequence :
                            binding.have_initiator && binding.initiator_sequence != sequence;
        fresh = fresh || reused;
        if (fresh)
            binding = (struct binding){.generation = flows->current};
        if (ack) {
            binding.have_responder = true;
            binding.responder_sequence = sequence;
        } else {
            binding.have_initiator = true;
            binding.initiator_sequence = sequence;
        }
    } else if (!slot.found) {
        return flows->generations[0].policy;
    }
    if (!tracker_store_slot(&flows->bindings, slot, key, sizeof(key), now, POLICY_FLOW_IDLE_MS, &binding)) {
        ++flows->store_failures;
        return flows->generations[0].policy;
    }
    if (flows->decisions) {
        struct policy_decision *cached = &flows->decisions[slot.index];
        if (fresh)
            cached->length = 0;
        if (decision)
            *decision = cached;
    }
    struct policy_generation *generation = &flows->generations[binding.generation];
    generation->last_seen = now;
    generation->used = true;
    return generation->policy;
}
