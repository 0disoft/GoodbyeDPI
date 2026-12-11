#include <stdlib.h>
#include "tls-observer.h"

enum { TLS_FLOW_WAYS = 4 };

struct tls_flow {
    struct tls_flow_key key;
    uint64_t deadline;
    uint32_t base;
    size_t prefix, needed;
    bool has_data, split, incomplete, done;
    uint8_t bytes[TLS_OBSERVER_BYTES];
    uint8_t present[TLS_OBSERVER_BYTES / 8];
};

struct tls_capture {
    struct tls_flow flows[TLS_OBSERVER_FLOWS];
    uint8_t message[TLS_OBSERVER_BYTES];
};

bool tls_observer_init(struct tls_observer *observer) {
    *observer = (struct tls_observer){.capture = calloc(1, sizeof(struct tls_capture))};
    return observer->capture != NULL;
}

void tls_observer_release(struct tls_observer *observer) {
    free(observer->capture);
    observer->capture = NULL;
}

static size_t bucket_for(const struct tls_flow_key *key) {
    uint32_t hash = UINT32_C(2166136261);
    for (size_t i = 0; i < sizeof(key->endpoints); ++i)
        hash = (hash ^ key->endpoints[i]) * UINT32_C(16777619);
    hash = (hash ^ key->interface_index) * UINT32_C(16777619);
    hash = (hash ^ key->subinterface_index) * UINT32_C(16777619);
    return hash % (TLS_OBSERVER_FLOWS / TLS_FLOW_WAYS) * TLS_FLOW_WAYS;
}

static struct tls_flow *find_flow(struct tls_observer *observer, const struct tls_flow_key *key,
                                   uint64_t now, struct tls_flow **vacant) {
    size_t first = bucket_for(key);
    *vacant = NULL;
    for (size_t i = first; i < first + TLS_FLOW_WAYS; ++i) {
        struct tls_flow *flow = &observer->capture->flows[i];
        if (flow->deadline <= now) {
            if (flow->deadline && flow->incomplete && !flow->done)
                ++observer->counts.expired;
            flow->deadline = 0;
            if (!*vacant)
                *vacant = flow;
        } else if (flow->key.interface_index == key->interface_index &&
                   flow->key.subinterface_index == key->subinterface_index &&
                   !memcmp(flow->key.endpoints, key->endpoints, sizeof(key->endpoints))) {
            return flow;
        }
    }
    return NULL;
}

static void begin_flow(struct tls_flow *flow, const struct tls_flow_key *key, uint32_t sequence,
                       uint64_t now) {
    // The bitmap invalidates all previous bytes without clearing the payload array.
    memset(flow->present, 0, sizeof(flow->present));
    flow->key = *key;
    flow->base = sequence;
    flow->deadline = now + TLS_OBSERVER_MS;
    flow->prefix = 0;
    flow->needed = 1;
    flow->has_data = flow->split = flow->incomplete = flow->done = false;
}

void tls_observer_syn_ack(struct tls_observer *observer, const struct tls_flow_key *key,
                          uint32_t sequence, uint64_t now) {
    struct tls_flow *vacant;
    struct tls_flow *flow = find_flow(observer, key, now, &vacant);
    if (flow && flow->base == sequence)
        return;
    if (flow || vacant)
        begin_flow(flow ? flow : vacant, key, sequence, now);
    else
        ++observer->counts.capacity;
}

static bool byte_present(const struct tls_flow *flow, size_t index) {
    return (flow->present[index / 8] & (1u << (index % 8))) != 0;
}

static bool store_segment(struct tls_flow *flow, size_t offset, const uint8_t *bytes, size_t length) {
    if (length > TLS_OBSERVER_BYTES - offset)
        length = TLS_OBSERVER_BYTES - offset;
    if (!offset && !flow->has_data) {
        size_t whole = length / 8;
        unsigned int remainder = (unsigned int)(length % 8);
        memcpy(flow->bytes, bytes, length);
        memset(flow->present, 0xff, whole);
        if (remainder)
            flow->present[whole] = (uint8_t)((1u << remainder) - 1);
        flow->has_data = true;
        flow->prefix = length;
        return true;
    }
    bool wrote = false;
    for (size_t i = 0; i < length; ++i) {
        size_t index = offset + i;
        if (byte_present(flow, index)) {
            if (flow->bytes[index] != bytes[i])
                return false;
        } else {
            flow->bytes[index] = bytes[i];
            flow->present[index / 8] |= (uint8_t)(1u << (index % 8));
            wrote = true;
        }
    }
    flow->split |= wrote && flow->has_data;
    flow->has_data |= wrote;
    while (flow->prefix < TLS_OBSERVER_BYTES && byte_present(flow, flow->prefix))
        ++flow->prefix;
    return true;
}

bool tls_observer_segment(struct tls_observer *observer, const struct tls_flow_key *key,
                          uint32_t sequence, const void *data, size_t length, uint64_t now,
                          struct tls_hello *hello) {
    if (!length)
        return false;
    struct tls_flow *vacant;
    struct tls_flow *flow = find_flow(observer, key, now, &vacant);
    if (!flow) {
        const uint8_t *bytes = data;
        if (bytes[0] != 22 || (length >= 2 && bytes[1] != 3))
            return false;
        if (!vacant) {
            ++observer->counts.capacity;
            return false;
        }
        flow = vacant;
        begin_flow(flow, key, sequence, now);
    }
    uint32_t offset = sequence - flow->base;
    if (flow->done || offset >= TLS_OBSERVER_BYTES)
        return false;
    if (!store_segment(flow, offset, data, length)) {
        *hello = (struct tls_hello){.state = TLS_HELLO_INVALID};
    } else {
        if (flow->prefix < flow->needed)
            return false;
        *hello = tls_classify_hello(flow->bytes, flow->prefix);
        if (hello->state == TLS_HELLO_INCOMPLETE) {
            *hello = tls_reassemble_hello(flow->bytes, flow->prefix, observer->capture->message,
                                           TLS_OBSERVER_BYTES, &flow->needed);
            if (hello->state == TLS_HELLO_INCOMPLETE && flow->needed <= TLS_OBSERVER_BYTES) {
                if (!flow->incomplete)
                    ++observer->counts.incomplete;
                flow->incomplete = true;
                return false;
            }
            if (hello->state == TLS_HELLO_INCOMPLETE)
                hello->state = TLS_HELLO_LIMIT;
        }
    }
    flow->done = true;
    if (hello->state == TLS_HELLO_LIMIT)
        ++observer->counts.limited;
    if ((hello->state == TLS_HELLO_NAME || hello->state == TLS_HELLO_NO_NAME) &&
        (flow->split || hello->multiple_records))
        ++observer->counts.reassembled;
    return hello->state != TLS_NOT_CLIENT_HELLO && hello->state != TLS_HELLO_LIMIT;
}
