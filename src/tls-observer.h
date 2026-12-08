#ifndef GOODBYEDPI_TLS_OBSERVER_H
#define GOODBYEDPI_TLS_OBSERVER_H

#include "endpoints.h"
#include "protocol.h"

enum { TLS_OBSERVER_BYTES = 8192, TLS_OBSERVER_FLOWS = 64, TLS_OBSERVER_MS = 5000 };

struct tls_flow_key {
    uint8_t endpoints[FLOW_KEY_SIZE];
    uint32_t interface_index;
    uint32_t subinterface_index;
};

struct tls_observation {
    uint64_t named, missing, incomplete, invalid, ech, reassembled;
    uint64_t expired, limited, capacity, excluded, not_included, unresolved;
};

struct tls_capture;
struct tls_observer {
    struct tls_capture *capture;
    struct tls_observation counts;
};

bool tls_observer_init(struct tls_observer *observer);
void tls_observer_release(struct tls_observer *observer);
void tls_observer_syn_ack(struct tls_observer *observer, const struct tls_flow_key *key,
                          uint32_t sequence, uint64_t now);
bool tls_observer_segment(struct tls_observer *observer, const struct tls_flow_key *key,
                          uint32_t sequence, const void *data, size_t length, uint64_t now,
                          struct tls_hello *hello);

#endif
