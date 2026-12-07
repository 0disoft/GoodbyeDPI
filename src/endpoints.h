#ifndef GOODBYEDPI_ENDPOINTS_H
#define GOODBYEDPI_ENDPOINTS_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum { ENDPOINT_KEY_SIZE = 18, FLOW_KEY_SIZE = 1 + 2 * ENDPOINT_KEY_SIZE };

struct endpoint {
    uint8_t address[16];
    uint16_t port; // Network byte order.
};

static inline struct endpoint endpoint_make(const void *address, uint16_t port, bool ipv6) {
    struct endpoint result = {.port = port};
    memcpy(result.address, address, ipv6 ? 16 : 4);
    return result;
}

static inline bool endpoint_equal(const struct endpoint *left, const struct endpoint *right) {
    return left->port == right->port && !memcmp(left->address, right->address, sizeof(left->address));
}

static inline void flow_key(uint8_t key[FLOW_KEY_SIZE], bool ipv6,
                            const struct endpoint *first, const struct endpoint *second) {
    key[0] = ipv6 ? 6 : 4;
    memcpy(key + 1, first->address, sizeof(first->address));
    memcpy(key + 17, &first->port, sizeof(first->port));
    memcpy(key + 19, second->address, sizeof(second->address));
    memcpy(key + 35, &second->port, sizeof(second->port));
}

#endif
