#include "dnsredir.h"

enum { DNS_HEADER_SIZE = 12, DNS_NAME_MAX = 255, DNS_KEY_MAX = FLOW_KEY_SIZE + 2 + DNS_NAME_MAX + 4 };
enum { DNS_LIFETIME_MS = 30000 };

struct dns_mapping {
    struct endpoint original;
    bool ambiguous;
};

static size_t dns_key(uint8_t key[DNS_KEY_MAX], bool ipv6, const struct endpoint *client,
                      const struct endpoint *resolver, const uint8_t *message, size_t length,
                      bool reply) {
    if (length < DNS_HEADER_SIZE || (message[2] & 0xf8) != (reply ? 0x80 : 0) ||
        message[4] != 0 || message[5] != 1)
        return 0;

    flow_key(key, ipv6, client, resolver);
    memcpy(key + FLOW_KEY_SIZE, message, 2); // Transaction ID.
    uint8_t *name = key + FLOW_KEY_SIZE + 2;
    size_t cursor = DNS_HEADER_SIZE;
    size_t written = 0;
    for (;;) {
        if (cursor == length || written == DNS_NAME_MAX)
            return 0;
        uint8_t label = message[cursor++];
        name[written++] = label;
        if (!label)
            break;
        // The first question is eligible only when its name is available in full.
        if (label > 63 || label > length - cursor || label > DNS_NAME_MAX - written)
            return 0;
        for (uint8_t i = 0; i < label; ++i) {
            uint8_t byte = message[cursor++];
            name[written++] = byte >= 'A' && byte <= 'Z' ? (uint8_t)(byte + ('a' - 'A')) : byte;
        }
    }
    if (length - cursor < 4)
        return 0;
    memcpy(name + written, message + cursor, 4); // QTYPE and QCLASS.
    return FLOW_KEY_SIZE + 2 + written + 4;
}

bool dns_tracker_init(struct tracker *table, size_t capacity) {
    return tracker_init(table, capacity, DNS_KEY_MAX, sizeof(struct dns_mapping));
}

enum dns_route dns_track_query(struct tracker *table, bool ipv6, const struct endpoint *client,
                               const struct endpoint *destination, const struct endpoint *resolver,
                               const void *message, size_t length, uint64_t now) {
    uint8_t key[DNS_KEY_MAX];
    size_t size = dns_key(key, ipv6, client, resolver, message, length, false);
    if (!size)
        return DNS_FORWARD;

    struct dns_mapping mapping = {.original = *destination};
    struct tracker_slot slot = tracker_probe(table, key, size, now, &mapping);
    if (slot.found && !endpoint_equal(&mapping.original, destination))
        mapping.ambiguous = true;
    if (!tracker_store_slot(table, slot, key, size, now, DNS_LIFETIME_MS, &mapping) || mapping.ambiguous)
        return DNS_UNTRACKED;
    return endpoint_equal(destination, resolver) ? DNS_FORWARD : DNS_REDIRECT;
}

bool dns_track_reply(struct tracker *table, bool ipv6, const struct endpoint *client,
                     const struct endpoint *sender, const struct endpoint *resolver,
                     const void *message, size_t length, uint64_t now, struct endpoint *original) {
    if (!endpoint_equal(sender, resolver))
        return false;
    uint8_t key[DNS_KEY_MAX];
    size_t size = dns_key(key, ipv6, client, resolver, message, length, true);
    if (!size)
        return false;
    struct dns_mapping mapping;
    struct tracker_slot slot = tracker_probe(table, key, size, now, &mapping);
    if (!slot.found || mapping.ambiguous)
        return false;
    tracker_consume_slot(table, slot);
    *original = mapping.original;
    return !endpoint_equal(original, resolver);
}
