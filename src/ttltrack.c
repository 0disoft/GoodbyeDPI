#include <math.h>
#include "ttltrack.h"

enum { TCP_LIFETIME_MS = 30000 };

bool tcp_tracker_init(struct tracker *table, size_t capacity) {
    return tracker_init(table, capacity, FLOW_KEY_SIZE, sizeof(uint8_t));
}

bool tcp_track_synack(struct tracker *table, bool ipv6, const struct endpoint *server,
                      const struct endpoint *client, uint8_t ttl, uint64_t now) {
    if (!server->port || !client->port)
        return false;
    uint8_t key[FLOW_KEY_SIZE];
    flow_key(key, ipv6, client, server);
    return tracker_store(table, key, sizeof(key), now, TCP_LIFETIME_MS, &ttl);
}

bool tcp_track_take(struct tracker *table, bool ipv6, const struct endpoint *client,
                    const struct endpoint *server, uint64_t now, uint8_t *ttl) {
    uint8_t key[FLOW_KEY_SIZE];
    flow_key(key, ipv6, client, server);
    return tracker_lookup(table, key, sizeof(key), now, ttl, true);
}

int tcp_get_auto_ttl(const uint8_t ttl, const uint8_t autottl1,
                     const uint8_t autottl2, const uint8_t minhops,
                     const uint8_t maxttl) {
    uint8_t nhops = 0;

    if (ttl > 98 && ttl < 128) {
        nhops = 128 - ttl;
    }
    else if (ttl > 34 && ttl < 64) {
        nhops = 64 - ttl;
    }
    else {
        return 0;
    }

    if (nhops <= autottl1 || nhops < minhops) {
        return 0;
    }

    int ttl_of_fake_packet = nhops - autottl2;
    if (ttl_of_fake_packet < autottl2 && nhops <= 9) {
        ttl_of_fake_packet = nhops - autottl1 - (int)trunc((autottl2 - autottl1) * ((float)nhops/10));
    }

    if (ttl_of_fake_packet <= 0) {
        return 0;
    }

    if (maxttl && ttl_of_fake_packet > maxttl) {
        ttl_of_fake_packet = maxttl;
    }

    return ttl_of_fake_packet;
}
