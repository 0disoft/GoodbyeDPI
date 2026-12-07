#ifndef GOODBYEDPI_TTLTRACK_H
#define GOODBYEDPI_TTLTRACK_H

#include "endpoints.h"
#include "tracker.h"

bool tcp_tracker_init(struct tracker *table, size_t capacity);
bool tcp_track_synack(struct tracker *table, bool ipv6, const struct endpoint *server,
                      const struct endpoint *client, uint8_t ttl, uint64_t now);
bool tcp_track_take(struct tracker *table, bool ipv6, const struct endpoint *client,
                    const struct endpoint *server, uint64_t now, uint8_t *ttl);
int tcp_get_auto_ttl(uint8_t ttl, uint8_t autottl1, uint8_t autottl2, uint8_t minhops, uint8_t maxttl);

#endif
