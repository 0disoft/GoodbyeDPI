#ifndef GOODBYEDPI_DNSREDIR_H
#define GOODBYEDPI_DNSREDIR_H

#include "endpoints.h"
#include "tracker.h"

enum dns_route {
    DNS_FORWARD,
    DNS_REDIRECT,
    DNS_UNTRACKED
};

bool dns_tracker_init(struct tracker *table, size_t capacity);
enum dns_route dns_track_query(struct tracker *table, bool ipv6, const struct endpoint *client,
                               const struct endpoint *destination, const struct endpoint *resolver,
                               const void *message, size_t length, uint64_t now);
bool dns_track_reply(struct tracker *table, bool ipv6, const struct endpoint *client,
                     const struct endpoint *sender, const struct endpoint *resolver,
                     const void *message, size_t length, uint64_t now, struct endpoint *original);

#endif
