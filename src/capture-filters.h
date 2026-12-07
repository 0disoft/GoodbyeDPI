#ifndef GOODBYEDPI_CAPTURE_FILTERS_H
#define GOODBYEDPI_CAPTURE_FILTERS_H

#include <stdbool.h>
#include <stdint.h>

struct capture_filters {
    char *packet;
    char *passive;
};

extern const char capture_quic_drop_filter[];

bool capture_filters_init(struct capture_filters *filters);
bool capture_filters_add_port(struct capture_filters *filters, int protocol, uint16_t port);
bool capture_filters_add_ip_id(struct capture_filters *filters, uint16_t id);
bool capture_filters_finalize(struct capture_filters *filters, uint16_t max_payload_size,
                              bool use_passive);
void capture_filters_release(struct capture_filters *filters);

#endif
