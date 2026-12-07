#ifndef GOODBYEDPI_PACKET_H
#define GOODBYEDPI_PACKET_H

#include <winsock2.h>
#include "windivert.h"
#include "tracker.h"

struct app_config;

struct packet_sink {
    void *context;
    void (*send)(void *context, const void *buffer, UINT length, const WINDIVERT_ADDRESS *address);
};

enum packet_decision {
    PACKET_FORWARD,
    PACKET_FORWARD_UPDATED,
    PACKET_CONSUMED
};

struct packet_engine {
    const struct app_config *config;
    struct tracker dns;
    struct tracker tcp;
};

bool packet_engine_init(struct packet_engine *engine, const struct app_config *config);
void packet_engine_release(struct packet_engine *engine);
enum packet_decision packet_process(struct packet_engine *engine, const struct packet_sink *sink,
                                    void *packet, UINT length, const WINDIVERT_ADDRESS *address,
                                    uint64_t now);

#endif
