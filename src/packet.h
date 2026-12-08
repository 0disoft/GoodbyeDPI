#ifndef GOODBYEDPI_PACKET_H
#define GOODBYEDPI_PACKET_H

#include "divert.h"
#include "endpoints.h"
#include "tls-observer.h"
#include "tracker.h"

struct app_config;
struct policy_set;
struct policy_flows;

struct packet_sink {
    void *context;
    bool (*send)(void *context, const void *buffer, UINT length, const WINDIVERT_ADDRESS *address);
};

enum packet_decision {
    PACKET_FORWARD,
    PACKET_FORWARD_UPDATED,
    PACKET_CONSUMED
};

struct packet_engine {
    const struct app_config *config;
    const struct policy_set *policy;
    struct policy_flows *policy_flows;
    struct tracker dns;
    struct tracker tcp;
    struct tls_observer tls;
    struct endpoint dns_resolver_v4;
    struct endpoint dns_resolver_v6;
};

bool packet_engine_init(struct packet_engine *engine, const struct app_config *config);
void packet_engine_release(struct packet_engine *engine);
enum packet_decision packet_process(struct packet_engine *engine, const struct packet_sink *sink,
                                    void *packet, UINT length, const WINDIVERT_ADDRESS *address,
                                    uint64_t now);

#endif
