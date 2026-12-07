#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "divert.h"
#include "capture-filters.h"
#include "utils/repl_str.h"

#define DIVERT_NO_LOCALNETSv4_DST "(" \
                   "(ip.DstAddr < 127.0.0.1 or ip.DstAddr > 127.255.255.255) and " \
                   "(ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and " \
                   "(ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and " \
                   "(ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and " \
                   "(ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255)" \
                   ")"
#define DIVERT_NO_LOCALNETSv4_SRC "(" \
                   "(ip.SrcAddr < 127.0.0.1 or ip.SrcAddr > 127.255.255.255) and " \
                   "(ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) and " \
                   "(ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) and " \
                   "(ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) and " \
                   "(ip.SrcAddr < 169.254.0.0 or ip.SrcAddr > 169.254.255.255)" \
                   ")"

#define DIVERT_NO_LOCALNETSv6_DST "(" \
                   "(ipv6.DstAddr > ::1) and " \
                   "(ipv6.DstAddr < 2001::0 or ipv6.DstAddr > 2001:1::0) and " \
                   "(ipv6.DstAddr < fc00::0 or ipv6.DstAddr > fe00::0) and " \
                   "(ipv6.DstAddr < fe80::0 or ipv6.DstAddr > fec0::0) and " \
                   "(ipv6.DstAddr < ff00::0 or ipv6.DstAddr > ffff::0)" \
                   ")"
#define DIVERT_NO_LOCALNETSv6_SRC "(" \
                   "(ipv6.SrcAddr > ::1) and " \
                   "(ipv6.SrcAddr < 2001::0 or ipv6.SrcAddr > 2001:1::0) and " \
                   "(ipv6.SrcAddr < fc00::0 or ipv6.SrcAddr > fe00::0) and " \
                   "(ipv6.SrcAddr < fe80::0 or ipv6.SrcAddr > fec0::0) and " \
                   "(ipv6.SrcAddr < ff00::0 or ipv6.SrcAddr > ffff::0)" \
                   ")"

/* #IPID# is a template to find&replace */
#define IPID_TEMPLATE "#IPID#"
#define MAXPAYLOADSIZE_TEMPLATE "#MAXPAYLOADSIZE#"
#define FILTER_STRING_TEMPLATE \
        "(tcp and !impostor and !loopback " MAXPAYLOADSIZE_TEMPLATE " and " \
        "((inbound and (" \
         "(" \
          "(" \
           "(ipv6 or (ip.Id >= 0x0 and ip.Id <= 0xF) " IPID_TEMPLATE \
           ") and " \
           "tcp.SrcPort == 80 and tcp.Ack" \
          ") or " \
          "((tcp.SrcPort == 80 or tcp.SrcPort == 443) and tcp.Ack and tcp.Syn)" \
         ")" \
         " and (" DIVERT_NO_LOCALNETSv4_SRC " or " DIVERT_NO_LOCALNETSv6_SRC "))) or " \
        "(outbound and " \
         "(tcp.DstPort == 80 or tcp.DstPort == 443) and tcp.Ack and " \
         "(" DIVERT_NO_LOCALNETSv4_DST " or " DIVERT_NO_LOCALNETSv6_DST "))" \
        "))"
#define FILTER_PASSIVE_STRING_TEMPLATE "inbound and ip and tcp and " \
        "!impostor and !loopback and " \
        "(true " IPID_TEMPLATE ") and " \
        "(tcp.SrcPort == 443 or tcp.SrcPort == 80) and tcp.Rst and " \
        DIVERT_NO_LOCALNETSv4_SRC

const char capture_quic_drop_filter[] =
        "outbound and !impostor and !loopback and udp "
        "and udp.DstPort == 443 and udp.PayloadLength >= 1200 "
        "and udp.Payload[0] >= 0xC0 and udp.Payload32[1b] == 0x01";

bool capture_filters_init(struct capture_filters *filters) {
    filters->packet = strdup(FILTER_STRING_TEMPLATE);
    filters->passive = strdup(FILTER_PASSIVE_STRING_TEMPLATE);
    return filters->packet && filters->passive;
}

static bool replace_filter(char **filter, const char *token, const char *value) {
    char *updated = repl_str(*filter, token, value);
    if (!updated)
        return false;
    free(*filter);
    *filter = updated;
    return true;
}

bool capture_filters_add_port(struct capture_filters *filters, int protocol, uint16_t port) {
    const char *format = protocol == IPPROTO_UDP
        ? " or (udp and !impostor and !loopback and (udp.SrcPort == %hu or udp.DstPort == %hu))"
        : " or (tcp and !impostor and !loopback " MAXPAYLOADSIZE_TEMPLATE
          " and (tcp.SrcPort == %hu or tcp.DstPort == %hu))";
    char clause[128];
    int written = snprintf(clause, sizeof(clause), format, port, port);
    if (written < 0 || (size_t)written >= sizeof(clause))
        return false;
    size_t length = strlen(filters->packet);
    char *updated = realloc(filters->packet, length + (size_t)written + 1);
    if (!updated)
        return false;
    memcpy(updated + length, clause, (size_t)written + 1);
    filters->packet = updated;
    return true;
}

bool capture_filters_add_ip_id(struct capture_filters *filters, uint16_t id) {
    char clause[32];
    snprintf(clause, sizeof(clause), " or ip.Id == %hu", id);
    return replace_filter(&filters->packet, IPID_TEMPLATE, clause) &&
        replace_filter(&filters->passive, IPID_TEMPLATE, clause);
}

static bool validate_filter(const char *name, const char *filter) {
    const char *message = NULL;
    UINT offset = 0;
    if (!divert.compile_filter(filter, WINDIVERT_LAYER_NETWORK, NULL, 0,
                                      &message, &offset)) {
        fprintf(stderr, "%s filter is invalid at %u: %s\n", name, offset,
                message ? message : "unknown error");
        return false;
    }
    return true;
}

bool capture_filters_finalize(struct capture_filters *filters, uint16_t max_payload_size,
                              bool use_passive) {
    char payload_clause[256] = "";
    if (max_payload_size)
        snprintf(payload_clause, sizeof(payload_clause),
                 "and (tcp.PayloadLength ? tcp.PayloadLength <= %hu or tcp.Payload32[0] == 0x47455420 "
                 "or tcp.Payload32[0] == 0x504F5354 or (tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 "
                 "and tcp.Payload[2] <= 0x03): true)", max_payload_size);
    if (!replace_filter(&filters->packet, IPID_TEMPLATE, "") ||
        !replace_filter(&filters->packet, MAXPAYLOADSIZE_TEMPLATE, payload_clause) ||
        !replace_filter(&filters->passive, IPID_TEMPLATE, ""))
        return false;

    return validate_filter("Packet", filters->packet) &&
        (!use_passive || validate_filter("Passive", filters->passive));
}

void capture_filters_release(struct capture_filters *filters) {
    free(filters->packet);
    free(filters->passive);
}
