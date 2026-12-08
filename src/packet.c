#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include "config.h"
#include "dnsredir.h"
#include "fakepackets.h"
#include "goodbyedpi.h"
#include "packet.h"
#include "policy.h"
#include "policy-flows.h"
#include "protocol.h"
#include "ttltrack.h"

struct packet_view {
    char *bytes;
    UINT length;
    WINDIVERT_ADDRESS address;
    PWINDIVERT_IPHDR ipv4;
    PWINDIVERT_IPV6HDR ipv6;
    PWINDIVERT_TCPHDR tcp;
    PWINDIVERT_UDPHDR udp;
    char *data;
    UINT data_length;
};

static struct endpoint packet_endpoint(const struct packet_view *view, bool source, uint16_t port) {
    if (view->ipv6)
        return endpoint_make(source ? view->ipv6->SrcAddr : view->ipv6->DstAddr, port, true);
    return endpoint_make(source ? &view->ipv4->SrcAddr : &view->ipv4->DstAddr, port, false);
}

static void maybe_send_payload(struct packet_engine *engine, const struct packet_sink *sink,
                               struct packet_view *view, uint64_t now, bool https) {
    const struct app_config *config = engine->config;
    if (!config->do_fake_packet)
        return;

    uint8_t ttl = config->ttl_of_fake_packet;
    if (config->do_auto_ttl || config->ttl_min_nhops) {
        struct endpoint client = packet_endpoint(view, true, view->tcp->SrcPort);
        struct endpoint server = packet_endpoint(view, false, view->tcp->DstPort);
        uint8_t observed;
        if (!tcp_track_take(&engine->tcp, view->ipv6 != NULL, &client, &server, now, &observed))
            return;
        if (config->do_auto_ttl) {
            ttl = (uint8_t)tcp_get_auto_ttl(observed, config->auto_ttl_1, config->auto_ttl_2,
                                            config->ttl_min_nhops, config->auto_ttl_max);
            if (config->do_tcp_verb)
                printf("Connection TTL = %u, Fake TTL = %u\n", (unsigned)observed, (unsigned)ttl);
        } else if (!tcp_get_auto_ttl(observed, 0, 0, config->ttl_min_nhops, 0)) {
            return;
        }
    }

    send_fake_requests(&config->fakes, sink, &view->address, view->bytes, view->length,
                       view->ipv6 != NULL, https, ttl, (BYTE)config->do_wrong_chksum,
                       (BYTE)config->do_wrong_seq);
}

static bool is_passive_redirect(const char *data, size_t length) {
    static const char http10[] = "HTTP/1.0 302 ";
    static const char http11[] = "HTTP/1.1 302 ";
    static const char location_prefix[] = "http://";
    static const char close[] = "close";
    if (length < sizeof(http10) - 1 ||
        (memcmp(data, http10, sizeof(http10) - 1) && memcmp(data, http11, sizeof(http11) - 1)))
        return false;
    struct http_field location, connection;
    if (http_find_field(data, length, "Location", &location) != PARSE_FOUND ||
        location.value.length < sizeof(location_prefix) - 1 ||
        memcmp(location.value.data, location_prefix, sizeof(location_prefix) - 1) ||
        http_find_field(data, length, "Connection", &connection) != PARSE_FOUND ||
        connection.value.length < sizeof(close) - 1 ||
        memcmp(connection.value.data, close, sizeof(close) - 1))
        return false;
    for (size_t i = sizeof(close) - 1; i < connection.value.length; ++i)
        if (connection.value.data[i] != ' ' && connection.value.data[i] != '\t')
            return false;
    return true;
}

static bool looks_like_tls(const char *data, size_t length) {
    return length >= 2 && (unsigned char)data[0] == 0x16 && (unsigned char)data[1] == 0x03 &&
        (length == 2 || data[2] == 0x01 || data[2] == 0x03);
}

static void observe_tls(struct packet_engine *engine, const struct packet_view *view, uint64_t now) {
    bool outbound = view->address.Outbound != 0;
    const WINDIVERT_TCPHDR *tcp = view->tcp;
    if ((outbound ? tcp->DstPort : tcp->SrcPort) == htons(80) ||
        (outbound ? !view->data_length : !(tcp->Syn && tcp->Ack)))
        return;

    struct endpoint client = packet_endpoint(view, outbound, outbound ? tcp->SrcPort : tcp->DstPort);
    struct endpoint server = packet_endpoint(view, !outbound, outbound ? tcp->DstPort : tcp->SrcPort);
    struct tls_flow_key key = {.interface_index = view->address.Network.IfIdx,
                               .subinterface_index = view->address.Network.SubIfIdx};
    flow_key(key.endpoints, view->ipv6 != NULL, &client, &server);
    if (!outbound) {
        tls_observer_syn_ack(&engine->tls, &key, ntohl(tcp->AckNum), now);
        return;
    }

    struct tls_hello hello;
    uint32_t sequence = ntohl(tcp->SeqNum) + (tcp->Syn != 0);
    if (!tls_observer_segment(&engine->tls, &key, sequence, view->data, view->data_length, now, &hello))
        return;
    struct tls_observation *counts = &engine->tls.counts;
    if (hello.state == TLS_HELLO_NAME && !domain_hostname_valid(hello.name))
        hello.state = TLS_HELLO_INVALID;
    counts->ech += hello.ech;
    counts->named += !hello.ech && hello.state == TLS_HELLO_NAME;
    counts->missing += !hello.ech && hello.state == TLS_HELLO_NO_NAME;
    counts->invalid += hello.state == TLS_HELLO_INVALID;
    enum domain_match match = domain_policy_tls_match(&engine->config->domains, hello,
                                                     engine->config->do_allow_no_sni != 0);
    counts->excluded += match == DOMAIN_EXCLUDED;
    counts->not_included += match == DOMAIN_NOT_INCLUDED;
    counts->unresolved += match == DOMAIN_UNRESOLVED;
}

static char *find_http_method_end(char *packet, size_t length, unsigned int fragment) {
    static const char *const methods[] = {
        "GET ", "HEAD ", "POST ", "PUT ", "DELETE ", "CONNECT ", "OPTIONS "
    };
    for (size_t i = 0; i < sizeof(methods) / sizeof(*methods); ++i) {
        size_t size = strlen(methods[i]);
        if (length >= size && !memcmp(packet, methods[i], size))
            return packet + size - 1;
        if ((fragment == 1 || fragment == 2) && length >= size - fragment &&
            !memcmp(packet, methods[i] + fragment, size - fragment))
            return packet + size - fragment - 1;
    }
    return NULL;
}

static bool change_http(const struct app_config *config, struct packet_view *view,
                        char *method, const struct http_field *host) {
    char *name = view->data + (host->name.data - view->data);
    char *value = view->data + (host->value.data - view->data);
    bool changed = false;
    if (config->do_host_mixedcase) {
        for (size_t i = 1; i < host->value.length; i += 2)
            value[i] = (char)toupper((unsigned char)value[i]);
        changed = true;
    }
    if (config->do_host) {
        memcpy(name, "hoSt", host->name.length);
        changed = true;
    }

    if (!config->do_host_removespace || value != name + host->name.length + 2 ||
        value[-1] != ' ')
        return changed;
    if (config->do_additional_space) {
        memmove(method + 1, method, (size_t)(value - method - 1));
        return true;
    }

    struct http_field agent;
    if (http_find_field(view->data, view->data_length, "User-Agent", &agent) != PARSE_FOUND ||
        agent.value.length < 3 || agent.value.length > HOST_MAXLEN)
        return changed;
    char *agent_end = view->data + (agent.value.data - view->data) + agent.value.length;
    if (agent.value.data > value) {
        memmove(value - 1, value, (size_t)(agent_end - value));
        agent_end[-1] = ' ';
    } else {
        memmove(agent_end + 1, agent_end, (size_t)(value - 1 - agent_end));
        *agent_end = ' ';
    }
    return true;
}

static bool send_native_fragment(const struct packet_sink *sink, const struct packet_view *view,
                                 unsigned int offset, bool tail) {
    char fragment[MAX_PACKET_SIZE];
    UINT removed = tail ? offset : view->data_length - offset;
    UINT length = view->length - removed;

    if (tail) {
        size_t headers = (size_t)(view->data - view->bytes);
        size_t payload = view->data_length - offset;
        memcpy(fragment, view->bytes, headers);
        memcpy(fragment + headers, view->data + offset, payload);
        // Preserve bytes beyond the parsed IP packet, if the capture includes them.
        size_t end = headers + payload;
        if (end < length)
            memcpy(fragment + end, view->bytes + end, length - end);
    } else {
        memcpy(fragment, view->bytes, length);
    }

    if (view->ipv4) {
        WINDIVERT_IPHDR ip = *view->ipv4;
        ip.Length = htons(ntohs(ip.Length) - removed);
        memcpy(fragment, &ip, sizeof(ip));
    } else {
        WINDIVERT_IPV6HDR ip = *view->ipv6;
        ip.Length = htons(ntohs(ip.Length) - removed);
        memcpy(fragment, &ip, sizeof(ip));
    }
    WINDIVERT_TCPHDR tcp = *view->tcp;
    if (tail)
        tcp.SeqNum = htonl(ntohl(tcp.SeqNum) + offset);
    else
        tcp.Fin = 0;
    memcpy(fragment + ((const char *)view->tcp - view->bytes), &tcp, sizeof(tcp));

    WINDIVERT_ADDRESS addr = view->address;
    addr.IPChecksum = 0;
    addr.TCPChecksum = 0;
    divert.calc_checksums(fragment, length, &addr, 0);
    return sink->send(sink->context, fragment, length, &addr);
}


static unsigned int fragment_offset(const struct app_config *config, const struct packet_view *view,
                                    bool https, struct text_span sni) {
    if (!https)
        return config->do_fragment_http ? config->http_fragment_size : 0;
    if (!config->do_fragment_https)
        return 0;
    if (config->do_fragment_by_sni && sni.data)
        return (unsigned int)(sni.data - view->data);
    return config->https_fragment_size;
}

static bool handle_dns(struct packet_engine *engine, struct packet_view *view, uint64_t now) {
    const struct app_config *config = engine->config;
    bool ipv6 = view->ipv6 != NULL;
    const struct endpoint *resolver = ipv6 ? &engine->dns_resolver_v6 : &engine->dns_resolver_v4;

    struct endpoint source = packet_endpoint(view, true, view->udp->SrcPort);
    struct endpoint destination = packet_endpoint(view, false, view->udp->DstPort);
    struct endpoint replacement;
    if (view->address.Outbound) {
        if (destination.port != htons(53) && !endpoint_equal(&destination, resolver))
            return false;
        enum dns_route route = dns_track_query(&engine->dns, ipv6, &source, &destination,
                                               resolver, view->data, view->data_length, now);
        if (route != DNS_REDIRECT) {
            if (route == DNS_UNTRACKED && config->do_dns_verb)
                puts("[DNS] Query kept on its original route; no unambiguous tracking entry.");
            return false;
        }
        replacement = *resolver;
    } else if (!dns_track_reply(&engine->dns, ipv6, &destination, &source, resolver,
                                 view->data, view->data_length, now, &replacement)) {
        return false;
    }

    if (view->address.Outbound) {
        if (ipv6)
            memcpy(view->ipv6->DstAddr, replacement.address, 16);
        else
            memcpy(&view->ipv4->DstAddr, replacement.address, 4);
        view->udp->DstPort = replacement.port;
    } else {
        if (ipv6)
            memcpy(view->ipv6->SrcAddr, replacement.address, 16);
        else
            memcpy(&view->ipv4->SrcAddr, replacement.address, 4);
        view->udp->SrcPort = replacement.port;
    }
    return true;
}

bool packet_engine_init(struct packet_engine *engine, const struct app_config *config) {
    *engine = (struct packet_engine){.config = config};
    if ((config->do_dnsv4_redirect || config->do_dnsv6_redirect) &&
        !dns_tracker_init(&engine->dns, TRACKER_CAPACITY))
        return false;
    if (config->do_dnsv4_redirect)
        engine->dns_resolver_v4 = endpoint_make(&config->dnsv4_addr, config->dnsv4_port, false);
    if (config->do_dnsv6_redirect)
        engine->dns_resolver_v6 = endpoint_make(&config->dnsv6_addr, config->dnsv6_port, true);
    if (config->do_fake_packet && (config->do_auto_ttl || config->ttl_min_nhops) &&
        !tcp_tracker_init(&engine->tcp, TRACKER_CAPACITY)) {
        packet_engine_release(engine);
        return false;
    }
    if (config->observe_tls && !tls_observer_init(&engine->tls)) {
        packet_engine_release(engine);
        return false;
    }
    return true;
}

void packet_engine_release(struct packet_engine *engine) {
    tracker_release(&engine->dns);
    tracker_release(&engine->tcp);
    tls_observer_release(&engine->tls);
}

enum packet_decision packet_process(struct packet_engine *engine, const struct packet_sink *sink,
                                    void *packet, UINT length, const WINDIVERT_ADDRESS *address,
                                    uint64_t now) {
    struct packet_view view = {.bytes = packet, .length = length, .address = *address};
    void *data = NULL;
    if (!length || length > MAX_PACKET_SIZE ||
        !divert.parse_packet(packet, length, &view.ipv4, &view.ipv6, NULL, NULL, NULL,
                                   &view.tcp, &view.udp, &data, &view.data_length, NULL, NULL) ||
        (!view.ipv4 && !view.ipv6))
        return PACKET_FORWARD;
    view.data = data;
    const struct app_config *config = engine->config;
    bool ipv6 = view.ipv6 != NULL;

    if (!view.tcp) {
        if (view.udp && view.data_length &&
            (ipv6 ? config->do_dnsv6_redirect : config->do_dnsv4_redirect) &&
            handle_dns(engine, &view, now))
            return PACKET_FORWARD_UPDATED;
        return PACKET_FORWARD;
    }

    const struct policy_set *policy = engine->policy;
    struct policy_decision *cached = NULL;
    if (engine->policy_flows) {
        struct endpoint source = packet_endpoint(&view, true, view.tcp->SrcPort);
        struct endpoint target = packet_endpoint(&view, false, view.tcp->DstPort);
        policy = policy_flows_select(engine->policy_flows, &source, &target, ipv6,
                                    view.tcp->Syn, view.tcp->Ack, view.tcp->Rst, view.tcp->SeqNum, now,
                                    view.data_length && address->Outbound ? &cached : NULL);
    }

    if (engine->tls.capture)
        observe_tls(engine, &view, now);

    if (!view.data_length) {
        if (!address->Outbound && view.tcp->Syn && view.tcp->Ack) {
            if (engine->tcp.capacity) {
                struct endpoint server = packet_endpoint(&view, true, view.tcp->SrcPort);
                struct endpoint client = packet_endpoint(&view, false, view.tcp->DstPort);
                uint8_t hops = ipv6 ? view.ipv6->HopLimit : view.ipv4->TTL;
                if (!tcp_track_synack(&engine->tcp, ipv6, &server, &client, hops, now) &&
                    config->do_tcp_verb)
                    puts("[TCP] Tracking capacity reached for this flow.");
            }

            if (!config->do_native_frag) {
                unsigned int window = 0;
                if (config->do_fragment_http && view.tcp->SrcPort == htons(80))
                    window = config->http_fragment_size;
                else if (config->do_fragment_https && view.tcp->SrcPort != htons(80))
                    window = config->https_fragment_size;
                if (window) {
                    view.tcp->Window = htons((uint16_t)window);
                    return PACKET_FORWARD_UPDATED;
                }
            }
        }
        return PACKET_FORWARD;
    }

    if (!address->Outbound) {
        if (config->do_passivedpi && (!ipv6 || WINDIVERT_IPV6HDR_GET_FLOWLABEL(view.ipv6) == 0) &&
            is_passive_redirect(view.data, view.data_length))
            return PACKET_CONSUMED;
        return PACKET_FORWARD;
    }

    if (policy && (policy->count || policy->unmatched != POLICY_INHERIT)) {
        struct http_field host = {0};
        enum policy_protocol protocol = POLICY_HTTP;
        struct text_span name = {0};
        if (find_http_method_end(view.data, view.data_length, 0) &&
            http_find_field(view.data, view.data_length, "Host", &host) == PARSE_FOUND) {
            name = host.value;
        } else if (looks_like_tls(view.data, view.data_length)) {
            struct tls_hello hello = tls_classify_hello(view.data, view.data_length);
            protocol = POLICY_TLS;
            if (!hello.ech && hello.state == TLS_HELLO_NAME && domain_hostname_valid(hello.name))
                name = hello.name;
        }
        enum policy_mode mode = policy_decide(policy, protocol, name, cached);
        if (mode == POLICY_PASS)
            return PACKET_FORWARD;
        if (mode == POLICY_HTTP_HOST_CASE && host.name.length == sizeof("Host") - 1) {
            memcpy(view.data + (host.name.data - view.data), "hoSt", host.name.length);
            return PACKET_FORWARD_UPDATED;
        }
    }

    struct text_span sni = {0};
    bool changed = false;
    bool https = view.tcp->DstPort != htons(80) && (config->do_fake_packet || config->do_native_frag) &&
        (view.data_length > 16 || (config->do_fragment_https &&
                                   view.data_length == config->https_fragment_size)) &&
        looks_like_tls(view.data, view.data_length);
    if (https) {
        struct tls_hello hello = {0};
        if (domain_policy_active(&config->domains) || config->do_fragment_by_sni) {
            hello = tls_classify_hello(view.data, view.data_length);
            if (config->do_fragment_by_sni && !hello.ech && hello.state == TLS_HELLO_NAME &&
                domain_hostname_valid(hello.name))
                sni = hello.name;
        }
        if (domain_policy_tls_match(&config->domains, hello, config->do_allow_no_sni != 0) != DOMAIN_ALLOWED)
            return PACKET_FORWARD;
        maybe_send_payload(engine, sink, &view, now, true);
        changed = config->do_native_frag != 0;
    } else if (view.data_length > 16 &&
               (config->do_http_allports || view.tcp->DstPort == htons(80)) &&
               (config->do_host || config->do_host_removespace || config->do_host_mixedcase ||
                config->do_fragment_http_persistent || config->do_fake_packet)) {
        char *method = find_http_method_end(view.data, view.data_length,
                                           config->do_fragment_http ? config->http_fragment_size : 0);
        struct http_field host;
        if (method && http_find_field(view.data, view.data_length, "Host", &host) == PARSE_FOUND &&
            host.value.length && host.value.length <= HOST_MAXLEN + 7 &&
            domain_policy_http_matches(&config->domains, host.value)) {
            maybe_send_payload(engine, sink, &view, now, false);
            changed = change_http(config, &view, method, &host) || config->do_native_frag;
        }
    }

    if (changed && config->do_native_frag) {
        unsigned int offset = fragment_offset(config, &view, https, sni);
        if (offset && offset < view.data_length &&
            send_native_fragment(sink, &view, offset, config->do_reverse_frag) &&
            send_native_fragment(sink, &view, offset, !config->do_reverse_frag)) {
            return PACKET_CONSUMED;
        }
        // Forward the original packet if a fragment failed to send. Any accepted
        // fragment has the same bytes and sequence range as part of this packet.
    }
    return changed ? PACKET_FORWARD_UPDATED : PACKET_FORWARD;
}
