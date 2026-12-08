#include <stdio.h>
#include "compatibility.h"
#include "config.h"
#include "json.h"

// Preserve this order for the versioned registry record and its report fields.
#define COMPATIBILITY_FLAGS(X) \
    X(quic_block, c->do_block_quic) \
    X(passive_block, c->do_passivedpi) \
    X(dns_ipv4, c->do_dnsv4_redirect) \
    X(dns_ipv6, c->do_dnsv6_redirect) \
    X(observe_tls, c->observe_tls) \
    X(allow_missing_sni, c->do_allow_no_sni && !c->domains.exclude.count) \
    X(http_all_ports, c->do_http_allports) \
    X(rewrite_host_name, c->do_host) \
    X(remove_host_space, c->do_host_removespace) \
    X(additional_request_space, c->do_additional_space) \
    X(mix_host_case, c->do_host_mixedcase) \
    X(persistent_nowait, c->do_fragment_http_persistent_nowait) \
    X(native_fragmentation, c->do_native_frag) \
    X(reverse_fragments, c->do_reverse_frag) \
    X(fragment_by_sni, c->do_fragment_by_sni) \
    X(fake_requests, c->do_fake_packet) \
    X(fake_auto_ttl, c->do_auto_ttl) \
    X(fake_wrong_checksum, c->do_wrong_chksum) \
    X(fake_wrong_seq_ack, c->do_wrong_seq)

enum {
#define DECLARE_INDEX(name, expr) COMPAT_##name,
    COMPATIBILITY_FLAGS(DECLARE_INDEX)
#undef DECLARE_INDEX
    COMPAT_FLAG_COUNT
};
_Static_assert(COMPAT_FLAG_COUNT <= 32, "Compatibility flag capacity");

struct compatibility_settings compatibility_capture(const struct app_config *c) {
    struct compatibility_settings snapshot = {
        .http_bytes = c->do_fragment_http ? c->http_fragment_size : 0,
        .persistent_http_bytes = c->do_fragment_http_persistent ? c->http_fragment_size : 0,
        .https_bytes = c->do_fragment_https ? c->https_fragment_size : 0,
        .max_payload = c->max_payload_size,
        .include_count = (uint32_t)c->domains.include.count, .exclude_count = (uint32_t)c->domains.exclude.count,
        .custom_payload_count = (uint32_t)c->fakes.count, .fake_ttl = c->ttl_of_fake_packet,
        .fake_min_hops = c->ttl_min_nhops, .fake_resend = c->fakes.resend,
        .auto_ttl_first = c->do_auto_ttl ? c->auto_ttl_1 : 0,
        .auto_ttl_second = c->do_auto_ttl ? c->auto_ttl_2 : 0,
        .auto_ttl_max = c->do_auto_ttl ? c->auto_ttl_max : 0
    };
#define CAPTURE_FLAG(name, expr) snapshot.flags |= (uint32_t)((expr) != 0) << COMPAT_##name;
    COMPATIBILITY_FLAGS(CAPTURE_FLAG)
#undef CAPTURE_FLAG
    return snapshot;
}

void compatibility_write_json(const struct compatibility_settings *settings) {
    putchar('{');
#define WRITE_FLAG(name, expr) printf("\"" #name "\":%s,", json_bool(settings->flags & (UINT32_C(1) << COMPAT_##name)));
    COMPATIBILITY_FLAGS(WRITE_FLAG)
#undef WRITE_FLAG
    printf("\"http_bytes\":%u,\"persistent_http_bytes\":%u,\"https_bytes\":%u,\"max_payload\":%u,"
           "\"include_count\":%u,\"exclude_count\":%u,\"custom_payload_count\":%u,"
           "\"fake_ttl\":%u,\"fake_min_hops\":%u,\"fake_resend\":%u,"
           "\"auto_ttl_first\":%u,\"auto_ttl_second\":%u,\"auto_ttl_max\":%u}",
           settings->http_bytes, settings->persistent_http_bytes, settings->https_bytes, settings->max_payload,
           settings->include_count, settings->exclude_count, settings->custom_payload_count,
           settings->fake_ttl, settings->fake_min_hops, settings->fake_resend,
           settings->auto_ttl_first, settings->auto_ttl_second, settings->auto_ttl_max);
}
