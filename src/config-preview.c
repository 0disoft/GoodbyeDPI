#include <stdio.h>
#include <ws2tcpip.h>
#include "config.h"
#include "json.h"
#include "version.h"

static bool uses_default_preset(const struct app_config *config) {
    return !config->profile[0] && !config->input_count;
}

static void write_inputs(const struct app_config *config) {
    putchar('[');
    for (size_t i = 0; i < config->input_count; ++i) {
        const struct config_input *input = &config->inputs[i];
        printf("%s{\"option\":", i ? "," : "");
        if (input->long_name) {
            // Names in the option table contain only ASCII letters and hyphens.
            printf("\"--%s\"", input->long_name);
        } else {
            char name[] = {'-', (char)input->option, '\0'};
            json_write_string(name);
        }
        if (input->line)
            printf(",\"source\":\"profile\",\"line\":%zu}", input->line);
        else
            fputs(",\"source\":\"cli\"}", stdout);
    }
    putchar(']');
}

static void write_resolver(bool enabled, int family, const void *address, uint16_t port) {
    if (!enabled) {
        fputs("null", stdout);
        return;
    }
    char text[INET6_ADDRSTRLEN];
    fputs("{\"address\":", stdout);
    json_write_string(inet_ntop(family, address, text, sizeof(text)));
    printf(",\"port\":%u}", (unsigned int)ntohs(port));
}

static void write_preview_json(const struct app_config *config) {
    printf("{\"schema_version\":1,\"version\":\"%s\",\"profile\":", GOODBYEDPI_VERSION);
    json_write_string(config->profile[0] ? config->profile : NULL);
    fputs(",\"default_preset\":", stdout);
    json_write_string(uses_default_preset(config) ? builtin_profiles[BUILTIN_DEFAULT].arguments[0] : NULL);
    fputs(",\"inputs\":", stdout);
    write_inputs(config);

    printf(",\"domain_policy\":{\"scope\":\"http_host_and_tls_sni\",\"enabled\":%s,"
           "\"include_count\":%zu,\"exclude_count\":%zu,\"exclude_takes_precedence\":true,"
           "\"allow_missing_sni\":%s},"
           "\"independent_of_domain_policy\":[\"quic_block\",\"passive_block\","
           "\"dns_redirection\",\"legacy_tcp_window_tuning\"],"
           "\"settings\":{\"quic_block\":%s,\"passive_block\":%s,\"max_payload_size\":%u,"
           "\"exit_after_filter_check\":%s,\"dns_verbose\":%s,\"tcp_verbose\":%s,",
           json_bool(domain_policy_active(&config->domains)), config->domains.include.count,
           config->domains.exclude.count, json_bool(config->do_allow_no_sni && !config->domains.exclude.count),
           json_bool(config->do_block_quic), json_bool(config->do_passivedpi),
           (unsigned int)config->max_payload_size, json_bool(config->debug_exit),
           json_bool(config->do_dns_verb), json_bool(config->do_tcp_verb));
    printf("\"http\":{\"all_ports\":%s,\"rewrite_host_name\":%s,\"remove_host_space\":%s,"
           "\"additional_request_space\":%s,\"mix_host_case\":%s},"
           "\"fragmentation\":{\"http_bytes\":%u,\"persistent_http_bytes\":%u,"
           "\"https_bytes\":%u,\"by_sni\":%s,\"native\":%s,\"reverse\":%s,\"persistent_nowait\":%s},",
           json_bool(config->do_http_allports), json_bool(config->do_host),
           json_bool(config->do_host_removespace), json_bool(config->do_additional_space),
           json_bool(config->do_host_mixedcase), config->do_fragment_http ? config->http_fragment_size : 0,
           config->do_fragment_http_persistent ? config->http_fragment_size : 0,
           config->do_fragment_https ? config->https_fragment_size : 0, json_bool(config->do_fragment_by_sni),
           json_bool(config->do_native_frag), json_bool(config->do_reverse_frag),
           json_bool(config->do_fragment_http_persistent_nowait));
    printf("\"fake_requests\":{\"configured\":%s,\"wrong_checksum\":%s,\"wrong_seq_ack\":%s,"
           "\"fixed_ttl\":%u,\"auto_ttl\":%s,\"auto_ttl_1\":%u,\"auto_ttl_2\":%u,\"auto_ttl_max\":%u,"
           "\"min_hops\":%u,\"custom_payload_count\":%d,\"resend\":%u},\"dns_ipv4\":",
           json_bool(config->do_fake_packet), json_bool(config->do_wrong_chksum), json_bool(config->do_wrong_seq),
           (unsigned int)config->ttl_of_fake_packet, json_bool(config->do_auto_ttl),
           config->do_auto_ttl ? (unsigned int)config->auto_ttl_1 : 0,
           config->do_auto_ttl ? (unsigned int)config->auto_ttl_2 : 0,
           config->do_auto_ttl ? (unsigned int)config->auto_ttl_max : 0,
           (unsigned int)config->ttl_min_nhops, config->fakes.count, (unsigned int)config->fakes.resend);
    write_resolver(config->do_dnsv4_redirect, AF_INET, &config->dnsv4_addr, config->dnsv4_port);
    fputs(",\"dns_ipv6\":", stdout);
    write_resolver(config->do_dnsv6_redirect, AF_INET6, &config->dnsv6_addr, config->dnsv6_port);
    fputs("},\"filters\":{\"packet\":", stdout);
    json_write_string(config->filters.packet);
    fputs(",\"passive\":", stdout);
    json_write_string(config->do_passivedpi ? config->filters.passive : NULL);
    fputs(",\"quic\":", stdout);
    json_write_string(config->do_block_quic ? capture_quic_drop_filter : NULL);
    puts("}}");
}

void config_print_preview(const struct app_config *config) {
    if (config->preview_json) {
        write_preview_json(config);
        return;
    }

    puts("GoodbyeDPI " GOODBYEDPI_VERSION " configuration preview");
    config_print(config);
    if (uses_default_preset(config))
        printf("Implicit preset: %s\n", builtin_profiles[BUILTIN_DEFAULT].arguments[0]);
    if (config->input_count) {
        puts("Options in evaluation order:");
        for (size_t i = 0; i < config->input_count; ++i) {
            const struct config_input *input = &config->inputs[i];
            if (input->long_name)
                printf("  --%s", input->long_name);
            else
                printf("  -%c", input->option);
            if (input->line)
                printf(" (profile line %zu)\n", input->line);
            else
                puts(" (command line)");
        }
    }
}
