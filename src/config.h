#ifndef GOODBYEDPI_CONFIG_H
#define GOODBYEDPI_CONFIG_H

#include <stdbool.h>
#include <stdint.h>
#include <winsock2.h>
#include <in6addr.h>
#include "blackwhitelist.h"
#include "capture-filters.h"
#include "fakepackets.h"
#include "profile.h"

enum config_command {
    CONFIG_RUN,
    CONFIG_CHECK,
    CONFIG_PREVIEW,
    CONFIG_HELP,
    CONFIG_VERSION,
    CONFIG_LIST_PROFILES
};

enum error_code {
    ERROR_DEFAULT = 1,
    ERROR_PORT_BOUNDS,
    ERROR_DNS_V4_ADDR,
    ERROR_DNS_V6_ADDR,
    ERROR_DNS_V4_PORT,
    ERROR_DNS_V6_PORT,
    ERROR_BLACKLIST_LOAD,
    ERROR_AUTOTTL,
    ERROR_ATOUSI,
    ERROR_AUTOB,
    ERROR_CONFIG,
    ERROR_DRIVER_OPEN,
    ERROR_DRIVER_RECV,
    ERROR_SERVICE
};

struct config_input {
    const char *long_name;
    int option;
    size_t line;
};

struct app_config {
    int do_passivedpi;
    int do_block_quic;
    int do_fragment_http;
    int do_fragment_http_persistent;
    int do_fragment_http_persistent_nowait;
    int do_fragment_https;
    int do_host;
    int do_host_removespace;
    int do_additional_space;
    int do_http_allports;
    int do_host_mixedcase;
    int do_dnsv4_redirect;
    int do_dnsv6_redirect;
    int do_dns_verb;
    int do_tcp_verb;
    int do_allow_no_sni;
    int do_fragment_by_sni;
    int do_fake_packet;
    int do_auto_ttl;
    int do_wrong_chksum;
    int do_wrong_seq;
    int do_native_frag;
    int do_reverse_frag;
    unsigned int http_fragment_size;
    unsigned int https_fragment_size;
    uint16_t max_payload_size;
    uint8_t ttl_of_fake_packet;
    uint8_t ttl_min_nhops;
    uint8_t auto_ttl_1;
    uint8_t auto_ttl_2;
    uint8_t auto_ttl_max;
    uint32_t dnsv4_addr;
    struct in6_addr dnsv6_addr;
    uint16_t dnsv4_port;
    uint16_t dnsv6_port;
    bool debug_exit;
    bool preview_json;
    bool observe_tls;
    bool implicit_preset;
    struct capture_filters filters;
    struct fake_payloads fakes;
    enum config_command command;
    struct domain_policy domains;
    char profile[PROFILE_NAME_MAX + 1];
    struct config_input *inputs;
    size_t input_count;
    size_t input_capacity;
};

int config_load(struct app_config *config, int argc, char *argv[]);
void config_print(const struct app_config *config);
void config_print_preview(const struct app_config *config);
void config_print_help(void);

enum builtin_profile_id { BUILTIN_DEFAULT, BUILTIN_KEEP_HTTP3, BUILTIN_PROFILE_COUNT };
struct builtin_profile {
    const char *name;
    const char *label;
    const char *arguments[2];
};

extern const struct builtin_profile builtin_profiles[BUILTIN_PROFILE_COUNT];
#define BUILTIN_PROFILES_OPTION "--print-builtin-profiles"
int config_print_builtin_profiles(void);
void config_release(struct app_config *config);

#endif
