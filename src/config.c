#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ws2tcpip.h>
#include "windivert.h"
#include "config.h"
#include "blackwhitelist.h"
#include "fakepackets.h"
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

enum { OPTION_INCLUDE = 256, OPTION_EXCLUDE, OPTION_KEEP_QUIC };

static struct option long_options[] = {
    {"include-domains", required_argument, 0, OPTION_INCLUDE},
    {"exclude-domains", required_argument, 0, OPTION_EXCLUDE},
    {"keep-quic", no_argument, 0, OPTION_KEEP_QUIC},
    {"port",        required_argument, 0,  'z' },
    {"dns-addr",    required_argument, 0,  'd' },
    {"dns-port",    required_argument, 0,  'g' },
    {"dnsv6-addr",  required_argument, 0,  '!' },
    {"dnsv6-port",  required_argument, 0,  '@' },
    {"dns-verb",    no_argument,       0,  'v' },
    {"blacklist",   required_argument, 0,  'b' },
    {"allow-no-sni",no_argument,       0,  ']' },
    {"frag-by-sni", no_argument,       0,  '>' },
    {"ip-id",       required_argument, 0,  'i' },
    {"set-ttl",     required_argument, 0,  '$' },
    {"min-ttl",     required_argument, 0,  '[' },
    {"auto-ttl",    optional_argument, 0,  '+' },
    {"wrong-chksum",no_argument,       0,  '%' },
    {"wrong-seq",   no_argument,       0,  ')' },
    {"native-frag", no_argument,       0,  '*' },
    {"reverse-frag",no_argument,       0,  '(' },
    {"max-payload", optional_argument, 0,  '|' },
    {"fake-from-hex", required_argument, 0,  'u' },
    {"fake-with-sni", required_argument, 0,  '}' },
    {"fake-gen",    required_argument, 0,  'j' },
    {"fake-resend", required_argument, 0,  't' },
    {"debug-exit",  optional_argument, 0,  'x' },
    {"help",        no_argument,       0,  'h' },
    {"version",     no_argument,       0,  'V' },
    {"check-config",no_argument,       0,  'C' },
    {0,             0,                 0,   0  }
};


static bool replace_filter(char **filter, const char *token, const char *value) {
    char *updated = repl_str(*filter, token, value);
    if (!updated)
        return false;
    free(*filter);
    *filter = updated;
    return true;
}

static bool append_port(struct app_config *config, int protocol, uint16_t port) {
    const char *format = protocol == IPPROTO_UDP
        ? " or (udp and !impostor and !loopback and (udp.SrcPort == %hu or udp.DstPort == %hu))"
        : " or (tcp and !impostor and !loopback " MAXPAYLOADSIZE_TEMPLATE
          " and (tcp.SrcPort == %hu or tcp.DstPort == %hu))";
    char clause[128];
    int written = snprintf(clause, sizeof(clause), format, port, port);
    if (written < 0 || (size_t)written >= sizeof(clause))
        return false;
    size_t length = strlen(config->filter);
    char *updated = realloc(config->filter, length + (size_t)written + 1);
    if (!updated)
        return false;
    memcpy(updated + length, clause, (size_t)written + 1);
    config->filter = updated;
    return true;
}

static bool parse_number(const char *text, unsigned long max, unsigned long *value) {
    char *end;
    if (!text || *text < '0' || *text > '9')
        return false;
    errno = 0;
    unsigned long result = strtoul(text, &end, 10);
    if (errno == ERANGE || *end || result > max)
        return false;
    *value = result;
    return true;
}

static bool parse_u16(const char *text, uint16_t *value, const char *error) {
    unsigned long parsed;
    if (!parse_number(text, UINT16_MAX, &parsed)) {
        fprintf(stderr, "%s\n", error);
        return false;
    }
    *value = (uint16_t)parsed;
    return true;
}

static bool parse_u8(const char *text, uint8_t *value, const char *error) {
    unsigned long parsed;
    if (!parse_number(text, UINT8_MAX, &parsed)) {
        fprintf(stderr, "%s\n", error);
        return false;
    }
    *value = (uint8_t)parsed;
    return true;
}

static bool parse_auto_ttl(struct app_config *config, const char *text) {
    if (!strchr(text, '-')) {
        unsigned long value;
        if (!parse_number(text, UINT8_MAX, &value))
            return false;
        config->auto_ttl_1 = config->auto_ttl_2 = (uint8_t)value;
        return true;
    }
    uint8_t *const fields[] = {&config->auto_ttl_1, &config->auto_ttl_2, &config->auto_ttl_max};
    for (size_t index = 0; index < sizeof(fields) / sizeof(*fields); ++index) {
        bool last = index + 1 == sizeof(fields) / sizeof(*fields);
        char *end;
        if (*text < '0' || *text > '9')
            return false;
        errno = 0;
        unsigned long value = strtoul(text, &end, 10);
        if (errno == ERANGE || value > UINT8_MAX || *end != (last ? '\0' : '-'))
            return false;
        *fields[index] = (uint8_t)value;
        if (!last)
            text = end + 1;
    }
    return true;
}

static void apply_preset(struct app_config *config, int preset) {
    if (preset <= '4') {
        config->do_passivedpi = config->do_host = config->do_host_removespace = 1;
        if (preset <= '3')
            config->do_fragment_https = 1;
        if (preset == '2' || preset == '3')
            config->https_fragment_size = 40;
        if (preset <= '2') {
            config->do_fragment_http = 1;
            config->do_fragment_http_persistent = config->do_fragment_http_persistent_nowait = 1;
        }
        return;
    }

    config->do_fragment_http = config->do_fragment_https = 1;
    config->do_native_frag = config->do_reverse_frag = 1;
    config->http_fragment_size = config->https_fragment_size = 2;
    config->do_fragment_http_persistent = config->do_fragment_http_persistent_nowait = 1;
    config->do_fake_packet = 1;
    config->max_payload_size = 1200;
    if (preset == '5')
        config->do_auto_ttl = 1;
    if (preset == '6' || preset >= '8')
        config->do_wrong_seq = 1;
    if (preset >= '7')
        config->do_wrong_chksum = 1;
    if (preset == '9')
        config->do_block_quic = 1;
}

static int parse_options(struct app_config *config, int argc, char *argv[]) {
    config->filter = strdup(FILTER_STRING_TEMPLATE);
    config->passive_filter = strdup(FILTER_PASSIVE_STRING_TEMPLATE);
    if (!config->filter || !config->passive_filter)
        return ERROR_CONFIG;

    bool has_setting = false;
    int opt;
    opterr = 0;
    while ((opt = getopt_long(argc, argv, "123456789pqrsaf:e:mwk:nh", long_options, NULL)) != -1) {
        if (opt >= '1' && opt <= '9') {
            apply_preset(config, opt);
            has_setting = true;
            continue;
        }
        if (opt == 'C') {
            config->command = CONFIG_CHECK;
            continue;
        }
        if (opt == 'h' || opt == 'V') {
            config->command = opt == 'h' ? CONFIG_HELP : CONFIG_VERSION;
            return 0;
        }
        has_setting = true;
        switch (opt) {
            case 'p':
                config->do_passivedpi = 1;
                break;
            case 'q':
                config->do_block_quic = 1;
                break;
            case 'r':
                config->do_host = 1;
                break;
            case 's':
                config->do_host_removespace = 1;
                break;
            case 'a':
                config->do_additional_space = 1;
                config->do_host_removespace = 1;
                break;
            case 'm':
                config->do_host_mixedcase = 1;
                break;
            case 'f':
            case 'k': {
                uint16_t size;
                if (!parse_u16(optarg, &size, "Fragment size should be in range [0 - 65535]"))
                    return ERROR_ATOUSI;
                if (opt == 'f') {
                    config->do_fragment_http = 1;
                } else {
                    config->do_fragment_http_persistent = 1;
                    config->do_native_frag = 1;
                }
                if (!config->http_fragment_size)
                    config->http_fragment_size = size;
                else if (config->http_fragment_size != size)
                    printf("WARNING: HTTP fragment size is already set to %u, not changing.\n",
                           config->http_fragment_size);
                break;
            }
            case 'n':
                config->do_fragment_http_persistent = 1;
                config->do_fragment_http_persistent_nowait = 1;
                config->do_native_frag = 1;
                break;
            case 'e': {
                uint16_t size;
                if (!parse_u16(optarg, &size, "Fragment size should be in range [0 - 65535]"))
                    return ERROR_ATOUSI;
                config->do_fragment_https = 1;
                config->https_fragment_size = size;
                break;
            }
            case 'w':
                config->do_http_allports = 1;
                break;
            case 'z': { // --port
                uint16_t port;
                if (!parse_u16(optarg, &port, "Port must be between 1 and 65535."))
                    return ERROR_PORT_BOUNDS;
                if (!port) {
                    fputs("Port must be between 1 and 65535.\n", stderr);
                    return ERROR_PORT_BOUNDS;
                }
                if (port != 80 && port != 443 && !append_port(config, IPPROTO_TCP, port))
                    return ERROR_CONFIG;
                break;
            }
            case 'i': { // --ip-id
                uint16_t id;
                if (!parse_u16(optarg, &id, "IP ID parameter error!"))
                    return ERROR_ATOUSI;
                char clause[32];
                snprintf(clause, sizeof(clause), " or ip.Id == %hu", id);
                if (!replace_filter(&config->filter, IPID_TEMPLATE, clause) ||
                    !replace_filter(&config->passive_filter, IPID_TEMPLATE, clause))
                    return ERROR_CONFIG;
                break;
            }
            case 'd': // --dns-addr
                if (config->do_dnsv4_redirect || inet_pton(AF_INET, optarg, &config->dnsv4_addr) != 1) {
                    fputs("Invalid or repeated IPv4 DNS address.\n", stderr);
                    return ERROR_DNS_V4_ADDR;
                }
                config->do_dnsv4_redirect = 1;
                if (!append_port(config, IPPROTO_UDP, 53))
                    return ERROR_CONFIG;
                break;
            case '!': // --dnsv6-addr
                if (config->do_dnsv6_redirect || inet_pton(AF_INET6, optarg, &config->dnsv6_addr) != 1) {
                    fputs("Invalid or repeated IPv6 DNS address.\n", stderr);
                    return ERROR_DNS_V6_ADDR;
                }
                config->do_dnsv6_redirect = 1;
                if (!append_port(config, IPPROTO_UDP, 53))
                    return ERROR_CONFIG;
                break;
            case 'g':
            case '@': {
                bool ipv6 = opt == '@';
                int address_set = ipv6 ? config->do_dnsv6_redirect : config->do_dnsv4_redirect;
                if (!address_set) {
                    fputs(ipv6 ? "Use --dnsv6-addr before --dnsv6-port.\n"
                               : "Use --dns-addr before --dns-port.\n", stderr);
                    return ipv6 ? ERROR_DNS_V6_PORT : ERROR_DNS_V4_PORT;
                }
                uint16_t port;
                if (!parse_u16(optarg, &port, "DNS port parameter error!"))
                    return ERROR_ATOUSI;
                if (!port) {
                    fputs("DNS port must be between 1 and 65535.\n", stderr);
                    return ipv6 ? ERROR_DNS_V6_PORT : ERROR_DNS_V4_PORT;
                }
                if (port != 53 && !append_port(config, IPPROTO_UDP, port))
                    return ERROR_CONFIG;
                if (ipv6)
                    config->dnsv6_port = htons(port);
                else
                    config->dnsv4_port = htons(port);
                break;
            }
            case 'v':
                config->do_dns_verb = 1;
                config->do_tcp_verb = 1;
                break;
            case 'b': // Legacy spelling for --include-domains.
            case OPTION_INCLUDE:
            case OPTION_EXCLUDE: {
                struct domain_list *list = opt == OPTION_EXCLUDE
                    ? &config->domains.exclude : &config->domains.include;
                if (!domain_list_load(list, optarg)) {
                    fprintf(stderr, "Cannot load domain list: %s\n", optarg);
                    return ERROR_BLACKLIST_LOAD;
                }
                break;
            }
            case OPTION_KEEP_QUIC:
                config->do_block_quic = 0;
                break;
            case ']': // --allow-no-sni
                config->do_allow_no_sni = 1;
                break;
            case '>': // --frag-by-sni
                config->do_fragment_by_sni = 1;
                break;
            case '$': // --set-ttl
                config->do_auto_ttl = config->auto_ttl_1 = config->auto_ttl_2 = config->auto_ttl_max = 0;
                config->do_fake_packet = 1;
                if (!parse_u8(optarg, &config->ttl_of_fake_packet, "Set TTL parameter error!"))
                    return ERROR_AUTOB;
                break;
            case '[': // --min-ttl
                config->do_fake_packet = 1;
                if (!parse_u8(optarg, &config->ttl_min_nhops, "Set minimum TTL parameter error!"))
                    return ERROR_AUTOB;
                break;
            case '+': { // --auto-ttl
                config->do_fake_packet = 1;
                config->do_auto_ttl = 1;
                if (!optarg && argv[optind] && argv[optind][0] != '-')
                    optarg = argv[optind++];
                if (optarg && !parse_auto_ttl(config, optarg)) {
                    fputs("Invalid auto TTL: expected a value or A1-A2-M (0-255).\n", stderr);
                    return ERROR_AUTOTTL;
                }
                break;
            }
            case '%': // --wrong-chksum
                config->do_fake_packet = 1;
                config->do_wrong_chksum = 1;
                break;
            case ')': // --wrong-seq
                config->do_fake_packet = 1;
                config->do_wrong_seq = 1;
                break;
            case '*': // --native-frag
                config->do_native_frag = 1;
                config->do_fragment_http_persistent = 1;
                config->do_fragment_http_persistent_nowait = 1;
                break;
            case '(': // --reverse-frag
                config->do_reverse_frag = 1;
                config->do_native_frag = 1;
                config->do_fragment_http_persistent = 1;
                config->do_fragment_http_persistent_nowait = 1;
                break;
            case '|': // --max-payload
                if (!optarg && argv[optind] && argv[optind][0] != '-')
                    optarg = argv[optind++];
                if (!optarg)
                    config->max_payload_size = 1200;
                else if (!parse_u16(optarg, &config->max_payload_size, "Max payload size parameter error!"))
                    return ERROR_ATOUSI;
                break;
            case 'u': // --fake-from-hex
                if (fake_load_from_hex(optarg)) {
                    fputs("Invalid or unavailable custom HEX payload.\n", stderr);
                    return ERROR_CONFIG;
                }
                break;
            case '}': // --fake-with-sni
                if (fake_load_from_sni(optarg)) {
                    fputs("Invalid domain or unavailable custom SNI payload.\n", stderr);
                    return ERROR_CONFIG;
                }
                break;
            case 'j': { // --fake-gen
                uint8_t count;
                if (!parse_u8(optarg, &count, "Fake generator parameter error!"))
                    return ERROR_AUTOB;
                if (fake_load_random(count, 200)) {
                    fputs("Could not generate the requested payloads.\n", stderr);
                    return ERROR_CONFIG;
                }
                break;
            }
            case 't': { // --fake-resend
                uint8_t count;
                if (!parse_u8(optarg, &count, "Fake resend parameter error!"))
                    return ERROR_AUTOB;
                fakes_resend = count;
                if (count == 0)
                    puts("WARNING: fake-resend is 0, fake packet mode is disabled.");
                else if (count > 100)
                    puts("WARNING: fake-resend is greater than 100.");
                break;
            }
            case 'x': // --debug-exit
                config->debug_exit = true;
                break;
            default:
                fprintf(stderr, "Invalid option: %s. See --help.\n", argv[optind - 1]);
                return ERROR_DEFAULT;
        }
    }
    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s. See --help.\n", argv[optind]);
        return ERROR_DEFAULT;
    }
    if (!has_setting && !config->profile[0])
        apply_preset(config, '9');
    return 0;
}

int config_parse(struct app_config *config, int argc, char *argv[]) {
    *config = (struct app_config){ .dnsv4_port = htons(53), .dnsv6_port = htons(53) };
    struct profile_arguments options;
    int result = ERROR_CONFIG;
    if (profile_arguments_prepare(&options, argc, argv)) {
        memcpy(config->profile, options.name, sizeof(config->profile));
        result = parse_options(config, options.argc, options.argv);
    }
    profile_arguments_release(&options);
    return result;
}

static int validate_filter(const char *name, const char *filter) {
    const char *message = NULL;
    UINT offset = 0;
    if (!WinDivertHelperCompileFilter(filter, WINDIVERT_LAYER_NETWORK, NULL, 0,
                                      &message, &offset)) {
        fprintf(stderr, "%s filter is invalid at %u: %s\n", name, offset,
                message ? message : "unknown error");
        return ERROR_CONFIG;
    }
    return 0;
}

int config_validate(struct app_config *config) {
    domain_policy_sort(&config->domains);
    if (!config->http_fragment_size)
        config->http_fragment_size = 2;
    if (!config->https_fragment_size)
        config->https_fragment_size = 2;
    if (!config->auto_ttl_1)
        config->auto_ttl_1 = 1;
    if (!config->auto_ttl_2)
        config->auto_ttl_2 = 4;
    if (config->do_auto_ttl) {
        if (!config->ttl_min_nhops)
            config->ttl_min_nhops = 3;
        if (!config->auto_ttl_max)
            config->auto_ttl_max = 10;
    }


    if (config->do_fragment_http && config->http_fragment_size > 2 && !config->do_native_frag)
        fputs("WARNING: HTTP fragmentation values greater than 2 can conflict with other options.\n",
              stderr);
    if (config->do_native_frag && !(config->do_fragment_http || config->do_fragment_https)) {
        fputs("Native fragmentation requires an HTTP or HTTPS fragment size.\n", stderr);
        return ERROR_CONFIG;
    }

    char payload_clause[256] = "";
    if (config->max_payload_size)
        snprintf(payload_clause, sizeof(payload_clause),
                 "and (tcp.PayloadLength ? tcp.PayloadLength < %hu or tcp.Payload32[0] == 0x47455420 "
                 "or tcp.Payload32[0] == 0x504F5354 or (tcp.Payload[0] == 0x16 and tcp.Payload[1] == 0x03 "
                 "and tcp.Payload[2] <= 0x03): true)", config->max_payload_size);
    if (!replace_filter(&config->filter, IPID_TEMPLATE, "") ||
        !replace_filter(&config->filter, MAXPAYLOADSIZE_TEMPLATE, payload_clause) ||
        !replace_filter(&config->passive_filter, IPID_TEMPLATE, ""))
        return ERROR_CONFIG;

    int result = validate_filter("Packet", config->filter);
    if (!result && config->do_passivedpi)
        result = validate_filter("Passive", config->passive_filter);
    return result;
}

void config_print(const struct app_config *config) {
    printf("Block passive: %d\n"
           "Block QUIC/HTTP3: %d\n"
           "Fragment HTTP: %u\n"
           "Fragment persistent HTTP: %u\n"
           "Fragment HTTPS: %u\n"
           "Fragment by SNI: %d\n"
           "Native fragmentation (splitting): %d\n"
           "Fragments sending in reverse: %d\n"
           "hoSt: %d\n"
           "Host no space: %d\n"
           "Additional space: %d\n"
           "Mix Host: %d\n"
           "HTTP AllPorts: %d\n"
           "HTTP Persistent Nowait: %d\n"
           "DNS redirect: %d\n"
           "DNSv6 redirect: %d\n"
           "Allow missing SNI: %d\n"
           "Fake requests, TTL: %s (fixed: %hu, auto: %hu-%hu-%hu, min distance: %hu)\n"
           "Fake requests, wrong checksum: %d\n"
           "Fake requests, wrong SEQ/ACK: %d\n"
           "Fake requests, custom payloads: %d\n"
           "Fake requests, resend: %d\n"
           "Max payload size: %hu\n",
           config->do_passivedpi, config->do_block_quic,
           (config->do_fragment_http ? config->http_fragment_size : 0),
           (config->do_fragment_http_persistent ? config->http_fragment_size : 0),
           (config->do_fragment_https ? config->https_fragment_size : 0),
           config->do_fragment_by_sni,
           config->do_native_frag,
           config->do_reverse_frag,
           config->do_host,
           config->do_host_removespace,
           config->do_additional_space,
           config->do_host_mixedcase,
           config->do_http_allports,
           config->do_fragment_http_persistent_nowait,
           config->do_dnsv4_redirect,
           config->do_dnsv6_redirect,
           config->do_allow_no_sni,
           config->do_auto_ttl ? "auto" : (config->do_fake_packet ? "fixed" : "disabled"),
               config->ttl_of_fake_packet, config->do_auto_ttl ? config->auto_ttl_1 : 0, config->do_auto_ttl ? config->auto_ttl_2 : 0,
               config->do_auto_ttl ? config->auto_ttl_max : 0, config->ttl_min_nhops,
           config->do_wrong_chksum,
           config->do_wrong_seq,
           fakes_count,
           fakes_resend,
           config->max_payload_size
          );

    if (config->command == CONFIG_CHECK) {
        char address[INET6_ADDRSTRLEN];
        if (config->do_dnsv4_redirect &&
            inet_ntop(AF_INET, &config->dnsv4_addr, address, sizeof(address)))
            printf("IPv4 DNS resolver: %s port %hu\n", address, ntohs(config->dnsv4_port));
        if (config->do_dnsv6_redirect &&
            inet_ntop(AF_INET6, &config->dnsv6_addr, address, sizeof(address)))
            printf("IPv6 DNS resolver: %s port %hu\n", address, ntohs(config->dnsv6_port));
        printf("Profile: %s\n", config->profile[0] ? config->profile : "(none)");
        printf("Domain list: %s\n", domain_policy_active(&config->domains) ? "enabled" : "disabled");
        printf("Domains included: %zu; excluded: %zu\n", config->domains.include.count,
               config->domains.exclude.count);
        puts("Domain lists apply to outbound HTTP and TLS hostname processing.");
        puts("DNS redirection, passive filtering, QUIC and legacy TCP window tuning use independent scopes.");
        printf("Packet filter: %s\n", config->filter);
        if (config->do_passivedpi)
            printf("Passive filter: %s\n", config->passive_filter);
    }
}

void config_print_help(void) {
    fputs("Usage: goodbyedpi.exe [OPTION...]\n"
    " -h, --help                 show usage\n"
    " --version                  show the program version\n"
    " --check-config             validate and print settings without opening the driver\n"
    " --config FILE             read named profiles from a local file\n"
    " --profile NAME            select a profile (default: default)\n"
    " --include-domains FILE    apply hostname-based changes to listed domains\n"
    " --exclude-domains FILE    skip listed domains before checking includes\n"
    " --keep-quic               disable the separate QUIC blocking rule\n"
    " -p          block passive DPI\n"
    " -q          block QUIC/HTTP3\n"
    " -r          replace Host with hoSt\n"
    " -s          remove space between host header and its value\n"
    " -a          additional space between Method and Request-URI (enables -s, may break sites)\n"
    " -m          mix Host header case (test.com -> tEsT.cOm)\n"
    " -f <value>  set HTTP fragmentation to value\n"
    " -k <value>  enable HTTP persistent (keep-alive) fragmentation and set it to value\n"
    " -n          do not wait for first segment ACK when -k is enabled\n"
    " -e <value>  set HTTPS fragmentation to value\n"
    " -w          try to find and parse HTTP traffic on all processed ports (not only on port 80)\n"
    " --port        <value>    additional TCP port to perform fragmentation on (and HTTP tricks with -w)\n"
    " --ip-id       <value>    handle additional IP ID (decimal, drop redirects and TCP RSTs with this ID).\n"
    " --dns-addr    <value>    redirect UDPv4 DNS requests to the supplied IPv4 address (experimental)\n"
    " --dns-port    <value>    redirect UDPv4 DNS requests to the supplied port (53 by default)\n"
    " --dnsv6-addr  <value>    redirect UDPv6 DNS requests to the supplied IPv6 address (experimental)\n"
    " --dnsv6-port  <value>    redirect UDPv6 DNS requests to the supplied port (53 by default)\n"
    " --dns-verb               print verbose DNS redirection messages\n"
    " --blacklist FILE         alias for --include-domains (repeatable)\n"
    " --allow-no-sni           allow TLS without a usable SNI when no exclusions are configured.\n",
          stdout);
    puts(
    " --frag-by-sni            if SNI is detected in TLS packet, fragment the packet right before SNI value.\n"
    " --set-ttl     <value>    activate Fake Request Mode and send it with supplied TTL value.\n"
    "                          DANGEROUS! May break websites in unexpected ways. Use with care (or --blacklist).\n"
    " --auto-ttl    [a1-a2-m]  activate Fake Request Mode, automatically detect TTL and decrease\n"
    "                          it based on a distance. If the distance is shorter than a2, TTL is decreased\n"
    "                          by a2. If it's longer, (a1; a2) scale is used with the distance as a weight.\n"
    "                          If the resulting TTL is more than m(ax), set it to m.\n"
    "                          Default (if set): --auto-ttl 1-4-10. Also sets --min-ttl 3.\n"
    "                          DANGEROUS! May break websites in unexpected ways. Use with care (or --blacklist).\n"
    " --min-ttl     <value>    minimum TTL distance (128/64 - TTL) for which to send Fake Request\n"
    "                          in --set-ttl and --auto-ttl modes.\n"
    " --wrong-chksum           activate Fake Request Mode and send it with incorrect TCP checksum.\n"
    "                          May not work in a VM or with some routers, but is safer than set-ttl.\n"
    "                          Could be combined with --set-ttl\n"
    " --wrong-seq              activate Fake Request Mode and send it with TCP SEQ/ACK in the past.\n"
    " --native-frag            fragment (split) the packets by sending them in smaller packets, without\n"
    "                          shrinking the Window Size. Works faster (does not slow down the connection)\n"
    "                          and better.\n"
    " --reverse-frag           fragment (split) the packets just as --native-frag, but send them in the\n"
    "                          reversed order. Works with the websites which could not handle segmented\n"
    "                          HTTPS TLS ClientHello (because they receive the TCP flow \"combined\").\n"
    " --fake-from-hex <value>  Load fake packets for Fake Request Mode from HEX values (like 1234abcDEF).\n"
    "                          This option can be supplied multiple times, in this case each fake packet\n"
    "                          would be sent on every request in the command line argument order.\n"
    " --fake-with-sni <value>  Generate fake packets for Fake Request Mode with given SNI domain name.\n"
    "                          The packets mimic Mozilla Firefox 130 TLS ClientHello packet\n"
    "                          (with random generated fake SessionID, key shares and ECH grease).\n"
    "                          Can be supplied multiple times for multiple fake packets.\n"
    " --fake-gen <value>       Generate random-filled fake packets for Fake Request Mode, value of them\n"
    "                          (up to 30).\n"
    " --fake-resend <value>    Send each fake packet value number of times.\n"
    "                          Default: 1 (send each packet once).\n"
    " --max-payload [value]    packets with TCP payload data more than [value] won't be processed.\n"
    "                          Use this option to reduce CPU usage by skipping huge amount of data\n"
    "                          (like file transfers) in already established sessions.\n"
    "                          May skip some huge HTTP requests from being processed.\n"
    "                          Default (if set): --max-payload 1200.\n"
    "\n");
    puts("LEGACY modesets:\n"
    " -1          -p -r -s -f 2 -k 2 -n -e 2 (most compatible mode)\n"
    " -2          -p -r -s -f 2 -k 2 -n -e 40 (better speed for HTTPS yet still compatible)\n"
    " -3          -p -r -s -e 40 (better speed for HTTP and HTTPS)\n"
    " -4          -p -r -s (best speed)"
    "\n"
    "Modern modesets (more stable, more compatible, faster):\n"
    " -5          -f 2 -e 2 --auto-ttl --reverse-frag --max-payload\n"
    " -6          -f 2 -e 2 --wrong-seq --reverse-frag --max-payload\n"
    " -7          -f 2 -e 2 --wrong-chksum --reverse-frag --max-payload\n"
    " -8          -f 2 -e 2 --wrong-seq --wrong-chksum --reverse-frag --max-payload\n"
    " -9          -f 2 -e 2 --wrong-seq --wrong-chksum --reverse-frag --max-payload -q (this is the default)\n\n"
    "Note: combination of --wrong-seq and --wrong-chksum generates two different fake packets.\n"
    );
}

void config_release(struct app_config *config) {
    free(config->filter);
    free(config->passive_filter);
    domain_policy_clear(&config->domains);
    fake_clear();
}
