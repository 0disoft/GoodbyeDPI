#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ws2tcpip.h>
#include "config.h"
#include "blackwhitelist.h"

enum { OPTION_INCLUDE = 256, OPTION_EXCLUDE, OPTION_KEEP_QUIC, OPTION_OBSERVE_TLS };

enum preparation_kind {
    ADD_TCP_PORT, ADD_UDP_PORT, ADD_IP_ID, LOAD_INCLUDE, LOAD_EXCLUDE,
    LOAD_FAKE_HEX, LOAD_FAKE_SNI, LOAD_FAKE_RANDOM, WARN_HTTP_SIZE, WARN_FAKE_RESEND
};

struct preparation_step {
    enum preparation_kind kind;
    uint16_t number;
    const char *text;
    size_t line;
};

struct config_diagnostic {
    const char *message;
    const char *detail;
    size_t line;
    size_t native_frag_line;
};

static struct option long_options[] = {
    {"include-domains", required_argument, 0, OPTION_INCLUDE},
    {"exclude-domains", required_argument, 0, OPTION_EXCLUDE},
    {"keep-quic", no_argument, 0, OPTION_KEEP_QUIC},
    {"observe-tls", no_argument, 0, OPTION_OBSERVE_TLS},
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

static bool parse_u16(const char *text, uint16_t *value) {
    unsigned long parsed;
    if (!parse_number(text, UINT16_MAX, &parsed))
        return false;
    *value = (uint16_t)parsed;
    return true;
}

static bool parse_u8(const char *text, uint8_t *value) {
    unsigned long parsed;
    if (!parse_number(text, UINT8_MAX, &parsed))
        return false;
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

static const char default_preset[] = "-9";
const struct builtin_profile builtin_profiles[BUILTIN_PROFILE_COUNT] = {
    [BUILTIN_DEFAULT] = {"default", "TCP compatibility", {default_preset, NULL}},
    [BUILTIN_KEEP_HTTP3] = {"keep-http3", "Keep HTTP/3", {default_preset, "--keep-quic"}}
};

int config_print_builtin_profiles(void) {
    puts("version = 1");
    for (size_t i = 0; i < BUILTIN_PROFILE_COUNT; ++i) {
        const struct builtin_profile *profile = &builtin_profiles[i];
        printf("\n[profile %s]\n", profile->name);
        for (size_t j = 0; j < _countof(profile->arguments) && profile->arguments[j]; ++j)
            printf("arg = %s\n", profile->arguments[j]);
    }
    return fflush(stdout) == EOF ? ERROR_WRITE_FAULT : 0;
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

static int invalid_setting(struct config_diagnostic *diagnostic, int code, const char *message) {
    diagnostic->message = message;
    return code;
}

static bool record_input(struct app_config *config, int option, int long_index, size_t line) {
    if (option == '?')
        return true;
    if (config->input_count == config->input_capacity) {
        size_t max = SIZE_MAX / sizeof(*config->inputs);
        if (config->input_capacity > max / 2)
            return false;
        size_t capacity = config->input_capacity ? config->input_capacity * 2 : 16;
        struct config_input *inputs = realloc(config->inputs, capacity * sizeof(*inputs));
        if (!inputs)
            return false;
        config->inputs = inputs;
        config->input_capacity = capacity;
    }
    const char *name = long_index >= 0 ? long_options[long_index].name : NULL;
    config->inputs[config->input_count++] = (struct config_input){name, option, line};
    return true;
}

static int parse_options(struct app_config *config, struct profile_arguments *options,
                         struct preparation_step *steps, size_t *step_count,
                         struct config_diagnostic *diagnostic) {
    int argc = options->argc;
    char **argv = options->argv;
    bool has_setting = false;
    optind = 0; // The editor validates several independent configurations in one process.
    opterr = 0;
    for (;;) {
        int previous = optind;
        int long_index = -1;
        int opt = getopt_long(argc, argv, "123456789pqrsaf:e:mwk:nh", long_options, &long_index);
        if (opt == -1)
            break;
        /* getopt leaves optind on the current token while reading grouped short flags. */
        const char *token = argv[optind == previous ? optind : optind - 1];
        const char *option_token = optarg && optarg == token && optind > 2 ? argv[optind - 2] : token;
        size_t line = profile_argument_line(options, token);
        if (!line && option_token != token)
            line = profile_argument_line(options, option_token);
        diagnostic->line = line;
        if (config->command == CONFIG_PREVIEW) {
            if (opt == 'C' || opt == 'h' || opt == 'V')
                return invalid_setting(diagnostic, ERROR_DEFAULT, "Choose one inspection command.");
            if (!record_input(config, opt, long_index, profile_argument_line(options, option_token)))
                return invalid_setting(diagnostic, ERROR_CONFIG, "Cannot record configuration input.");
        }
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
        if (opt == OPTION_OBSERVE_TLS) {
            config->observe_tls = true;
            continue;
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
                if (!parse_u16(optarg, &size))
                    return invalid_setting(diagnostic, ERROR_ATOUSI, "Fragment size should be in range [0 - 65535]");
                config->do_fragment_http = 1;
                if (opt == 'k') {
                    config->do_fragment_http_persistent = 1;
                    config->do_native_frag = 1;
                }
                if (!config->http_fragment_size)
                    config->http_fragment_size = size;
                else if (config->http_fragment_size != size)
                    steps[(*step_count)++] = (struct preparation_step){WARN_HTTP_SIZE, (uint16_t)config->http_fragment_size, NULL, line};
                break;
            }
            case 'n':
                diagnostic->native_frag_line = line;
                config->do_fragment_http_persistent = 1;
                config->do_fragment_http_persistent_nowait = 1;
                config->do_native_frag = 1;
                break;
            case 'e': {
                uint16_t size;
                if (!parse_u16(optarg, &size))
                    return invalid_setting(diagnostic, ERROR_ATOUSI, "Fragment size should be in range [0 - 65535]");
                config->do_fragment_https = 1;
                config->https_fragment_size = size;
                break;
            }
            case 'w':
                config->do_http_allports = 1;
                break;
            case 'z': { // --port
                uint16_t port;
                if (!parse_u16(optarg, &port) || !port)
                    return invalid_setting(diagnostic, ERROR_PORT_BOUNDS, "Port must be between 1 and 65535.");
                if (port != 80 && port != 443)
                    steps[(*step_count)++] = (struct preparation_step){ADD_TCP_PORT, port, NULL, line};
                break;
            }
            case 'i': { // --ip-id
                uint16_t id;
                if (!parse_u16(optarg, &id))
                    return invalid_setting(diagnostic, ERROR_ATOUSI, "IP ID parameter error!");
                steps[(*step_count)++] = (struct preparation_step){ADD_IP_ID, id, NULL, line};
                break;
            }
            case 'd': // --dns-addr
                if (config->do_dnsv4_redirect || inet_pton(AF_INET, optarg, &config->dnsv4_addr) != 1)
                    return invalid_setting(diagnostic, ERROR_DNS_V4_ADDR, "Invalid or repeated IPv4 DNS address.");
                config->do_dnsv4_redirect = 1;
                steps[(*step_count)++] = (struct preparation_step){ADD_UDP_PORT, 53, NULL, line};
                break;
            case '!': // --dnsv6-addr
                if (config->do_dnsv6_redirect || inet_pton(AF_INET6, optarg, &config->dnsv6_addr) != 1)
                    return invalid_setting(diagnostic, ERROR_DNS_V6_ADDR, "Invalid or repeated IPv6 DNS address.");
                config->do_dnsv6_redirect = 1;
                steps[(*step_count)++] = (struct preparation_step){ADD_UDP_PORT, 53, NULL, line};
                break;
            case 'g':
            case '@': {
                bool ipv6 = opt == '@';
                int address_set = ipv6 ? config->do_dnsv6_redirect : config->do_dnsv4_redirect;
                int port_error = ipv6 ? ERROR_DNS_V6_PORT : ERROR_DNS_V4_PORT;
                if (!address_set)
                    return invalid_setting(diagnostic, port_error, ipv6 ? "Use --dnsv6-addr before --dnsv6-port."
                                                                        : "Use --dns-addr before --dns-port.");
                uint16_t port;
                if (!parse_u16(optarg, &port))
                    return invalid_setting(diagnostic, ERROR_ATOUSI, "DNS port parameter error!");
                if (!port)
                    return invalid_setting(diagnostic, port_error, "DNS port must be between 1 and 65535.");
                if (port != 53)
                    steps[(*step_count)++] = (struct preparation_step){ADD_UDP_PORT, port, NULL, line};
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
                enum preparation_kind kind = opt == OPTION_EXCLUDE ? LOAD_EXCLUDE : LOAD_INCLUDE;
                steps[(*step_count)++] = (struct preparation_step){kind, 0, optarg, line};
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
                if (!parse_u8(optarg, &config->ttl_of_fake_packet))
                    return invalid_setting(diagnostic, ERROR_AUTOB, "Set TTL parameter error!");
                break;
            case '[': // --min-ttl
                config->do_fake_packet = 1;
                if (!parse_u8(optarg, &config->ttl_min_nhops))
                    return invalid_setting(diagnostic, ERROR_AUTOB, "Set minimum TTL parameter error!");
                break;
            case '+': { // --auto-ttl
                config->do_fake_packet = 1;
                config->do_auto_ttl = 1;
                if (!optarg && argv[optind] && argv[optind][0] != '-') {
                    optarg = argv[optind++];
                    diagnostic->line = profile_argument_line(options, optarg);
                }
                if (optarg && !parse_auto_ttl(config, optarg))
                    return invalid_setting(diagnostic, ERROR_AUTOTTL, "Invalid auto TTL: expected a value or A1-A2-M (0-255).");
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
                diagnostic->native_frag_line = line;
                config->do_native_frag = 1;
                config->do_fragment_http_persistent = 1;
                config->do_fragment_http_persistent_nowait = 1;
                break;
            case '(': // --reverse-frag
                diagnostic->native_frag_line = line;
                config->do_reverse_frag = 1;
                config->do_native_frag = 1;
                config->do_fragment_http_persistent = 1;
                config->do_fragment_http_persistent_nowait = 1;
                break;
            case '|': // --max-payload
                if (!optarg && argv[optind] && argv[optind][0] != '-') {
                    optarg = argv[optind++];
                    diagnostic->line = profile_argument_line(options, optarg);
                }
                if (!optarg)
                    config->max_payload_size = 1200;
                else if (!parse_u16(optarg, &config->max_payload_size))
                    return invalid_setting(diagnostic, ERROR_ATOUSI, "Max payload size parameter error!");
                break;
            case 'u': // --fake-from-hex
                steps[(*step_count)++] = (struct preparation_step){LOAD_FAKE_HEX, 0, optarg, line};
                break;
            case '}': // --fake-with-sni
                steps[(*step_count)++] = (struct preparation_step){LOAD_FAKE_SNI, 0, optarg, line};
                break;
            case 'j': { // --fake-gen
                uint8_t count;
                if (!parse_u8(optarg, &count))
                    return invalid_setting(diagnostic, ERROR_AUTOB, "Fake generator parameter error!");
                steps[(*step_count)++] = (struct preparation_step){LOAD_FAKE_RANDOM, count, NULL, line};
                break;
            }
            case 't': { // --fake-resend
                uint8_t count;
                if (!parse_u8(optarg, &count))
                    return invalid_setting(diagnostic, ERROR_AUTOB, "Fake resend parameter error!");
                config->fakes.resend = count;
                if (count == 0 || count > 100)
                    steps[(*step_count)++] = (struct preparation_step){WARN_FAKE_RESEND, count, NULL, line};
                break;
            }
            case 'x': // --debug-exit
                config->debug_exit = true;
                break;
            default:
                diagnostic->detail = line ? token : argv[optind - 1];
                return invalid_setting(diagnostic, ERROR_DEFAULT, "Invalid option");
        }
    }
    if (optind < argc) {
        diagnostic->detail = argv[optind];
        diagnostic->line = profile_argument_line(options, argv[optind]);
        return invalid_setting(diagnostic, ERROR_DEFAULT, "Unexpected argument");
    }
    config->implicit_preset = !has_setting && !config->profile[0];
    if (config->implicit_preset)
        apply_preset(config, builtin_profiles[BUILTIN_DEFAULT].arguments[0][1]);
    return 0;
}

static void print_profile_location(const struct profile_arguments *options, size_t line) {
    if (line)
        fprintf(stderr, "Profile '%s' at %s:%zu.\n", options->name, options->filename, line);
}

static int prepare_step(struct app_config *config, const struct preparation_step *step) {
    FILE *warnings = config->command == CONFIG_PREVIEW ? stderr : stdout;
    switch (step->kind) {
        case ADD_TCP_PORT:
        case ADD_UDP_PORT:
            return capture_filters_add_port(&config->filters, step->kind == ADD_TCP_PORT ? IPPROTO_TCP : IPPROTO_UDP,
                                            step->number) ? 0 : ERROR_CONFIG;
        case ADD_IP_ID:
            return capture_filters_add_ip_id(&config->filters, step->number) ? 0 : ERROR_CONFIG;
        case LOAD_INCLUDE:
        case LOAD_EXCLUDE: {
            struct domain_list *list = step->kind == LOAD_EXCLUDE ? &config->domains.exclude : &config->domains.include;
            if (domain_list_load(list, step->text))
                return 0;
            fprintf(stderr, "Cannot load domain list: %s\n", step->text);
            return ERROR_BLACKLIST_LOAD;
        }
        case LOAD_FAKE_HEX:
            if (!fake_load_from_hex(&config->fakes, step->text))
                return 0;
            fputs("Invalid or unavailable custom HEX payload.\n", stderr);
            return ERROR_CONFIG;
        case LOAD_FAKE_SNI:
            if (!fake_load_from_sni(&config->fakes, step->text))
                return 0;
            fputs("Invalid domain or unavailable custom SNI payload.\n", stderr);
            return ERROR_CONFIG;
        case LOAD_FAKE_RANDOM:
            if (!fake_load_random(&config->fakes, step->number, 200))
                return 0;
            fputs("Could not generate the requested payloads.\n", stderr);
            return ERROR_CONFIG;
        case WARN_HTTP_SIZE:
            fprintf(warnings, "WARNING: HTTP fragment size is already set to %u, not changing.\n",
                    (unsigned int)step->number);
            return 0;
        case WARN_FAKE_RESEND:
            fputs(step->number ? "WARNING: fake-resend is greater than 100.\n"
                               : "WARNING: fake-resend is 0, fake packet mode is disabled.\n", warnings);
            return 0;
    }
    return ERROR_CONFIG;
}

static int validate_config(struct app_config *config, const struct profile_arguments *options, size_t native_frag_line);

static int prepare_options(struct app_config *config, struct profile_arguments *options) {
    /* Each queued option consumes at least one argument, including options grouped with short flags. */
    struct preparation_step *steps = calloc((size_t)options->argc, sizeof(*steps));
    if (!steps)
        return ERROR_CONFIG;
    struct config_diagnostic diagnostic = {0};
    size_t count = 0;
    int parse_result = parse_options(config, options, steps, &count, &diagnostic);
    int result = capture_filters_init(&config->filters) ? 0 : ERROR_CONFIG;
    /* Replay preceding steps first to preserve the first failure and warning order. */
    for (size_t i = 0; !result && i < count; ++i) {
        result = prepare_step(config, &steps[i]);
        if (result)
            print_profile_location(options, steps[i].line);
    }
    free(steps);
    if (result)
        return result;
    if (parse_result) {
        if (diagnostic.detail)
            fprintf(stderr, "%s: %s. See --help.\n", diagnostic.message, diagnostic.detail);
        else
            fprintf(stderr, "%s\n", diagnostic.message);
        print_profile_location(options, diagnostic.line);
        return parse_result;
    }
    return config->command == CONFIG_HELP || config->command == CONFIG_VERSION
        ? 0 : validate_config(config, options, diagnostic.native_frag_line);
}

int config_load(struct app_config *config, int argc, char *argv[]) {
    bool preview_json = argc > 1 && !strcmp(argv[1], CONFIG_PREVIEW_JSON_OPTION);
    bool preview = preview_json || (argc > 1 && !strcmp(argv[1], CONFIG_PREVIEW_OPTION));
    *config = (struct app_config){
        .dnsv4_port = htons(53), .dnsv6_port = htons(53),
        .fakes = {.resend = FAKE_DEFAULT_RESEND}, .command = preview ? CONFIG_PREVIEW : CONFIG_RUN,
        .preview_json = preview_json
    };
    struct profile_arguments options;
    int result = ERROR_CONFIG;
    if (profile_arguments_prepare(&options, argc, argv, preview)) {
        memcpy(config->profile, options.name, sizeof(config->profile));
        if (options.list) {
            config->command = CONFIG_LIST_PROFILES;
            for (size_t i = 0; i < options.section_count; ++i)
                puts(options.sections[i]);
            result = 0;
        } else {
            result = prepare_options(config, &options);
        }
    }
    profile_arguments_release(&options);
    return result;
}

static int validate_config(struct app_config *config, const struct profile_arguments *options, size_t native_frag_line) {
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
        print_profile_location(options, native_frag_line);
        return ERROR_CONFIG;
    }

    return capture_filters_finalize(&config->filters, config->max_payload_size, config->do_passivedpi)
        ? 0 : ERROR_CONFIG;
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
           config->fakes.count,
           config->fakes.resend,
           config->max_payload_size
          );

    if (config->command == CONFIG_CHECK || config->command == CONFIG_PREVIEW) {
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
        printf("Packet filter: %s\n", config->filters.packet);
        if (config->do_passivedpi)
            printf("Passive filter: %s\n", config->filters.passive);
    }
    if (config->observe_tls)
        puts("TLS observation enabled for captured TCP connections.");
}

void config_print_help(void) {
    fputs("Usage: goodbyedpi.exe [OPTION...]\n"
    " -h, --help                 show usage\n"
    " --version                  show the program version\n"
    " --check-config             validate and print settings without opening the driver\n"
    " --preview-config           put first to validate settings and explain their sources\n"
    " --preview-config-json      put first to validate and print effective settings as JSON\n"
    " --explain-policy-json FILE http|tls [HOST]  evaluate a local policy for one host\n"
    " --config FILE             read named profiles from a local file\n"
    " --profile NAME            select a profile (default: default)\n"
    " --print-builtin-profiles  print the built-in profiles in profiles.ini format\n"
    " --list-profiles            show the names in --config FILE\n"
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
    " --allow-no-sni           allow complete ClientHello messages without SNI when exclusions are empty.\n"
    " --observe-tls            report bounded ClientHello observation without changing packet handling.\n",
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
    free(config->inputs);
    capture_filters_release(&config->filters);
    domain_policy_clear(&config->domains);
    fake_clear(&config->fakes);
}
