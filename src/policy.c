#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "compatibility.h"
#include "goodbyedpi.h"
#include "json.h"
#include "policy.h"
#include "version.h"
#include <windows.h>

enum { FIELD_PRESET = 1, FIELD_UNMATCHED = 2, FIELD_IMPORT = 4, FIELD_OBSERVE = 8, FIELD_ACTIVATION = 16 };
enum { RULE_PRIORITY = 1, RULE_PROTOCOL = 2, RULE_MODE = 4, RULE_REQUIRED = 7 };

static char *trim(char *s) {
    s += strspn(s, " \t\r\n");
    size_t length = strlen(s);
    while (length && strchr(" \t\r\n", s[length - 1]))
        s[--length] = '\0';
    return s;
}

bool policy_valid_id(const char *s) {
    size_t length = strlen(s);
    return length && length <= PROFILE_NAME_MAX &&
        strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == length;
}

static bool sibling_path(char *output, size_t size, const char *file, const char *leaf) {
    const char *end = file + strlen(file);
    while (end != file && end[-1] != '/' && end[-1] != '\\')
        --end;
    int length = snprintf(output, size, "%.*s%s", (int)(end - file), file, leaf);
    return length > 0 && (size_t)length < size;
}

static bool local_list(struct domain_list *list, const char *file, const char *name) {
    size_t length = strlen(name);
    const char *chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    if (length < 5 || length > 120 || !strchr(chars, name[0]) ||
        strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_. -") != length ||
        _stricmp(name + length - 4, ".txt"))
        return false;
    char path[MAX_PATH];
    if (!sibling_path(path, sizeof(path), file, name))
        return false;
    DWORD attributes = GetFileAttributesA(path);
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
        domain_list_load(list, path);
}

const char *mode_name(enum policy_mode mode) {
    switch (mode) {
        case POLICY_INHERIT: return "inherit";
        case POLICY_PASS: return "pass";
        case POLICY_HTTP_HOST_CASE: return "http-host-case";
    }
    return NULL;
}

static bool read_mode(const char *s, enum policy_mode *mode, bool allow_http) {
    if (!strcmp(s, "inherit"))
        *mode = POLICY_INHERIT;
    else if (!strcmp(s, "pass"))
        *mode = POLICY_PASS;
    else if (allow_http && !strcmp(s, "http-host-case"))
        *mode = POLICY_HTTP_HOST_CASE;
    else
        return false;
    return true;
}

static bool once(unsigned *fields, unsigned flag) {
    if (*fields & flag)
        return false;
    *fields |= flag;
    return true;
}

static struct policy_rule *add_rule(struct policy_set *policy, const char *id) {
    if (policy->count == POLICY_LIMIT || !policy_valid_id(id))
        return NULL;
    for (size_t i = 0; i < policy->count; ++i)
        if (!_stricmp(policy->rules[i].id, id))
            return NULL;
    struct policy_rule *rule = &policy->rules[policy->count++];
    strcpy(rule->id, id);
    return rule;
}

static bool read_rule(struct policy_rule *rule, const char *key, const char *value, const char *file) {
    if (!strcmp(key, "include"))
        return local_list(&rule->domains.include, file, value);
    if (!strcmp(key, "exclude"))
        return local_list(&rule->domains.exclude, file, value);
    if (!strcmp(key, "priority")) {
        size_t length = strlen(value);
        if (!once(&rule->fields, RULE_PRIORITY) || !length || length > 4 ||
            strspn(value, "0123456789") != length)
            return false;
        rule->priority = (unsigned)atoi(value);
        return rule->priority != 0;
    }
    if (!strcmp(key, "protocol")) {
        if (!once(&rule->fields, RULE_PROTOCOL))
            return false;
        if (!strcmp(value, "http"))
            rule->protocol = POLICY_HTTP;
        else if (!strcmp(value, "tls"))
            rule->protocol = POLICY_TLS;
        else if (!strcmp(value, "both"))
            rule->protocol = POLICY_BOTH;
        else
            return false;
        return true;
    }
    return !strcmp(key, "mode") && once(&rule->fields, RULE_MODE) && read_mode(value, &rule->mode, true);
}

static int by_priority(const void *a, const void *b) {
    const struct policy_rule *left = a, *right = b;
    return (left->priority > right->priority) - (left->priority < right->priority);
}

static bool finish_rules(struct policy_set *policy) {
    qsort(policy->rules, policy->count, sizeof(policy->rules[0]), by_priority);
    for (size_t i = 0; i < policy->count; ++i) {
        struct policy_rule *rule = &policy->rules[i];
        if (rule->fields != RULE_REQUIRED || !rule->domains.include.count ||
            (rule->mode == POLICY_HTTP_HOST_CASE && rule->protocol != POLICY_HTTP) ||
            (i && policy->rules[i - 1].priority == rule->priority))
            return false;
        domain_policy_sort(&rule->domains);
    }
    return true;
}

int policy_load(struct policy_set *policy, const char *file) {
    *policy = (struct policy_set){0};
    FILE *input = fopen(file, "rb");
    if (!input) {
        fprintf(stderr, "Cannot open policy file: %s\n", file);
        return ERROR_CONFIG;
    }

    unsigned fields = 0;
    struct policy_rule *rule = NULL;
    bool valid = true, version = false, keep_http3 = false, observe_tls = false;
    size_t line = 0;
    char buffer[1024];
    for (;;) {
        size_t length = 0;
        int ch;
        while ((ch = fgetc(input)) != EOF && ch != '\n') {
            if (!ch || length == sizeof(buffer) - 1)
                break;
            buffer[length++] = (char)ch;
        }
        if (ch == EOF && !length)
            break;
        if (++line > 4096 || (!ch || (ch != EOF && ch != '\n'))) {
            valid = false;
            break;
        }
        buffer[length] = '\0';
        size_t start = line == 1 && length >= 3 && !memcmp(buffer, "\xef\xbb\xbf", 3) ? 3 : 0;
        char *entry = trim(buffer + start);
        if (!*entry || *entry == '#' || *entry == ';')
            continue;
        if (version && !strncmp(entry, "[policy ", 8)) {
            size_t size = strlen(entry);
            if (entry[size - 1] != ']') {
                valid = false;
                break;
            }
            entry[size - 1] = '\0';
            rule = add_rule(policy, entry + 8);
            if (!rule) {
                valid = false;
                break;
            }
            continue;
        }
        char *equal = strchr(entry, '=');
        if (!equal) {
            valid = false;
            break;
        }
        *equal = '\0';
        const char *key = trim(entry), *value = trim(equal + 1);
        if (!version) {
            valid = version = !strcmp(key, "version") && !strcmp(value, "3");
        } else if (rule) {
            valid = read_rule(rule, key, value, file);
        } else if (!strcmp(key, "activation")) {
            valid = once(&fields, FIELD_ACTIVATION) && !strcmp(value, "next-evaluation");
        } else if (!strcmp(key, "preset")) {
            keep_http3 = !strcmp(value, "keep-http3");
            valid = once(&fields, FIELD_PRESET) && (keep_http3 || !strcmp(value, "default"));
        } else if (!strcmp(key, "unmatched")) {
            valid = once(&fields, FIELD_UNMATCHED) && read_mode(value, &policy->unmatched, false);
        } else if (!strcmp(key, "observe-tls")) {
            observe_tls = !strcmp(value, "true");
            valid = once(&fields, FIELD_OBSERVE) && (observe_tls || !strcmp(value, "false"));
        } else if (!strcmp(key, "imported-profile")) {
            valid = once(&fields, FIELD_IMPORT) && policy_valid_id(value);
            if (valid)
                strcpy(policy->imported_profile, value);
        } else {
            valid = false;
        }
        if (!valid)
            break;
    }
    valid = valid && !ferror(input);
    fclose(input);

    bool imported = fields & FIELD_IMPORT;
    if (!valid || !version || !(fields & FIELD_ACTIVATION) ||
        (imported ? fields != (FIELD_IMPORT | FIELD_ACTIVATION) || policy->count :
        (fields & (FIELD_PRESET | FIELD_UNMATCHED)) != (FIELD_PRESET | FIELD_UNMATCHED) || !finish_rules(policy))) {
        fprintf(stderr, "Invalid policy schema or rule at %s:%zu.\n", file, line ? line : 1);
        return ERROR_CONFIG;
    }

    char legacy[MAX_PATH];
    if (imported) {
        if (!sibling_path(legacy, sizeof(legacy), file, "profiles.ini"))
            return ERROR_CONFIG;
        char *args[] = {"goodbyedpi", "--check-config", "--managed", "--config", legacy,
                        "--profile", policy->imported_profile, NULL};
        if (config_load(&policy->base, 7, args) || policy->base.debug_exit) {
            fputs("Cannot use the imported profile as a managed policy.\n", stderr);
            return ERROR_CONFIG;
        }
    } else {
        char *args[] = {"goodbyedpi", "--check-config", "-9", NULL, NULL, NULL};
        policy->preset = keep_http3 ? BUILTIN_KEEP_HTTP3 : BUILTIN_DEFAULT;
        int argc = 3;
        if (keep_http3)
            args[argc++] = "--keep-quic";
        if (observe_tls)
            args[argc++] = "--observe-tls";
        int result = config_load(&policy->base, argc, args);
        if (result)
            return result;
    }
    policy->base.command = CONFIG_RUN;
    return 0;
}

void policy_release(struct policy_set *policy) {
    for (size_t i = 0; i < policy->count; ++i)
        domain_policy_clear(&policy->rules[i].domains);
    free(policy->index);
    policy->index = NULL;
    config_release(&policy->base);
}

void policy_share_domains(struct policy_set *policy, struct domain_pool *pool) {
    for (size_t i = 0; i < policy->count; ++i)
        domain_policy_share(&policy->rules[i].domains, pool);
    policy_build_index(policy);
}

enum reload_field {
    RELOAD_PRESET, RELOAD_OBSERVE_TLS, RELOAD_PACKET_FILTER, RELOAD_PASSIVE_FILTER, RELOAD_FIELD_COUNT
};

static void reload_fields(const struct policy_set *policy, const char *fields[RELOAD_FIELD_COUNT]) {
    fields[RELOAD_PRESET] = builtin_profiles[policy->preset].name;
    fields[RELOAD_OBSERVE_TLS] = json_bool(policy->base.observe_tls);
    fields[RELOAD_PACKET_FILTER] = policy->base.filters.packet;
    fields[RELOAD_PASSIVE_FILTER] = policy->base.filters.passive;
}

bool policy_reload_compatible(const struct policy_set *previous, const struct policy_set *candidate) {
    if (previous->imported_profile[0] || candidate->imported_profile[0])
        return false;
    const char *before[RELOAD_FIELD_COUNT], *after[RELOAD_FIELD_COUNT];
    reload_fields(previous, before);
    reload_fields(candidate, after);
    for (size_t i = 0; i < RELOAD_FIELD_COUNT; ++i)
        if (strcmp(before[i], after[i]))
            return false;
    return true;
}

// Immutable snapshots keep rule bits, never pointers into shared domain storage.
// Hash collisions only admit extra candidates. The original matcher verifies each hit.
enum { INDEX_WORDS = (POLICY_LIMIT + 31) / 32 };
struct policy_index {
    uint32_t mask, words;
    uint32_t buckets[];
};

static inline uint32_t suffix_step(uint32_t hash, char ch) {
    return (hash ^ (unsigned char)ch) * UINT32_C(16777619);
}

void policy_build_index(struct policy_set *policy) {
    if (policy->index || policy->count < 4)
        return;
    size_t entries = 0;
    for (size_t i = 1; i < policy->count; ++i) {
        size_t count = policy->rules[i].domains.include.count;
        if (!count)
            return;
        entries += count;
    }
    // Cap bucket storage at 256 KiB per snapshot, including all words in each bucket.
    uint32_t words = (uint32_t)((policy->count + 31) / 32);
    uint32_t slots = 64;
    // Two hashes per name. Reserve headroom for collisions when the budget allows.
    while (slots < entries * 4 && slots * 2 * words <= (1u << 16))
        slots *= 2;
    struct policy_index *index = calloc(1, sizeof(*index) + slots * words * sizeof(uint32_t));
    if (!index)
        return;
    index->mask = slots - 1;
    index->words = words;
    for (size_t i = 1; i < policy->count; ++i) {
        const struct domain_list *list = &policy->rules[i].domains.include;
        for (size_t j = 0; j < list->count; ++j) {
            const char *name = list->names[j];
            uint32_t hash = UINT32_C(2166136261);
            for (size_t k = strlen(name); k; --k)
                hash = suffix_step(hash, name[k - 1]);
            uint32_t bit = UINT32_C(1) << (i % 32);
            index->buckets[(hash & index->mask) * words + i / 32] |= bit;
            index->buckets[((hash >> 14) & index->mask) * words + i / 32] |= bit;
        }
    }
    policy->index = index;
}

static uint32_t candidate_rules(const struct policy_index *index, const char *name) {
    uint32_t hash = UINT32_C(2166136261), candidates = 0;
    for (size_t k = strlen(name); k; --k) {
        hash = suffix_step(hash, name[k - 1]);
        if (k == 1 || name[k - 2] == '.')
            candidates |= index->buckets[hash & index->mask] & index->buckets[(hash >> 14) & index->mask];
    }
    return candidates;
}

// Keep the single-word fast path independent of large-policy traversal.
static const struct policy_rule *match_large(const struct policy_set *policy, enum policy_protocol protocol,
                                              const char *name) {
    const struct policy_index *index = policy->index;
    uint32_t bits[INDEX_WORDS] = {0}, hash = UINT32_C(2166136261);
    for (size_t k = strlen(name); k; --k) {
        hash = suffix_step(hash, name[k - 1]);
        if (k != 1 && name[k - 2] != '.')
            continue;
        const uint32_t *a = index->buckets + (hash & index->mask) * index->words;
        const uint32_t *b = index->buckets + ((hash >> 14) & index->mask) * index->words;
        for (size_t w = 0; w < index->words; ++w)
            bits[w] |= a[w] & b[w];
    }
    for (size_t w = 0; w < index->words; ++w) {
        for (uint32_t mask = bits[w]; mask; mask &= mask - 1) {
            const struct policy_rule *rule = &policy->rules[32 * w + (size_t)__builtin_ctz(mask)];
            if ((rule->protocol & protocol) && domain_policy_match_normalized(&rule->domains, name) == DOMAIN_ALLOWED)
                return rule;
        }
    }
    return NULL;
}

enum policy_host_status { POLICY_HOST_MISSING, POLICY_HOST_INVALID, POLICY_HOST_VALID };

struct policy_match {
    const struct policy_rule *rule;
    enum policy_host_status host_status;
};

static struct policy_match match_policy(const struct policy_set *policy, enum policy_protocol protocol,
                                        struct text_span host) {
    if (!host.length)
        return (struct policy_match){.host_status = POLICY_HOST_MISSING};
    char name[HOST_MAXLEN + 1];
    if (!domain_normalize_host(host, protocol == POLICY_HTTP, name))
        return (struct policy_match){.host_status = POLICY_HOST_INVALID};
    uint32_t candidates = 0;
    for (size_t i = 0; i < policy->count;) {
        const struct policy_rule *rule = &policy->rules[i];
        if ((rule->protocol & protocol) && domain_policy_match_normalized(&rule->domains, name) == DOMAIN_ALLOWED)
            return (struct policy_match){.rule = rule, .host_status = POLICY_HOST_VALID};
        if (!policy->index) {
            ++i;
            continue;
        }
        // Pay for suffix hashing only when the first rule did not match.
        if (!i && policy->index->words > 1)
            return (struct policy_match){match_large(policy, protocol, name), POLICY_HOST_VALID};
        if (!i)
            candidates = candidate_rules(policy->index, name);
        if (!candidates)
            break;
        i = (size_t)__builtin_ctz(candidates);
        candidates &= candidates - 1;
    }
    return (struct policy_match){.host_status = POLICY_HOST_VALID};
}

enum policy_mode policy_select(const struct policy_set *policy, enum policy_protocol protocol, struct text_span host) {
    if (!policy->count)
        return policy->unmatched;
    const struct policy_rule *rule = match_policy(policy, protocol, host).rule;
    return rule ? rule->mode : policy->unmatched;
}

enum policy_mode policy_decide(const struct policy_set *policy, enum policy_protocol protocol, struct text_span host,
                               struct policy_decision *cached) {
    if (!policy->count)
        return policy->unmatched;
    bool eligible = cached && host.data && host.length && host.length <= sizeof(cached->host);
    if (eligible && cached->protocol == protocol && cached->length == host.length &&
        !memcmp(cached->host, host.data, host.length))
        return cached->mode;

    struct policy_match match = match_policy(policy, protocol, host);
    enum policy_mode mode = match.rule ? match.rule->mode : policy->unmatched;
    if (eligible && match.host_status == POLICY_HOST_VALID) {
        cached->protocol = protocol;
        cached->mode = mode;
        cached->length = (unsigned char)host.length;
        memcpy(cached->host, host.data, host.length);
    }
    return mode;
}

void policy_write_preview(const struct policy_set *policy) {
    fputs("{\"schema_version\":3,\"activation\":\"next-evaluation\",\"version\":\"" GOODBYEDPI_VERSION "\",\"imported_profile\":", stdout);
    json_write_string(policy->imported_profile[0] ? policy->imported_profile : NULL);
    fputs(",\"unmatched\":", stdout);
    json_write_string(mode_name(policy->unmatched));
    fputs(",\"reload_contract\":", stdout);
    if (policy->imported_profile[0]) {
        fputs("null", stdout);
    } else {
        const char *fields[RELOAD_FIELD_COUNT];
        reload_fields(policy, fields);
        printf("{\"preset\":\"%s\",\"observe_tls\":%s,\"comparison_key\":[",
               fields[RELOAD_PRESET], fields[RELOAD_OBSERVE_TLS]);
        for (size_t i = 0; i < RELOAD_FIELD_COUNT; ++i) {
            if (i)
                putchar(',');
            json_write_string(fields[i]);
        }
        fputs("]}", stdout);
    }
    fputs(",\"base_settings\":", stdout);
    struct compatibility_settings settings = compatibility_capture(&policy->base);
    compatibility_write_json(&settings);
    fputs(",\"rules\":[", stdout);
    for (size_t i = 0; i < policy->count; ++i) {
        const struct policy_rule *rule = &policy->rules[i];
        printf("%s{\"id\":", i ? "," : "");
        json_write_string(rule->id);
        printf(",\"priority\":%u,\"protocol\":\"%s\",\"mode\":\"%s\",\"include_count\":%zu,\"exclude_count\":%zu}",
               rule->priority, rule->protocol == POLICY_HTTP ? "http" : rule->protocol == POLICY_TLS ? "tls" : "both",
               mode_name(rule->mode), rule->domains.include.count, rule->domains.exclude.count);
    }
    puts("]}");
}

// Explain an explicit offline query only. No trace allocation or logging in packet evaluation.
struct policy_trace policy_trace_host(const struct policy_set *policy, enum policy_protocol protocol,
                                      struct text_span host) {
    struct policy_match match = match_policy(policy, protocol, host);
    struct policy_trace trace = {.selected = match.rule,
        .host_status = match.host_status == POLICY_HOST_VALID ? "valid" :
                       match.host_status == POLICY_HOST_MISSING ? "missing" : "invalid"};
    char name[HOST_MAXLEN + 1];
    if (match.host_status != POLICY_HOST_VALID || !domain_normalize_host(host, protocol == POLICY_HTTP, name))
        return trace;
    for (size_t i = 0; i < policy->count; ++i) {
        const struct policy_rule *rule = &policy->rules[i];
        if (rule == match.rule) {
            trace.reasons[trace.count++] = "selected";
            break;
        }
        trace.reasons[trace.count++] = !(rule->protocol & protocol) ? "protocol_mismatch" :
            domain_policy_match_normalized(&rule->domains, name) == DOMAIN_EXCLUDED ? "excluded" : "not_included";
    }
    return trace;
}

static void policy_write_explanation(const struct policy_set *policy, enum policy_protocol protocol,
                                     struct text_span host, bool detailed) {
    const struct policy_trace trace = policy_trace_host(policy, protocol, host);
    const struct policy_rule *rule = trace.selected;
    bool imported = policy->imported_profile[0] != '\0';
    printf("{\"schema_version\":1,\"protocol\":\"%s\",\"host_status\":\"%s\","
           "\"source\":\"%s\",\"mode\":\"%s\",\"rule\":",
           protocol == POLICY_HTTP ? "http" : "tls",
           trace.host_status,
           rule ? "rule" : imported ? "imported-profile" : "unmatched",
           mode_name(rule ? rule->mode : policy->unmatched));
    if (rule) {
        fputs("{\"id\":", stdout);
        json_write_string(rule->id);
        printf(",\"priority\":%u}", rule->priority);
    } else {
        fputs("null", stdout);
    }
    fputs(",\"imported_profile\":", stdout);
    json_write_string(imported ? policy->imported_profile : NULL);
    if (detailed) {
        fputs(",\"steps\":[", stdout);
        for (size_t i = 0; i < trace.count; ++i) {
            printf("%s{\"id\":", i ? "," : "");
            json_write_string(policy->rules[i].id);
            printf(",\"priority\":%u,\"reason\":\"%s\"}", policy->rules[i].priority, trace.reasons[i]);
        }
        putchar(']');
    }
    puts("}");
}

bool policy_is_command(const char *option) {
    return !strcmp(option, POLICY_CHECK_OPTION) || !strcmp(option, POLICY_PREVIEW_OPTION) ||
        !strcmp(option, POLICY_EXPLAIN_OPTION) || !strcmp(option, POLICY_TRACE_OPTION);
}

int policy_check_command(int argc, char **argv) {
    bool detailed = !strcmp(argv[1], POLICY_TRACE_OPTION);
    bool explain = detailed || !strcmp(argv[1], POLICY_EXPLAIN_OPTION);
    enum policy_protocol protocol = POLICY_HTTP;
    struct text_span host = {0};
    if (explain) {
        if ((argc != 4 && argc != 5) || (strcmp(argv[3], "http") && strcmp(argv[3], "tls"))) {
            fputs("Usage: --explain-policy-json or --trace-policy-json FILE http|tls [HOST]\n", stderr);
            return ERROR_CONFIG;
        }
        if (!strcmp(argv[3], "tls"))
            protocol = POLICY_TLS;
        if (argc == 5)
            host = (struct text_span){argv[4], strlen(argv[4])};
    } else if (argc != 3) {
        fputs("Usage: --check-policy FILE or --preview-policy-json FILE\n", stderr);
        return ERROR_CONFIG;
    }
    struct policy_set *policy = calloc(1, sizeof(*policy));
    if (!policy)
        return ERROR_CONFIG;
    int result = policy_load(policy, argv[2]);
    if (!result) {
        if (explain) {
            policy_build_index(policy);
            policy_write_explanation(policy, protocol, host, detailed);
        } else if (!strcmp(argv[1], POLICY_PREVIEW_OPTION))
            policy_write_preview(policy);
        else
            puts("Policy is valid.");
    }
    policy_release(policy);
    free(policy);
    return result;
}
