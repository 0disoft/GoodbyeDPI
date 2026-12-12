#include "policy-editor.h"
#include "json.h"
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *rule_protocol(enum policy_protocol protocol) {
    return protocol == POLICY_BOTH ? "both" : protocol == POLICY_TLS ? "tls" : "http";
}

static bool cancelled(volatile LONG *cancel, size_t step) {
    return cancel && !(step % 64) && InterlockedCompareExchange(cancel, 0, 0);
}

static bool allows(const struct policy_rule *rule, const char *name) {
    return domain_policy_match_normalized(&rule->domains, name) == DOMAIN_ALLOWED;
}

static bool under_suffix(const char *name, const char *suffix) {
    size_t n = strlen(name), s = strlen(suffix);
    return n >= s && (n == s || name[n - s - 1] == '.') && !strcmp(name + n - s, suffix);
}

// Every allowed host must lie under the common suffix of the include list.
// A list spanning unrelated roots has no bound and uses the full matcher.
static const char *common_suffix(const struct domain_list *list, volatile LONG *cancel) {
    const char *suffix = list->count ? list->names[0] : NULL;
    for (size_t i = 1; i < list->count; ++i) {
        if (cancelled(cancel, i)) return NULL;
        while (!under_suffix(list->names[i], suffix)) {
            const char *dot = strchr(suffix, '.');
            if (!dot) return NULL;
            suffix = dot + 1;
        }
    }
    return suffix;
}

struct rule_analysis analyze_rule(const struct policy_set *policy, size_t index,
                                  const struct rule_analysis *previous, volatile LONG *cancel) {
    const struct policy_rule *rule = &policy->rules[index];
    const struct domain_policy *scope = &rule->domains;
    struct rule_analysis result = {.empty = true, .shadowed = true,
        .duplicates = scope->include.duplicates + scope->exclude.duplicates};
    result.suffix = common_suffix(&scope->include, cancel);
    size_t candidates[POLICY_LIMIT], count = 0;
    size_t first = index;
    for (size_t j = 0; j < index; ++j) {
        const struct policy_rule *prior = &policy->rules[j];
        if (!(prior->protocol & rule->protocol))
            continue;
        const char *suffix = previous[j].suffix;
        if (suffix && result.suffix && !under_suffix(suffix, result.suffix) && !under_suffix(result.suffix, suffix))
            continue;
        candidates[count++] = j;
        for (size_t k = 0; j < first && k < prior->domains.include.count; ++k) {
            if (cancelled(cancel, k)) return result;
            const char *name = prior->domains.include.names[k];
            if (allows(rule, name) && allows(prior, name))
                first = j;
        }
    }
    for (size_t i = 0; i < scope->include.count; ++i) {
        if (cancelled(cancel, i)) return result;
        const char *name = scope->include.names[i];
        if (!allows(rule, name))
            continue;
        result.empty = false;
        unsigned covered = 0;
        for (size_t c = 0; c < count; ++c) {
            if (cancelled(cancel, c)) return result;
            size_t j = candidates[c];
            const struct policy_rule *prior = &policy->rules[j];
            if (allows(prior, name)) {
                if (j < first)
                    first = j;
                covered |= (unsigned)prior->protocol;
                if ((covered & (unsigned)rule->protocol) == (unsigned)rule->protocol)
                    break;
            }
        }
        if ((covered & (unsigned)rule->protocol) != (unsigned)rule->protocol)
            result.shadowed = false;
    }
    // Below an included suffix, coverage can only be lost at a prior exclusion.
    // Another earlier rule can fill that hole for some or all protocols.
    for (size_t c = 0; !result.empty && result.shadowed && c < count; ++c) {
        const struct policy_rule *prior = &policy->rules[candidates[c]];
        unsigned needed = (unsigned)(prior->protocol & rule->protocol);
        const struct domain_list *holes = &prior->domains.exclude;
        for (size_t k = 0; k < holes->count; ++k) {
            if (cancelled(cancel, k)) return result;
            const char *name = holes->names[k];
            if (!allows(rule, name))
                continue;
            unsigned missing = needed;
            for (size_t n = 0; missing && n < count; ++n) {
                if (cancelled(cancel, n)) return result;
                const struct policy_rule *other = &policy->rules[candidates[n]];
                if ((missing & (unsigned)other->protocol) && allows(other, name))
                    missing &= ~(unsigned)other->protocol;
            }
            if (missing) {
                result.shadowed = false;
                break;
            }
        }
    }
    result.shadowed = !result.empty && result.shadowed;
    if (first < index)
        result.earlier = policy->rules[first].id;
    result.overlap = !result.shadowed && result.earlier;
    return result;
}

static bool write_list(FILE *ini, const char *directory, size_t index, const char *key,
                       const struct domain_list *list) {
    if (!list->count)
        return true;
    char path[MAX_PATH], leaf[32];
    snprintf(leaf, sizeof(leaf), "rule-%02u-%s.txt", (unsigned)index + 1, key);
    if (snprintf(path, sizeof(path), "%s\\%s", directory, leaf) >= MAX_PATH)
        return false;
    FILE *out = fopen(path, "wb");
    if (!out)
        return false;
    for (size_t i = 0; i < list->count; ++i)
        fprintf(out, "%s\r\n", list->names[i]);
    bool ok = !ferror(out);
    return fclose(out) == 0 && ok && fprintf(ini, "%s = %s\r\n", key, leaf) > 0;
}

static bool write_policy_copy(const struct policy_set *policy, const char *directory) {
    char path[MAX_PATH];
    snprintf(path, sizeof(path), "%s\\policy.ini", directory);
    FILE *ini = fopen(path, "wb");
    if (!ini)
        return false;
    fprintf(ini, "version = 3\r\nactivation = next-evaluation\r\npreset = %s\r\n"
        "unmatched = %s\r\nobserve-tls = %s\r\n", builtin_profiles[policy->preset].name,
        mode_name(policy->unmatched), json_bool(policy->base.observe_tls));
    bool ok = true;
    for (size_t i = 0; ok && i < policy->count; ++i) {
        const struct policy_rule *rule = &policy->rules[i];
        fprintf(ini, "\r\n[policy %s]\r\npriority = %u\r\nprotocol = %s\r\nmode = %s\r\n",
                rule->id, rule->priority, rule_protocol(rule->protocol), mode_name(rule->mode));
        ok = write_list(ini, directory, i, "include", &rule->domains.include) &&
             write_list(ini, directory, i, "exclude", &rule->domains.exclude);
    }
    ok = ok && !ferror(ini);
    if (fclose(ini) || !ok)
        return false;
    struct policy_set *validated = calloc(1, sizeof(*validated));
    if (!validated)
        return false;
    ok = policy_load(validated, path) == 0;
    policy_release(validated);
    free(validated);
    return ok;
}

bool save_policy_copy(const struct policy_set *policy, const char *directory) {
    size_t length = strlen(directory);
    if (policy->imported_profile[0] || !length || length + 24 >= MAX_PATH)
        return false;

    char target[MAX_PATH], stage[MAX_PATH], path[MAX_PATH];
    strcpy(target, directory);
    char *leaf = target + (target[1] == ':' ? 2 : 0);
    char *end = leaf;
    for (char *p = leaf; *p; p = CharNextA(p)) {
        if (*p != '\\' && *p != '/') {
            if (p != end)
                leaf = p;
            end = CharNextA(p);
        }
    }
    if (leaf == end)
        return false;
    *end = '\0';
    size_t prefix = (size_t)(leaf - target);
    memcpy(stage, target, prefix);
    GUID id;
    if (FAILED(CoCreateGuid(&id)))
        return false;
    // Keep room for the largest list filename even with a short destination leaf.
    snprintf(stage + prefix, MAX_PATH - prefix, "%08lx", (unsigned long)id.Data1);
    stage[MAX_PATH - 22] = '\0';
    if (!_stricmp(stage, target) || !CreateDirectoryA(stage, NULL))
        return false;
    if (write_policy_copy(policy, stage) && MoveFileExA(stage, target, MOVEFILE_WRITE_THROUGH))
        return true;

    snprintf(path, sizeof(path), "%s\\policy.ini", stage);
    DeleteFileA(path);
    for (size_t i = 0; i < policy->count; ++i) {
        const struct domain_policy *scope = &policy->rules[i].domains;
        if (scope->include.count) {
            snprintf(path, sizeof(path), "%s\\rule-%02u-include.txt", stage, (unsigned)i + 1);
            DeleteFileA(path);
        }
        if (scope->exclude.count) {
            snprintf(path, sizeof(path), "%s\\rule-%02u-exclude.txt", stage, (unsigned)i + 1);
            DeleteFileA(path);
        }
    }
    RemoveDirectoryA(stage);
    return false;
}

int editor_command(int argc, char **argv) {
    bool copy = !strcmp(argv[1], "--copy-policy");
    if (argc != (copy ? 4 : 3))
        return ERROR_INVALID_PARAMETER;
    struct policy_set *policy = calloc(1, sizeof(*policy));
    if (!policy)
        return ERROR_NOT_ENOUGH_MEMORY;
    int result = policy_load(policy, argv[2]);
    if (!result && copy) {
        if (!save_policy_copy(policy, argv[3])) {
            fputs("Use a native v3 policy and a new, writable output directory.\n", stderr);
            result = ERROR_CONFIG;
        }
    } else if (!result) {
        printf("{\"schema_version\":1,\"editable\":%s,\"rules\":[", json_bool(!policy->imported_profile[0]));
        struct rule_analysis analysis[POLICY_LIMIT];
        for (size_t i = 0; i < policy->count; ++i) {
            struct rule_analysis a = analyze_rule(policy, i, analysis, NULL);
            analysis[i] = a;
            printf("%s{\"id\":\"%s\",\"duplicates\":%u,\"empty\":%s,\"shadowed\":%s,"
                   "\"overlap\":%s,\"first_overlap\":", i ? "," : "", policy->rules[i].id,
                   (unsigned)a.duplicates, json_bool(a.empty), json_bool(a.shadowed), json_bool(a.overlap));
            json_write_string(a.earlier);
            putchar('}');
        }
        puts("]}");
    }
    policy_release(policy);
    free(policy);
    return result;
}
