#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "blackwhitelist.h"
#include "goodbyedpi.h"

enum { MAX_DOMAINS = 65536, MAX_DOMAIN_LINE = 1024 };

struct shared_domain_list {
    struct shared_domain_list *next;
    struct domain_pool *pool;
    struct domain_list list;
    uint64_t hash;
    size_t references;
};

static bool space(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

bool domain_normalize_host(struct text_span host, bool http_authority, char *name) {
    if (!host.data || !host.length)
        return false;
    while (host.length && space(host.data[0])) {
        ++host.data;
        --host.length;
    }
    while (host.length && space(host.data[host.length - 1]))
        --host.length;
    if (http_authority && host.length) {
        const char *colon = memchr(host.data, ':', host.length);
        if (colon) {
            const char *end = host.data + host.length;
            unsigned int port = 0;
            if (colon + 1 == end || end - (colon + 1) > 5)
                return false;
            for (const char *digit = colon + 1; digit != end; ++digit) {
                if (*digit < '0' || *digit > '9')
                    return false;
                port = port * 10 + (unsigned int)(*digit - '0');
            }
            if (port > 65535)
                return false;
            host.length = (size_t)(colon - host.data);
        }
    }
    if (host.length && host.data[host.length - 1] == '.')
        --host.length;
    if (!host.length || host.length > HOST_MAXLEN)
        return false;

    size_t label = 0;
    for (size_t i = 0; i < host.length; ++i) {
        char ch = host.data[i];
        if (ch >= 'A' && ch <= 'Z')
            ch = (char)(ch + ('a' - 'A'));
        if (ch == '.') {
            if (!label || name[i - 1] == '-')
                return false;
            label = 0;
        } else {
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                  (ch == '-' && label)))
                return false;
            if (++label > 63)
                return false;
        }
        name[i] = ch;
    }
    if (!label || name[host.length - 1] == '-')
        return false;
    name[host.length] = '\0';
    return true;
}

bool domain_hostname_valid(struct text_span host) {
    char name[HOST_MAXLEN + 1];
    return domain_normalize_host(host, false, name);
}

static bool add_name(struct domain_list *list, const char *name) {
    if (list->count == MAX_DOMAINS)
        return false;
    if (list->count == list->capacity) {
        size_t capacity = list->capacity ? list->capacity * 2 : 32;
        char **names = realloc(list->names, capacity * sizeof(*names));
        if (!names)
            return false;
        list->names = names;
        list->capacity = capacity;
    }
    size_t length = strlen(name) + 1;
    char *copy = malloc(length);
    if (!copy)
        return false;
    memcpy(copy, name, length);
    list->names[list->count++] = copy;
    return true;
}

bool domain_list_append(struct domain_list *list, struct text_span host) {
    char name[HOST_MAXLEN + 1];
    return !list->shared && domain_normalize_host(host, false, name) && add_name(list, name);
}

bool domain_list_load(struct domain_list *list, const char *filename) {
    if (list->shared)
        return false;
    FILE *file = fopen(filename, "rb");
    if (!file)
        return false;
    size_t initial = list->count, row = 0, length = 0;
    char line[MAX_DOMAIN_LINE];
    bool ok = true;
    for (;;) {
        int ch = fgetc(file);
        if (ch == EOF && !length)
            break;
        if (ch != '\n' && ch != EOF) {
            if (!ch || length == sizeof(line)) {
                fprintf(stderr, "Invalid domain list line at %s:%zu.\n", filename, row + 1);
                ok = false;
                break;
            }
            line[length++] = (char)ch;
            continue;
        }
        ++row;
        size_t start = 0;
        if (row == 1 && length >= 3 && !memcmp(line, "\xef\xbb\xbf", 3))
            start = 3;
        while (start < length && space(line[start]))
            ++start;
        if (start < length && line[start] != '#') {
            if (!domain_list_append(list, (struct text_span){line + start, length - start})) {
                fprintf(stderr, "Invalid domain or list limit reached at %s:%zu.\n", filename, row);
                ok = false;
                break;
            }
        }
        length = 0;
        if (ch == EOF)
            break;
    }
    ok = ok && !ferror(file) && list->count > initial;
    fclose(file);
    return ok;
}

static int compare_names(const void *left, const void *right) {
    const char *const *first = left;
    const char *const *second = right;
    return strcmp(*first, *second);
}

static void sort_list(struct domain_list *list) {
    if (list->shared || !list->count)
        return;
    if (list->count > 1)
        qsort(list->names, list->count, sizeof(*list->names), compare_names);
    list->shortest = list->longest = strlen(list->names[0]);
    size_t unique = 1;
    for (size_t i = 1; i < list->count; ++i) {
        if (!strcmp(list->names[unique - 1], list->names[i])) {
            free(list->names[i]);
            continue;
        }
        size_t length = strlen(list->names[i]);
        if (length < list->shortest)
            list->shortest = length;
        if (length > list->longest)
            list->longest = length;
        list->names[unique++] = list->names[i];
    }
    list->duplicates += list->count - unique;
    list->count = unique;
}

void domain_policy_sort(struct domain_policy *policy) {
    sort_list(&policy->include);
    sort_list(&policy->exclude);
}

static void free_names(const struct domain_list *list) {
    for (size_t i = 0; i < list->count; ++i)
        free(list->names[i]);
    free(list->names);
}

static uint64_t list_hash(const struct domain_list *list) {
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < list->count; ++i) {
        const unsigned char *name = (const unsigned char *)list->names[i];
        do {
            hash = (hash ^ *name) * UINT64_C(1099511628211);
        } while (*name++);
    }
    return hash;
}

static bool same_names(const struct domain_list *left, const struct domain_list *right) {
    if (left->count != right->count)
        return false;
    for (size_t i = 0; i < left->count; ++i)
        if (strcmp(left->names[i], right->names[i]))
            return false;
    return true;
}

static void share_list(struct domain_list *list, struct domain_pool *pool) {
    if (!list->count || list->shared)
        return;
    uint64_t hash = list_hash(list);
    for (struct shared_domain_list *shared = pool->lists; shared; shared = shared->next) {
        if (shared->hash != hash || !same_names(list, &shared->list))
            continue;
        free_names(list);
        *list = shared->list;
        list->shared = shared;
        ++shared->references;
        return;
    }

    struct shared_domain_list *shared = malloc(sizeof(*shared));
    if (!shared)
        return;
    *shared = (struct shared_domain_list){
        .next = pool->lists, .pool = pool, .list = *list, .hash = hash, .references = 1
    };
    pool->lists = shared;
    list->shared = shared;
}

void domain_policy_share(struct domain_policy *policy, struct domain_pool *pool) {
    share_list(&policy->include, pool);
    share_list(&policy->exclude, pool);
}

static void clear_list(struct domain_list *list) {
    struct shared_domain_list *shared = list->shared;
    if (!shared) {
        free_names(list);
    } else if (!--shared->references) {
        struct shared_domain_list **link = &shared->pool->lists;
        while (*link != shared)
            link = &(*link)->next;
        *link = shared->next;
        free_names(&shared->list);
        free(shared);
    }
    *list = (struct domain_list){0};
}

void domain_policy_clear(struct domain_policy *policy) {
    clear_list(&policy->include);
    clear_list(&policy->exclude);
}

bool domain_policy_active(const struct domain_policy *policy) {
    return policy->include.count || policy->exclude.count;
}

static bool list_matches(const struct domain_list *list, const char *name) {
    if (!list->count)
        return false;
    const char *suffix = name;
    size_t length = strlen(name);
    size_t longest = list->longest ? list->longest : SIZE_MAX;
    while (length >= list->shortest) {
        if (length <= longest) {
            size_t lo = 0, hi = list->count;
            while (lo < hi) {
                size_t mid = lo + (hi - lo) / 2;
                int order = strcmp(suffix, list->names[mid]);
                if (!order)
                    return true;
                if (order < 0)
                    hi = mid;
                else
                    lo = mid + 1;
            }
        }
        const char *dot = strchr(suffix, '.');
        if (!dot)
            break;
        length -= (size_t)(dot + 1 - suffix);
        suffix = dot + 1;
    }
    return false;
}

enum domain_match domain_policy_match_normalized(const struct domain_policy *policy, const char *name) {
    if (list_matches(&policy->exclude, name))
        return DOMAIN_EXCLUDED;
    return !policy->include.count || list_matches(&policy->include, name)
        ? DOMAIN_ALLOWED : DOMAIN_NOT_INCLUDED;
}

static enum domain_match match_host(const struct domain_policy *policy, struct text_span host,
                                   bool http_authority) {
    if (!domain_policy_active(policy))
        return DOMAIN_ALLOWED;
    char name[HOST_MAXLEN + 1];
    if (!domain_normalize_host(host, http_authority, name))
        return DOMAIN_UNRESOLVED;
    return domain_policy_match_normalized(policy, name);
}

bool domain_policy_http_matches(const struct domain_policy *policy, struct text_span host) {
    return match_host(policy, host, true) == DOMAIN_ALLOWED;
}

enum domain_match domain_policy_tls_match(const struct domain_policy *policy, struct tls_hello hello,
                                         bool allow_missing) {
    if (!domain_policy_active(policy))
        return DOMAIN_ALLOWED;
    if (!hello.ech && hello.state == TLS_HELLO_NAME)
        return match_host(policy, hello.name, false);
    if (!hello.ech && hello.state == TLS_HELLO_NO_NAME && allow_missing && !policy->exclude.count)
        return DOMAIN_ALLOWED;
    return DOMAIN_UNRESOLVED;
}
