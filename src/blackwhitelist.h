#ifndef GOODBYEDPI_BLACKWHITELIST_H
#define GOODBYEDPI_BLACKWHITELIST_H

#include <stdbool.h>
#include <stddef.h>
#include "protocol.h"

struct shared_domain_list;

struct domain_pool {
    struct shared_domain_list *lists;
};

struct domain_list {
    char **names;
    size_t count;
    size_t capacity;
    size_t shortest, longest, duplicates;
    struct shared_domain_list *shared;
};

struct domain_policy {
    struct domain_list include;
    struct domain_list exclude;
};

enum domain_match { DOMAIN_ALLOWED, DOMAIN_EXCLUDED, DOMAIN_NOT_INCLUDED, DOMAIN_UNRESOLVED };

bool domain_list_append(struct domain_list *list, struct text_span host);
bool domain_list_load(struct domain_list *list, const char *filename);
void domain_policy_sort(struct domain_policy *policy);
// Share sorted lists during policy preparation. Only the policy owner mutates the pool.
void domain_policy_share(struct domain_policy *policy, struct domain_pool *pool);
void domain_policy_clear(struct domain_policy *policy);
bool domain_policy_active(const struct domain_policy *policy);
// Writes a NUL-terminated name to a buffer of HOST_MAXLEN + 1 bytes.
bool domain_normalize_host(struct text_span host, bool http_authority, char *name);
enum domain_match domain_policy_match_normalized(const struct domain_policy *policy, const char *name);
bool domain_policy_http_matches(const struct domain_policy *policy, struct text_span host);
enum domain_match domain_policy_tls_match(const struct domain_policy *policy, struct tls_hello hello,
                                         bool allow_missing);
bool domain_hostname_valid(struct text_span host);

#endif
