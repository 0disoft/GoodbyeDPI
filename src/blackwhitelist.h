#ifndef GOODBYEDPI_BLACKWHITELIST_H
#define GOODBYEDPI_BLACKWHITELIST_H

#include <stdbool.h>
#include <stddef.h>
#include "protocol.h"

struct domain_list {
    char **names;
    size_t count;
    size_t capacity;
};

struct domain_policy {
    struct domain_list include;
    struct domain_list exclude;
};

enum domain_match { DOMAIN_ALLOWED, DOMAIN_EXCLUDED, DOMAIN_NOT_INCLUDED, DOMAIN_UNRESOLVED };

bool domain_list_load(struct domain_list *list, const char *filename);
void domain_policy_sort(struct domain_policy *policy);
void domain_policy_clear(struct domain_policy *policy);
bool domain_policy_active(const struct domain_policy *policy);
bool domain_policy_http_matches(const struct domain_policy *policy, struct text_span host);
enum domain_match domain_policy_tls_match(const struct domain_policy *policy, struct tls_hello hello,
                                         bool allow_missing);
bool domain_hostname_valid(struct text_span host);

#endif
