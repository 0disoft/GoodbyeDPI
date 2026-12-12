#ifndef GOODBYEDPI_POLICY_H
#define GOODBYEDPI_POLICY_H

#include "config.h"

enum { POLICY_LIMIT = 256 };
#define POLICY_CHECK_OPTION "--check-policy"
#define POLICY_PREVIEW_OPTION "--preview-policy-json"
#define POLICY_TRACE_OPTION "--trace-policy-json"
#define POLICY_EXPLAIN_OPTION "--explain-policy-json"
#define MANAGED_SERVICE_OPTION "--managed-service-v3"

enum policy_mode { POLICY_INHERIT, POLICY_PASS, POLICY_HTTP_HOST_CASE };
enum policy_protocol { POLICY_HTTP = 1, POLICY_TLS = 2, POLICY_BOTH = 3 };

struct policy_decision {
    enum policy_protocol protocol;
    enum policy_mode mode;
    unsigned char length;
    char host[63];
};

struct policy_rule {
    char id[PROFILE_NAME_MAX + 1];
    unsigned priority, fields;
    enum policy_mode mode;
    enum policy_protocol protocol;
    struct domain_policy domains;
};

struct policy_set {
    struct app_config base;
    struct policy_rule rules[POLICY_LIMIT];
    struct policy_index *index;
    size_t count;
    enum policy_mode unmatched;
    enum builtin_profile_id preset;
    char imported_profile[PROFILE_NAME_MAX + 1];
};

struct policy_trace {
    const char *host_status;
    const struct policy_rule *selected;
    const char *reasons[POLICY_LIMIT];
    size_t count;
};

struct policy_trace policy_trace_host(const struct policy_set *policy, enum policy_protocol protocol,
                                      struct text_span host);
bool policy_valid_id(const char *s);
const char *mode_name(enum policy_mode mode);
int policy_load(struct policy_set *policy, const char *file);
void policy_release(struct policy_set *policy);
void policy_build_index(struct policy_set *policy);
void policy_share_domains(struct policy_set *policy, struct domain_pool *pool);
bool policy_reload_compatible(const struct policy_set *previous, const struct policy_set *candidate);
enum policy_mode policy_select(const struct policy_set *policy, enum policy_protocol protocol, struct text_span host);
enum policy_mode policy_decide(const struct policy_set *policy, enum policy_protocol protocol, struct text_span host,
                               struct policy_decision *cached);
void policy_write_preview(const struct policy_set *policy);
bool policy_is_command(const char *option);
int policy_check_command(int argc, char **argv);

#endif
