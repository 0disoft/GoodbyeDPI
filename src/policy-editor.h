#ifndef GOODBYEDPI_POLICY_EDITOR_H
#define GOODBYEDPI_POLICY_EDITOR_H
#include "policy.h"

struct rule_analysis {
    size_t duplicates;
    bool empty, shadowed, overlap;
    const char *earlier;
};

struct rule_analysis analyze_rule(const struct policy_set *policy, size_t index, volatile LONG *cancel);
const char *rule_protocol(enum policy_protocol protocol);
int editor_command(int argc, char **argv);
bool save_policy_copy(const struct policy_set *policy, const char *directory);
#endif
