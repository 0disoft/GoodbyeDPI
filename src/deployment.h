#ifndef GOODBYEDPI_DEPLOYMENT_H
#define GOODBYEDPI_DEPLOYMENT_H

#include <stdbool.h>
#include <stdint.h>
#include <windows.h>

#define GOODBYEDPI_DEPLOYMENT_VALUE "ActiveDeploymentV3"

struct deployment {
    uint64_t generation;
    char build[33];
    char policy[33];
};

bool deployment_read(struct deployment *state);
bool deployment_matches(const struct deployment *left, const struct deployment *right);
bool deployment_policy_path(const struct deployment *state, char *path, size_t size);

#endif
