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

uint64_t deployment_trial_deadline(const struct deployment *state);
HKEY deployment_watch(HANDLE changed);
bool deployment_read_service(struct deployment *state, DWORD *next_check_ms);
uint64_t deployment_expiry_ms(const struct deployment *state);
bool deployment_read(struct deployment *state);
bool deployment_matches(const struct deployment *left, const struct deployment *right);
bool deployment_policy_path(const struct deployment *state, char *path, size_t size);

#endif
