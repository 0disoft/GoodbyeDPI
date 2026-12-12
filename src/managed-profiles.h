#ifndef GOODBYEDPI_MANAGED_PROFILES_H
#define GOODBYEDPI_MANAGED_PROFILES_H

#include <windows.h>
#include <stddef.h>
#include <stdbool.h>
#include "deployment.h"
#include "profile.h"

struct managed_profiles {
    wchar_t manager[MAX_PATH];
    wchar_t revision[33];
    char active[PROFILE_NAME_MAX + 1];
    bool review_dialog;
    size_t count;
    char names[PROFILE_MAX_SECTIONS][PROFILE_NAME_MAX + 1];
};

DWORD managed_profiles_read(struct managed_profiles *profiles);
DWORD managed_profile_launch(HWND window, const struct managed_profiles *profiles, size_t index, HANDLE *process);

enum policy_action { POLICY_APPLY, POLICY_TRY, POLICY_CONFIRM, POLICY_EXTEND, POLICY_ROLLBACK, POLICY_HISTORY, POLICY_NETWORK, POLICY_NETWORK_TRAY, POLICY_MAINTAIN, POLICY_BACKUPS };

struct managed_policy {
    bool supports_network, supports_tray_network, supports_maintenance, supports_backups;
    bool supports_history;
    bool supports_trial;
    bool supports_extension;
    uint64_t expiry_ms;
    wchar_t manager[MAX_PATH];
    struct deployment deployment;
};

DWORD launch_package_diagnostics(HWND window, HANDLE *process);
DWORD managed_policy_read(struct managed_policy *policy);
DWORD managed_policy_launch(HWND window, const struct managed_policy *policy, enum policy_action action, const wchar_t *draft, HANDLE *process);

#endif
