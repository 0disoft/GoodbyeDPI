#ifndef GOODBYEDPI_MANAGED_PROFILES_H
#define GOODBYEDPI_MANAGED_PROFILES_H

#include <windows.h>
#include <stddef.h>
#include <stdbool.h>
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

#endif
