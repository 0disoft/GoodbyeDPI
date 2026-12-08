#include <stdio.h>
#include <string.h>
#include "deployment.h"
#include "status.h"

static bool hex_field(const char *value, size_t length) {
    return strspn(value, "0123456789abcdef") == length;
}

bool deployment_read(struct deployment *state) {
    *state = (struct deployment){0};
    char data[85];
    DWORD size = sizeof(data);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY "\\Deployment", GOODBYEDPI_DEPLOYMENT_VALUE,
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, data, &size) != ERROR_SUCCESS ||
        size != sizeof(data) || data[0] != '2' || data[1] != '|' || data[18] != '|' ||
        data[51] != '|' || data[84] || !hex_field(data + 2, 16) ||
        !hex_field(data + 19, 32) || !hex_field(data + 52, 32))
        return false;
    unsigned long long generation;
    if (sscanf(data + 2, "%16llx", &generation) != 1 || !generation)
        return false;
    state->generation = generation;
    memcpy(state->build, data + 19, 32);
    memcpy(state->policy, data + 52, 32);
    return true;
}

bool deployment_matches(const struct deployment *left, const struct deployment *right) {
    return left->generation && left->generation == right->generation &&
        !memcmp(left->build, right->build, sizeof(left->build)) &&
        !memcmp(left->policy, right->policy, sizeof(left->policy));
}

bool deployment_policy_path(const struct deployment *state, char *path, size_t size) {
    char root[MAX_PATH], actual[MAX_PATH], expected[MAX_PATH];
    DWORD bytes = sizeof(root);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "ProgramFilesDir",
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, root, &bytes) != ERROR_SUCCESS)
        return false;
    DWORD length = GetModuleFileNameA(NULL, actual, sizeof(actual));
    if (!length || length >= sizeof(actual))
        return false;
    int written = snprintf(expected, sizeof(expected), "%s\\GoodbyeDPI\\revisions\\%s\\goodbyedpi.exe", root, state->build);
    if (written < 0 || (size_t)written >= sizeof(expected) || _stricmp(actual, expected))
        return false;
    written = snprintf(path, size, "%s\\GoodbyeDPI\\policies\\%s\\policy.ini", root, state->policy);
    return written > 0 && (size_t)written < size;
}
