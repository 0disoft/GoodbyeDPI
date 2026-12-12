#include <stdio.h>
#include <string.h>
#include "deployment.h"
#include "status.h"

static bool hex_field(const char *value, size_t length) {
    return strspn(value, "0123456789abcdef") == length;
}

static bool parse_deployment(const char *data, struct deployment *state) {
    *state = (struct deployment){0};
    if (data[0] != '3' || data[1] != '|' || data[18] != '|' ||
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

#define DEPLOYMENT_KEY GOODBYEDPI_STATUS_KEY "\\Deployment"
#define TRIAL_VALUE "TemporaryPolicyV3"

bool deployment_read(struct deployment *state) {
    *state = (struct deployment){0};
    char data[85];
    DWORD size = sizeof(data);
    return RegGetValueA(HKEY_LOCAL_MACHINE, DEPLOYMENT_KEY, GOODBYEDPI_DEPLOYMENT_VALUE,
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, data, &size) == ERROR_SUCCESS &&
        size == sizeof(data) && parse_deployment(data, state);
}

// Two complete deployment records separated by a UTC FILETIME in hexadecimal.
static uint64_t read_trial(const struct deployment *state, char restore[85]) {
    char data[187];
    DWORD size = sizeof(data);
    if (RegGetValueA(HKEY_LOCAL_MACHINE, DEPLOYMENT_KEY, TRIAL_VALUE,
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, data, &size) != ERROR_SUCCESS ||
        size != sizeof(data) || data[84] != '|' || data[101] != '|' || data[186])
        return 0;
    data[84] = data[101] = '\0';
    struct deployment candidate, previous;
    unsigned long long deadline;
    if (!parse_deployment(data, &candidate) || !deployment_matches(state, &candidate) ||
        !hex_field(data + 85, 16) || sscanf(data + 85, "%16llx", &deadline) != 1 ||
        !parse_deployment(data + 102, &previous) || previous.generation <= state->generation ||
        strcmp(previous.build, state->build))
        return 0;
    memcpy(restore, data + 102, 85);
    return deadline;
}

uint64_t deployment_trial_deadline(const struct deployment *state) {
    char restore[85];
    return read_trial(state, restore);
}

bool deployment_matches(const struct deployment *left, const struct deployment *right) {
    return left->generation && left->generation == right->generation &&
        !memcmp(left->build, right->build, sizeof(left->build)) &&
        !memcmp(left->policy, right->policy, sizeof(left->policy));
}

static bool installation_root(const struct deployment *state, char root[MAX_PATH]) {
    char directory[MAX_PATH], actual[MAX_PATH], expected[MAX_PATH];
    DWORD bytes = MAX_PATH;
    if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "ProgramFilesDir",
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, directory, &bytes) != ERROR_SUCCESS)
        return false;
    DWORD length = GetModuleFileNameA(NULL, actual, sizeof(actual));
    if (!length || length >= sizeof(actual))
        return false;
    int written = snprintf(expected, sizeof(expected), "%s\\GoodbyeDPI\\revisions\\%s\\goodbyedpi.exe", directory, state->build);
    if (written < 0 || (size_t)written >= sizeof(expected) || _stricmp(actual, expected))
        return false;
    written = snprintf(root, MAX_PATH, "%s\\GoodbyeDPI", directory);
    if (written < 0 || written >= MAX_PATH)
        return false;
    return true;
}

uint64_t deployment_expiry_ms(const struct deployment *state) {
    uint64_t deadline = deployment_trial_deadline(state);
    const uint64_t epoch = UINT64_C(116444736000000000);
    return deadline > epoch ? (deadline - epoch) / 10000 : 0;
}

HKEY deployment_watch(HANDLE changed) {
    HKEY key;
    if (!changed || RegOpenKeyExA(HKEY_LOCAL_MACHINE, DEPLOYMENT_KEY, 0,
                                  KEY_NOTIFY | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS)
        return NULL;
    if (RegNotifyChangeKeyValue(key, FALSE, REG_NOTIFY_CHANGE_LAST_SET, changed, TRUE) != ERROR_SUCCESS) {
        RegCloseKey(key);
        return NULL;
    }
    return key;
}

bool deployment_read_service(struct deployment *state, DWORD *next_check_ms) {
    if (!deployment_read(state))
        return false;
    char restore[85];
    uint64_t deadline = read_trial(state, restore);
    if (!deadline)
        return true;
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    uint64_t ticks = ((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime;
    if (ticks < deadline) {
        uint64_t remaining_ms = (deadline - ticks - 1) / 10000 + 1;
        if (next_check_ms && remaining_ms < *next_check_ms)
            *next_check_ms = (DWORD)remaining_ms;
        return true;
    }

    char root[MAX_PATH], path[MAX_PATH];
    if (!installation_root(state, root))
        return false;
    int length = snprintf(path, sizeof(path), "%s\\manage.lock", root);
    if (length < 0 || (size_t)length >= sizeof(path))
        return false;
    HANDLE lock = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (lock == INVALID_HANDLE_VALUE)
        return false;

    // Recheck under the manager's lock so confirmation or a newer deployment wins.
    struct deployment current;
    bool valid = deployment_read(&current);
    if (valid && deployment_matches(state, &current) && read_trial(&current, restore) == deadline) {
        HKEY key;
        valid = RegOpenKeyExA(HKEY_LOCAL_MACHINE, DEPLOYMENT_KEY, 0,
                              KEY_SET_VALUE | KEY_WOW64_64KEY, &key) == ERROR_SUCCESS;
        if (valid) {
            valid = RegSetValueExA(key, GOODBYEDPI_DEPLOYMENT_VALUE, 0, REG_SZ,
                                   (const BYTE *)restore, sizeof(restore)) == ERROR_SUCCESS;
            if (valid) {
                parse_deployment(restore, &current);
                RegDeleteValueA(key, TRIAL_VALUE);
            }
            RegCloseKey(key);
        }
    }
    CloseHandle(lock);
    if (valid)
        *state = current;
    return valid;
}

bool deployment_policy_path(const struct deployment *state, char *path, size_t size) {
    char root[MAX_PATH];
    if (!installation_root(state, root))
        return false;
    int written = snprintf(path, size, "%s\\policies\\%s\\policy.ini", root, state->policy);
    return written > 0 && (size_t)written < size;
}
