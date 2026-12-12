#include "managed-profiles.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <shellapi.h>
#include <shlobj.h>
#include <aclapi.h>
#include "status.h"
#include <strsafe.h>

static bool ordinary_path(const wchar_t *path, bool directory) {
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        !!(attributes & FILE_ATTRIBUTE_DIRECTORY) == directory;
}

static bool has_manager_version(const wchar_t *directory, WORD major, WORD minor) {
    wchar_t engine[MAX_PATH];
    if (FAILED(StringCchPrintfW(engine, MAX_PATH, L"%ls\\goodbyedpi.exe", directory)) ||
        !ordinary_path(engine, false))
        return false;
    DWORD unused;
    DWORD size = GetFileVersionInfoSizeW(engine, &unused);
    if (!size)
        return false;
    void *data = malloc(size);
    if (!data)
        return false;
    void *value;
    UINT length;
    bool supported = false;
    if (GetFileVersionInfoW(engine, 0, size, data) &&
        VerQueryValueW(data, L"\\", &value, &length) && length >= sizeof(VS_FIXEDFILEINFO)) {
        const VS_FIXEDFILEINFO *version = value;
        supported = version->dwSignature == VS_FFI_SIGNATURE &&
            (HIWORD(version->dwFileVersionMS) > major ||
             (HIWORD(version->dwFileVersionMS) == major && LOWORD(version->dwFileVersionMS) >= minor));
    }
    free(data);
    return supported;
}

static bool revision_root(wchar_t root[MAX_PATH], wchar_t revisions[MAX_PATH]) {
    wchar_t program_files[MAX_PATH];
    DWORD size = sizeof(program_files);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", L"ProgramFilesDir",
                     RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, program_files, &size) != ERROR_SUCCESS ||
        FAILED(StringCchPrintfW(root, MAX_PATH, L"%ls\\GoodbyeDPI", program_files)) ||
        FAILED(StringCchPrintfW(revisions, MAX_PATH, L"%ls\\revisions", root)))
        return false;
    return ordinary_path(root, true) && ordinary_path(revisions, true);
}

static bool managed_image(const wchar_t *image, wchar_t *directory, struct managed_profiles *profiles) {
    wchar_t root[MAX_PATH], revisions[MAX_PATH];
    if (!revision_root(root, revisions))
        return false;

    wchar_t prefix[MAX_PATH];
    if (FAILED(StringCchPrintfW(prefix, MAX_PATH, L"\"%ls\\", revisions)))
        return false;
    size_t length = wcslen(prefix);
    if (_wcsnicmp(image, prefix, length))
        return false;
    const wchar_t *revision = image + length;
    if (wcsspn(revision, L"0123456789abcdefABCDEF") != 32 || revision[32] != L'\\')
        return false;
    wmemcpy(profiles->revision, revision, 32);
    if (FAILED(StringCchPrintfW(directory, MAX_PATH, L"%ls\\%ls", revisions, profiles->revision)))
        return false;

    wchar_t expected[2 * MAX_PATH + 32];
    if (FAILED(StringCchPrintfW(expected, _countof(expected), L"\"%ls\\goodbyedpi.exe\" --config "
                                L"\"%ls\\settings\\profiles.ini\" --profile ", directory, directory)))
        return false;
    length = wcslen(expected);
    if (_wcsnicmp(image, expected, length))
        return false;
    const wchar_t *name = image + length;
    size_t name_length = wcsspn(name, L"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-");
    if (!name_length || name_length > PROFILE_NAME_MAX || name[name_length])
        return false;
    for (size_t i = 0; i < name_length; ++i)
        profiles->active[i] = (char)name[i];

    return ordinary_path(directory, true) &&
        SUCCEEDED(StringCchPrintfW(profiles->manager, MAX_PATH, L"%ls\\manage.ps1", directory)) &&
        ordinary_path(profiles->manager, false);
}

static DWORD read_catalog(const wchar_t *directory, struct managed_profiles *profiles) {
    wchar_t path[MAX_PATH];
    if (FAILED(StringCchPrintfW(path, MAX_PATH, L"%ls\\profiles.txt", directory)) || !ordinary_path(path, false))
        return ERROR_NOT_SUPPORTED;
    FILE *file = _wfopen(path, L"rb");
    if (!file)
        return ERROR_READ_FAULT;
    const char *allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
    char name[PROFILE_NAME_MAX + 1];
    size_t length = 0;
    bool active_found = false;
    DWORD result = ERROR_INVALID_DATA;
    int ch;
    while ((ch = fgetc(file)) != EOF) {
        if (ch == '\r') {
            if (fgetc(file) != '\n')
                goto done;
            ch = '\n';
        }
        if (ch == '\n') {
            if (!length || profiles->count == PROFILE_MAX_SECTIONS)
                goto done;
            name[length] = '\0';
            for (size_t i = 0; i < profiles->count; ++i)
                if (!strcmp(name, profiles->names[i]))
                    goto done;
            memcpy(profiles->names[profiles->count++], name, length + 1);
            active_found |= !strcmp(name, profiles->active);
            length = 0;
        } else {
            if (ch == EOF || !ch || !strchr(allowed, ch) || length == PROFILE_NAME_MAX)
                goto done;
            name[length++] = (char)ch;
        }
    }
    if (!ferror(file) && !length && active_found)
        result = 0;
done:
    fclose(file);
    return result;
}

static DWORD read_service_config(QUERY_SERVICE_CONFIGW **output) {
    *output = NULL;
    SC_HANDLE manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager)
        return GetLastError();
    SC_HANDLE service = OpenServiceA(manager, GOODBYEDPI_SERVICE_NAME, SERVICE_QUERY_CONFIG);
    DWORD result = service ? 0 : GetLastError();
    CloseServiceHandle(manager);
    if (!service)
        return result;

    DWORD size = 0;
    QueryServiceConfigW(service, NULL, 0, &size);
    result = GetLastError();
    if (result != ERROR_INSUFFICIENT_BUFFER) {
        CloseServiceHandle(service);
        return result;
    }
    QUERY_SERVICE_CONFIGW *config = malloc(size);
    result = !config ? ERROR_OUTOFMEMORY : !QueryServiceConfigW(service, config, size, &size) ? GetLastError() : 0;
    CloseServiceHandle(service);
    if (result)
        free(config);
    else
        *output = config;
    return result;
}

DWORD managed_profiles_read(struct managed_profiles *profiles) {
    *profiles = (struct managed_profiles){0};
    QUERY_SERVICE_CONFIGW *config;
    DWORD result = read_service_config(&config);
    if (!result) {
        wchar_t directory[MAX_PATH];
        result = managed_image(config->lpBinaryPathName, directory, profiles)
            ? read_catalog(directory, profiles) : ERROR_NOT_SUPPORTED;
        if (!result)
            profiles->review_dialog = has_manager_version(directory, 0, 11);
    }
    free(config);
    return result;
}

static DWORD launch_manager(HWND window, const wchar_t *arguments, int show, HANDLE *process) {
    wchar_t system[MAX_PATH], powershell[MAX_PATH];
    UINT length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length)
        return GetLastError();
    if (length >= MAX_PATH || FAILED(StringCchPrintfW(powershell, MAX_PATH,
        L"%ls\\WindowsPowerShell\\v1.0\\powershell.exe", system)))
        return ERROR_BUFFER_OVERFLOW;

    SHELLEXECUTEINFOW request = {
        .cbSize = sizeof(request), .fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        .hwnd = window, .lpVerb = L"runas", .lpFile = powershell, .lpParameters = arguments,
        .lpDirectory = system, .nShow = show
    };
    if (!ShellExecuteExW(&request))
        return GetLastError();
    if (!request.hProcess)
        return ERROR_INVALID_HANDLE;
    *process = request.hProcess;
    return 0;
}

DWORD launch_package_diagnostics(HWND window, HANDLE *process) {
    wchar_t directory[MAX_PATH], manager[MAX_PATH], manifest[MAX_PATH], prompt[2 * MAX_PATH + 256];
    DWORD length = GetModuleFileNameW(NULL, directory, MAX_PATH);
    if (!length || length >= MAX_PATH)
        return ERROR_INSUFFICIENT_BUFFER;
    wchar_t *leaf = wcsrchr(directory, L'\\');
    if (!leaf)
        return ERROR_PATH_NOT_FOUND;
    leaf[1] = 0;
    if (FAILED(StringCchPrintfW(manager, MAX_PATH, L"%lsmanage.ps1", directory)) ||
        FAILED(StringCchPrintfW(manifest, MAX_PATH, L"%lspackage-manifest.json", directory)) ||
        !ordinary_path(directory, true) || !ordinary_path(manager, false) ||
        !ordinary_path(manifest, false) || !has_manager_version(directory, 2, 9))
        return ERROR_FILE_NOT_FOUND;
    if (FAILED(StringCchPrintfW(prompt, _countof(prompt),
        L"Run this script as administrator to inspect the installation?\r\n\r\n%ls\r\n\r\n"
        L"Continue only from a trusted, fully extracted release. Repairs require separate approval.", manager)))
        return ERROR_BUFFER_OVERFLOW;
    if (MessageBoxW(window, prompt, L"Installation diagnostics", MB_YESNO | MB_DEFBUTTON2 | MB_ICONWARNING) != IDYES)
        return ERROR_CANCELLED;
    wchar_t arguments[MAX_PATH + 128];
    if (FAILED(StringCchPrintfW(arguments, _countof(arguments),
            L"-NoProfile -STA -ExecutionPolicy RemoteSigned -File \"%ls\" -Action Diagnose -ReviewInDialog", manager)))
        return ERROR_BUFFER_OVERFLOW;
    return launch_manager(window, arguments, SW_HIDE, process);
}

static bool trusted_sid(PSID sid) {
    return IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
}

// The tray launches this script elevated. Verify the installation chain before offering that action.
static bool protected_path(wchar_t *path, bool directory) {
    if (!ordinary_path(path, directory))
        return false;
    PSID owner = NULL;
    PACL acl = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (GetNamedSecurityInfoW(path, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                             &owner, NULL, &acl, NULL, &descriptor) != ERROR_SUCCESS)
        return false;
    bool safe = owner && acl && trusted_sid(owner);
    const DWORD read_only = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE;
    for (DWORD i = 0; safe && i < acl->AceCount; ++i) {
        void *entry;
        if (!GetAce(acl, i, &entry)) {
            safe = false;
            break;
        }
        const ACE_HEADER *header = entry;
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            ACCESS_ALLOWED_ACE *allow = entry;
            safe = !(allow->Mask & ~read_only) || trusted_sid(&allow->SidStart);
        } else {
            safe = header->AceType == ACCESS_DENIED_ACE_TYPE;
        }
    }
    LocalFree(descriptor);
    return safe;
}

static bool protected_manager(wchar_t *root, wchar_t *revisions, wchar_t *directory, wchar_t *manager) {
    return protected_path(root, true) && protected_path(revisions, true) &&
        protected_path(directory, true) && protected_path(manager, false);
}

DWORD managed_profile_launch(HWND window, const struct managed_profiles *profiles, size_t index, HANDLE *process) {
    wchar_t root[MAX_PATH], revisions[MAX_PATH], directory[MAX_PATH], manager[MAX_PATH];
    if (!revision_root(root, revisions) ||
        FAILED(StringCchPrintfW(directory, MAX_PATH, L"%ls\\%ls", revisions, profiles->revision)) ||
        FAILED(StringCchPrintfW(manager, MAX_PATH, L"%ls\\manage.ps1", directory)) ||
        wcscmp(manager, profiles->manager) || !protected_manager(root, revisions, directory, manager))
        return ERROR_ACCESS_DENIED;

    wchar_t arguments[MAX_PATH + 256];
    if (FAILED(StringCchPrintfW(arguments, _countof(arguments),
            L"-NoProfile -ExecutionPolicy RemoteSigned -File \"%ls\" "
            L"-Action SwitchProfile -Profile %hs -ExpectedRevision %ls%ls",
            manager, profiles->names[index], profiles->revision,
            window && profiles->review_dialog ? L" -ReviewInDialog" : L"")))
        return ERROR_BUFFER_OVERFLOW;
    return launch_manager(window, arguments, SW_SHOWNORMAL, process);
}

DWORD managed_policy_read(struct managed_policy *policy) {
    *policy = (struct managed_policy){0};
    if (!deployment_read(&policy->deployment))
        return ERROR_NOT_SUPPORTED;
    wchar_t root[MAX_PATH], revisions[MAX_PATH], directory[MAX_PATH], expected[MAX_PATH + 32];
    if (!revision_root(root, revisions) ||
        FAILED(StringCchPrintfW(directory, MAX_PATH, L"%ls\\%hs", revisions, policy->deployment.build)) ||
        FAILED(StringCchPrintfW(expected, _countof(expected), L"\"%ls\\goodbyedpi.exe\" --managed-service-v3", directory)) ||
        FAILED(StringCchPrintfW(policy->manager, MAX_PATH, L"%ls\\manage.ps1", directory)))
        return ERROR_NOT_SUPPORTED;

    QUERY_SERVICE_CONFIGW *config;
    DWORD result = read_service_config(&config);
    if (!result && wcscmp(config->lpBinaryPathName, expected))
        result = ERROR_NOT_SUPPORTED;
    free(config);
    if (result)
        return result;
    if (!protected_manager(root, revisions, directory, policy->manager))
        return ERROR_ACCESS_DENIED;
    policy->supports_backups = has_manager_version(directory, 2, 13);
    policy->supports_maintenance = has_manager_version(directory, 2, 8);
    policy->supports_tray_network = has_manager_version(directory, 2, 10);
    policy->supports_network = has_manager_version(directory, 2, 7);
    policy->supports_history = has_manager_version(directory, 2, 5);
    policy->supports_trial = has_manager_version(directory, 2, 1);
    policy->expiry_ms = policy->supports_trial ? deployment_expiry_ms(&policy->deployment) : 0;
    policy->supports_extension = policy->expiry_ms && has_manager_version(directory, 2, 2);
    return has_manager_version(directory, 1, 5) ? 0 : ERROR_REVISION_MISMATCH;
}

static DWORD choose_settings_folder(HWND window, wchar_t path[MAX_PATH]) {
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)))
        return ERROR_NOT_SUPPORTED;
    BROWSEINFOW dialog = {
        .hwndOwner = window, .lpszTitle = L"Select the folder containing policy.ini and its domain lists.",
        .ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE | BIF_NONEWFOLDERBUTTON
    };
    PIDLIST_ABSOLUTE selection = SHBrowseForFolderW(&dialog);
    DWORD result = !selection ? ERROR_CANCELLED : SHGetPathFromIDListW(selection, path) ? 0 : ERROR_PATH_NOT_FOUND;
    CoTaskMemFree(selection);
    CoUninitialize();
    return result;
}

DWORD managed_policy_launch(HWND window, const struct managed_policy *policy, enum policy_action action, const wchar_t *draft, HANDLE *process) {
    wchar_t settings[MAX_PATH] = L"", arguments[2 * MAX_PATH + 256];
    if (action == POLICY_NETWORK || action == POLICY_NETWORK_TRAY || action == POLICY_MAINTAIN || action == POLICY_BACKUPS) {
        struct managed_policy current;
        DWORD error = managed_policy_read(&current);
        bool supported = action == POLICY_NETWORK_TRAY ? current.supports_tray_network :
            action == POLICY_NETWORK ? current.supports_network :
            action == POLICY_BACKUPS ? current.supports_backups : current.supports_maintenance;
        if (error || !supported || wcscmp(current.manager, policy->manager))
            return error ? error : ERROR_RETRY;
        if (FAILED(StringCchPrintfW(arguments, _countof(arguments),
                L"-NoProfile -STA -ExecutionPolicy RemoteSigned -File \"%ls\" -Action %ls", current.manager,
                action == POLICY_BACKUPS ? L"Backups" : action == POLICY_MAINTAIN ? L"Maintenance" : L"WatchNetwork")))
            return ERROR_BUFFER_OVERFLOW;
        if (action == POLICY_NETWORK_TRAY && FAILED(StringCchPrintfW(arguments + wcslen(arguments),
                _countof(arguments) - wcslen(arguments), L" -TrayProcessId %lu", GetCurrentProcessId())))
            return ERROR_BUFFER_OVERFLOW;
        return launch_manager(window, arguments, SW_HIDE, process);
    }
    bool select_folder = action == POLICY_APPLY || action == POLICY_TRY;
    if (select_folder && draft) {
        if (FAILED(StringCchCopyW(settings, MAX_PATH, draft)))
            return ERROR_BUFFER_OVERFLOW;
    } else if (select_folder) {
        DWORD result = choose_settings_folder(window, settings);
        if (result)
            return result;
    }
    // A drive or share root can end with a backslash, which would escape the closing quote.
    size_t length = wcslen(settings);
    const wchar_t *suffix = length && settings[length - 1] == L'\\' ? L"." : L"";
    if (FAILED(StringCchPrintfW(arguments, _countof(arguments),
            L"-NoProfile -STA -ExecutionPolicy RemoteSigned -File \"%ls\" "
            L"-Action %ls -ReviewInDialog -ExpectedGeneration %llu",
            policy->manager, action == POLICY_HISTORY ? L"Restore" : action == POLICY_ROLLBACK ? L"Rollback" :
                action == POLICY_CONFIRM ? L"ConfirmPolicy" : action == POLICY_EXTEND ? L"ExtendPolicy" : L"ActivatePolicy",
            (unsigned long long)policy->deployment.generation)) ||
        (action == POLICY_EXTEND && FAILED(StringCchPrintfW(arguments + wcslen(arguments),
            _countof(arguments) - wcslen(arguments), L" -TemporarySeconds 300 -ExpectedExpiryMs %llu",
            (unsigned long long)policy->expiry_ms))) ||
        (action == POLICY_TRY && FAILED(StringCchCatW(arguments, _countof(arguments),
            L" -TemporarySeconds 300 -WaitForConvergence"))) ||
        (select_folder && FAILED(StringCchPrintfW(arguments + wcslen(arguments),
             _countof(arguments) - wcslen(arguments), L" -SettingsDirectory \"%ls%ls\"", settings, suffix))))
        return ERROR_BUFFER_OVERFLOW;

    struct managed_policy current;
    DWORD result = managed_policy_read(&current);
    if (result)
        return result;
    if (!deployment_matches(&policy->deployment, &current.deployment) || wcscmp(policy->manager, current.manager))
        return ERROR_RETRY;
    return launch_manager(window, arguments, SW_HIDE, process);
}
