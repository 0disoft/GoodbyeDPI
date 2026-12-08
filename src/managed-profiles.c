#include "managed-profiles.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <shellapi.h>
#include "status.h"
#include <strsafe.h>

static bool ordinary_path(const wchar_t *path, bool directory) {
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        !!(attributes & FILE_ATTRIBUTE_DIRECTORY) == directory;
}

static bool supports_review_dialog(const wchar_t *directory) {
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
            (HIWORD(version->dwFileVersionMS) > 0 || LOWORD(version->dwFileVersionMS) >= 11);
    }
    free(data);
    return supported;
}

static bool managed_image(const wchar_t *image, wchar_t *directory, struct managed_profiles *profiles) {
    wchar_t program_files[MAX_PATH], root[MAX_PATH], revisions[MAX_PATH];
    DWORD size = sizeof(program_files);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion", L"ProgramFilesDir",
                     RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, program_files, &size) != ERROR_SUCCESS ||
        FAILED(StringCchPrintfW(root, MAX_PATH, L"%ls\\GoodbyeDPI", program_files)) ||
        FAILED(StringCchPrintfW(revisions, MAX_PATH, L"%ls\\revisions", root)))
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

    return ordinary_path(root, true) && ordinary_path(revisions, true) && ordinary_path(directory, true) &&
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

DWORD managed_profiles_read(struct managed_profiles *profiles) {
    *profiles = (struct managed_profiles){0};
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
    if (!result) {
        wchar_t directory[MAX_PATH];
        result = managed_image(config->lpBinaryPathName, directory, profiles)
            ? read_catalog(directory, profiles) : ERROR_NOT_SUPPORTED;
        if (!result)
            profiles->review_dialog = supports_review_dialog(directory);
    }
    free(config);
    return result;
}

DWORD managed_profile_launch(HWND window, const struct managed_profiles *profiles, size_t index, HANDLE *process) {
    wchar_t system[MAX_PATH], powershell[MAX_PATH], arguments[MAX_PATH + 256];
    UINT length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length)
        return GetLastError();
    if (length >= MAX_PATH || FAILED(StringCchPrintfW(powershell, MAX_PATH,
        L"%ls\\WindowsPowerShell\\v1.0\\powershell.exe", system)) ||
        FAILED(StringCchPrintfW(arguments, _countof(arguments),
            L"-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"%ls\" "
            L"-Action SwitchProfile -Profile %hs -ExpectedRevision %ls%ls",
            profiles->manager, profiles->names[index], profiles->revision,
            window && profiles->review_dialog ? L" -ReviewInDialog" : L"")))
        return ERROR_BUFFER_OVERFLOW;

    SHELLEXECUTEINFOW request = {
        .cbSize = sizeof(request), .fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        .hwnd = window, .lpVerb = L"runas", .lpFile = powershell, .lpParameters = arguments,
        .lpDirectory = system, .nShow = window ? SW_HIDE : SW_SHOWNORMAL
    };
    if (!ShellExecuteExW(&request))
        return GetLastError();
    if (!request.hProcess)
        return ERROR_INVALID_HANDLE;
    *process = request.hProcess;
    return 0;
}
