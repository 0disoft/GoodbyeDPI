#include <wchar.h>
#include "windows-library.h"

enum { MAX_LIBRARY_PATH = 32768 };

static HMODULE load_from_directory(wchar_t path[MAX_LIBRARY_PATH], size_t prefix,
                                  const wchar_t *filename) {
    size_t length = wcslen(filename) + 1;
    if (!prefix || length > MAX_LIBRARY_PATH - prefix)
        return NULL;
    wmemcpy(path + prefix, filename, length);
    HMODULE module = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                               LOAD_LIBRARY_SEARCH_SYSTEM32);
    // Windows 7 without KB2533623 requires the older flag with the same absolute path.
    if (!module && GetLastError() == ERROR_INVALID_PARAMETER)
        module = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    return module;
}

HMODULE load_bundled_library(const wchar_t *filename) {
    wchar_t path[MAX_LIBRARY_PATH];
    DWORD length = GetModuleFileNameW(NULL, path, MAX_LIBRARY_PATH);
    if (!length || length >= MAX_LIBRARY_PATH)
        return NULL;
    while (length && path[length - 1] != L'\\' && path[length - 1] != L'/')
        --length;
    return load_from_directory(path, length, filename);
}

HMODULE load_system_library(const wchar_t *filename) {
    wchar_t path[MAX_LIBRARY_PATH];
    UINT length = GetSystemDirectoryW(path, MAX_LIBRARY_PATH);
    if (!length || length >= MAX_LIBRARY_PATH)
        return NULL;
    if (path[length - 1] != L'\\')
        path[length++] = L'\\';
    return load_from_directory(path, length, filename);
}
