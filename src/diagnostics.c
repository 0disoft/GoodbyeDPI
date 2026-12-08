#include <wchar.h>
#include "diagnostics.h"

DWORD query_service_status(const char *name, SERVICE_STATUS_PROCESS *status) {
    SC_HANDLE manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager)
        return GetLastError();
    SC_HANDLE service = OpenServiceA(manager, name, SERVICE_QUERY_STATUS);
    DWORD needed;
    DWORD error = service && QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO, (BYTE *)status,
                                                  sizeof(*status), &needed) ? ERROR_SUCCESS : GetLastError();
    if (service)
        CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return error;
}

static USHORT native_machine(void) {
    typedef BOOL (WINAPI *wow64_process2_fn)(HANDLE, USHORT *, USHORT *);
    wow64_process2_fn query = (wow64_process2_fn)(void (*)(void))GetProcAddress(
        GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2");
    USHORT process, native;
    if (query && query(GetCurrentProcess(), &process, &native))
        return native;

    SYSTEM_INFO info;
    GetNativeSystemInfo(&info);
    switch (info.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: return IMAGE_FILE_MACHINE_AMD64;
        case PROCESSOR_ARCHITECTURE_INTEL: return IMAGE_FILE_MACHINE_I386;
        case PROCESSOR_ARCHITECTURE_ARM64: return IMAGE_FILE_MACHINE_ARM64;
        default: return IMAGE_FILE_MACHINE_UNKNOWN;
    }
}

static DWORD query_elevation(bool *elevated) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return GetLastError();
    TOKEN_ELEVATION elevation;
    DWORD size;
    DWORD error = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size)
        ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);
    if (!error)
        *elevated = elevation.TokenIsElevated != 0;
    return error;
}

static struct file_check check_file(wchar_t *path, size_t capacity, size_t prefix, const wchar_t *name) {
    size_t size = wcslen(name) + 1;
    if (!prefix || size > capacity - prefix)
        return (struct file_check){"unknown", ERROR_INSUFFICIENT_BUFFER};
    wmemcpy(path + prefix, name, size);
    DWORD attributes = GetFileAttributesW(path);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        DWORD error = GetLastError();
        return (struct file_check){error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND
            ? "missing" : "unknown", error};
    }
    if (attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        return (struct file_check){"not_regular", ERROR_INVALID_DATA};
    return (struct file_check){"present", ERROR_SUCCESS};
}

void read_local_diagnostics(struct local_diagnostics *report) {
    *report = (struct local_diagnostics){0};
    report->bfe.error = query_service_status("BFE", &report->bfe.status);
    report->windivert.error = query_service_status("WinDivert", &report->windivert.status);
    report->elevation_error = query_elevation(&report->elevated);

    const wchar_t *driver = NULL;
    switch (native_machine()) {
        case IMAGE_FILE_MACHINE_AMD64:
            report->architecture = "x64";
            report->driver_name = "WinDivert64.sys";
            driver = L"WinDivert64.sys";
            break;
        case IMAGE_FILE_MACHINE_I386:
            report->architecture = "x86";
            report->driver_name = "WinDivert32.sys";
            driver = L"WinDivert32.sys";
            break;
        case IMAGE_FILE_MACHINE_ARM64:
            report->architecture = "arm64";
            break;
        default:
            report->architecture = "unknown";
            break;
    }

    wchar_t path[32768];
    DWORD length = GetModuleFileNameW(NULL, path, _countof(path));
    if (length >= _countof(path))
        length = 0;
    while (length && path[length - 1] != L'\\' && path[length - 1] != L'/')
        --length;
    report->engine = check_file(path, _countof(path), length, L"goodbyedpi.exe");
    report->dll = check_file(path, _countof(path), length, L"WinDivert.dll");
    report->manager = check_file(path, _countof(path), length, L"manage.ps1");
    report->manifest = check_file(path, _countof(path), length, L"package-manifest.json");
    report->driver = driver ? check_file(path, _countof(path), length, driver)
        : (struct file_check){"unknown", ERROR_NOT_SUPPORTED};
}
