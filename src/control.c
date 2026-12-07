#include <windows.h>
#include <shellapi.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "status.h"

enum {
    TRAY_EVENT = WM_APP + 1,
    MENU_STATUS = 1,
    MENU_START,
    MENU_STOP,
    MENU_EXIT
};

static UINT taskbar_created;

static const char *service_state(DWORD state) {
    switch (state) {
        case SERVICE_STOPPED: return "stopped";
        case SERVICE_START_PENDING: return "starting";
        case SERVICE_STOP_PENDING: return "stopping";
        case SERVICE_RUNNING: return "running";
        case SERVICE_PAUSED: return "paused";
        default: return "transitioning";
    }
}

static int read_status(char *text, size_t capacity) {
    SC_HANDLE manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE service = manager ? OpenServiceA(manager, GOODBYEDPI_SERVICE_NAME, SERVICE_QUERY_STATUS) : NULL;
    SERVICE_STATUS_PROCESS status;
    DWORD needed;
    BOOL found = service && QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
                         (BYTE *)&status, sizeof(status), &needed);
    DWORD error = found ? 0 : GetLastError();
    if (service)
        CloseServiceHandle(service);
    if (manager)
        CloseServiceHandle(manager);
    if (!found) {
        if (error == ERROR_SERVICE_DOES_NOT_EXIST)
            snprintf(text, capacity, "Service: not installed\r\n");
        else
            snprintf(text, capacity, "Cannot query service (Windows error %lu).\r\n", (unsigned long)error);
        return (int)error;
    }

    char snapshot[GOODBYEDPI_STATUS_TEXT_CAPACITY] = {0};
    DWORD size = sizeof(snapshot);
    LSTATUS result = RegGetValueA(HKEY_LOCAL_MACHINE, GOODBYEDPI_STATUS_KEY, GOODBYEDPI_STATUS_VALUE,
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, NULL, snapshot, &size);
    char expected_pid[40];
    snprintf(expected_pid, sizeof(expected_pid), GOODBYEDPI_STATUS_PID_FIELD "%lu" GOODBYEDPI_STATUS_LINE_END,
             (unsigned long)status.dwProcessId);
    char expected_exit[40];
    snprintf(expected_exit, sizeof(expected_exit), GOODBYEDPI_STATUS_EXIT_FIELD "%lu" GOODBYEDPI_STATUS_LINE_END,
             (unsigned long)status.dwServiceSpecificExitCode);
    bool current = result == ERROR_SUCCESS && (status.dwCurrentState == SERVICE_STOPPED
        ? (strstr(snapshot, GOODBYEDPI_STATUS_ENGINE_FIELD GOODBYEDPI_STATUS_STOPPED GOODBYEDPI_STATUS_LINE_END) ||
           strstr(snapshot, GOODBYEDPI_STATUS_ENGINE_FIELD GOODBYEDPI_STATUS_FAILED GOODBYEDPI_STATUS_LINE_END)) &&
          strstr(snapshot, expected_exit)
        : status.dwProcessId && strstr(snapshot, expected_pid));
    const char *scope = current && status.dwCurrentState == SERVICE_STOPPED ? "Last run\r\n" : "";
    snprintf(text, capacity, "Service: %s\r\nService Windows exit code: %lu\r\n"
             "Application exit code: %lu\r\n\r\n%s%s", service_state(status.dwCurrentState),
             (unsigned long)status.dwWin32ExitCode, (unsigned long)status.dwServiceSpecificExitCode,
             scope, current ? snapshot : "No engine diagnostics for this service state.\r\n");
    return 0;
}

static DWORD control_service(bool start) {
    SC_HANDLE manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (!manager)
        return GetLastError();
    SC_HANDLE service = OpenServiceA(manager, GOODBYEDPI_SERVICE_NAME, start ? SERVICE_START : SERVICE_STOP);
    DWORD result;
    if (service) {
        SERVICE_STATUS status;
        BOOL success = start ? StartServiceA(service, 0, NULL) : ControlService(service, SERVICE_CONTROL_STOP, &status);
        result = success ? 0 : GetLastError();
        if (result == (start ? ERROR_SERVICE_ALREADY_RUNNING : ERROR_SERVICE_NOT_ACTIVE))
            result = 0;
        CloseServiceHandle(service);
    } else {
        result = GetLastError();
    }
    CloseServiceHandle(manager);
    return result;
}

static void control_from_tray(HWND window, bool start, bool allow_elevation) {
    DWORD result = control_service(start);
    if (result == ERROR_ACCESS_DENIED && allow_elevation) {
        char path[MAX_PATH];
        DWORD length = GetModuleFileNameA(NULL, path, MAX_PATH);
        if (length && length < MAX_PATH) {
            SHELLEXECUTEINFOA request = {
                .cbSize = sizeof(request), .hwnd = window, .lpVerb = "runas", .lpFile = path,
                .lpParameters = start ? "--start-dialog" : "--stop-dialog", .nShow = SW_SHOWNORMAL
            };
            if (ShellExecuteExA(&request) || GetLastError() == ERROR_CANCELLED)
                return;
            result = GetLastError();
        }
    }
    if (result) {
        char message[160];
        snprintf(message, sizeof(message), "Could not %s the service (Windows error %lu).",
                 start ? "start" : "stop", (unsigned long)result);
        MessageBoxA(window, message, "GoodbyeDPI", MB_OK | MB_ICONERROR);
    }
}

static bool set_icon(HWND window, bool show) {
    NOTIFYICONDATAA icon = {
        .cbSize = sizeof(icon), .hWnd = window, .uID = 1, .uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP,
        .uCallbackMessage = TRAY_EVENT, .szTip = "GoodbyeDPI Control"
    };
    if (!show)
        return Shell_NotifyIconA(NIM_DELETE, &icon) != FALSE;
    icon.hIcon = LoadIconA(GetModuleHandleA(NULL), MAKEINTRESOURCEA(1));
    if (!Shell_NotifyIconA(NIM_ADD, &icon))
        return false;
    icon.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconA(NIM_SETVERSION, &icon);
    return true;
}

static void show_status(HWND window) {
    char text[960];
    int result = read_status(text, sizeof(text));
    MessageBoxA(window, text, "GoodbyeDPI status", MB_OK | (result ? MB_ICONWARNING : MB_ICONINFORMATION));
}

static void tray_menu(HWND window) {
    HMENU menu = CreatePopupMenu();
    if (!menu)
        return;
    AppendMenuA(menu, MF_STRING, MENU_STATUS, "Status");
    AppendMenuA(menu, MF_STRING, MENU_START, "Start service");
    AppendMenuA(menu, MF_STRING, MENU_STOP, "Stop service");
    AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuA(menu, MF_STRING, MENU_EXIT, "Exit tray");
    POINT point;
    GetCursorPos(&point);
    SetForegroundWindow(window);
    UINT command = (UINT)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, point.x, point.y, 0, window, NULL);
    DestroyMenu(menu);
    PostMessageA(window, WM_NULL, 0, 0);
    switch (command) {
        case MENU_STATUS: show_status(window); break;
        case MENU_START: control_from_tray(window, true, true); break;
        case MENU_STOP: control_from_tray(window, false, true); break;
        case MENU_EXIT: DestroyWindow(window); break;
    }
}

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    if (message == taskbar_created && taskbar_created) {
        set_icon(window, true);
        return 0;
    }
    switch (message) {
        case TRAY_EVENT:
            switch (LOWORD(lparam)) {
                case NIN_SELECT:
                case NIN_KEYSELECT: show_status(window); break;
                case WM_CONTEXTMENU: tray_menu(window); break;
            }
            return 0;
        case WM_DESTROY:
            set_icon(window, false);
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcA(window, message, wparam, lparam);
    }
}

int main(int argc, char **argv) {
    SetDllDirectoryA("");
    if (argc == 2) {
        if (!strcmp(argv[1], "--status")) {
            char text[960];
            int result = read_status(text, sizeof(text));
            fputs(text, stdout);
            return result;
        }
        if (!strcmp(argv[1], "--start") || !strcmp(argv[1], "--stop")) {
            DWORD result = control_service(!strcmp(argv[1], "--start"));
            if (result)
                fprintf(stderr, "Service control failed (Windows error %lu).\n", (unsigned long)result);
            return (int)result;
        }
        if (!strcmp(argv[1], "--start-dialog") || !strcmp(argv[1], "--stop-dialog")) {
            control_from_tray(NULL, !strcmp(argv[1], "--start-dialog"), false);
            return 0;
        }
    }
    if (argc != 1)
        return ERROR_INVALID_PARAMETER;

    HANDLE instance_lock = CreateMutexA(NULL, FALSE, "Local\\GoodbyeDPI.Control");
    if (!instance_lock)
        return (int)GetLastError();
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(instance_lock);
        return 0;
    }
    HINSTANCE instance = GetModuleHandleA(NULL);
    WNDCLASSA type = {
        .lpfnWndProc = window_proc, .hInstance = instance, .lpszClassName = "GoodbyeDPI.Control"
    };
    taskbar_created = RegisterWindowMessageA("TaskbarCreated");
    if (RegisterClassA(&type)) {
        HWND window = CreateWindowExA(0, type.lpszClassName, "GoodbyeDPI Control", WS_OVERLAPPED,
                                      0, 0, 0, 0, NULL, NULL, instance, NULL);
        if (window && set_icon(window, true)) {
            MSG message;
            while (GetMessageA(&message, NULL, 0, 0) > 0) {
                TranslateMessage(&message);
                DispatchMessageA(&message);
            }
            CloseHandle(instance_lock);
            return 0;
        }
    }
    MessageBoxA(NULL, "Cannot open the GoodbyeDPI tray icon.", "GoodbyeDPI", MB_OK | MB_ICONERROR);
    CloseHandle(instance_lock);
    return 1;
}
