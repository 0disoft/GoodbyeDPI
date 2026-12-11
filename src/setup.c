#include "config.h"
#include <commctrl.h>
#include <shellapi.h>
#include <stdio.h>
#include <wchar.h>
#include <strsafe.h>
#include "diagnostics.h"
#include "json.h"
#include "setup.h"
#include "status.h"

enum { SETUP_PREVIEW = 100, SETUP_RUN, SETUP_INSTALL, SETUP_PROFILE, SETUP_PATH_CAPACITY = 32768 };

struct setup_options {
    struct local_diagnostics diagnostics;
    DWORD service_error;
    SERVICE_STATUS_PROCESS service;
    bool preview, run, install;
};

static struct setup_options get_setup_options(void) {
    struct setup_options options = {0};
    read_local_diagnostics(&options.diagnostics);
    options.service_error = query_service_status(GOODBYEDPI_SERVICE_NAME, &options.service);
    const struct local_diagnostics *files = &options.diagnostics;
    bool engine_ready = !files->engine.error && !files->dll.error && !files->driver.error;
    bool absent = options.service_error == ERROR_SERVICE_DOES_NOT_EXIST;
    options.preview = !files->dll.error;
    options.run = engine_ready && (absent || (!options.service_error && options.service.dwCurrentState == SERVICE_STOPPED));
    options.install = engine_ready && !files->manager.error && !files->manifest.error && absent;
    return options;
}

bool setup_first_run(void) {
    const struct setup_options options = get_setup_options();
    return options.install;
}

void setup_print_json(void) {
    const struct setup_options options = get_setup_options();
    printf("{\"schema_version\":1,\"service_query_error\":%lu,\"service_state_code\":%lu,"
           "\"actions\":{\"preview\":%s,\"run_once\":%s,\"install\":%s}}\n",
           (unsigned long)options.service_error, (unsigned long)options.service.dwCurrentState,
           json_bool(options.preview), json_bool(options.run), json_bool(options.install));
}

static bool load_preview_library(void) {
    static bool loaded;
    if (!loaded)
        loaded = divert_load();
    return loaded;
}

int setup_preview_config(int argc, char *argv[]) {
    if (!load_preview_library()) {
        fputs("Cannot load a compatible WinDivert.dll beside goodbyedpi-control.exe.\n", stderr);
        return ERROR_DRIVER_OPEN;
    }
    struct app_config config;
    int code = config_load(&config, argc, argv);
    if (!code)
        config_print_preview(&config);
    config_release(&config);
    return code;
}

static void show_preview(HWND parent, enum builtin_profile_id selected) {
    if (!load_preview_library()) {
        MessageBoxW(parent, L"WinDivert.dll could not be loaded. Extract the matching GoodbyeDPI ZIP first.",
                    L"Configuration check", MB_OK | MB_ICONERROR);
        return;
    }
    struct app_config config;
    const struct builtin_profile *profile = &builtin_profiles[selected];
    char *arguments[] = {"goodbyedpi-control", "--preview-config", (char *)profile->arguments[0],
                         (char *)profile->arguments[1], NULL};
    int code = config_load(&config, profile->arguments[1] ? 4 : 3, arguments);
    wchar_t detail[540];
    if (code) {
        StringCchPrintfW(detail, _countof(detail), L"The selected profile did not validate (exit code %d).", code);
    } else {
        StringCchPrintfW(detail, _countof(detail),
            L"Profile: %hs (%hs)\r\n\r\nHTTP split: %u bytes\r\nHTTPS split: %u bytes\r\n"
            L"QUIC blocking: %ls\r\nDNS redirection: %ls\r\n\r\n"
            L"The configuration and filters validated successfully. No service or filter was started.",
            profile->label, profile->arguments[0],
            config.http_fragment_size, config.https_fragment_size, config.do_block_quic ? L"on" : L"off",
            config.do_dnsv4_redirect || config.do_dnsv6_redirect ? L"on" : L"off");
    }
    config_release(&config);
    MessageBoxW(parent, detail, L"Configuration check", MB_OK | (code ? MB_ICONERROR : MB_ICONINFORMATION));
}

static HRESULT CALLBACK install_progress(HWND window, UINT event, WPARAM parameter, LPARAM extra, LONG_PTR context) {
    (void)extra;
    HANDLE process = (HANDLE)context;
    if (event == TDN_CREATED)
        SendMessageW(window, TDM_SET_PROGRESS_BAR_MARQUEE, TRUE, 0);
    if (event == TDN_TIMER && WaitForSingleObject(process, 0) != WAIT_TIMEOUT)
        SendMessageW(window, TDM_CLICK_BUTTON, IDCLOSE, 0);
    if (event == TDN_BUTTON_CLICKED && parameter == IDCLOSE && WaitForSingleObject(process, 0) == WAIT_TIMEOUT)
        return S_FALSE;
    return S_OK;
}

static DWORD wait_for_install(HWND parent, HANDLE process, bool graphical) {
    if (graphical) {
        TASKDIALOGCONFIG dialog = {
            .cbSize = sizeof(dialog), .hwndParent = parent,
            .dwFlags = TDF_CALLBACK_TIMER | TDF_SHOW_MARQUEE_PROGRESS_BAR,
            .dwCommonButtons = TDCBF_CLOSE_BUTTON, .pszWindowTitle = L"GoodbyeDPI setup",
            .pszMainInstruction = L"Installing the service",
            .pszContent = L"Windows is validating the package and starting the service. "
                          L"Review any publisher prompt in the PowerShell window.",
            .pfCallback = install_progress, .lpCallbackData = (LONG_PTR)process
        };
        TaskDialogIndirect(&dialog, NULL, NULL, NULL);
    }
    DWORD result;
    if (WaitForSingleObject(process, INFINITE) != WAIT_OBJECT_0 || !GetExitCodeProcess(process, &result))
        return GetLastError();
    return result;
}

DWORD setup_launch(HWND parent, bool install, bool graphical, enum builtin_profile_id selected, bool allow_unsigned) {
    const struct setup_options options = get_setup_options();
    if (options.service_error && options.service_error != ERROR_SERVICE_DOES_NOT_EXIST)
        return options.service_error;
    if (!(install ? options.install : options.run)) {
        if (!options.service_error && (install || options.service.dwCurrentState != SERVICE_STOPPED))
            return install ? ERROR_SERVICE_EXISTS : ERROR_SERVICE_ALREADY_RUNNING;
        return ERROR_FILE_NOT_FOUND;
    }
    wchar_t directory[SETUP_PATH_CAPACITY], program[SETUP_PATH_CAPACITY], arguments[SETUP_PATH_CAPACITY];
    DWORD size = GetModuleFileNameW(NULL, directory, _countof(directory));
    if (!size || size >= _countof(directory))
        return ERROR_INSUFFICIENT_BUFFER;
    wchar_t *leaf = wcsrchr(directory, L'\\');
    if (!leaf)
        return ERROR_PATH_NOT_FOUND;
    // Keep the root backslash when the bundle is extracted directly to a drive.
    leaf[1] = L'\0';
    const struct builtin_profile *profile = &builtin_profiles[selected];
    const wchar_t *parameters = NULL;
    if (install) {
        wchar_t system[MAX_PATH];
        UINT length = GetSystemDirectoryW(system, _countof(system));
        if (!length || length >= _countof(system) ||
            FAILED(StringCchPrintfW(program, _countof(program), L"%ls\\WindowsPowerShell\\v1.0\\powershell.exe", system)) ||
            FAILED(StringCchPrintfW(arguments, _countof(arguments),
                L"-NoProfile -ExecutionPolicy RemoteSigned -File \"%lsmanage.ps1\" -Action Install -Profile %hs%ls",
                directory, profile->name, allow_unsigned ? L" -AllowUnsigned" : L"")))
            return ERROR_INSUFFICIENT_BUFFER;
        parameters = arguments;
    } else if (FAILED(StringCchPrintfW(program, _countof(program), L"%lsgoodbyedpi.exe", directory))) {
        return ERROR_INSUFFICIENT_BUFFER;
    } else if (selected != BUILTIN_DEFAULT) {
        if (FAILED(StringCchPrintfW(arguments, _countof(arguments), L"%hs %hs",
                                   profile->arguments[0], profile->arguments[1])))
            return ERROR_INSUFFICIENT_BUFFER;
        parameters = arguments;
    }
    SHELLEXECUTEINFOW request = {
        .cbSize = sizeof(request), .fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        .hwnd = parent, .lpVerb = options.diagnostics.elevated ? NULL : L"runas",
        .lpFile = program, .lpDirectory = directory,
        .lpParameters = parameters, .nShow = SW_SHOWNORMAL
    };
    if (!ShellExecuteExW(&request))
        return GetLastError();
    if (!request.hProcess)
        return ERROR_INVALID_HANDLE;
    DWORD result = install ? wait_for_install(parent, request.hProcess, graphical) : ERROR_SUCCESS;
    CloseHandle(request.hProcess);
    return result;
}

static HRESULT CALLBACK enable_actions(HWND window, UINT event, WPARAM parameter, LPARAM extra, LONG_PTR context) {
    (void)parameter;
    (void)extra;
    if (event == TDN_CREATED) {
        const struct setup_options *options = (const struct setup_options *)context;
        SendMessageW(window, TDM_ENABLE_BUTTON, SETUP_PREVIEW, options->preview);
        SendMessageW(window, TDM_ENABLE_BUTTON, SETUP_RUN, options->run);
        SendMessageW(window, TDM_ENABLE_BUTTON, SETUP_INSTALL, options->install);
    }
    return S_OK;
}

static enum builtin_profile_id choose_profile(HWND parent, enum builtin_profile_id selected) {
    wchar_t labels[BUILTIN_PROFILE_COUNT][96];
    TASKDIALOG_BUTTON choices[BUILTIN_PROFILE_COUNT];
    for (int i = 0; i < BUILTIN_PROFILE_COUNT; ++i) {
        StringCchPrintfW(labels[i], _countof(labels[i]), L"%hs", builtin_profiles[i].label);
        choices[i] = (TASKDIALOG_BUTTON){100 + i, labels[i]};
    }
    const TASKDIALOGCONFIG dialog = {
        .cbSize = sizeof(dialog), .hwndParent = parent, .dwFlags = TDF_USE_COMMAND_LINKS,
        .dwCommonButtons = TDCBF_CANCEL_BUTTON, .pszWindowTitle = L"GoodbyeDPI profile",
        .pszMainInstruction = L"Choose a connection profile",
        .pszContent = L"TCP compatibility blocks QUIC independently of domain lists. Keep HTTP/3 leaves QUIC enabled.",
        .cButtons = _countof(choices), .pButtons = choices, .nDefaultButton = 100 + (int)selected
    };
    int button;
    if (SUCCEEDED(TaskDialogIndirect(&dialog, &button, NULL, NULL)) &&
        button >= 100 && button < 100 + BUILTIN_PROFILE_COUNT)
        return (enum builtin_profile_id)(button - 100);
    return selected;
}

void setup_show(HWND parent) {
    const TASKDIALOG_BUTTON actions[] = {
        {SETUP_PROFILE, L"Choose profile\nSwitch between TCP compatibility and keeping HTTP/3."},
        {SETUP_PREVIEW, L"Check settings\nValidate the selected profile without elevation."},
        {SETUP_RUN, L"Run once\nOpen the portable engine in a console. Close it to stop. No service is installed."},
        {SETUP_INSTALL, L"Install service\nVerify the package and publisher, then install a service you can manage from the tray."}
    };
    enum builtin_profile_id selected = BUILTIN_DEFAULT;
    for (;;) {
        const struct setup_options options = get_setup_options();
        const struct local_diagnostics *files = &options.diagnostics;
        wchar_t detail[850];
        const wchar_t *service = options.service_error == ERROR_SERVICE_DOES_NOT_EXIST ? L"No service is installed."
            : options.service_error ? L"The service state could not be checked."
            : options.service.dwCurrentState == SERVICE_STOPPED ? L"The installed service is stopped."
            : L"The service already exists. Use the tray to manage it.";
        const wchar_t *portable = options.run ? L"Run once requires administrator approval to open WinDivert."
            : L"Run once needs the engine, driver and library, and any installed service must be stopped.";
        const wchar_t *managed = options.install ? L"Service installation requires administrator approval and a trusted publisher."
            : L"Service installation needs a complete release package and no existing GoodbyeDPI service.";
        StringCchPrintfW(detail, _countof(detail), L"%ls\r\nProfile: %hs\r\n\r\nWindows: %hs\r\nEngine: %hs\r\n"
            L"WinDivert library: %hs\r\nNative driver: %hs\r\nInstaller: %hs\r\n\r\n%ls\r\n%ls",
            service, builtin_profiles[selected].label, files->architecture, files->engine.state, files->dll.state, files->driver.state,
            files->manager.error ? files->manager.state : files->manifest.state, portable, managed);
        TASKDIALOGCONFIG dialog = {
            .cbSize = sizeof(dialog), .hwndParent = parent, .dwFlags = TDF_USE_COMMAND_LINKS,
            .dwCommonButtons = TDCBF_CLOSE_BUTTON, .pszWindowTitle = L"GoodbyeDPI setup",
            .pszMainInstruction = L"How do you want to use GoodbyeDPI?", .pszContent = detail,
            .cButtons = _countof(actions), .pButtons = actions, .nDefaultButton = SETUP_PREVIEW,
            .pfCallback = enable_actions, .lpCallbackData = (LONG_PTR)&options
        };
        int button;
        if (FAILED(TaskDialogIndirect(&dialog, &button, NULL, NULL))) {
            MessageBoxW(parent, L"Could not open the setup window.", L"GoodbyeDPI setup", MB_OK | MB_ICONERROR);
            return;
        }
        if (button == SETUP_PROFILE) {
            selected = choose_profile(parent, selected);
            continue;
        }
        if (button == SETUP_PREVIEW) {
            show_preview(parent, selected);
            continue;
        }
        if (button != SETUP_RUN && button != SETUP_INSTALL)
            return;
        DWORD result = setup_launch(parent, button == SETUP_INSTALL, true, selected, false);
        if (result == ERROR_CANCELLED)
            continue;
        if (result) {
            StringCchPrintfW(detail, _countof(detail), L"The selected action failed (error %lu). "
                L"Check the extracted files and use the status command to see the service state.", (unsigned long)result);
            MessageBoxW(parent, detail, L"GoodbyeDPI setup", MB_OK | MB_ICONERROR);
        } else if (button == SETUP_INSTALL) {
            MessageBoxW(parent, L"The service is installed and running. Use the tray to view status or review policy changes.",
                        L"GoodbyeDPI setup", MB_OK | MB_ICONINFORMATION);
        }
        return;
    }
}
