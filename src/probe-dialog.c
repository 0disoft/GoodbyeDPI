#include <windows.h>
#include <commdlg.h>
#include <strsafe.h>
#include <wchar.h>
#include "probe-dialog.h"
#include "probe-report.h"
#include "status.h"

enum { PROBE_TIMER = 1 };

static struct probe_comparison comparison;

struct probe_dialog {
    wchar_t url[PROBE_URL_CAPACITY];
    struct probe_report result;
    probe_read_context read_context;
    HANDLE worker, cancel;
    bool closing;
};

static void format_generation(wchar_t *text, size_t size, uint64_t generation) {
    if (generation)
        StringCchPrintfW(text, size, L"%llu", (unsigned long long)generation);
    else
        StringCchCopyW(text, size, L"unknown");
}

static void format_context(wchar_t *text, size_t size, const wchar_t *label,
                           const struct probe_service_summary *service) {
    wchar_t configured[24], applied[24];
    format_generation(configured, _countof(configured), service->configured_generation);
    format_generation(applied, _countof(applied), service->applied_generation);
    const char *activation = activation_result_name(service->activation);
    StringCchPrintfW(text, size, L"%ls: service %hs, driver %hs, activation %hs\r\n"
        L"Configured generation %ls, applied generation %ls\r\n", label, service_state_name(service->state),
        probe_driver_name(service->driver), activation ? activation : "unknown", configured, applied);
}

static void format_report(wchar_t *text, size_t size, const wchar_t *label, const struct probe_sample *sample) {
    if (!sample->present) {
        StringCchPrintfW(text, size, L"%ls: no result.\r\n", label);
        return;
    }
    wchar_t before[240], after[240];
    format_context(before, _countof(before), L"  At start", &sample->before);
    format_context(after, _countof(after), L"  At end", &sample->after);
    StringCchPrintfW(text, size,
        L"%ls%ls%hs%ls\r\n"
        L"DNS: %hs   TCP: %hs   TLS: %hs   HTTP: %hs\r\n"
        L"HTTP status: %lu   Windows error: %lu   Time: %llu ms\r\n%hs\r\n%ls%ls",
        label, sample->profile[0] ? L" (profile " : L"", sample->profile, sample->profile[0] ? L")" : L"",
        probe_result_name(sample->stages[PROBE_DNS]), probe_result_name(sample->stages[PROBE_TCP]),
        probe_result_name(sample->stages[PROBE_TLS]), probe_result_name(sample->stages[PROBE_HTTP]),
        (unsigned long)sample->http_status, (unsigned long)sample->error,
        (unsigned long long)sample->elapsed_ms, probe_explanation(sample->stages, sample->http_status, sample->error), before, after);
}

static bool same_target(HWND window) {
    wchar_t url[PROBE_URL_CAPACITY];
    if (!comparison.url[0] || !GetDlgItemTextW(window, IDC_PROBE_URL, url, _countof(url)))
        return false;
    return !wcscmp(url, comparison.url);
}

static void show_reports(HWND window) {
    bool matches = same_target(window);
    wchar_t text[1740];
    if (matches) {
        wchar_t first[760], last[760];
        format_report(first, _countof(first), L"Baseline", &comparison.baseline);
        format_report(last, _countof(last), L"Latest", &comparison.latest);
        const wchar_t *summary = probe_comparable(&comparison) ? L"Comparison available." :
            comparison.latest.present && !comparison.latest.stable ?
                L"Comparison unavailable. The service context changed or could not be verified during the latest check." :
                L"Comparison unavailable. A baseline and a completed check are required.";
        StringCchPrintfW(text, _countof(text), L"%ls\r\n\r\n%ls\r\n%ls", summary, first, last);
    } else {
        StringCchCopyW(text, _countof(text),
            L"No check for this URL. To compare policy changes, check the same URL before and after applying the policy.");
    }
    SetDlgItemTextW(window, IDC_PROBE_OUTPUT, text);
    EnableWindow(GetDlgItem(window, IDC_PROBE_BASELINE), matches && comparison.latest.stable);
    EnableWindow(GetDlgItem(window, IDC_PROBE_SAVE), matches);
    EnableWindow(GetDlgItem(window, IDC_PROBE_EXPORT), matches);
}

static void comparison_file(HWND window, WORD action) {
    bool open = action == IDC_PROBE_OPEN, share = action == IDC_PROBE_EXPORT;
    if (!open && !same_target(window))
        return;
    wchar_t path[32768] = L"";
    OPENFILENAMEW picker = {
        .lStructSize = sizeof(picker), .hwndOwner = window, .lpstrFile = path, .nMaxFile = _countof(path),
        .lpstrFilter = share ? L"Support report (*.json)\0*.json\0" :
                              L"GoodbyeDPI comparison (*.gdc)\0*.gdc\0",
        .lpstrDefExt = share ? L"json" : L"gdc",
        .lpstrTitle = open ? L"Open local comparison" :
                      share ? L"Export redacted support report" : L"Save local comparison (includes the URL)",
        .Flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_DONTADDTORECENT | OFN_PATHMUSTEXIST |
            (open ? OFN_FILEMUSTEXIST : OFN_OVERWRITEPROMPT)
    };
    if (!(open ? GetOpenFileNameW(&picker) : GetSaveFileNameW(&picker))) {
        if (CommDlgExtendedError())
            MessageBoxW(window, L"Could not open the file picker.", L"GoodbyeDPI", MB_OK | MB_ICONERROR);
        return;
    }
    DWORD error = open ? probe_comparison_open(path, &comparison) :
                  share ? probe_report_export(path, &comparison) : probe_comparison_save(path, &comparison);
    if (error) {
        wchar_t message[180];
        if (open && error == ERROR_INVALID_DATA)
            StringCchCopyW(message, _countof(message), L"This file is not a supported GoodbyeDPI comparison.");
        else
            StringCchPrintfW(message, _countof(message), L"Could not %ls the file (Windows error %lu).",
                open ? L"open" : share ? L"export" : L"save", (unsigned long)error);
        MessageBoxW(window, message, L"GoodbyeDPI", MB_OK | MB_ICONERROR);
    } else if (open) {
        SetDlgItemTextW(window, IDC_PROBE_URL, comparison.url);
        show_reports(window);
    }
}

static DWORD WINAPI check_connection(void *context) {
    struct probe_dialog *dialog = context;
    probe_run(dialog->url, dialog->cancel, dialog->read_context, &dialog->result);
    return 0;
}

static void start_check(HWND window, struct probe_dialog *dialog) {
    wchar_t url[PROBE_URL_CAPACITY];
    GetDlgItemTextW(window, IDC_PROBE_URL, url, _countof(url));
    if (!probe_valid_url(url)) {
        SetDlgItemTextW(window, IDC_PROBE_OUTPUT,
                       L"Use an HTTP or HTTPS URL with ASCII or URL-encoded text, without credentials or a fragment.");
        return;
    }
    if (!SetTimer(window, PROBE_TIMER, 70, NULL)) {
        SetDlgItemTextW(window, IDC_PROBE_OUTPUT, L"Could not start the connection check.");
        return;
    }
    StringCchCopyW(dialog->url, _countof(dialog->url), url);
    ResetEvent(dialog->cancel);
    dialog->worker = CreateThread(NULL, 0, check_connection, dialog, 0, NULL);
    if (!dialog->worker) {
        KillTimer(window, PROBE_TIMER);
        SetDlgItemTextW(window, IDC_PROBE_OUTPUT, L"Could not start the connection check.");
        return;
    }
    EnableWindow(GetDlgItem(window, IDC_PROBE_URL), FALSE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_CHECK), FALSE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_BASELINE), FALSE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_OPEN), FALSE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_SAVE), FALSE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_EXPORT), FALSE);
    SetDlgItemTextW(window, IDC_PROBE_OUTPUT, L"Checking the specified URL...");
}

static void finish_check(HWND window, struct probe_dialog *dialog) {
    KillTimer(window, PROBE_TIMER);
    CloseHandle(dialog->worker);
    dialog->worker = NULL;
    if (dialog->closing) {
        EndDialog(window, 0);
        return;
    }
    struct probe_sample sample = probe_summarize(&dialog->result);
    if (sample.present) {
        if (wcscmp(dialog->url, comparison.url)) {
            comparison = (struct probe_comparison){0};
            StringCchCopyW(comparison.url, _countof(comparison.url), dialog->url);
        }
        if (!comparison.baseline.present && sample.stable) {
            comparison.baseline = sample;
            comparison.latest = (struct probe_sample){0};
        } else {
            comparison.latest = sample;
        }
    }
    EnableWindow(GetDlgItem(window, IDC_PROBE_URL), TRUE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_CHECK), TRUE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_OPEN), TRUE);
    show_reports(window);
}

static void close_check(HWND window, struct probe_dialog *dialog) {
    if (dialog->worker) {
        dialog->closing = true;
        SetEvent(dialog->cancel);
        EnableWindow(GetDlgItem(window, IDCANCEL), FALSE);
        SetDlgItemTextW(window, IDC_PROBE_OUTPUT, L"Closing the connection check...");
    } else {
        EndDialog(window, 0);
    }
}

static INT_PTR CALLBACK dialog_proc(HWND window, UINT message, WPARAM parameter, LPARAM extra) {
    struct probe_dialog *dialog = (struct probe_dialog *)GetWindowLongPtrW(window, DWLP_USER);
    switch (message) {
        case WM_INITDIALOG:
            dialog = (struct probe_dialog *)extra;
            SetWindowLongPtrW(window, DWLP_USER, (LONG_PTR)dialog);
            SendDlgItemMessageW(window, IDC_PROBE_URL, EM_SETLIMITTEXT, PROBE_URL_CAPACITY - 1, 0);
            SetDlgItemTextW(window, IDC_PROBE_URL, comparison.url);
            show_reports(window);
            return TRUE;
        case WM_COMMAND:
            if (!dialog)
                return FALSE;
            if (LOWORD(parameter) == IDCANCEL) {
                close_check(window, dialog);
                return TRUE;
            }
            if (dialog->worker)
                return FALSE;
            if (LOWORD(parameter) == IDC_PROBE_CHECK && HIWORD(parameter) == BN_CLICKED) {
                start_check(window, dialog);
                return TRUE;
            }
            if (LOWORD(parameter) == IDC_PROBE_BASELINE && HIWORD(parameter) == BN_CLICKED &&
                same_target(window) && comparison.latest.stable) {
                comparison.baseline = comparison.latest;
                comparison.latest = (struct probe_sample){0};
                show_reports(window);
                return TRUE;
            }
            if (HIWORD(parameter) == BN_CLICKED && (LOWORD(parameter) == IDC_PROBE_OPEN ||
                LOWORD(parameter) == IDC_PROBE_SAVE || LOWORD(parameter) == IDC_PROBE_EXPORT)) {
                comparison_file(window, LOWORD(parameter));
                return TRUE;
            }
            if (LOWORD(parameter) == IDC_PROBE_URL && HIWORD(parameter) == EN_CHANGE)
                show_reports(window);
            return FALSE;
        case WM_CLOSE:
            if (dialog)
                close_check(window, dialog);
            return TRUE;
        case WM_TIMER:
            if (dialog && parameter == PROBE_TIMER && dialog->worker && WaitForSingleObject(dialog->worker, 0) == WAIT_OBJECT_0)
                finish_check(window, dialog);
            return TRUE;
        default:
            return FALSE;
    }
}

void probe_show(HWND parent, probe_read_context read_context) {
    struct probe_dialog dialog = {.read_context = read_context, .cancel = CreateEventW(NULL, TRUE, FALSE, NULL)};
    if (!dialog.cancel || DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_PROBE), parent, dialog_proc,
                                          (LPARAM)&dialog) == -1)
        MessageBoxW(parent, L"Could not open the connection check.", L"GoodbyeDPI", MB_OK | MB_ICONERROR);
    if (dialog.worker) {
        SetEvent(dialog.cancel);
        WaitForSingleObject(dialog.worker, INFINITE);
        CloseHandle(dialog.worker);
    }
    if (dialog.cancel)
        CloseHandle(dialog.cancel);
}
