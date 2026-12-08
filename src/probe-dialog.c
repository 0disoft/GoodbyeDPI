#include "probe.h"
#include <strsafe.h>
#include <wchar.h>
#include "probe-dialog.h"

enum { PROBE_TIMER = 1 };

struct comparison {
    wchar_t url[PROBE_URL_CAPACITY];
    struct probe_report report;
};

static struct comparison baseline;

struct probe_dialog {
    struct comparison latest;
    probe_read_context read_context;
    HANDLE worker, cancel;
    bool closing;
};

static void format_report(wchar_t *text, size_t size, const wchar_t *label, const struct probe_report *report) {
    const struct probe_context *context = &report->before;
    StringCchPrintfW(text, size,
        L"%ls: managed service %hs, profile %hs (%hs)%ls\r\n"
        L"DNS: %hs   TCP: %hs   TLS: %hs   HTTP: %hs\r\n"
        L"HTTP status: %lu   Windows error: %lu   Time: %llu ms\r\n",
        label, context->service_state, context->profile[0] ? context->profile : "unknown",
        context->profile_source ? context->profile_source : "unconfirmed",
        probe_context_stable(report) ? L"" : L" (service changed during check)",
        probe_result_name(report->stages[PROBE_DNS]), probe_result_name(report->stages[PROBE_TCP]),
        probe_result_name(report->stages[PROBE_TLS]), probe_result_name(report->stages[PROBE_HTTP]),
        (unsigned long)report->http_status, (unsigned long)report->error, (unsigned long long)report->elapsed_ms);
}

static bool same_target(HWND window, const struct comparison *comparison) {
    wchar_t url[PROBE_URL_CAPACITY];
    if (!comparison->url[0] || !GetDlgItemTextW(window, IDC_PROBE_URL, url, _countof(url)))
        return false;
    return !wcscmp(url, comparison->url);
}

static void show_reports(HWND window, const struct probe_dialog *dialog) {
    wchar_t first[480], last[480], text[1260];
    if (same_target(window, &baseline))
        format_report(first, _countof(first), L"Baseline", &baseline.report);
    else
        StringCchCopyW(first, _countof(first), L"No baseline for this URL.\r\n");
    if (same_target(window, &dialog->latest))
        format_report(last, _countof(last), L"Latest", &dialog->latest.report);
    else
        last[0] = L'\0';
    StringCchPrintfW(text, _countof(text),
        L"%ls\r\n%ls\r\nDirect TCP via WinHTTP. Browser proxies and HTTP/3 are outside this check. "
        L"A connection error does not identify censorship.\r\n\r\n"
        L"To compare profiles, close this window, change the profile, then reopen it and check the same URL.", first, last);
    SetDlgItemTextW(window, IDC_PROBE_OUTPUT, text);
    EnableWindow(GetDlgItem(window, IDC_PROBE_BASELINE), same_target(window, &dialog->latest) &&
                 dialog->latest.report.error != ERROR_CANCELLED && probe_context_stable(&dialog->latest.report));
}

static DWORD WINAPI check_connection(void *context) {
    struct probe_dialog *dialog = context;
    probe_run(dialog->latest.url, dialog->cancel, dialog->read_context, &dialog->latest.report);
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
    StringCchCopyW(dialog->latest.url, _countof(dialog->latest.url), url);
    ResetEvent(dialog->cancel);
    dialog->worker = CreateThread(NULL, 0, check_connection, dialog, 0, NULL);
    if (!dialog->worker) {
        dialog->latest.url[0] = L'\0';
        KillTimer(window, PROBE_TIMER);
        SetDlgItemTextW(window, IDC_PROBE_OUTPUT, L"Could not start the connection check.");
        return;
    }
    EnableWindow(GetDlgItem(window, IDC_PROBE_URL), FALSE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_CHECK), FALSE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_BASELINE), FALSE);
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
    if (dialog->latest.report.error != ERROR_CANCELLED && probe_context_stable(&dialog->latest.report) &&
        !same_target(window, &baseline))
        baseline = dialog->latest;
    EnableWindow(GetDlgItem(window, IDC_PROBE_URL), TRUE);
    EnableWindow(GetDlgItem(window, IDC_PROBE_CHECK), TRUE);
    show_reports(window, dialog);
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
            SetDlgItemTextW(window, IDC_PROBE_URL, baseline.url);
            show_reports(window, dialog);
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
                same_target(window, &dialog->latest) && probe_context_stable(&dialog->latest.report)) {
                baseline = dialog->latest;
                show_reports(window, dialog);
                return TRUE;
            }
            if (LOWORD(parameter) == IDC_PROBE_URL && HIWORD(parameter) == EN_CHANGE)
                show_reports(window, dialog);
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
