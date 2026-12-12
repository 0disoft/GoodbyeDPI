#include "policy-editor.h"
#include "control-status.h"
#include "probe.h"
#include "dashboard.h"
#include "divert.h"
#include "managed-profiles.h"
#include "setup.h"
#include "version.h"
#include <commdlg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct workspace {
    struct policy_set draft;
    HANDLE worker;
    volatile LONG cancel;
    size_t analyzed;
    struct rule_analysis analysis[POLICY_LIMIT];
    struct managed_policy installed;
    probe_read_context read_context;
    HANDLE operation, network;
    char task[80];
    char folder[MAX_PATH];
    bool dirty, managed;
};

// The worker borrows immutable rules. Join before moving or freeing any rule.
static void invalidate_analysis(struct workspace *ws, size_t from) {
    if (ws->worker) {
        InterlockedExchange(&ws->cancel, 1);
        WaitForSingleObject(ws->worker, INFINITE);
        CloseHandle(ws->worker);
        ws->worker = NULL;
        InterlockedExchange(&ws->cancel, 0);
    }
    if (ws->analyzed > from)
        ws->analyzed = from;
}

static DWORD WINAPI analyze_remaining(void *data) {
    struct workspace *ws = data;
    while (ws->analyzed < ws->draft.count) {
        size_t i = ws->analyzed;
        struct rule_analysis result = analyze_rule(&ws->draft, i, ws->analysis, &ws->cancel);
        if (InterlockedCompareExchange(&ws->cancel, 0, 0))
            break;
        ws->analysis[i] = result;
        ++ws->analyzed;
    }
    return 0;
}

static void update_analysis(HWND window, struct workspace *ws) {
    const struct policy_set *draft = &ws->draft;
    if (ws->worker) {
        if (WaitForSingleObject(ws->worker, 0) != WAIT_OBJECT_0)
            return;
        CloseHandle(ws->worker);
        ws->worker = NULL;
    }
    if (ws->analyzed < draft->count) {
        ws->worker = CreateThread(NULL, 0, analyze_remaining, ws, 0, NULL);
        if (ws->worker) {
            SetDlgItemTextA(window, D_ISSUES, "Analyzing rules...");
            SetTimer(window, 2, 50, NULL);
            return;
        }
        analyze_remaining(ws);
    }
    KillTimer(window, 2);
    char warnings[POLICY_LIMIT * 320] = "";
    for (size_t i = 0; i < draft->count; ++i) {
        const struct policy_rule *rule = &draft->rules[i];
        struct rule_analysis a = ws->analysis[i];
        if (a.empty || a.earlier)
            snprintf(warnings + strlen(warnings), sizeof(warnings) - strlen(warnings), "%s: %s%s\r\n",
                rule->id, a.empty ? "all included domains excluded" :
                a.shadowed ? "fully shadowed by earlier rules, including " : "overlaps ",
                a.earlier ? a.earlier : "");
        if (a.duplicates)
            snprintf(warnings + strlen(warnings), sizeof(warnings) - strlen(warnings),
                "%s: %u duplicate domain entries merged\r\n", rule->id, (unsigned)a.duplicates);
    }
    SetDlgItemTextA(window, D_ISSUES, *warnings ? warnings : draft->count ?
        "No rule conflicts detected." : "No rules yet. The unmatched mode applies to all traffic.");
}

struct editing {
    struct workspace *ws;
    struct policy_set *draft;
    size_t index;
};

static void combo(HWND window, int id, const char *const *values, int count, int selected) {
    for (int i = 0; i < count; ++i)
        SendDlgItemMessageA(window, id, CB_ADDSTRING, 0, (LPARAM)values[i]);
    SendDlgItemMessageA(window, id, CB_SETCURSEL, (WPARAM)selected, 0);
}

static int selection(HWND window, int id) {
    return (int)SendDlgItemMessageA(window, id, id == D_RULES ? LB_GETCURSEL : CB_GETCURSEL, 0, 0);
}

static INT_PTR CALLBACK trace_proc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    if (message == WM_INITDIALOG) {
        SetWindowLongPtrW(window, DWLP_USER, lp);
        const char *protocols[] = {"HTTP", "TLS"};
        combo(window, T_PROTOCOL, protocols, 2, 0);
        SendDlgItemMessageW(window, T_HOST, EM_SETLIMITTEXT, 512, 0);
        return TRUE;
    }
    if (message != WM_COMMAND)
        return FALSE;
    if (LOWORD(wp) == IDCANCEL) {
        EndDialog(window, IDCANCEL);
        return TRUE;
    }
    if (LOWORD(wp) == T_HOST || LOWORD(wp) == T_PROTOCOL) {
        SetDlgItemTextA(window, T_RESULT, "");
        return TRUE;
    }
    if (LOWORD(wp) != IDOK)
        return FALSE;
    const struct policy_set *draft = (const struct policy_set *)GetWindowLongPtrW(window, DWLP_USER);
    char host[513], output[128 * (POLICY_LIMIT + 1)];
    int size = GetDlgItemTextA(window, T_HOST, host, sizeof(host));
    enum policy_protocol protocol = selection(window, T_PROTOCOL) ? POLICY_TLS : POLICY_HTTP;
    struct policy_trace trace = policy_trace_host(draft, protocol, (struct text_span){host, (size_t)size});
    if (strcmp(trace.host_status, "valid")) {
        SetDlgItemTextA(window, T_RESULT, "Enter a valid ASCII host name.");
        return TRUE;
    }
    snprintf(output, sizeof(output), "Decision: %s   /   %s\r\n\r\n",
        trace.selected ? trace.selected->id : "Unmatched default",
        mode_name(trace.selected ? trace.selected->mode : draft->unmatched));
    for (size_t i = 0; i < trace.count; ++i) {
        const struct policy_rule *rule = &draft->rules[i];
        const char *why = trace.reasons[i];
        size_t used = strlen(output);
        snprintf(output + used, sizeof(output) - used, "%u   %s   -   %s\r\n", rule->priority, rule->id,
            !strcmp(why, "selected") ? "First matching rule" : !strcmp(why, "excluded") ? "Excluded" :
            !strcmp(why, "protocol_mismatch") ? "Different protocol" : "Outside include list");
    }
    SetDlgItemTextA(window, T_RESULT, output);
    return TRUE;
}

static bool fill_list(HWND window, int id, const struct domain_list *list) {
    SendDlgItemMessageA(window, id, EM_SETLIMITTEXT, 18000000, 0);
    size_t size = 1;
    for (size_t i = 0; i < list->count; ++i)
        size += strlen(list->names[i]) + 2;
    char *lines = calloc(size, 1);
    if (!lines)
        return false;
    char *cursor = lines;
    for (size_t i = 0; i < list->count; ++i) {
        size_t length = strlen(list->names[i]);
        memcpy(cursor, list->names[i], length);
        cursor += length;
        *cursor++ = '\r';
        *cursor++ = '\n';
    }
    bool ok = SetDlgItemTextA(window, id, lines) &&
        (size_t)GetWindowTextLengthA(GetDlgItem(window, id)) == size - 1;
    free(lines);
    return ok;
}

static bool read_list(HWND window, int id, struct domain_list *list) {
    HWND edit = GetDlgItem(window, id);
    int size = GetWindowTextLengthW(edit);
    wchar_t *wide = calloc((size_t)size + 1, sizeof(*wide));
    if (!wide)
        return false;
    bool ok = GetWindowTextW(edit, wide, size + 1) == size;
    char line[1025];
    size_t used = 0;
    for (int i = 0; ok && i <= size; ++i) {
        if (wide[i] == '\r' || wide[i] == '\n' || !wide[i]) {
            if (used && !domain_list_append(list, (struct text_span){line, used}))
                ok = false;
            used = 0;
        } else if (wide[i] > 127 || used >= sizeof(line) - 1) {
            ok = false;
        } else if (used || (wide[i] != ' ' && wide[i] != '\t')) {
            line[used++] = (char)wide[i];
        }
    }
    free(wide);
    return ok && (id == R_EXCLUDE || list->count);
}

static const char *read_rule(HWND window, const struct editing *edit, struct policy_rule *rule) {
    wchar_t id[PROFILE_NAME_MAX + 2];
    UINT n = GetDlgItemTextW(window, R_NAME, id, _countof(id));
    if (n > PROFILE_NAME_MAX)
        return "Rule ID is too long.";
    for (UINT i = 0; i < n; ++i)
        rule->id[i] = id[i] < 128 ? (char)id[i] : '?';
    if (!policy_valid_id(rule->id))
        return "Enter a unique ID using letters, numbers, hyphens and underscores.";
    for (size_t i = 0; i < edit->draft->count; ++i)
        if (i != edit->index && !_stricmp(rule->id, edit->draft->rules[i].id))
            return "This rule ID is already in use.";
    rule->mode = (enum policy_mode)selection(window, R_MODE);
    rule->protocol = (enum policy_protocol)(selection(window, R_PROTOCOL) + 1);
    if (rule->mode == POLICY_HTTP_HOST_CASE && rule->protocol != POLICY_HTTP)
        return "The http-host-case mode requires HTTP.";
    if (!read_list(window, R_INCLUDE, &rule->domains.include))
        return "Enter at least one valid include domain, one per line.";
    if (!read_list(window, R_EXCLUDE, &rule->domains.exclude))
        return "Check the exclude domains. Use one domain per line.";
    return NULL;
}

static INT_PTR CALLBACK rule_proc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    struct editing *edit = (struct editing *)GetWindowLongPtrW(window, DWLP_USER);
    if (message == WM_INITDIALOG) {
        edit = (struct editing *)lp;
        SetWindowLongPtrW(window, DWLP_USER, lp);
        struct policy_rule *rule = &edit->draft->rules[edit->index];
        SendDlgItemMessageA(window, R_NAME, EM_SETLIMITTEXT, PROFILE_NAME_MAX, 0);
        SetDlgItemTextA(window, R_NAME, rule->id);
        const char *protocols[] = {"HTTP", "TLS", "Both"};
        const char *modes[] = {"inherit", "pass", "http-host-case"};
        combo(window, R_PROTOCOL, protocols, 3, rule->protocol ? (int)rule->protocol - 1 : 2);
        combo(window, R_MODE, modes, 3, (int)rule->mode);
        if (!fill_list(window, R_INCLUDE, &rule->domains.include) ||
            !fill_list(window, R_EXCLUDE, &rule->domains.exclude)) {
            MessageBoxA(window, "Cannot display the complete domain list.", "Policy rule", MB_ICONERROR);
            EndDialog(window, IDCANCEL);
        }
        return TRUE;
    }
    if (message == WM_COMMAND && LOWORD(wp) == IDCANCEL) {
        EndDialog(window, IDCANCEL);
        return TRUE;
    }
    if (message == WM_COMMAND && (HIWORD(wp) == EN_CHANGE || HIWORD(wp) == CBN_SELCHANGE)) {
        SetTimer(window, 1, 250, NULL);
        return TRUE;
    }
    if (message == WM_TIMER || (message == WM_COMMAND && LOWORD(wp) == IDOK)) {
        KillTimer(window, 1);
        struct policy_rule rule = {0};
        const char *error = read_rule(window, edit, &rule);
        SetDlgItemTextA(window, R_ERROR, error ? error : "Valid rule");
        if (!error && message == WM_COMMAND) {
            domain_policy_sort(&rule.domains);
            struct policy_rule *slot = &edit->draft->rules[edit->index];
            rule.priority = slot->priority;
            invalidate_analysis(edit->ws, edit->index);
            domain_policy_clear(&slot->domains);
            *slot = rule;
            EndDialog(window, IDOK);
        } else {
            domain_policy_clear(&rule.domains);
        }
        return TRUE;
    }
    return FALSE;
}

static void enable(HWND window, int id, bool enabled) {
    EnableWindow(GetDlgItem(window, id), enabled);
}

static void update_selection(HWND window, const struct workspace *ws) {
    int row = selection(window, D_RULES);
    enable(window, D_ADD, ws->draft.count < POLICY_LIMIT);
    enable(window, D_EDIT, row >= 0);
    enable(window, D_REMOVE, row >= 0);
    enable(window, D_UP, row > 0);
    enable(window, D_DOWN, row >= 0 && row + 1 < (int)ws->draft.count);
}

static void render(HWND window, struct workspace *ws, int row) {
    struct policy_set *draft = &ws->draft;
    SetDlgItemTextA(window, D_PATH, ws->dirty ? "Unsaved changes. Save a copy before applying." :
        *ws->folder ? ws->folder : "New draft. Save a copy before applying.");
    SendDlgItemMessageA(window, D_PRESET, CB_SETCURSEL, draft->preset, 0);
    SendDlgItemMessageA(window, D_DEFAULT, CB_SETCURSEL, draft->unmatched, 0);
    CheckDlgButton(window, D_OBSERVE, draft->base.observe_tls ? BST_CHECKED : BST_UNCHECKED);
    SendDlgItemMessageA(window, D_RULES, LB_RESETCONTENT, 0, 0);
    HWND list = GetDlgItem(window, D_RULES);
    HDC dc = GetDC(list);
    HFONT font = (HFONT)SendMessageW(list, WM_GETFONT, 0, 0);
    HGDIOBJ old = dc && font ? SelectObject(dc, font) : NULL;
    LONG extent = 0;
    for (size_t i = 0; i < draft->count; ++i) {
        const struct policy_rule *rule = &draft->rules[i];
        char line[240];
        snprintf(line, sizeof(line), "%u    %s    /    %s    /    %s    (%u in, %u out)",
            rule->priority, rule->id, rule_protocol(rule->protocol), mode_name(rule->mode),
            (unsigned)rule->domains.include.count, (unsigned)rule->domains.exclude.count);
        SIZE bounds;
        if (dc && GetTextExtentPoint32A(dc, line, (int)strlen(line), &bounds) && bounds.cx > extent)
            extent = bounds.cx;
        SendDlgItemMessageA(window, D_RULES, LB_ADDSTRING, 0, (LPARAM)line);
    }
    if (old)
        SelectObject(dc, old);
    if (dc)
        ReleaseDC(list, dc);
    SendDlgItemMessageA(window, D_RULES, LB_SETHORIZONTALEXTENT, (WPARAM)(extent + 8), 0);
    if (row >= 0)
        SendDlgItemMessageA(window, D_RULES, LB_SETCURSEL, (WPARAM)row, 0);
    update_analysis(window, ws);
    update_selection(window, ws);
}

static bool discard(HWND window, const struct workspace *ws) {
    return !ws->dirty || MessageBoxA(window, "Discard unsaved changes?", "Policy workspace",
        MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES;
}

static void file_action(HWND window, struct workspace *ws, int action) {
    bool save = action == D_SAVE;
    if (!save && !discard(window, ws))
        return;
    char path[MAX_PATH] = "";
    if (action != D_NEW) {
        if (!divert.open && !divert_load()) {
            MessageBoxA(window, "Extract the matching WinDivert.dll beside the controller.", "Policy", MB_ICONERROR);
            return;
        }
        OPENFILENAMEA dialog = {
            .lStructSize = sizeof(dialog), .hwndOwner = window, .lpstrFile = path, .nMaxFile = MAX_PATH,
            .lpstrFilter = save ? "New policy folder\0*.*\0" : "Policy files\0*.ini\0",
            .lpstrTitle = save ? "Enter a NEW folder name for the policy copy" : "Open policy.ini",
            .Flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY |
                     (save ? OFN_NOTESTFILECREATE : OFN_FILEMUSTEXIST)
        };
        if (!(save ? GetSaveFileNameA(&dialog) : GetOpenFileNameA(&dialog)))
            return;
    }
    if (save) {
        if (!save_policy_copy(&ws->draft, path)) {
            MessageBoxA(window, "Cannot create and validate this copy. Choose a new, writable folder name.",
                        "Policy", MB_ICONERROR);
            return;
        }
        strcpy(ws->folder, path);
    } else {
        struct policy_set *loaded = calloc(1, sizeof(*loaded));
        if (!loaded)
            return;
        if (action == D_OPEN && (policy_load(loaded, path) || loaded->imported_profile[0])) {
            policy_release(loaded);
            free(loaded);
            MessageBoxA(window, "Select a valid native v3 policy. Imported profiles use the existing profile tools.",
                        "Policy", MB_ICONERROR);
            return;
        }
        invalidate_analysis(ws, 0);
        policy_release(&ws->draft);
        ws->draft = *loaded;
        free(loaded);
        ws->folder[0] = 0;
        char *leaf = strrchr(path, '\\');
        if (leaf && !_stricmp(leaf + 1, "policy.ini")) {
            *leaf = 0;
            strcpy(ws->folder, path);
        }
    }
    ws->dirty = false;
    render(window, ws, ws->draft.count ? 0 : -1);
}

static void change_rule(HWND window, struct workspace *ws, int action) {
    struct policy_set *draft = &ws->draft;
    int row = selection(window, D_RULES);
    if (action == D_ADD)
        row = (int)draft->count;
    if (row < 0 || row >= POLICY_LIMIT || (action != D_ADD && row >= (int)draft->count))
        return;
    struct policy_rule *rule = &draft->rules[row];
    if (action == D_ADD || action == D_EDIT) {
        struct editing edit = {ws, draft, (size_t)row};
        if (DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_RULE), window,
                            rule_proc, (LPARAM)&edit) != IDOK)
            return;
        if (action == D_ADD) {
            ++draft->count;
            if (!row || draft->rules[row - 1].priority < 9999)
                rule->priority = row ? draft->rules[row - 1].priority + 1 : 10;
            else
                for (unsigned i = 0; i < draft->count; ++i)
                    draft->rules[i].priority = (i + 1) * 10;
        }
    } else if (action == D_REMOVE) {
        if (MessageBoxA(window, "Remove this rule from the draft?", "Policy", MB_YESNO | MB_DEFBUTTON2) != IDYES)
            return;
        invalidate_analysis(ws, (size_t)row);
        domain_policy_clear(&rule->domains);
        --draft->count;
        memmove(rule, rule + 1, (draft->count - (size_t)row) * sizeof(*rule));
        draft->rules[draft->count] = (struct policy_rule){0};
        if (row == (int)draft->count)
            --row;
    } else {
        int next = row + (action == D_UP ? -1 : 1);
        if (next < 0 || next >= (int)draft->count)
            return;
        invalidate_analysis(ws, (size_t)(row < next ? row : next));
        struct policy_rule *other = &draft->rules[next];
        struct policy_rule copy = *rule;
        *rule = *other;
        *other = copy;
        other->priority = rule->priority;
        rule->priority = copy.priority;
        row = next;
    }
    ws->dirty = true;
    render(window, ws, row);
}

static void navigate(HWND window, int page) {
    static const int overview[] = {D_SUMMARY_BOX,D_SUMMARY,D_CHECK,D_NETWORK,D_KEEP,D_EXTEND,D_ACTIVITY_BOX,D_RECENT,0};
    static const int policy[] = {D_POLICY_BOX,D_PRESET_LABEL,D_DEFAULT_LABEL,D_RULES_LABEL,D_ISSUES_LABEL,
        D_NEW,D_OPEN,D_TRACE,D_SAVE,D_PATH,D_PRESET,D_DEFAULT,D_OBSERVE,D_RULES,D_ADD,D_EDIT,D_REMOVE,
        D_UP,D_DOWN,D_ISSUES,D_TRY,D_APPLY,0};
    static const int tools[] = {D_TOOLS_BOX,D_TOOLS_INFO,D_HISTORY,D_ROLLBACK,D_BACKUPS,D_MAINTAIN,0};
    const int *groups[] = {overview,policy,tools};
    CheckRadioButton(window, D_OVERVIEW, D_TOOLS, page);
    for (int i = 0; i < 3; ++i)
        for (const int *id = groups[i]; *id; ++id)
            ShowWindow(GetDlgItem(window, *id), page == D_OVERVIEW + i ? SW_SHOWNA : SW_HIDE);
}

static void activity(HWND window, const char *task, const char *result) {
    char previous[2048], line[160], log[2240];
    SYSTEMTIME now;
    GetLocalTime(&now);
    snprintf(line, sizeof(line), "%s  /  %s", task, result);
    SetDlgItemTextA(window, D_NOTICE, line);
    GetDlgItemTextA(window, D_RECENT, previous, sizeof(previous));
    snprintf(log, sizeof(log), "%02u:%02u   %s\r\n%s", (unsigned)now.wHour, (unsigned)now.wMinute, line, previous);
    SetDlgItemTextA(window, D_RECENT, log);
}

static void refresh(HWND window, struct workspace *ws) {
    if (ws->operation && WaitForSingleObject(ws->operation, 0) == WAIT_OBJECT_0) {
        DWORD exit_code = 0;
        GetExitCodeProcess(ws->operation, &exit_code);
        CloseHandle(ws->operation);
        ws->operation = NULL;
        activity(window, ws->task, exit_code ? "Failed" : "Closed");
        if (exit_code && exit_code != 2)
            MessageBoxA(window, "The service manager could not complete this operation.", "Policy", MB_ICONERROR);
    }
    struct control_status view;
    control_status_read(&view);
    char status[1024], heading[160];
    control_status_format(&view, status, sizeof(status));
    char previous[1024];
    GetDlgItemTextA(window, D_STATUS, previous, sizeof(previous));
    if (strcmp(previous, status)) {
        int scroll = (int)SendDlgItemMessageA(window, D_STATUS, EM_GETFIRSTVISIBLELINE, 0, 0);
        SetDlgItemTextA(window, D_STATUS, status);
        SendDlgItemMessageA(window, D_STATUS, EM_LINESCROLL, 0, scroll);
    }
    ws->managed = !managed_policy_read(&ws->installed);
    bool ready = control_status_engine_ready(&view);
    bool active = ws->managed && ready && deployment_matches(&view.configured, &view.managed.deployment);
    bool trial = ws->managed && ws->installed.expiry_ms;
    snprintf(heading, sizeof(heading), "%s\r\n%s", ready ? "Driver ready" : "Driver not confirmed",
        ws->operation ? "Management in progress" : active ? "Policy applied" :
        ws->managed ? "Policy not confirmed" : "No managed v3 policy");
    if (trial && !ws->operation) {
        FILETIME time;
        GetSystemTimeAsFileTime(&time);
        uint64_t now = ((((uint64_t)time.dwHighDateTime << 32) | time.dwLowDateTime) / 10000) - UINT64_C(11644473600000);
        uint64_t left = ws->installed.expiry_ms > now ? (ws->installed.expiry_ms - now + 999) / 1000 : 0;
        snprintf(heading, sizeof(heading), "%s\r\nTrial remaining: %llu:%02llu",
            active ? "Trial applied" : "Trial not confirmed", (unsigned long long)(left / 60),
            (unsigned long long)(left % 60));
    }
    SetDlgItemTextA(window, D_STATE, heading);
    char summary[384];
    if (active)
        snprintf(summary, sizeof(summary), "Generation %llu    /    %u rules\r\n%s\r\n%s",
            (unsigned long long)view.managed.deployment.generation, (unsigned)view.managed.rule_count,
            trial ? "Temporary policy" : "Managed policy", ws->dirty ? "Draft has unsaved changes" : "No unsaved changes");
    else
        snprintf(summary, sizeof(summary), "%s\r\n%s",
            ws->managed ? "No confirmed active policy. Check service status." : "Use Setup to install a managed service.",
            ws->dirty ? "Draft has unsaved changes" : "You can edit a policy offline.");
    SetDlgItemTextA(window, D_SUMMARY, summary);
    if (ws->network && WaitForSingleObject(ws->network, 0) == WAIT_OBJECT_0) {
        DWORD code = 0;
        GetExitCodeProcess(ws->network, &code);
        CloseHandle(ws->network);
        ws->network = NULL;
        activity(window, "Networks", code ? "Failed" : "Closed");
        if (code)
            MessageBoxA(window, "Network monitoring stopped. Check the service installation.", "Networks", MB_ICONWARNING);
    }
    bool available = !ws->operation && ws->managed;
    enable(window, D_DIAGNOSE, !ws->operation);
    enable(window, D_BACKUPS, available && !trial && ws->installed.supports_backups);
    enable(window, D_MAINTAIN, available && !trial && ws->installed.supports_maintenance);
    enable(window, D_NETWORK, available && !ws->network && ws->installed.supports_network);
    bool saved = available && !trial && !ws->dirty && ws->folder[0];
    enable(window, D_START, !ws->operation && view.service.dwCurrentState == SERVICE_STOPPED);
    enable(window, D_STOP, !ws->operation && view.service.dwCurrentState == SERVICE_RUNNING);
    enable(window, D_APPLY, saved);
    enable(window, D_TRY, saved && active && ws->installed.supports_trial);
    enable(window, D_KEEP, available && trial && active);
    enable(window, D_EXTEND, available && trial && active && ws->installed.supports_extension);
    enable(window, D_ROLLBACK, available);
    enable(window, D_HISTORY, available && !trial && ws->installed.supports_history);
}

static void record_operation(HWND window, struct workspace *ws, int id) {
    if (!ws->operation)
        return;
    GetDlgItemTextA(window, id, ws->task, sizeof(ws->task));
    char *key = strchr(ws->task, '&');
    if (key)
        memmove(key, key + 1, strlen(key));
    activity(window, ws->task, "In progress");
}

static INT_PTR dispatch_policy_command(HWND window, struct workspace *ws, int id) {
    enum policy_action action;
    switch (id) {
        case D_BACKUPS:  action = POLICY_BACKUPS; break;
        case D_MAINTAIN: action = POLICY_MAINTAIN; break;
        case D_HISTORY:  action = POLICY_HISTORY; break;
        case D_APPLY:    action = POLICY_APPLY; break;
        case D_TRY:      action = POLICY_TRY; break;
        case D_ROLLBACK: action = POLICY_ROLLBACK; break;
        case D_KEEP:     action = POLICY_CONFIRM; break;
        case D_EXTEND:   action = POLICY_EXTEND; break;
        default: return FALSE;
    }
    if (!IsWindowEnabled(GetDlgItem(window, id)) || ws->operation)
        return TRUE;
    wchar_t folder[MAX_PATH];
    if (!MultiByteToWideChar(CP_ACP, 0, ws->folder, -1, folder, MAX_PATH))
        return TRUE;
    DWORD result = managed_policy_launch(window, &ws->installed, action, folder, &ws->operation);
    if (result && result != ERROR_CANCELLED)
        MessageBoxA(window, "Could not open the policy manager. Refresh and try again.", "Policy", MB_ICONERROR);
    record_operation(window, ws, id);
    refresh(window, ws);
    return TRUE;
}

static INT_PTR CALLBACK dashboard_proc(HWND window, UINT message, WPARAM wp, LPARAM lp) {
    struct workspace *ws = (struct workspace *)GetWindowLongPtrW(window, DWLP_USER);
    if (message == WM_INITDIALOG) {
        ws = (struct workspace *)lp;
        SetWindowLongPtrW(window, DWLP_USER, lp);
        SetWindowTextA(window, "GoodbyeDPI " GOODBYEDPI_VERSION "   /   Control center");
        const char *presets[] = {"default", "keep-http3"};
        const char *defaults[] = {"inherit", "pass"};
        combo(window, D_PRESET, presets, 2, 0);
        combo(window, D_DEFAULT, defaults, 2, 0);
        navigate(window, D_OVERVIEW);
        activity(window, "Control center", "Ready");
        render(window, ws, -1);
        refresh(window, ws);
        SetTimer(window, 1, 1500, NULL);
        return TRUE;
    }
    if (!ws)
        return FALSE;
    if (message == WM_TIMER) {
        if (wp == 2) update_analysis(window, ws);
        else refresh(window, ws);
        return TRUE;
    }
    if (message == WM_CLOSE || (message == WM_COMMAND && LOWORD(wp) == IDCANCEL)) {
        if (discard(window, ws))
            EndDialog(window, IDCANCEL);
        return TRUE;
    }
    if (message != WM_COMMAND)
        return FALSE;
    int id = LOWORD(wp);
    switch (id) {
        case D_OVERVIEW: case D_POLICY: case D_TOOLS:
            navigate(window, id);
            break;
        case D_RULES:
            update_selection(window, ws);
            if (HIWORD(wp) == LBN_DBLCLK)
                change_rule(window, ws, D_EDIT);
            else
                return TRUE;
            break;
        case D_PRESET: case D_DEFAULT: case D_OBSERVE:
            if (id != D_OBSERVE && HIWORD(wp) != CBN_SELCHANGE)
                return FALSE;
            ws->draft.preset = (enum builtin_profile_id)selection(window, D_PRESET);
            ws->draft.unmatched = (enum policy_mode)selection(window, D_DEFAULT);
            ws->draft.base.observe_tls = IsDlgButtonChecked(window, D_OBSERVE) == BST_CHECKED;
            ws->dirty = true;
            SetDlgItemTextA(window, D_PATH, "Unsaved changes. Save a copy before applying.");
            break;
        case D_NEW: case D_OPEN: case D_SAVE: file_action(window, ws, id); break;
        case D_ADD: case D_EDIT: case D_REMOVE: case D_UP: case D_DOWN: change_rule(window, ws, id); break;
        case D_DIAGNOSE: {
            if (ws->operation)
                return TRUE;
            DWORD result = launch_package_diagnostics(window, &ws->operation);
            if (result && result != ERROR_CANCELLED)
                MessageBoxW(window, L"Open the controller from a complete, trusted v2.9 or newer ZIP.",
                            L"Installation diagnostics", MB_ICONERROR);
            record_operation(window, ws, id);
            break;
        }
        case D_TRACE:
            DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_TRACE), window, trace_proc, (LPARAM)&ws->draft);
            break;
        case D_SETUP: setup_show(window); break;
        case D_START: case D_STOP: control_from_tray(window, id == D_START, true); break;
        case D_CHECK: probe_show(window, ws->read_context); activity(window, "Connection check", "Closed"); break;
        case D_NETWORK: {
            if (open_tray_networks(window)) {
                activity(window, "Networks", "Sent to tray");
                return TRUE;
            }
            if (!ws->network && ws->managed && ws->installed.supports_network) {
                DWORD result = managed_policy_launch(window, &ws->installed, POLICY_NETWORK, NULL, &ws->network);
                if (!result) activity(window, "Networks", "Opened");
                if (result && result != ERROR_CANCELLED)
                    MessageBoxA(window, "Could not open network settings.", "Networks", MB_ICONERROR);
            }
            break;
        }
        default:
            return dispatch_policy_command(window, ws, id);
    }
    refresh(window, ws);
    return TRUE;
}

void dashboard_show(HWND parent, probe_read_context read_context) {
    struct workspace *ws = calloc(1, sizeof(*ws));
    if (!ws)
        return;
    ws->read_context = read_context;
    if (DialogBoxParamW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDD_DASH), parent, dashboard_proc, (LPARAM)ws) == -1)
        MessageBoxA(parent, "Cannot open the control center.", "GoodbyeDPI", MB_ICONERROR);
    if (ws->operation)
        CloseHandle(ws->operation);
    if (ws->network)
        CloseHandle(ws->network);
    invalidate_analysis(ws, 0);
    policy_release(&ws->draft);
    free(ws);
}
