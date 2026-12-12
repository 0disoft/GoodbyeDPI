#include <winsock2.h>
#include <ws2tcpip.h>
#include <winhttp.h>
#include <stdio.h>
#include <wchar.h>
#include "json.h"
#include "probe.h"

enum {
    SAW_RESOLVE = 1, SAW_RESOLVED = 2, SAW_CONNECT = 4, SAW_CONNECTED = 8, SAW_REQUEST = 16,
    MAX_HOST = 256
};

struct probe_target {
    wchar_t host[MAX_HOST];
    const wchar_t *resource;
    INTERNET_PORT port;
    bool tls;
    int family;
};

struct probe_events {
    HANDLE done, closed;
    volatile LONG stages, error, tls_error_flags;
};

static bool parse_target(const wchar_t *url, struct probe_target *target) {
    size_t length = wcslen(url);
    if (!length || length >= PROBE_URL_CAPACITY ||
        (_wcsnicmp(url, L"http://", 7) && _wcsnicmp(url, L"https://", 8)))
        return false;
    for (const wchar_t *ch = url; *ch; ++ch) {
        if (*ch <= L' ' || *ch > L'~' || *ch == L'\\' || *ch == L'#')
            return false;
    }

    const wchar_t *authority = wcschr(url, L':') + 3;
    size_t authority_length = wcscspn(authority, L"/?");
    const wchar_t *end = authority + authority_length;
    if (!authority_length || wmemchr(authority, L'@', authority_length) ||
        wmemchr(authority, L'%', authority_length))
        return false;
    const wchar_t *colon;
    if (*authority == L'[') {
        const wchar_t *bracket = wmemchr(authority, L']', authority_length);
        if (!bracket || (bracket + 1 != end && bracket[1] != L':'))
            return false;
        colon = bracket + 1 != end ? bracket + 1 : NULL;
    } else {
        colon = wmemchr(authority, L':', authority_length);
    }
    if (colon) {
        unsigned int port = 0;
        for (const wchar_t *ch = colon + 1; ch < end; ++ch) {
            if (*ch < L'0' || *ch > L'9')
                return false;
            port = port * 10 + (unsigned int)(*ch - L'0');
            if (port > 65535)
                return false;
        }
        if (!port)
            return false;
    }
    URL_COMPONENTS parts = {.dwStructSize = sizeof(parts), .dwHostNameLength = 1};
    if (!WinHttpCrackUrl(url, (DWORD)length, 0, &parts) ||
        !parts.dwHostNameLength || parts.dwHostNameLength >= MAX_HOST || !parts.nPort)
        return false;

    wmemcpy(target->host, parts.lpszHostName, parts.dwHostNameLength);
    target->host[parts.dwHostNameLength] = L'\0';
    const wchar_t *resource = authority + authority_length;
    target->resource = *resource ? resource : L"/";
    target->port = parts.nPort;
    target->tls = parts.nScheme == INTERNET_SCHEME_HTTPS;
    IN_ADDR ipv4;
    target->family = target->host[0] == L'[' || wcschr(target->host, L':') ? AF_INET6 :
        InetPtonW(AF_INET, target->host, &ipv4) == 1 ? AF_INET : AF_UNSPEC;
    return true;
}

bool probe_valid_url(const wchar_t *url) {
    struct probe_target target;
    return parse_target(url, &target);
}

static void CALLBACK observe_request(HINTERNET request, DWORD_PTR context, DWORD event,
                                     void *data, DWORD size) {
    (void)request;
    if (!context)
        return;
    struct probe_events *events = (struct probe_events *)context;
    switch (event) {
        case WINHTTP_CALLBACK_STATUS_RESOLVING_NAME: InterlockedOr(&events->stages, SAW_RESOLVE); break;
        case WINHTTP_CALLBACK_STATUS_NAME_RESOLVED: InterlockedOr(&events->stages, SAW_RESOLVED); break;
        case WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER: InterlockedOr(&events->stages, SAW_CONNECT); break;
        case WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER: InterlockedOr(&events->stages, SAW_CONNECTED); break;
        case WINHTTP_CALLBACK_STATUS_REQUEST_SENT: InterlockedOr(&events->stages, SAW_REQUEST); break;
        case WINHTTP_CALLBACK_STATUS_SECURE_FAILURE:
            if (size >= sizeof(DWORD))
                InterlockedOr(&events->tls_error_flags, (LONG)*(const DWORD *)data);
            break;
        case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR:
            InterlockedExchange(&events->error, (LONG)((const WINHTTP_ASYNC_RESULT *)data)->dwError);
            SetEvent(events->done);
            break;
        case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
        case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE:
            SetEvent(events->done);
            break;
        case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING:
            SetEvent(events->closed);
            break;
    }
}

static DWORD wait_for_request(const struct probe_events *events, HANDLE cancel, uint64_t deadline) {
    uint64_t now = GetTickCount64();
    HANDLE handles[] = {events->done, cancel};
    DWORD waited = WaitForMultipleObjects(cancel ? 2 : 1, handles, FALSE,
                                          now < deadline ? (DWORD)(deadline - now) : 0);
    if (waited == WAIT_OBJECT_0)
        return (DWORD)events->error;
    if (waited == WAIT_OBJECT_0 + 1)
        return ERROR_CANCELLED;
    return waited == WAIT_TIMEOUT ? ERROR_WINHTTP_TIMEOUT : GetLastError();
}

static DWORD request_headers(HINTERNET request, struct probe_events *events, HANDLE cancel,
                             uint64_t deadline, DWORD *status) {
    if (cancel && WaitForSingleObject(cancel, 0) == WAIT_OBJECT_0)
        return ERROR_CANCELLED;
    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0,
                            (DWORD_PTR)events))
        return GetLastError();
    DWORD error = wait_for_request(events, cancel, deadline);
    if (error)
        return error;
    if (!WinHttpReceiveResponse(request, NULL))
        return GetLastError();
    error = wait_for_request(events, cancel, deadline);
    if (error)
        return error;
    DWORD size = sizeof(*status);
    return WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                               WINHTTP_HEADER_NAME_BY_INDEX, status, &size, WINHTTP_NO_HEADER_INDEX)
        ? ERROR_SUCCESS : GetLastError();
}

static void classify(const struct probe_target *target, LONG events, struct probe_report *report) {
    enum probe_stage_result *stages = report->stages;
    if (!stages[PROBE_DNS] && (events & SAW_RESOLVED))
        stages[PROBE_DNS] = PROBE_OK;
    if (events & SAW_CONNECTED || report->http_status)
        stages[PROBE_TCP] = PROBE_OK;
    if (target->tls && (events & SAW_REQUEST || report->http_status))
        stages[PROBE_TLS] = PROBE_OK;
    if (report->http_status)
        stages[PROBE_HTTP] = PROBE_OK;
    if (!report->error || report->error == ERROR_CANCELLED)
        return;

    if (report->error == ERROR_WINHTTP_NAME_NOT_RESOLVED ||
        (!stages[PROBE_DNS] && (events & SAW_RESOLVE) && !(events & SAW_CONNECT)))
        stages[PROBE_DNS] = PROBE_FAILED;
    else if (report->tls_error_flags || report->error == ERROR_WINHTTP_SECURE_FAILURE ||
             report->error == ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED)
        stages[PROBE_TLS] = PROBE_FAILED;
    else if (!stages[PROBE_TCP] && ((events & SAW_CONNECT) || report->error == ERROR_WINHTTP_CANNOT_CONNECT))
        stages[PROBE_TCP] = PROBE_FAILED;
    else if (events & SAW_REQUEST || (!target->tls && stages[PROBE_TCP] == PROBE_OK))
        stages[PROBE_HTTP] = PROBE_FAILED;
    else if (target->tls && stages[PROBE_TCP] == PROBE_OK)
        stages[PROBE_TLS] = PROBE_UNCONFIRMED;
}

void probe_run(const wchar_t *url, HANDLE cancel, probe_read_context read_context, struct probe_report *report) {
    *report = (struct probe_report){0};
    struct probe_target target;
    if (!parse_target(url, &target)) {
        report->error = ERROR_INVALID_PARAMETER;
        return;
    }
    report->scheme = target.tls ? "https" : "http";
    report->target_kind = target.family == AF_INET6 ? "ipv6" : target.family == AF_INET ? "ipv4" : "hostname";
    if (target.family != AF_UNSPEC)
        report->stages[PROBE_DNS] = PROBE_NOT_APPLICABLE;
    if (!target.tls)
        report->stages[PROBE_TLS] = PROBE_NOT_APPLICABLE;

    read_context(&report->before);
    uint64_t started = GetTickCount64();
    HINTERNET session = NULL, connection = NULL, request = NULL;
    bool watching = false;
    struct probe_events events = {0};
    events.done = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!events.done)
        goto failed;
    events.closed = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!events.closed)
        goto failed;
    session = WinHttpOpen(L"GoodbyeDPI connectivity check", WINHTTP_ACCESS_TYPE_NO_PROXY,
                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, WINHTTP_FLAG_ASYNC);
    if (!session || !WinHttpSetTimeouts(session, 2500, 3500, 3500, 3500))
        goto failed;
    connection = WinHttpConnect(session, target.host, target.port, 0);
    if (!connection)
        goto failed;
    wchar_t query_path[PROBE_URL_CAPACITY];
    if (target.resource[0] == L'?') {
        query_path[0] = L'/';
        wcscpy(query_path + 1, target.resource);
        target.resource = query_path;
    }
    request = WinHttpOpenRequest(connection, L"GET", target.resource, L"HTTP/1.1", WINHTTP_NO_REFERER,
                                 WINHTTP_DEFAULT_ACCEPT_TYPES, target.tls ? WINHTTP_FLAG_SECURE : 0);
    if (!request)
        goto failed;

    DWORD disable = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION;
    DWORD_PTR context = (DWORD_PTR)&events;
    if (!WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disable, sizeof(disable)) ||
        !WinHttpSetOption(request, WINHTTP_OPTION_CONTEXT_VALUE, &context, sizeof(context)))
        goto failed;
    DWORD notices = WINHTTP_CALLBACK_FLAG_RESOLVE_NAME | WINHTTP_CALLBACK_FLAG_CONNECT_TO_SERVER |
                    WINHTTP_CALLBACK_FLAG_SEND_REQUEST | WINHTTP_CALLBACK_FLAG_SENDREQUEST_COMPLETE |
                    WINHTTP_CALLBACK_FLAG_HEADERS_AVAILABLE | WINHTTP_CALLBACK_FLAG_REQUEST_ERROR |
                    WINHTTP_CALLBACK_FLAG_SECURE_FAILURE | WINHTTP_CALLBACK_FLAG_HANDLES;
    if (WinHttpSetStatusCallback(request, observe_request, notices, 0) == WINHTTP_INVALID_STATUS_CALLBACK)
        goto failed;
    watching = true;
    report->error = request_headers(request, &events, cancel, started + PROBE_TIMEOUT_MS, &report->http_status);
    goto cleanup;

failed:
    report->error = GetLastError();
cleanup:
    report->elapsed_ms = GetTickCount64() - started;
    if (request) {
        WinHttpCloseHandle(request);
        // Closing an asynchronous request can leave callbacks in flight until this notification.
        if (watching)
            WaitForSingleObject(events.closed, INFINITE);
    }
    if (connection)
        WinHttpCloseHandle(connection);
    if (session)
        WinHttpCloseHandle(session);
    if (events.done)
        CloseHandle(events.done);
    if (events.closed)
        CloseHandle(events.closed);
    report->tls_error_flags = (DWORD)events.tls_error_flags;
    classify(&target, events.stages, report);
    read_context(&report->after);
}

bool probe_context_stable(const struct probe_report *report) {
    const struct probe_context *a = &report->before, *b = &report->after;
    return a->service_state != SERVICE_STATE_UNOBSERVED && a->service_state == b->service_state &&
           (!a->configured_generation || a->service_state != SERVICE_STATE_RUNNING ||
            a->configured_generation == a->applied_generation) &&
           a->service_pid == b->service_pid && a->run_id == b->run_id &&
           a->configured_generation == b->configured_generation &&
           a->applied_generation == b->applied_generation && !strcmp(a->profile, b->profile);
}

const char *probe_stage_name(enum probe_stage stage) {
    const char *names[] = {"dns", "tcp", "tls", "http"};
    return names[stage];
}

const char *probe_result_name(enum probe_stage_result result) {
    const char *names[] = {"not_observed", "ok", "failed", "not_applicable", "unconfirmed"};
    return names[result];
}

enum outcome { SUCCESS_2XX, REDIRECT, CLIENT_ERROR, SERVER_ERROR, DNS_FAILURE, TCP_FAILURE,
               TLS_FAILURE, HTTP_FAILURE, INDETERMINATE };

static enum outcome classify_outcome(const enum probe_stage_result *stages, DWORD status, DWORD error) {
    if (!error && status >= 200 && status < 600)
        return (enum outcome)(status / 100 - 2);
    for (int i = 0; i < PROBE_STAGE_COUNT; ++i)
        if (stages[i] == PROBE_FAILED)
            return (enum outcome)(DNS_FAILURE + i);
    return INDETERMINATE;
}

const char *probe_outcome(const enum probe_stage_result *stages, DWORD status, DWORD error) {
    static const char *const codes[] = {"success", "redirect", "http_4xx", "http_5xx", "dns_failed",
        "tcp_failed", "tls_failed", "http_failed", "unconfirmed"};
    return codes[classify_outcome(stages, status, error)];
}

const char *probe_explanation(const enum probe_stage_result *stages, DWORD status, DWORD error) {
    static const char *const descriptions[] = {
        "HTTP 2xx response. Content was not checked.", "HTTP redirect. The destination was not followed.",
        "HTTP 4xx response. Check the URL and access requirements.", "HTTP 5xx response. Check server availability.",
        "Name resolution failed. Check the hostname and DNS settings.",
        "TCP connection failed. Check the address, port and network.",
        "TLS negotiation failed. Check the certificate and system time.",
        "HTTP request failed before response headers arrived.", "The failure stage could not be verified."
    };
    return descriptions[classify_outcome(stages, status, error)];
}

static void print_context(const struct probe_context *context) {
    fputs("{\"service_state\":", stdout);
    json_write_string(service_state_name(context->service_state));
    fputs(",\"profile\":", stdout);
    json_write_string(context->profile[0] ? context->profile : NULL);
    fputs(",\"profile_source\":", stdout);
    json_write_string(context->profile_source);
    printf(",\"pid\":%lu,\"run_id\":", (unsigned long)context->service_pid);
    if (context->run_id)
        printf("\"%llu\"", (unsigned long long)context->run_id);
    else
        fputs("null", stdout);
    if (context->configured_generation) {
        printf(",\"configured_generation\":\"%llu\",\"applied_generation\":",
               (unsigned long long)context->configured_generation);
        if (context->applied_generation)
            printf("\"%llu\"", (unsigned long long)context->applied_generation);
        else
            fputs("null", stdout);
    }
    putchar('}');
}

void probe_write_result_json(const struct probe_report *report) {
    fputs("\"transport\":\"winhttp_direct_tcp\",\"stages\":{", stdout);
    for (enum probe_stage i = PROBE_DNS; i < PROBE_STAGE_COUNT; ++i)
        printf("%s\"%s\":\"%s\"", i ? "," : "", probe_stage_name(i), probe_result_name(report->stages[i]));
    fputs("},\"http_status\":", stdout);
    if (report->http_status)
        printf("%lu", (unsigned long)report->http_status);
    else
        fputs("null", stdout);
    printf(",\"windows_error\":%lu,\"tls_error_flags\":%lu,\"elapsed_ms\":%llu,\"context_stable\":%s",
           (unsigned long)report->error, (unsigned long)report->tls_error_flags,
           (unsigned long long)report->elapsed_ms, json_bool(probe_context_stable(report)));
}

int probe_print(const wchar_t *url, bool json, probe_read_context read_context) {
    if (!probe_valid_url(url)) {
        fputs("Enter one HTTP or HTTPS URL. Use ASCII or URL-encoded text without credentials or a fragment.\n", stderr);
        return ERROR_INVALID_PARAMETER;
    }
    struct probe_report report;
    probe_run(url, NULL, read_context, &report);
    if (json) {
        printf("{\"schema_version\":%u,", report.before.configured_generation || report.after.configured_generation ? 2u : 1u);
        probe_write_result_json(&report);
        fputs(",\"before\":", stdout);
        print_context(&report.before);
        fputs(",\"after\":", stdout);
        print_context(&report.after);
        puts("}");
    } else {
        puts("Direct TCP via WinHTTP. This connection check does not identify censorship.");
        puts(probe_explanation(report.stages, report.http_status, report.error));
        for (enum probe_stage i = PROBE_DNS; i < PROBE_STAGE_COUNT; ++i)
            printf("%s: %s\n", probe_stage_name(i), probe_result_name(report.stages[i]));
        if (report.http_status)
            printf("HTTP status: %lu\n", (unsigned long)report.http_status);
        if (report.error)
            printf("Windows error: %lu\n", (unsigned long)report.error);
        printf("Elapsed: %llu ms\nManaged service: %s\nProfile: %s (%s)\nContext stable: %s\n",
               (unsigned long long)report.elapsed_ms, service_state_name(report.before.service_state),
               report.before.profile[0] ? report.before.profile : "unknown",
               report.before.profile_source ? report.before.profile_source : "unconfirmed",
               probe_context_stable(&report) ? "yes" : "no");
    }
    return report.error ? 1 : 0;
}
