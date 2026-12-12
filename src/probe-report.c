#include <objbase.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "json.h"
#include "probe-report.h"
#include "status.h"
#include "version.h"

enum { REPORT_CAPACITY = 4096 };
static const char comparison_header[] = "GoodbyeDPI comparison 1";

const char *probe_driver_name(enum probe_driver driver) {
    static const char *const names[] = {"unknown", "not_ready", "ready"};
    return names[driver];
}

static struct probe_service_summary summarize_service(const struct probe_context *context) {
    return (struct probe_service_summary){
        .configured_generation = context->configured_generation, .applied_generation = context->applied_generation,
        .state = context->service_state == SERVICE_STATE_UNOBSERVED ? SERVICE_STATE_UNKNOWN : context->service_state,
        .driver = context->driver, .activation = context->activation
    };
}

static bool service_context_stable(const struct probe_sample *sample) {
    const struct probe_service_summary *before = &sample->before, *after = &sample->after;
    bool known_state = before->state == SERVICE_STATE_STOPPED || before->state == SERVICE_STATE_NOT_INSTALLED ||
        (before->state == SERVICE_STATE_RUNNING && before->driver == PROBE_DRIVER_READY &&
         after->driver == PROBE_DRIVER_READY && before->configured_generation == before->applied_generation);
    return known_state && before->state == after->state &&
        before->configured_generation == after->configured_generation &&
        before->applied_generation == after->applied_generation;
}

struct probe_sample probe_summarize(const struct probe_report *report) {
    struct probe_sample sample = {
        .present = report->before.service_state != SERVICE_STATE_UNOBSERVED && report->error != ERROR_CANCELLED,
        .elapsed_ms = report->elapsed_ms, .http_status = report->http_status,
        .error = report->error, .tls_error_flags = report->tls_error_flags,
        .before = summarize_service(&report->before), .after = summarize_service(&report->after)
    };
    bool verified_run = sample.before.state != SERVICE_STATE_RUNNING || (report->before.service_pid && report->before.run_id);
    sample.stable = sample.present && verified_run && service_context_stable(&sample) && probe_context_stable(report);
    memcpy(sample.stages, report->stages, sizeof(sample.stages));
    memcpy(sample.profile, report->before.profile, sizeof(sample.profile));
    return sample;
}

bool probe_comparable(const struct probe_comparison *comparison) {
    return comparison->baseline.present && comparison->latest.present &&
           comparison->baseline.stable && comparison->latest.stable;
}

struct report_text {
    char data[REPORT_CAPACITY];
    size_t length;
    bool overflow;
};

static void append(struct report_text *text, const char *format, ...) {
    if (text->overflow)
        return;
    va_list args;
    va_start(args, format);
    size_t remaining = sizeof(text->data) - text->length;
    int length = vsnprintf(text->data + text->length, remaining, format, args);
    va_end(args);
    if (length < 0 || (size_t)length >= remaining)
        text->overflow = true;
    else
        text->length += (size_t)length;
}

static DWORD save_text(const wchar_t *path, const struct report_text *text) {
    if (text->overflow)
        return ERROR_BUFFER_OVERFLOW;
    wchar_t temporary[32768];
    GUID id;
    wchar_t suffix[40];
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(&id, suffix, _countof(suffix)))
        return ERROR_GEN_FAILURE;

    const wchar_t *filename = path;
    if (path[0] && path[1] == L':')
        filename += 2;
    for (const wchar_t *cursor = filename; *cursor; ++cursor) {
        if (*cursor == L'\\' || *cursor == L'/')
            filename = cursor + 1;
    }
    size_t directory_length = (size_t)(filename - path);
    if (directory_length >= _countof(temporary))
        return ERROR_FILENAME_EXCED_RANGE;
    wmemcpy(temporary, path, directory_length);
    if (swprintf(temporary + directory_length, _countof(temporary) - directory_length,
                 L".%ls.tmp", suffix) < 0)
        return ERROR_FILENAME_EXCED_RANGE;

    HANDLE file = CreateFileW(temporary, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError();
    DWORD written, result = ERROR_SUCCESS;
    if (!WriteFile(file, text->data, (DWORD)text->length, &written, NULL))
        result = GetLastError();
    else if (written != text->length)
        result = ERROR_WRITE_FAULT;
    else if (!FlushFileBuffers(file))
        result = GetLastError();
    CloseHandle(file);
    if (!result && !MoveFileExW(temporary, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        result = GetLastError();
    if (result)
        DeleteFileW(temporary);
    return result;
}

static void write_service(struct report_text *text, const struct probe_service_summary *service) {
    // The V1 file encodes observed states starting at zero for unknown.
    unsigned state = (unsigned)(service->state - SERVICE_STATE_UNKNOWN);
    append(text, " %u %u %lu %llu %llu", state, (unsigned)service->driver,
        (unsigned long)service->activation, (unsigned long long)service->configured_generation,
        (unsigned long long)service->applied_generation);
}

static void write_sample(struct report_text *text, const struct probe_sample *sample) {
    if (!sample->present) {
        append(text, "-\n");
        return;
    }
    append(text, "%u %llu %lu %lu %lu", (unsigned)sample->stable, (unsigned long long)sample->elapsed_ms,
        (unsigned long)sample->http_status, (unsigned long)sample->error, (unsigned long)sample->tls_error_flags);
    for (size_t i = 0; i < PROBE_STAGE_COUNT; ++i)
        append(text, " %u", (unsigned)sample->stages[i]);
    write_service(text, &sample->before);
    write_service(text, &sample->after);
    append(text, "\n");
}

DWORD probe_comparison_save(const wchar_t *path, const struct probe_comparison *comparison) {
    if (!probe_valid_url(comparison->url) || (!comparison->baseline.present && !comparison->latest.present))
        return ERROR_INVALID_DATA;
    struct report_text text = {0};
    append(&text, "%s\n", comparison_header);
    // probe_valid_url only accepts printable ASCII.
    for (const wchar_t *ch = comparison->url; *ch; ++ch)
        text.data[text.length++] = (char)*ch;
    append(&text, "\n");
    write_sample(&text, &comparison->baseline);
    write_sample(&text, &comparison->latest);
    return save_text(path, &text);
}

static bool read_numbers(const char **cursor, uint64_t *values, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        const char *ch = *cursor;
        if (*ch < '0' || *ch > '9')
            return false;
        uint64_t value = 0;
        do {
            unsigned digit = (unsigned)(*ch++ - '0');
            if (value > (UINT64_MAX - digit) / 10)
                return false;
            value = value * 10 + digit;
        } while (*ch >= '0' && *ch <= '9');
        if (*ch != ' ' && (*ch || i + 1 != count))
            return false;
        values[i] = value;
        *cursor = *ch ? ch + 1 : ch;
    }
    return true;
}

static bool read_service(const char **row, struct probe_service_summary *service) {
    uint64_t values[5];
    if (!read_numbers(row, values, _countof(values)) || values[0] > SERVICE_STATE_TRANSITIONING - SERVICE_STATE_UNKNOWN ||
        values[1] > PROBE_DRIVER_READY || values[2] > ACTIVATION_NO_MEMORY)
        return false;
    *service = (struct probe_service_summary){
        .state = (enum service_state)(values[0] + SERVICE_STATE_UNKNOWN), .driver = (enum probe_driver)values[1],
        .activation = (uint32_t)values[2], .configured_generation = values[3], .applied_generation = values[4]
    };
    return true;
}

static bool read_sample(const char *row, struct probe_sample *sample) {
    if (!strcmp(row, "-"))
        return true;
    uint64_t fields[5], stages[PROBE_STAGE_COUNT];
    if (!read_numbers(&row, fields, _countof(fields)) || fields[0] > 1 || fields[2] > 999 ||
        fields[3] > UINT32_MAX || fields[3] == ERROR_CANCELLED || fields[4] > UINT32_MAX ||
        !read_numbers(&row, stages, _countof(stages)))
        return false;
    *sample = (struct probe_sample){
        .present = true, .stable = fields[0] != 0, .elapsed_ms = fields[1], .http_status = (DWORD)fields[2],
        .error = (DWORD)fields[3], .tls_error_flags = (DWORD)fields[4]
    };
    for (size_t i = 0; i < PROBE_STAGE_COUNT; ++i) {
        if (stages[i] > PROBE_UNCONFIRMED)
            return false;
        sample->stages[i] = (enum probe_stage_result)stages[i];
    }
    if (!read_service(&row, &sample->before) || !read_service(&row, &sample->after) || *row)
        return false;
    return !sample->stable || service_context_stable(sample);
}

static bool parse_comparison(char *data, struct probe_comparison *comparison) {
    char *lines[4];
    for (size_t i = 0; i < _countof(lines); ++i) {
        char *end = strchr(data, '\n');
        if (!end)
            return false;
        *end = '\0';
        lines[i] = data;
        data = end + 1;
    }
    size_t length = strlen(lines[1]);
    if (*data || strcmp(lines[0], comparison_header) || length >= PROBE_URL_CAPACITY)
        return false;
    for (size_t i = 0; i < length; ++i)
        comparison->url[i] = (wchar_t)(unsigned char)lines[1][i];
    return probe_valid_url(comparison->url) && read_sample(lines[2], &comparison->baseline) &&
        read_sample(lines[3], &comparison->latest) &&
        (!comparison->baseline.present || comparison->baseline.stable) &&
        (comparison->baseline.present || comparison->latest.present);
}

DWORD probe_comparison_open(const wchar_t *path, struct probe_comparison *comparison) {
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE)
        return GetLastError();
    if (GetFileType(file) != FILE_TYPE_DISK) {
        CloseHandle(file);
        return ERROR_INVALID_DATA;
    }
    char data[REPORT_CAPACITY];
    DWORD read;
    BOOL ok = ReadFile(file, data, sizeof(data), &read, NULL);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (error)
        return error;
    if (read >= sizeof(data) || memchr(data, '\0', read))
        return ERROR_INVALID_DATA;
    data[read] = '\0';
    struct probe_comparison loaded = {0};
    if (!parse_comparison(data, &loaded))
        return ERROR_INVALID_DATA;
    *comparison = loaded;
    return ERROR_SUCCESS;
}

static void write_generation(struct report_text *text, const char *key, uint64_t value) {
    if (value)
        append(text, ",\"%s\":\"%llu\"", key, (unsigned long long)value);
    else
        append(text, ",\"%s\":null", key);
}

static void write_service_json(struct report_text *text, const struct probe_service_summary *service) {
    append(text, "{\"service_state\":\"%s\",\"driver\":\"%s\"", service_state_name(service->state),
        probe_driver_name(service->driver));
    const char *activation = activation_result_name(service->activation);
    if (activation)
        append(text, ",\"policy_activation\":\"%s\"", activation);
    else
        append(text, ",\"policy_activation\":null");
    write_generation(text, "configured_generation", service->configured_generation);
    write_generation(text, "applied_generation", service->applied_generation);
    append(text, "}");
}

static void write_sample_json(struct report_text *text, const struct probe_sample *sample) {
    if (!sample->present) {
        append(text, "null");
        return;
    }
    append(text, "{\"context_stable\":%s,\"before\":", json_bool(sample->stable));
    write_service_json(text, &sample->before);
    append(text, ",\"after\":");
    write_service_json(text, &sample->after);
    append(text, ",\"stages\":{");
    for (enum probe_stage stage = PROBE_DNS; stage < PROBE_STAGE_COUNT; ++stage)
        append(text, "%s\"%s\":\"%s\"", stage ? "," : "", probe_stage_name(stage), probe_result_name(sample->stages[stage]));
    append(text, "},\"outcome\":\"%s\",\"explanation\":\"%s\",\"http_status\":",
        probe_outcome(sample->stages, sample->http_status, sample->error),
        probe_explanation(sample->stages, sample->http_status, sample->error));
    if (sample->http_status)
        append(text, "%lu", (unsigned long)sample->http_status);
    else
        append(text, "null");
    append(text, ",\"windows_error\":%lu,\"tls_error_flags\":%lu,\"elapsed_ms\":%llu}",
        (unsigned long)sample->error, (unsigned long)sample->tls_error_flags, (unsigned long long)sample->elapsed_ms);
}

DWORD probe_report_export(const wchar_t *path, const struct probe_comparison *comparison) {
    if (!comparison->baseline.present && !comparison->latest.present)
        return ERROR_INVALID_DATA;
    struct report_text text = {0};
    append(&text, "{\"schema_version\":1,\"controller_version\":\"" GOODBYEDPI_VERSION
        "\",\"transport\":\"winhttp_direct_tcp\",\"comparable\":%s,\"baseline\":",
        json_bool(probe_comparable(comparison)));
    write_sample_json(&text, &comparison->baseline);
    append(&text, ",\"latest\":");
    write_sample_json(&text, &comparison->latest);
    append(&text, "}\n");
    return save_text(path, &text);
}
