#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "protocol.h"

static unsigned char ascii_lower(unsigned char ch) {
    return ch >= 'A' && ch <= 'Z' ? (unsigned char)(ch + ('a' - 'A')) : ch;
}

static bool ascii_equal(const char *left, const char *right, size_t length) {
    for (size_t i = 0; i < length; ++i)
        if (ascii_lower((unsigned char)left[i]) != ascii_lower((unsigned char)right[i]))
            return false;
    return true;
}

static const char *line_end(const char *start, const char *end) {
    for (const char *ptr = start; end - ptr >= 2; ++ptr)
        if (ptr[0] == '\r' && ptr[1] == '\n')
            return ptr;
    return NULL;
}

enum parse_result http_find_field(const void *data, size_t length, const char *name,
                                  struct http_field *field) {
    *field = (struct http_field){0};
    if (!length)
        return PARSE_INCOMPLETE;
    const char *start = data;
    const char *end = start + length;
    const char *line = line_end(start, end);
    if (!line)
        return PARSE_INCOMPLETE;
    size_t name_length = strlen(name);
    start = line + 2;

    for (;;) {
        line = line_end(start, end);
        if (!line)
            return field->name.data ? PARSE_FOUND : PARSE_INCOMPLETE;
        if (line == start)
            return field->name.data ? PARSE_FOUND : PARSE_ABSENT;
        const char *colon = memchr(start, ':', (size_t)(line - start));
        if (colon && (size_t)(colon - start) == name_length && ascii_equal(start, name, name_length)) {
            if (field->name.data)
                return PARSE_INVALID;
            const char *value = colon + 1;
            while (value != line && (*value == ' ' || *value == '\t'))
                ++value;
            field->name = (struct text_span){start, name_length};
            field->value = (struct text_span){value, (size_t)(line - value)};
        }
        start = line + 2;
    }
}

struct reader {
    const uint8_t *data;
    size_t remaining;
};

static const uint8_t *take(struct reader *reader, size_t size) {
    if (size > reader->remaining)
        return NULL;
    const uint8_t *data = reader->data;
    reader->data += size;
    reader->remaining -= size;
    return data;
}

static unsigned int be16(const uint8_t *bytes) {
    return ((unsigned int)bytes[0] << 8) | bytes[1];
}

static bool take_vector(struct reader *reader, unsigned int length_width, struct reader *result) {
    const uint8_t *prefix = take(reader, length_width);
    if (!prefix)
        return false;
    size_t length = length_width == 1 ? prefix[0] : be16(prefix);
    const uint8_t *bytes = take(reader, length);
    if (!bytes)
        return false;
    *result = (struct reader){bytes, length};
    return true;
}

static enum parse_result parse_server_names(struct reader extension, struct text_span *host) {
    struct reader names;
    if (!take_vector(&extension, 2, &names) || extension.remaining || !names.remaining)
        return PARSE_INVALID;
    while (names.remaining) {
        const uint8_t *type = take(&names, 1);
        struct reader name;
        if (!take_vector(&names, 2, &name) || !name.remaining)
            return PARSE_INVALID;
        if (*type == 0) {
            if (host->data)
                return PARSE_INVALID;
            *host = (struct text_span){(const char *)name.data, name.remaining};
        }
    }
    return host->data ? PARSE_FOUND : PARSE_ABSENT;
}

enum parse_result tls_find_sni(const void *data, size_t length, struct text_span *host) {
    *host = (struct text_span){0};
    struct reader packet = {data, length};
    const uint8_t *record_header = take(&packet, 5);
    if (!record_header)
        return PARSE_INCOMPLETE;
    if (record_header[0] != 22 || record_header[1] != 3)
        return PARSE_ABSENT;
    size_t record_length = be16(record_header + 3);
    const uint8_t *contents = take(&packet, record_length);
    if (!contents || record_length < 4)
        return PARSE_INCOMPLETE;
    if (contents[0] != 1)
        return PARSE_ABSENT;
    size_t hello_length = ((size_t)contents[1] << 16) | ((size_t)contents[2] << 8) | contents[3];
    if (hello_length > record_length - 4)
        return PARSE_INCOMPLETE;

    struct reader hello = {contents + 4, hello_length}, vector;
    // Legacy version, random value, session ID, cipher suites, compression methods.
    if (!take(&hello, 34) || !take_vector(&hello, 1, &vector) || vector.remaining > 32 ||
        !take_vector(&hello, 2, &vector) || !vector.remaining || vector.remaining % 2 ||
        !take_vector(&hello, 1, &vector) || !vector.remaining)
        return PARSE_INVALID;
    if (!hello.remaining)
        return PARSE_ABSENT;

    struct reader extensions;
    if (!take_vector(&hello, 2, &extensions) || hello.remaining)
        return PARSE_INVALID;

    struct text_span found = {0};
    bool seen_sni = false;
    while (extensions.remaining) {
        const uint8_t *type = take(&extensions, 2);
        if (!type || !take_vector(&extensions, 2, &vector))
            return PARSE_INVALID;
        if (be16(type) == 0) {
            if (seen_sni || parse_server_names(vector, &found) == PARSE_INVALID)
                return PARSE_INVALID;
            seen_sni = true;
        }
    }
    *host = found;
    return found.data ? PARSE_FOUND : PARSE_ABSENT;
}
