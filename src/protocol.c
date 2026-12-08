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

static struct tls_hello parse_client_hello(const uint8_t *contents, size_t hello_length) {
    const struct tls_hello invalid = {.state = TLS_HELLO_INVALID};
    struct tls_hello result = {.state = TLS_HELLO_NO_NAME};
    struct reader hello = {contents, hello_length}, vector;
    // Legacy version, random value, session ID, cipher suites, compression methods.
    if (!take(&hello, 34) || !take_vector(&hello, 1, &vector) || vector.remaining > 32 ||
        !take_vector(&hello, 2, &vector) || !vector.remaining || vector.remaining % 2 ||
        !take_vector(&hello, 1, &vector) || !vector.remaining)
        return invalid;
    if (!hello.remaining)
        return result;

    struct reader extensions;
    if (!take_vector(&hello, 2, &extensions) || hello.remaining)
        return invalid;

    bool seen_sni = false;
    while (extensions.remaining) {
        const uint8_t *type = take(&extensions, 2);
        if (!type || !take_vector(&extensions, 2, &vector))
            return invalid;
        if (be16(type) == 0) {
            if (seen_sni || parse_server_names(vector, &result.name) == PARSE_INVALID)
                return invalid;
            seen_sni = true;
        } else if (be16(type) == 0xfe0d) {
            if (result.ech)
                return invalid;
            result.ech = true;
        }
    }
    if (result.name.data)
        result.state = TLS_HELLO_NAME;
    return result;
}

enum { TLS_HEADER_SIZE = 5, HANDSHAKE_HEADER_SIZE = 4, TLS_PLAINTEXT_MAX = 16384 };

static enum parse_result read_handshake_record(struct reader *stream, struct reader *record,
                                               size_t *needed) {
    size_t available = stream->remaining;
    if ((available && stream->data[0] != 22) || (available >= 2 && stream->data[1] != 3) ||
        (available >= 3 && stream->data[2] > 3))
        return PARSE_ABSENT;
    *needed = TLS_HEADER_SIZE;
    const uint8_t *header = take(stream, TLS_HEADER_SIZE);
    if (!header)
        return PARSE_INCOMPLETE;
    size_t length = be16(header + 3);
    if (!length || length > TLS_PLAINTEXT_MAX)
        return PARSE_INVALID;
    *needed += length;
    const uint8_t *body = take(stream, length);
    if (!body)
        return PARSE_INCOMPLETE;
    *record = (struct reader){body, length};
    return PARSE_FOUND;
}

static enum tls_hello_state record_state(enum parse_result result) {
    if (result == PARSE_INCOMPLETE)
        return TLS_HELLO_INCOMPLETE;
    return result == PARSE_ABSENT ? TLS_NOT_CLIENT_HELLO : TLS_HELLO_INVALID;
}

static size_t handshake_length(const uint8_t *p) {
    return ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
}

struct tls_hello tls_classify_hello(const void *data, size_t length) {
    struct reader stream = {data, length}, record;
    size_t needed;
    enum parse_result state = read_handshake_record(&stream, &record, &needed);
    if (state != PARSE_FOUND)
        return (struct tls_hello){.state = record_state(state)};
    if (record.data[0] != 1)
        return (struct tls_hello){.state = TLS_NOT_CLIENT_HELLO};
    if (record.remaining < HANDSHAKE_HEADER_SIZE ||
        handshake_length(record.data) > record.remaining - HANDSHAKE_HEADER_SIZE)
        return (struct tls_hello){.state = TLS_HELLO_INCOMPLETE};
    return parse_client_hello(record.data + HANDSHAKE_HEADER_SIZE, handshake_length(record.data));
}

struct tls_hello tls_reassemble_hello(const void *data, size_t length, void *scratch,
                                     size_t capacity, size_t *needed) {
    struct reader stream = {data, length}, record;
    uint8_t *message = scratch;
    size_t used = 0, goal = HANDSHAKE_HEADER_SIZE;
    if (capacity < HANDSHAKE_HEADER_SIZE)
        return (struct tls_hello){.state = TLS_HELLO_LIMIT};
    for (unsigned int records = 0; records < 16; ++records) {
        size_t offset = length - stream.remaining, record_needed = 0;
        enum parse_result found = read_handshake_record(&stream, &record, &record_needed);
        if (found != PARSE_FOUND) {
            *needed = offset + record_needed;
            enum tls_hello_state state = (found == PARSE_ABSENT && used)
                ? TLS_HELLO_INVALID : record_state(found);
            return (struct tls_hello){.state = state};
        }
        if (!used && record.data[0] != 1)
            return (struct tls_hello){.state = TLS_NOT_CLIENT_HELLO};
        if (used < HANDSHAKE_HEADER_SIZE) {
            size_t size = HANDSHAKE_HEADER_SIZE - used;
            if (size > record.remaining)
                size = record.remaining;
            memcpy(message + used, take(&record, size), size);
            used += size;
            if (used < HANDSHAKE_HEADER_SIZE)
                continue;
            goal = HANDSHAKE_HEADER_SIZE + handshake_length(message);
            if (goal > capacity)
                return (struct tls_hello){.state = TLS_HELLO_LIMIT};
        }
        size_t size = goal - used;
        if (size > record.remaining)
            size = record.remaining;
        memcpy(message + used, record.data, size);
        used += size;
        if (used == goal) {
            struct tls_hello result = parse_client_hello(message + HANDSHAKE_HEADER_SIZE,
                                                         goal - HANDSHAKE_HEADER_SIZE);
            result.multiple_records = records != 0;
            return result;
        }
    }
    return (struct tls_hello){.state = TLS_HELLO_LIMIT};
}
