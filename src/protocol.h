#ifndef GOODBYEDPI_PROTOCOL_H
#define GOODBYEDPI_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>

enum parse_result {
    PARSE_ABSENT,
    PARSE_FOUND,
    PARSE_INCOMPLETE,
    PARSE_INVALID
};

struct text_span {
    const char *data;
    size_t length;
};

struct http_field {
    struct text_span name;
    struct text_span value;
};

enum tls_hello_state {
    TLS_NOT_CLIENT_HELLO,
    TLS_HELLO_INCOMPLETE,
    TLS_HELLO_INVALID,
    TLS_HELLO_NO_NAME,
    TLS_HELLO_NAME,
    TLS_HELLO_LIMIT
};

struct tls_hello {
    struct text_span name;
    enum tls_hello_state state;
    bool ech;
    bool multiple_records;
};

enum parse_result http_find_field(const void *data, size_t length, const char *name,
                                  struct http_field *field);
struct tls_hello tls_classify_hello(const void *data, size_t length);
struct tls_hello tls_reassemble_hello(const void *data, size_t length, void *scratch,
                                     size_t capacity, size_t *needed);

#endif
