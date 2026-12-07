#ifndef GOODBYEDPI_PROTOCOL_H
#define GOODBYEDPI_PROTOCOL_H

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

enum parse_result http_find_field(const void *data, size_t length, const char *name,
                                  struct http_field *field);
enum parse_result tls_find_sni(const void *data, size_t length, struct text_span *host);

#endif
