#ifndef GOODBYEDPI_JSON_H
#define GOODBYEDPI_JSON_H

#include <stdbool.h>

void json_write_string(const char *text);

static inline const char *json_bool(bool value) {
    return value ? "true" : "false";
}

#endif
