#include <stdio.h>
#include "json.h"

void json_write_string(const char *text) {
    if (!text) {
        fputs("null", stdout);
        return;
    }
    putchar('"');
    for (const unsigned char *cursor = (const unsigned char *)text; *cursor; ++cursor) {
        if (*cursor == '"' || *cursor == '\\') {
            putchar('\\');
            putchar(*cursor);
        } else if (*cursor < 32 || *cursor >= 127) {
            printf("\\u%04x", (unsigned int)*cursor);
        } else {
            putchar(*cursor);
        }
    }
    putchar('"');
}
