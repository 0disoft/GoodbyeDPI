#ifndef GOODBYEDPI_PROFILE_H
#define GOODBYEDPI_PROFILE_H

#include <stdbool.h>
#include <stddef.h>

enum { PROFILE_NAME_MAX = 63, PROFILE_MAX_ARGS = 256, PROFILE_MAX_SECTIONS = 64 };
#define CONFIG_PREVIEW_OPTION "--preview-config"
#define CONFIG_PREVIEW_JSON_OPTION "--preview-config-json"

struct profile_arguments {
    int argc;
    char **argv;
    char name[PROFILE_NAME_MAX + 1];
    const char *filename;
    bool managed;
    bool list;
    size_t section_count;
    char sections[PROFILE_MAX_SECTIONS][PROFILE_NAME_MAX + 1];
    char *owned[PROFILE_MAX_ARGS];
    size_t lines[PROFILE_MAX_ARGS];
    size_t owned_count;
};

bool profile_arguments_prepare(struct profile_arguments *options, int argc, char *argv[], bool preview);
size_t profile_argument_line(const struct profile_arguments *options, const char *argument);
void profile_arguments_release(struct profile_arguments *options);

#endif
