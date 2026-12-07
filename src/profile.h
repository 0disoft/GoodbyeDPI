#ifndef GOODBYEDPI_PROFILE_H
#define GOODBYEDPI_PROFILE_H

#include <stdbool.h>
#include <stddef.h>

enum { PROFILE_NAME_MAX = 63, PROFILE_MAX_ARGS = 256 };

struct profile_arguments {
    int argc;
    char **argv;
    char name[PROFILE_NAME_MAX + 1];
    char *owned[PROFILE_MAX_ARGS];
    size_t owned_count;
};

bool profile_arguments_prepare(struct profile_arguments *options, int argc, char *argv[]);
void profile_arguments_release(struct profile_arguments *options);

#endif
