#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "profile.h"

enum { PROFILE_MAX_LINE = 4096, PROFILE_MAX_LINES = 4096 };

static char *trim(char *text) {
    while (*text == ' ' || *text == '\t')
        ++text;
    char *end = text + strlen(text);
    while (end > text && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
        --end;
    *end = '\0';
    return text;
}

static bool valid_name(const char *name) {
    size_t length = strlen(name);
    return length && length <= PROFILE_NAME_MAX &&
        strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == length;
}

static bool add_argument(struct profile_arguments *options, const char *prefix,
                         const char *directory, size_t directory_length, const char *value,
                         size_t line) {
    if (options->owned_count == PROFILE_MAX_ARGS)
        return false;
    size_t prefix_length = strlen(prefix);
    size_t value_length = strlen(value);
    char *text = malloc(prefix_length + directory_length + value_length + 1);
    if (!text)
        return false;
    memcpy(text, prefix, prefix_length);
    memcpy(text + prefix_length, directory, directory_length);
    memcpy(text + prefix_length + directory_length, value, value_length + 1);
    options->lines[options->owned_count] = line;
    options->owned[options->owned_count++] = text;
    return true;
}

static bool reserved_option(const char *argument) {
    if (!strncmp(argument, "--", 2)) {
        static const char *const reserved[] = {
            "--config", "--profile", "--help", "--version", "--check-config", "--debug-exit",
            CONFIG_PREVIEW_OPTION, CONFIG_PREVIEW_JSON_OPTION,
            "--blacklist", "--include-domains", "--exclude-domains"
        };
        size_t size = strcspn(argument, "=");
        if (size == 2 || !strcmp(argument, "--managed") || !strcmp(argument, "--list-profiles"))
            return true;
        for (size_t i = 0; i < sizeof(reserved) / sizeof(*reserved); ++i)
            if (!strncmp(argument, reserved[i], size))
                return true;
    } else if (argument[0] == '-' && strchr(argument + 1, 'h')) {
        return true;
    }
    return false;
}

static size_t directory_prefix(const char *filename, const char *value) {
    if (value[0] == '/' || value[0] == '\\' || (value[0] && value[1] == ':'))
        return 0;
    size_t prefix = filename[0] && filename[1] == ':' ? 2 : 0;
    for (const char *ptr = filename; *ptr; ++ptr)
        if (*ptr == '/' || *ptr == '\\')
            prefix = (size_t)(ptr + 1 - filename);
    return prefix;
}

static bool managed_domain_list(const char *filename, const char *value) {
    const char *initial = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
    const char *allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_. -";
    size_t length = strlen(value);
    if (length < 5 || !strchr(initial, *value) || strspn(value, allowed) != length ||
        _stricmp(value + length - 4, ".txt"))
        return false;

    size_t prefix = directory_prefix(filename, value);
    char *path = malloc(prefix + length + 1);
    if (!path)
        return false;
    memcpy(path, filename, prefix);
    memcpy(path + prefix, value, length + 1);
    DWORD attributes = GetFileAttributesA(path);
    free(path);
    return attributes != INVALID_FILE_ATTRIBUTES &&
        !(attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE));
}

static bool read_profile(struct profile_arguments *options) {
    const char *filename = options->filename;
    FILE *file = fopen(filename, "rb");
    if (!file) {
        fprintf(stderr, "Cannot read profile file: %s\n", filename);
        return false;
    }

    const char *section = NULL;
    size_t line_number = 0, length = 0;
    char line[PROFILE_MAX_LINE + 1];
    bool version = false, selected = false, found = false, ok = true;
    const char *error = "expected version = 1 and valid profile entries";
    for (;;) {
        int ch = fgetc(file);
        if (ch == EOF && !length)
            break;
        if (ch != '\n' && ch != EOF) {
            if (!ch || length == PROFILE_MAX_LINE) {
                ++line_number;
                ok = false;
                break;
            }
            line[length++] = (char)ch;
            continue;
        }
        if (++line_number > PROFILE_MAX_LINES) {
            ok = false;
            break;
        }
        line[length] = '\0';
        size_t start = 0;
        if (line_number == 1 && length >= 3 && !memcmp(line, "\xef\xbb\xbf", 3))
            start = 3;
        length = 0;
        char *entry = trim(line + start);
        if (!*entry || *entry == '#' || *entry == ';')
            continue;
        if (!version) {
            char *equal = strchr(entry, '=');
            if (!equal) {
                ok = false;
                break;
            }
            *equal = '\0';
            version = !strcmp(trim(entry), "version") && !strcmp(trim(equal + 1), "1");
            if (!version) {
                ok = false;
                break;
            }
            continue;
        }

        size_t entry_length = strlen(entry);
        if (*entry == '[') {
            section = NULL;
            if (entry_length < 11 || strncmp(entry, "[profile ", 9) ||
                entry[entry_length - 1] != ']' || options->section_count == PROFILE_MAX_SECTIONS) {
                ok = false;
                break;
            }
            entry[entry_length - 1] = '\0';
            const char *name = entry + 9;
            if (!valid_name(name)) {
                ok = false;
                break;
            }
            for (size_t i = 0; i < options->section_count; ++i)
                if (!strcmp(options->sections[i], name))
                    ok = false;
            if (!ok) {
                section = name;
                break;
            }
            section = strcpy(options->sections[options->section_count++], name);
            selected = !strcmp(options->name, name);
            found = found || selected;
            continue;
        }

        char *equal = strchr(entry, '=');
        if (!section || !equal) {
            ok = false;
            break;
        }
        *equal = '\0';
        char *key = trim(entry);
        char *value = trim(equal + 1);
        bool include = !strcmp(key, "include");
        bool exclude = !strcmp(key, "exclude");
        bool arg = !strcmp(key, "arg");
        if (!*value || (!include && !exclude && !arg) || (arg && reserved_option(value))) {
            ok = false;
            break;
        }
        if (options->managed && (include || exclude) && !managed_domain_list(filename, value)) {
            error = "a managed domain list must be a local .txt file in settings";
            ok = false;
            break;
        }
        if (selected) {
            const char *prefix = include ? "--include-domains=" : exclude ? "--exclude-domains=" : "";
            size_t directory = arg ? 0 : directory_prefix(filename, value);
            if (!add_argument(options, prefix, filename, directory, value, line_number)) {
                ok = false;
                break;
            }
        }
    }

    bool io_error = ferror(file);
    fclose(file);
    if (!ok || !version || (options->list && !options->section_count) || io_error) {
        fprintf(stderr, "Invalid profile file at %s:%zu", filename, line_number ? line_number : 1);
        if (section)
            fprintf(stderr, " (profile '%s')", section);
        fprintf(stderr, ": %s.\n", error);
        return false;
    }
    if (options->list)
        return true;
    if (!found)
        fprintf(stderr, "Profile '%s' was not found in %s.\n", options->name, filename);
    return found;
}

bool profile_arguments_prepare(struct profile_arguments *options, int argc, char *argv[], bool preview) {
    *options = (struct profile_arguments){0};
    options->argv = calloc((size_t)argc + PROFILE_MAX_ARGS + 1, sizeof(*options->argv));
    if (!options->argv)
        return false;
    options->argv[0] = argv[0];
    options->argc = 1;
    const char *name = NULL;
    bool positional = false;
    for (int i = preview ? 2 : 1; i < argc; ++i) {
        const char *argument = argv[i];
        if (!strcmp(argument, "--"))
            positional = true;
        if (!positional && (!strcmp(argument, "--list-profiles") || !strcmp(argument, "--managed"))) {
            bool *mode = argument[2] == 'l' ? &options->list : &options->managed;
            if (*mode) {
                fprintf(stderr, "Use %s at most once.\n", argument);
                return false;
            }
            *mode = true;
            continue;
        }
        if (positional || (strcmp(argument, "--config") && strncmp(argument, "--config=", 9) &&
                           strcmp(argument, "--profile") && strncmp(argument, "--profile=", 10))) {
            options->argv[options->argc++] = argv[i];
            continue;
        }

        const char **target = argument[2] == 'c' ? &options->filename : &name;
        const char *equal = strchr(argument, '=');
        const char *value = equal ? equal + 1 : i + 1 < argc ? argv[++i] : NULL;
        if (*target || !value || !*value || (!equal && !strncmp(value, "--", 2))) {
            fputs("Use one --config FILE and at most one --profile NAME.\n", stderr);
            return false;
        }
        *target = value;
    }

    if (options->list && (preview || !options->filename || name || options->argc != 1)) {
        fputs("Use --list-profiles with --config FILE and optionally --managed.\n", stderr);
        return false;
    }
    bool managed_check = preview ? options->argc == 1
        : options->argc == 2 && !strcmp(options->argv[1], "--check-config");
    if (options->managed && (!options->filename || (!options->list && !managed_check))) {
        fputs("Use --managed with --config FILE and a config check, config preview or --list-profiles.\n", stderr);
        return false;
    }
    if (!options->filename) {
        if (name)
            fputs("--profile requires --config FILE.\n", stderr);
        return !name;
    }

    if (options->list)
        return read_profile(options);
    if (!name)
        name = "default";
    if (!valid_name(name)) {
        fputs("Invalid profile name.\n", stderr);
        return false;
    }
    strcpy(options->name, name);
    if (!read_profile(options))
        return false;

    memmove(options->argv + 1 + options->owned_count, options->argv + 1,
            ((size_t)options->argc - 1) * sizeof(*options->argv));
    memcpy(options->argv + 1, options->owned, options->owned_count * sizeof(*options->argv));
    options->argc += (int)options->owned_count;
    return true;
}

size_t profile_argument_line(const struct profile_arguments *options, const char *argument) {
    if (argument) {
        for (size_t i = 0; i < options->owned_count; ++i)
            if (argument == options->owned[i])
                return options->lines[i];
    }
    return 0;
}

void profile_arguments_release(struct profile_arguments *options) {
    for (size_t i = 0; i < options->owned_count; ++i)
        free(options->owned[i]);
    free(options->argv);
}
