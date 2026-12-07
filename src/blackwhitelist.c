/*
 * Blacklist for GoodbyeDPI HTTP DPI circumvention tricks
 *
 * This is a simple domain hash table.
 * Domain records are added from a text file, where every
 * domain is separated with a new line.
 */
#include <windows.h>
#include <stdio.h>
#include <stdbool.h>
#include <errno.h>
#include "goodbyedpi.h"
#include "utils/uthash.h"
#include "utils/getline.h"

typedef struct blackwhitelist_record {
    char *host;
    UT_hash_handle hh;   /* makes this structure hashable */
} blackwhitelist_record_t;

static blackwhitelist_record_t *blackwhitelist = NULL;

static int check_get_hostname(const char *host) {
    blackwhitelist_record_t *tmp_record = NULL;
    if (!blackwhitelist) return FALSE;

    HASH_FIND_STR(blackwhitelist, host, tmp_record);
    if (tmp_record) {
        debug("check_get_hostname found host\n");
        return TRUE;
    }
    debug("check_get_hostname host not found\n");
    return FALSE;
}

static int add_hostname(const char *host) {
    if (check_get_hostname(host))
        return 0;

    blackwhitelist_record_t *record = malloc(sizeof(*record));
    char *name = strdup(host);
    if (!record || !name) {
        free(record);
        free(name);
        return -1;
    }

    record->host = name;
    HASH_ADD_KEYPTR(hh, blackwhitelist, name, strlen(name), record);
    return 1;
}

int blackwhitelist_load_list(const char *filename) {
    FILE *fp = fopen(filename, "r");
    if (!fp)
        return FALSE;

    char *line = NULL;
    size_t linelen = 0;
    int cnt = 0;
    bool failed = false;
    for (;;) {
        errno = 0;
        if (getline(&line, &linelen, fp) < 0) {
            failed = ferror(fp) || errno == ENOMEM;
            break;
        }
        /* works with both \n and \r\n */
        line[strcspn(line, "\r\n")] = '\0';
        if (strlen(line) > HOST_MAXLEN) {
            printf("WARNING: host %s exceeds maximum host length and has not been added\n",
                line);
            continue;
        }
        if (strlen(line) < 2) {
            printf("WARNING: host %s is less than 2 characters, skipping\n", line);
            continue;
        }
        int added = add_hostname(line);
        if (added < 0) {
            failed = true;
            break;
        }
        cnt += added;
    }
    free(line);
    fclose(fp);
    if (failed || !blackwhitelist)
        return FALSE;
    printf("Loaded %d hosts from file %s\n", cnt, filename);
    return TRUE;
}

void blackwhitelist_clear(void) {
    blackwhitelist_record_t *record, *next;
    HASH_ITER(hh, blackwhitelist, record, next) {
        HASH_DEL(blackwhitelist, record);
        free(record->host);
        free(record);
    }
}

int blackwhitelist_check_hostname(const char *host_addr, size_t host_len) {
    char current_host[HOST_MAXLEN + 1];
    char *tokenized_host = NULL;

    if (!host_addr || !host_len || host_len > HOST_MAXLEN)
        return FALSE;
    memcpy(current_host, host_addr, host_len);
    current_host[host_len] = '\0';

    if (check_get_hostname(current_host))
            return TRUE;

    tokenized_host = strchr(current_host, '.');
    while (tokenized_host != NULL && tokenized_host < (current_host + HOST_MAXLEN)) {
        if (check_get_hostname(tokenized_host + 1))
            return TRUE;
        tokenized_host = strchr(tokenized_host + 1, '.');
    }

    debug("____blackwhitelist_check_hostname FALSE: host %s\n", current_host);
    return FALSE;
}
