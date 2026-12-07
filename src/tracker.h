#ifndef GOODBYEDPI_TRACKER_H
#define GOODBYEDPI_TRACKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { TRACKER_WAYS = 8, TRACKER_CAPACITY = 4096 };

struct tracker_entry;
struct tracker {
    struct tracker_entry *entries;
    unsigned char *records;
    size_t capacity;
    size_t key_capacity;
    size_t value_size;
};

bool tracker_init(struct tracker *table, size_t capacity, size_t key_capacity, size_t value_size);
void tracker_release(struct tracker *table);
bool tracker_lookup(struct tracker *table, const void *key, size_t length,
                    uint64_t now, void *value, bool consume);
bool tracker_store(struct tracker *table, const void *key, size_t length,
                   uint64_t now, uint64_t lifetime, const void *value);

#endif
