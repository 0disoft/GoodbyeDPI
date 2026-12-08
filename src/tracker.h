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

struct tracker_slot {
    size_t index;
    bool found;
};

bool tracker_init(struct tracker *table, size_t capacity, size_t key_capacity, size_t value_size);
void tracker_release(struct tracker *table);
// Reuse a probe result with the same table and key before another table operation.
struct tracker_slot tracker_probe(struct tracker *table, const void *key, size_t length,
                                  uint64_t now, void *value);
bool tracker_store_slot(struct tracker *table, struct tracker_slot slot, const void *key,
                        size_t length, uint64_t now, uint64_t lifetime, const void *value);
void tracker_consume_slot(struct tracker *table, struct tracker_slot slot);
bool tracker_next_active(const struct tracker *table, size_t *next, uint64_t now, void *value);
bool tracker_lookup(struct tracker *table, const void *key, size_t length,
                    uint64_t now, void *value, bool consume);
bool tracker_store(struct tracker *table, const void *key, size_t length,
                   uint64_t now, uint64_t lifetime, const void *value);

#endif
