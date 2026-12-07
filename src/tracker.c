#include <stdlib.h>
#include <string.h>
#include "tracker.h"

struct tracker_entry {
    uint64_t expires;
    size_t length;
};

bool tracker_init(struct tracker *table, size_t capacity, size_t key_capacity, size_t value_size) {
    if (capacity < TRACKER_WAYS || capacity % TRACKER_WAYS || !key_capacity || !value_size ||
        key_capacity > SIZE_MAX - value_size || capacity > SIZE_MAX / (key_capacity + value_size))
        return false;

    *table = (struct tracker){
        .capacity = capacity, .key_capacity = key_capacity, .value_size = value_size
    };
    table->entries = calloc(capacity, sizeof(*table->entries));
    table->records = calloc(capacity, key_capacity + value_size);
    if (table->entries && table->records)
        return true;
    tracker_release(table);
    return false;
}

void tracker_release(struct tracker *table) {
    free(table->entries);
    free(table->records);
    *table = (struct tracker){0};
}

static size_t bucket_start(const struct tracker *table, const void *key, size_t length) {
    const unsigned char *bytes = key;
    uint32_t hash = UINT32_C(2166136261);
    for (size_t i = 0; i < length; ++i)
        hash = (hash ^ bytes[i]) * UINT32_C(16777619);
    return (hash % (table->capacity / TRACKER_WAYS)) * TRACKER_WAYS;
}

static unsigned char *record_at(const struct tracker *table, size_t slot) {
    return table->records + slot * (table->key_capacity + table->value_size);
}

// Expiry and insertion inspect just one fixed-size bucket. Live entries are never evicted.
static size_t find_slot(struct tracker *table, const void *key, size_t length, uint64_t now,
                        size_t *vacant) {
    *vacant = SIZE_MAX;
    size_t start = bucket_start(table, key, length);
    for (size_t slot = start; slot < start + TRACKER_WAYS; ++slot) {
        struct tracker_entry *entry = &table->entries[slot];
        if (entry->expires <= now) {
            if (*vacant == SIZE_MAX)
                *vacant = slot;
            entry->expires = 0;
        } else if (entry->length == length && !memcmp(record_at(table, slot), key, length)) {
            return slot;
        }
    }
    return SIZE_MAX;
}

bool tracker_lookup(struct tracker *table, const void *key, size_t length,
                    uint64_t now, void *value, bool consume) {
    if (!table->capacity || !length || length > table->key_capacity)
        return false;
    size_t vacant;
    size_t slot = find_slot(table, key, length, now, &vacant);
    if (slot == SIZE_MAX)
        return false;
    memcpy(value, record_at(table, slot) + table->key_capacity, table->value_size);
    if (consume)
        table->entries[slot].expires = 0;
    return true;
}

bool tracker_store(struct tracker *table, const void *key, size_t length,
                   uint64_t now, uint64_t lifetime, const void *value) {
    if (!table->capacity || !length || length > table->key_capacity ||
        !lifetime || lifetime > UINT64_MAX - now)
        return false;
    size_t vacant;
    size_t slot = find_slot(table, key, length, now, &vacant);
    if (slot == SIZE_MAX)
        slot = vacant;
    if (slot == SIZE_MAX)
        return false;
    unsigned char *record = record_at(table, slot);
    memcpy(record, key, length);
    memcpy(record + table->key_capacity, value, table->value_size);
    table->entries[slot] = (struct tracker_entry){.expires = now + lifetime, .length = length};
    return true;
}
