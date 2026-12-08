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
    const uint32_t prime = UINT32_C(16777619);
    const uint32_t prime_squared = prime * prime;
    const uint32_t prime_fourth = prime_squared * prime_squared;
    for (; length >= 8; length -= 8, bytes += 8) {
        uint64_t block;
        memcpy(&block, bytes, sizeof(block));
        // Zero address padding contributes eight multiplications to the same FNV-1a hash.
        if (!block) {
            hash *= prime_fourth * prime_fourth;
        } else {
            for (size_t i = 0; i < 8; ++i)
                hash = (hash ^ bytes[i]) * prime;
        }
    }
    for (size_t i = 0; i < length; ++i)
        hash = (hash ^ bytes[i]) * prime;
    size_t buckets = table->capacity / TRACKER_WAYS;
    size_t index = (buckets & (buckets - 1)) ? hash % buckets : hash & (buckets - 1);
    return index * TRACKER_WAYS;
}

static unsigned char *record_at(const struct tracker *table, size_t slot) {
    return table->records + slot * (table->key_capacity + table->value_size);
}

// Expiry and insertion inspect just one fixed-size bucket. Live entries are never evicted.
struct tracker_slot tracker_probe(struct tracker *table, const void *key, size_t length,
                                  uint64_t now, void *value) {
    struct tracker_slot vacant = {.index = SIZE_MAX};
    if (!table->capacity || !length || length > table->key_capacity)
        return vacant;
    size_t start = bucket_start(table, key, length);
    for (size_t slot = start; slot < start + TRACKER_WAYS; ++slot) {
        struct tracker_entry *entry = &table->entries[slot];
        if (entry->expires <= now) {
            if (vacant.index == SIZE_MAX)
                vacant.index = slot;
            // Insertions always use the first vacancy. An unused slot ends the populated prefix.
            if (!entry->length)
                break;
            entry->expires = 0;
        } else if (entry->length == length && !memcmp(record_at(table, slot), key, length)) {
            if (value)
                memcpy(value, record_at(table, slot) + table->key_capacity, table->value_size);
            return (struct tracker_slot){.index = slot, .found = true};
        }
    }
    return vacant;
}

bool tracker_store_slot(struct tracker *table, struct tracker_slot slot, const void *key,
                        size_t length, uint64_t now, uint64_t lifetime, const void *value) {
    if (slot.index == SIZE_MAX || !lifetime || lifetime > UINT64_MAX - now)
        return false;
    unsigned char *record = record_at(table, slot.index);
    if (!slot.found)
        memcpy(record, key, length);
    memcpy(record + table->key_capacity, value, table->value_size);
    table->entries[slot.index] = (struct tracker_entry){.expires = now + lifetime, .length = length};
    return true;
}

void tracker_consume_slot(struct tracker *table, struct tracker_slot slot) {
    if (slot.found)
        table->entries[slot.index].expires = 0;
}

bool tracker_next_active(const struct tracker *table, size_t *next, uint64_t now, void *value) {
    size_t index = *next;
    while (index < table->capacity && table->entries[index].expires <= now)
        ++index;
    if (index >= table->capacity)
        return false;
    *next = index + 1;
    memcpy(value, record_at(table, index) + table->key_capacity, table->value_size);
    return true;
}

bool tracker_lookup(struct tracker *table, const void *key, size_t length,
                    uint64_t now, void *value, bool consume) {
    struct tracker_slot slot = tracker_probe(table, key, length, now, value);
    if (consume)
        tracker_consume_slot(table, slot);
    return slot.found;
}

bool tracker_store(struct tracker *table, const void *key, size_t length,
                   uint64_t now, uint64_t lifetime, const void *value) {
    if (!lifetime || lifetime > UINT64_MAX - now)
        return false;
    struct tracker_slot slot = tracker_probe(table, key, length, now, NULL);
    return tracker_store_slot(table, slot, key, length, now, lifetime, value);
}
