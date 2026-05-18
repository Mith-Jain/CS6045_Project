#ifndef L2_CACHE_H
#define L2_CACHE_H

#include "adaptswitch.h"

typedef struct l2_cache l2_cache_t;

typedef struct l2_cache_entry l2_cache_entry_t;

struct l2_cache_entry
{
    flow_key_t key;
    flow_key_t mask;
    action_type_t action;
    uint32_t out_port;
    uint32_t priority;
    uint64_t hits;
    bool valid;
    l2_cache_entry_t *prev;
    l2_cache_entry_t *next;
};

l2_cache_t *l2_cache_create(size_t capacity);
void l2_cache_destroy(l2_cache_t *c);
l2_cache_entry_t *l2_cache_lookup(l2_cache_t *c, const flow_key_t *key);
int l2_cache_insert(l2_cache_t *c,
                    const flow_key_t *key,
                    const flow_key_t *mask,
                    action_type_t action,
                    uint32_t out_port,
                    uint32_t priority);

int l2_cache_invalidate(l2_cache_t *c, const flow_key_t *key, const flow_key_t *mask);
void l2_cache_flush(l2_cache_t *c);
size_t l2_cache_size(const l2_cache_t *c);
size_t l2_cache_capacity(const l2_cache_t *c);
#endif
