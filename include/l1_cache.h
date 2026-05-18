#ifndef L1_CACHE_H
#define L1_CACHE_H
#include "adaptswitch.h"
typedef struct l1_cache l1_cache_t;

l1_cache_t *l1_cache_create(size_t capacity, policy_type_t policy);
void l1_cache_destroy(l1_cache_t *c);
cache_entry_t *l1_cache_lookup(l1_cache_t *c, const flow_key_t *key);
int l1_cache_insert(l1_cache_t *c, const flow_key_t *key, action_type_t action, uint32_t out_port);
int l1_cache_invalidate(l1_cache_t *c, const flow_key_t *key);
void l1_cache_flush(l1_cache_t *c);
size_t l1_cache_size(const l1_cache_t *c);
size_t l1_cache_capacity(const l1_cache_t *c);
#endif
