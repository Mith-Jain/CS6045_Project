#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "l2_cache.h"
#define TUPLE_BUCKETS  256    

// tuple space structure, grouping rules by mask
typedef struct tuple {
    flow_key_t          mask;
    struct tuple       *next;
    l2_cache_entry_t   *entries;
} tuple_t;

struct l2_cache {
    l2_cache_entry_t  *entry_pool; 
    size_t             capacity;
    size_t             count;
    tuple_t           *tuples[TUPLE_BUCKETS];
    l2_cache_entry_t  *lru_head;
    l2_cache_entry_t  *lru_tail;
};

static uint32_t mask_hash(const flow_key_t *mask) {
    const uint8_t *p = (const uint8_t *)mask;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < sizeof(*mask); i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h % TUPLE_BUCKETS;
}

static bool mask_eq(const flow_key_t *a, const flow_key_t *b) {
    return memcmp(a, b, sizeof(flow_key_t)) == 0;
}

// if packet matches rule with wildcard mask
static bool flow_matches(const flow_key_t *pkt, const flow_key_t *rule_key, const flow_key_t *mask) {
    if ((pkt->src_ip   & mask->src_ip)   != (rule_key->src_ip   & mask->src_ip))   return false;
    if ((pkt->dst_ip   & mask->dst_ip)   != (rule_key->dst_ip   & mask->dst_ip))   return false;
    if (mask->proto && pkt->proto != rule_key->proto)                               return false;
    if (mask->src_port && pkt->src_port != rule_key->src_port)                      return false;
    if (mask->dst_port && pkt->dst_port != rule_key->dst_port)                      return false;
    return true;
}

static tuple_t *find_tuple(l2_cache_t *c, const flow_key_t *mask) {
    uint32_t h = mask_hash(mask);
    for (tuple_t *t = c->tuples[h]; t; t = t->next) {
        if (mask_eq(&t->mask, mask))
            return t;
    }
    return NULL;
}

static tuple_t *get_or_create_tuple(l2_cache_t *c, const flow_key_t *mask) {
    tuple_t *t = find_tuple(c, mask);
    if (t) return t;
    
    t = calloc(1, sizeof(*t));
    if (!t) return NULL;
    
    t->mask = *mask;
    t->entries = NULL;
    
    uint32_t h = mask_hash(mask);
    t->next = c->tuples[h];
    c->tuples[h] = t;
    
    return t;
}

static void lru_remove(l2_cache_t *c, l2_cache_entry_t *e) {
    if (e->prev) e->prev->next = e->next; else c->lru_head = e->next;
    if (e->next) e->next->prev = e->prev; else c->lru_tail = e->prev;
    e->prev = e->next = NULL;
}

static void lru_push_front(l2_cache_t *c, l2_cache_entry_t *e) {
    e->prev = NULL;
    e->next = c->lru_head;
    if (c->lru_head) c->lru_head->prev = e;
    c->lru_head = e;
    if (!c->lru_tail) c->lru_tail = e;
}

static l2_cache_entry_t *lru_evict_tail(l2_cache_t *c) {
    l2_cache_entry_t *victim = c->lru_tail;
    if (!victim) return NULL;
    lru_remove(c, victim);
    return victim;
}

static l2_cache_entry_t *alloc_entry(l2_cache_t *c) {
    for (size_t i = 0; i < c->capacity; i++) {
        if (!c->entry_pool[i].valid)
            return &c->entry_pool[i];
    }
    return NULL;
}

static void remove_from_tuple(l2_cache_t *c, l2_cache_entry_t *e) {
    tuple_t *t = find_tuple(c, &e->mask);
    if (!t) return;
    
    l2_cache_entry_t **pp = &t->entries;
    while (*pp) {
        if (*pp == e) {
            *pp = e->next;
            break;
        }
        pp = &(*pp)->next;
    }
}

l2_cache_t *l2_cache_create(size_t capacity) {
    l2_cache_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    
    if (capacity == 0) {
        fprintf(stderr, "l2_cache_create: capacity must be > 0\n");
        free(c);
        return NULL;
    }
    
    c->entry_pool = calloc(capacity, sizeof(l2_cache_entry_t));
    if (!c->entry_pool) {
        free(c);
        return NULL;
    }
    
    c->capacity = capacity;
    c->count = 0;
    
    return c;
}

void l2_cache_destroy(l2_cache_t *c) {
    if (!c) return;
    
    for (int i = 0; i < TUPLE_BUCKETS; i++) {
        tuple_t *t = c->tuples[i];
        while (t) {
            tuple_t *next = t->next;
            free(t);
            t = next;
        }
    }
    
    free(c->entry_pool);
    free(c);
}

// highest priority match
l2_cache_entry_t *l2_cache_lookup(l2_cache_t *c, const flow_key_t *key) {
    l2_cache_entry_t *best = NULL;
    uint32_t best_priority = 0;

    for (int i = 0; i < TUPLE_BUCKETS; i++) {
        for (tuple_t *t = c->tuples[i]; t; t = t->next) {
            if (t->next) __builtin_prefetch(t->next, 0, 1);
            
            for (l2_cache_entry_t *e = t->entries; e; e = e->next) {
                if (!e->valid) continue;
                
                if (flow_matches(key, &e->key, &e->mask)) {
                    if (!best || e->priority > best_priority) {
                        best = e;
                        best_priority = e->priority;
                    }
                }
            }
        }
    }
    
    if (best) {
        best->hits++;
        lru_remove(c, best);
        lru_push_front(c, best);
    }
    
    return best;
}

// wildcard rule into appropriate tuple
int l2_cache_insert(l2_cache_t *c,const flow_key_t *key,const flow_key_t *mask,action_type_t action,uint32_t out_port,uint32_t priority) {

    tuple_t *t = find_tuple(c, mask);
    if (t) {
        for (l2_cache_entry_t *e = t->entries; e; e = e->next) {
            if (e->valid && memcmp(&e->key, key, sizeof(flow_key_t)) == 0) {
                e->action = action;
                e->out_port = out_port;
                e->priority = priority;
                lru_remove(c, e);
                lru_push_front(c, e);
                return 0;
            }
        }
    }
    bool evicted = false;
    if (c->count >= c->capacity) {
        l2_cache_entry_t *victim = lru_evict_tail(c);
        if (!victim) return -1;
        
        remove_from_tuple(c, victim);
        victim->valid = false;
        c->count--;
        evicted = true;
    }
    
    l2_cache_entry_t *e = alloc_entry(c);
    if (!e) return -1;
    
    memset(e, 0, sizeof(*e));
    e->key = *key;
    e->mask = *mask;
    e->action = action;
    e->out_port = out_port;
    e->priority = priority;
    e->valid = true;
    e->hits = 0;
    
    t = get_or_create_tuple(c, mask);
    if (!t) {
        e->valid = false;
        return -1;
    }
    
    e->next = t->entries;
    t->entries = e;

    lru_push_front(c, e);
    
    c->count++;
    return evicted ? 1 : 0;
}

int l2_cache_invalidate(l2_cache_t *c, const flow_key_t *key, const flow_key_t *mask) {
    tuple_t *t = find_tuple(c, mask);
    if (!t) return -1;
    
    for (l2_cache_entry_t *e = t->entries; e; e = e->next) {
        if (e->valid && memcmp(&e->key, key, sizeof(flow_key_t)) == 0) {
            remove_from_tuple(c, e);
            lru_remove(c, e);
            e->valid = false;
            c->count--;
            return 0;
        }
    }
    
    return -1;
}

void l2_cache_flush(l2_cache_t *c) {
    for (size_t i = 0; i < c->capacity; i++) {
        c->entry_pool[i].valid = false;
    }
    
    for (int i = 0; i < TUPLE_BUCKETS; i++) {
        tuple_t *t = c->tuples[i];
        while (t) {
            tuple_t *next = t->next;
            free(t);
            t = next;
        }
        c->tuples[i] = NULL;
    }
    
    c->lru_head = c->lru_tail = NULL;
    c->count = 0;
}

size_t l2_cache_size(const l2_cache_t *c) {
    return c->count;
}

size_t l2_cache_capacity(const l2_cache_t *c) {
    return c->capacity;
}
