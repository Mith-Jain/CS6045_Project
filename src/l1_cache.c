#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <sys/mman.h>
#include "l1_cache.h"
#include "sketch.h"
#define SKETCH_SAMPLE_SIZE 32
#define HT_BUCKETS 8192
#define HT_MASK (HT_BUCKETS - 1)

typedef struct ht_node
{
    cache_entry_t *entry;
    struct ht_node *next;
} ht_node_t;

typedef struct ghost_node
{
    flow_key_t key;
    struct ghost_node *prev;
    struct ghost_node *next;
} ghost_node_t;

// main cache structure with hash table, LRU lists, and ARC ghost lists
struct l1_cache
{
    cache_entry_t *entries;
    size_t capacity;
    size_t count;
    policy_type_t policy;
    ht_node_t *ht[HT_BUCKETS];

    cache_entry_t *lru_head;
    cache_entry_t *lru_tail;

    ghost_node_t *b1_head, *b1_tail;
    ghost_node_t *b2_head, *b2_tail;
    size_t b1_size, b2_size;
    size_t arc_p;
    size_t recent_count;
    size_t frequent_count;
    uint64_t access_counter;
    sketch_t *sketch;
};

// FNV-1a hash for flow keys
static uint32_t flow_hash(const flow_key_t *k)
{

    const uint8_t *p = (const uint8_t *)k;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < sizeof(*k); i++)
    {
        h ^= p[i];
        h *= 16777619u;
    }
    return h & HT_MASK;
}

static bool key_eq(const flow_key_t *a, const flow_key_t *b)
{
    return memcmp(a, b, sizeof(flow_key_t)) == 0;
}

static cache_entry_t *ht_find(struct l1_cache *c, const flow_key_t *key)
{
    uint32_t h = flow_hash(key);
    for (ht_node_t *n = c->ht[h]; n; n = n->next)
    {
        if (n->next)
            __builtin_prefetch(n->next, 0, 1);

        if (n->entry->valid && key_eq(&n->entry->key, key))
            return n->entry;
    }
    return NULL;
}

static void ht_insert(struct l1_cache *c, cache_entry_t *e)
{
    uint32_t h = flow_hash(&e->key);
    ht_node_t *n = calloc(1, sizeof(*n));
    n->entry = e;
    n->next = c->ht[h];
    c->ht[h] = n;
}

static void ht_remove(struct l1_cache *c, const flow_key_t *key)
{
    uint32_t h = flow_hash(key);
    ht_node_t **pp = &c->ht[h];
    while (*pp)
    {
        if ((*pp)->entry->valid && key_eq(&(*pp)->entry->key, key))
        {
            ht_node_t *dead = *pp;
            *pp = dead->next;
            free(dead);
            return;
        }
        pp = &(*pp)->next;
    }
}

static void lru_remove(struct l1_cache *c, cache_entry_t *e)
{
    if (e->prev)
        e->prev->next = e->next;
    else
        c->lru_head = e->next;
    if (e->next)
        e->next->prev = e->prev;
    else
        c->lru_tail = e->prev;
    e->prev = e->next = NULL;
}

static void lru_push_front(struct l1_cache *c, cache_entry_t *e)
{
    e->prev = NULL;
    e->next = c->lru_head;
    if (c->lru_head)
        c->lru_head->prev = e;
    c->lru_head = e;
    if (!c->lru_tail)
        c->lru_tail = e;
}

static cache_entry_t *lru_evict_tail(struct l1_cache *c)
{
    cache_entry_t *victim = c->lru_tail;
    if (!victim)
        return NULL;
    lru_remove(c, victim);
    return victim;
}

// adaptive replacement cache eviction with dynamic partition tuning
static cache_entry_t *arc_evict(struct l1_cache *c)
{

    cache_entry_t *victim = NULL;
    size_t recent = 0, frequent = 0;
    for (cache_entry_t *e = c->lru_tail; e; e = e->prev)
    {
        if (!e->valid)
            continue;
        if (e->is_frequent || e->hits > 1)
        {
            frequent++;
        }
        else
        {
            recent++;
        }
    }

    bool evict_from_recent = (recent > c->arc_p);

    for (cache_entry_t *e = c->lru_tail; e; e = e->prev)
    {
        if (!e->valid)
            continue;

        bool is_recent = !(e->is_frequent || e->hits > 1);

        if (evict_from_recent && is_recent)
        {
            victim = e;
            break;
        }
        else if (!evict_from_recent && !is_recent)
        {
            victim = e;
            break;
        }
    }

    if (!victim)
    {
        victim = c->lru_tail;
    }

    if (victim)
    {
        lru_remove(c, victim);

        if (victim->is_frequent || victim->hits > 1)
        {
            if (c->arc_p < c->capacity)
                c->arc_p++;
        }
        else
        {
            if (c->arc_p > 0)
                c->arc_p--;
        }
    }

    return victim;
}

// frequency-based eviction using count-min sketch sampling
static cache_entry_t *sketch_evict(struct l1_cache *c)
{
    cache_entry_t *victim = NULL;
    float min_freq = 1e38f;

    int samples = (c->count < SKETCH_SAMPLE_SIZE) ? c->count : SKETCH_SAMPLE_SIZE;

    for (int i = 0; i < samples; i++)
    {
        size_t idx = rand() % c->capacity;
        if (!c->entries[idx].valid)
            continue;

        float f = sketch_query(c->sketch, &c->entries[idx].key);
        if (f < min_freq)
        {
            min_freq = f;
            victim = &c->entries[idx];
        }
    }

    if (!victim)
    {
        victim = lru_evict_tail(c);
    }

    return victim;
}

static cache_entry_t *alloc_slot(struct l1_cache *c)
{
    for (size_t i = 0; i < c->capacity; i++)
        if (!c->entries[i].valid)
            return &c->entries[i];
    return NULL;
}

// allocate and initialize L1 cache with chosen eviction policy
l1_cache_t *l1_cache_create(size_t capacity, policy_type_t policy)
{
    l1_cache_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;

    if (capacity == 0)
    {
        fprintf(stderr, "l1_cache_create: capacity must be > 0\n");
        free(c);
        return NULL;
    }

    if (posix_memalign((void **)&c->entries, 64,
                       capacity * sizeof(cache_entry_t)) != 0)
    {
        free(c);
        return NULL;
    }
    memset(c->entries, 0, capacity * sizeof(cache_entry_t));

    if (mlock(c->entries, capacity * sizeof(cache_entry_t)) != 0)
    {
        fprintf(stderr, "Warning: mlock() failed for L1 cache (need CAP_IPC_LOCK): %s\n", strerror(errno));
        fprintf(stderr, "         Cache will still work but may be paged to disk under memory pressure.\n");
    }

    c->capacity = capacity;
    c->policy = policy;
    c->arc_p = capacity / 2;
    c->recent_count = 0;
    c->frequent_count = 0;
    c->access_counter = 0;

    if (policy == POLICY_SKETCH)
    {
        c->sketch = sketch_create(SKETCH_ROWS, SKETCH_COLS);
        if (!c->sketch)
        {
            munlock(c->entries, capacity * sizeof(cache_entry_t));
            free(c->entries);
            free(c);
            return NULL;
        }
    }

    return c;
}

void l1_cache_destroy(l1_cache_t *c)
{
    if (!c)
        return;
    for (int i = 0; i < HT_BUCKETS; i++)
    {
        ht_node_t *n = c->ht[i];
        while (n)
        {
            ht_node_t *nx = n->next;
            free(n);
            n = nx;
        }
    }
    for (ghost_node_t *g = c->b1_head; g;)
    {
        ghost_node_t *nx = g->next;
        free(g);
        g = nx;
    }
    for (ghost_node_t *g = c->b2_head; g;)
    {
        ghost_node_t *nx = g->next;
        free(g);
        g = nx;
    }
    if (c->sketch)
        sketch_destroy(c->sketch);
    munlock(c->entries, c->capacity * sizeof(cache_entry_t));
    free(c->entries);
    free(c);
}

// hash table lookup with LRU/ARC promotion on hit
cache_entry_t *l1_cache_lookup(l1_cache_t *c, const flow_key_t *key)
{
    cache_entry_t *e = ht_find(c, key);
    if (!e)
        return NULL;

    e->hits++;

    if (c->policy == POLICY_ARC && e->hits > 1)
    {
        e->is_frequent = true;
    }

    if (c->policy == POLICY_LRU || c->policy == POLICY_ARC)
    {
        lru_remove(c, e);
        lru_push_front(c, e);
        if (c->policy == POLICY_ARC)
        {
            e->last_access = ++c->access_counter;
        }
    }
    if (c->policy == POLICY_SKETCH)
    {
        sketch_update(c->sketch, key);
    }

    return e;
}

// insert or update entry, evicting if full
int l1_cache_insert(l1_cache_t *c, const flow_key_t *key, action_type_t action, uint32_t out_port)
{
    cache_entry_t *existing = ht_find(c, key);
    if (existing)
    {
        existing->action = action;
        existing->out_port = out_port;
        if (c->policy == POLICY_LRU || c->policy == POLICY_ARC)
        {
            lru_remove(c, existing);
            lru_push_front(c, existing);
        }
        if (c->policy == POLICY_SKETCH)
        {
            sketch_update(c->sketch, key);
        }

        return 0;
    }

    bool evicted = false;
    if (c->count >= c->capacity)
    {
        cache_entry_t *victim = NULL;

        if (c->policy == POLICY_LRU)
            victim = lru_evict_tail(c);
        else if (c->policy == POLICY_ARC)
            victim = arc_evict(c);
        else if (c->policy == POLICY_SKETCH)
            victim = sketch_evict(c);

        if (!victim)
            return -1;
        ht_remove(c, &victim->key);
        victim->valid = false;
        c->count--;
        evicted = true;
    }

    cache_entry_t *slot = alloc_slot(c);
    if (!slot)
        return -1;

    memset(slot, 0, sizeof(*slot));
    slot->key = *key;
    slot->action = action;
    slot->out_port = out_port;
    slot->valid = true;
    slot->hits = 0;
    slot->is_frequent = false;

    if (c->policy == POLICY_ARC)
    {
        slot->last_access = ++c->access_counter;
    }

    ht_insert(c, slot);

    if (c->policy == POLICY_LRU || c->policy == POLICY_ARC)
        lru_push_front(c, slot);
    if (c->policy == POLICY_SKETCH)
        sketch_update(c->sketch, key);

    c->count++;
    return evicted ? 1 : 0;
}

int l1_cache_invalidate(l1_cache_t *c, const flow_key_t *key)
{
    cache_entry_t *e = ht_find(c, key);
    if (!e)
        return -1;
    ht_remove(c, key);
    if (c->policy == POLICY_LRU || c->policy == POLICY_ARC)
        lru_remove(c, e);
    e->valid = false;
    c->count--;
    return 0;
}

void l1_cache_flush(l1_cache_t *c)
{
    for (size_t i = 0; i < c->capacity; i++)
    {
        if (c->entries[i].valid)
        {
            ht_remove(c, &c->entries[i].key);
            c->entries[i].valid = false;
        }
    }
    c->lru_head = c->lru_tail = NULL;
    c->count = 0;
    if (c->sketch)
        sketch_reset(c->sketch);
}

size_t l1_cache_size(const l1_cache_t *c) { return c->count; }
size_t l1_cache_capacity(const l1_cache_t *c) { return c->capacity; }
