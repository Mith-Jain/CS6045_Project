#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>

#include "l1_cache.h"

static flow_key_t make_key(uint32_t src, uint32_t dst) {
    flow_key_t k = {0};
    k.src_ip = src; k.dst_ip = dst; k.proto = 6;
    return k;
}

static void test_insert_lookup(policy_type_t policy) {
    l1_cache_t *c = l1_cache_create(64, policy);
    assert(c);

    flow_key_t k = make_key(1, 2);
    assert(l1_cache_insert(c, &k, ACTION_FORWARD, 1) == 0);
    assert(l1_cache_size(c) == 1);

    cache_entry_t *e = l1_cache_lookup(c, &k);
    assert(e != NULL);
    assert(e->action   == ACTION_FORWARD);
    assert(e->out_port == 1);
    assert(e->hits     == 1);

    /* miss on unknown key */
    flow_key_t k2 = make_key(99, 99);
    assert(l1_cache_lookup(c, &k2) == NULL);

    l1_cache_destroy(c);
    printf("[test_insert_lookup policy=%d]  PASS\n", policy);
}

static void test_eviction_at_capacity(policy_type_t policy) {
    size_t cap = 8;
    l1_cache_t *c = l1_cache_create(cap, policy);
    assert(c);

    /* fill to capacity */
    for (uint32_t i = 0; i < cap; i++) {
        flow_key_t k = make_key(i, i+1);
        assert(l1_cache_insert(c, &k, ACTION_FORWARD, i) == 0);
    }
    assert(l1_cache_size(c) == cap);

    /* one more insert should evict something */
    flow_key_t kx = make_key(999, 1000);
    int result = l1_cache_insert(c, &kx, ACTION_FORWARD, 99);
    assert(result >= 0);  /* 0 = no eviction, 1 = eviction occurred, -1 = error */
    assert(l1_cache_size(c) == cap);    /* still at capacity, not above */

    l1_cache_destroy(c);
    printf("[test_eviction_at_capacity policy=%d]  PASS\n", policy);
}

static void test_invalidate(policy_type_t policy) {
    l1_cache_t *c = l1_cache_create(64, policy);
    assert(c);

    flow_key_t k = make_key(5, 6);
    l1_cache_insert(c, &k, ACTION_DROP, 0);
    assert(l1_cache_lookup(c, &k) != NULL);

    assert(l1_cache_invalidate(c, &k) == 0);
    assert(l1_cache_lookup(c, &k) == NULL);
    assert(l1_cache_size(c) == 0);

    /* double invalidate should fail gracefully */
    assert(l1_cache_invalidate(c, &k) == -1);

    l1_cache_destroy(c);
    printf("[test_invalidate policy=%d]  PASS\n", policy);
}

static void test_flush(policy_type_t policy) {
    l1_cache_t *c = l1_cache_create(64, policy);
    assert(c);

    for (uint32_t i = 0; i < 20; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c, &k, ACTION_FORWARD, 1);
    }
    assert(l1_cache_size(c) == 20);

    l1_cache_flush(c);
    assert(l1_cache_size(c) == 0);

    l1_cache_destroy(c);
    printf("[test_flush policy=%d]  PASS\n", policy);
}

int main(void) {
    printf("=== L1 cache unit tests ===\n");
    policy_type_t policies[] = { POLICY_LRU, POLICY_ARC, POLICY_SKETCH };
    const char   *names[]    = { "LRU", "ARC", "SKETCH" };

    for (int p = 0; p < 3; p++) {
        printf("-- Policy: %s --\n", names[p]);
        test_insert_lookup(policies[p]);
        test_eviction_at_capacity(policies[p]);
        test_invalidate(policies[p]);
        test_flush(policies[p]);
    }

    printf("All L1 cache tests passed.\n");
    return 0;
}
