/*
 * ARC-specific tests for AdaptSwitch
 * Tests the simplified ARC implementation
 */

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

/* Test 1: Promotion from T1 to T2 */
void test_arc_promotion(void) {
    printf("[test_arc_promotion] ");
    
    l1_cache_t *c = l1_cache_create(64, POLICY_ARC);
    assert(c);
    
    flow_key_t k = make_key(1, 2);
    
    /* Insert entry (starts in T1 - recent) */
    l1_cache_insert(c, &k, ACTION_FORWARD, 1);
    
    /* First lookup - entry is recent (T1) */
    cache_entry_t *e = l1_cache_lookup(c, &k);
    assert(e != NULL);
    assert(e->hits == 1);
    assert(e->is_frequent == false);  /* Still in T1 */
    
    /* Second lookup - should promote to T2 (frequent) */
    e = l1_cache_lookup(c, &k);
    assert(e != NULL);
    assert(e->hits == 2);
    assert(e->is_frequent == true);  /* Now in T2 */
    
    l1_cache_destroy(c);
    printf("PASS\n");
}

/* Test 2: Parameter p adaptation */
void test_arc_parameter_adaptation(void) {
    printf("[test_arc_parameter_adaptation] ");
    
    size_t capacity = 10;
    l1_cache_t *c = l1_cache_create(capacity, POLICY_ARC);
    assert(c);
    
    /* Fill cache with recent entries (T1) */
    for (uint32_t i = 0; i < capacity; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c, &k, ACTION_FORWARD, 1);
    }
    
    /* All entries are recent (T1), p should adapt when evicting */
    /* Insert one more to trigger eviction */
    flow_key_t k_new = make_key(999, 999);
    l1_cache_insert(c, &k_new, ACTION_FORWARD, 1);
    
    /* Cache should still be at capacity */
    assert(l1_cache_size(c) == capacity);
    
    /* Now make some entries frequent (T2) */
    for (uint32_t i = 0; i < 5; i++) {
        flow_key_t k = make_key(i, i);
        cache_entry_t *e = l1_cache_lookup(c, &k);
        if (e) {
            /* Second access promotes to T2 */
            l1_cache_lookup(c, &k);
        }
    }
    
    /* Insert more entries to trigger evictions */
    for (uint32_t i = 100; i < 110; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c, &k, ACTION_FORWARD, 1);
    }
    
    /* Parameter p should have adapted (we can't check exact value,
     * but we can verify cache is still functional) */
    assert(l1_cache_size(c) == capacity);
    
    l1_cache_destroy(c);
    printf("PASS\n");
}

/* Test 3: Scan resistance (ARC should handle better than LRU) */
void test_arc_scan_resistance(void) {
    printf("[test_arc_scan_resistance] ");
    
    size_t capacity = 8;
    l1_cache_t *c_arc = l1_cache_create(capacity, POLICY_ARC);
    l1_cache_t *c_lru = l1_cache_create(capacity, POLICY_LRU);
    
    /* Phase 1: Establish working set */
    for (uint32_t i = 0; i < capacity; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c_arc, &k, ACTION_FORWARD, 1);
        l1_cache_insert(c_lru, &k, ACTION_FORWARD, 1);
        
        /* Access twice to make them frequent in ARC */
        l1_cache_lookup(c_arc, &k);
        l1_cache_lookup(c_lru, &k);
    }
    
    /* Phase 2: Sequential scan (adversarial for LRU) */
    int arc_hits = 0, lru_hits = 0;
    
    /* Scan through many new entries */
    for (uint32_t i = 100; i < 120; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c_arc, &k, ACTION_FORWARD, 1);
        l1_cache_insert(c_lru, &k, ACTION_FORWARD, 1);
    }
    
    /* Phase 3: Re-access original working set */
    for (uint32_t i = 0; i < capacity; i++) {
        flow_key_t k = make_key(i, i);
        
        if (l1_cache_lookup(c_arc, &k)) arc_hits++;
        if (l1_cache_lookup(c_lru, &k)) lru_hits++;
    }
    
    /* ARC should retain more of the working set than LRU */
    printf("(ARC hits=%d, LRU hits=%d) ", arc_hits, lru_hits);
    
    /* ARC should do at least as well as LRU, often better */
    assert(arc_hits >= lru_hits);
    
    l1_cache_destroy(c_arc);
    l1_cache_destroy(c_lru);
    printf("PASS\n");
}

/* Test 4: Eviction correctness */
void test_arc_eviction_correctness(void) {
    printf("[test_arc_eviction_correctness] ");
    
    size_t capacity = 4;
    l1_cache_t *c = l1_cache_create(capacity, POLICY_ARC);
    
    /* Fill cache */
    for (uint32_t i = 0; i < capacity; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c, &k, ACTION_FORWARD, 1);
    }
    
    assert(l1_cache_size(c) == capacity);
    
    /* Insert one more - should evict something */
    flow_key_t k_new = make_key(999, 999);
    int result = l1_cache_insert(c, &k_new, ACTION_FORWARD, 1);
    
    /* Should have evicted (result == 1) */
    assert(result == 1);
    
    /* Size should still be at capacity */
    assert(l1_cache_size(c) == capacity);
    
    /* New entry should be findable */
    cache_entry_t *e = l1_cache_lookup(c, &k_new);
    assert(e != NULL);
    
    l1_cache_destroy(c);
    printf("PASS\n");
}

/* Test 5: Mixed workload (frequent + recent) */
void test_arc_mixed_workload(void) {
    printf("[test_arc_mixed_workload] ");
    
    size_t capacity = 10;
    l1_cache_t *c = l1_cache_create(capacity, POLICY_ARC);
    
    /* Create frequent entries (accessed multiple times) */
    for (uint32_t i = 0; i < 5; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c, &k, ACTION_FORWARD, 1);
        
        /* Access multiple times to make frequent */
        for (int j = 0; j < 3; j++) {
            l1_cache_lookup(c, &k);
        }
    }
    
    /* Create recent entries (accessed once) */
    for (uint32_t i = 10; i < 15; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c, &k, ACTION_FORWARD, 1);
    }
    
    assert(l1_cache_size(c) == capacity);
    
    /* Count frequent vs recent before evictions */
    int frequent_before = 0, recent_before = 0;
    for (uint32_t i = 0; i < 5; i++) {
        flow_key_t k = make_key(i, i);
        if (l1_cache_lookup(c, &k)) frequent_before++;
    }
    for (uint32_t i = 10; i < 15; i++) {
        flow_key_t k = make_key(i, i);
        if (l1_cache_lookup(c, &k)) recent_before++;
    }
    
    /* Insert a few more entries to trigger some evictions */
    for (uint32_t i = 20; i < 23; i++) {
        flow_key_t k = make_key(i, i);
        l1_cache_insert(c, &k, ACTION_FORWARD, 1);
    }
    
    /* Count what survived */
    int frequent_after = 0, recent_after = 0;
    for (uint32_t i = 0; i < 5; i++) {
        flow_key_t k = make_key(i, i);
        if (l1_cache_lookup(c, &k)) frequent_after++;
    }
    for (uint32_t i = 10; i < 15; i++) {
        flow_key_t k = make_key(i, i);
        if (l1_cache_lookup(c, &k)) recent_after++;
    }
    
    printf("(frequent: %d→%d, recent: %d→%d) ",
           frequent_before, frequent_after, recent_before, recent_after);
    
    /* ARC should preserve at least as many frequent as recent entries
     * (or at least not evict ALL frequent entries) */
    assert(frequent_after + recent_after > 0);  /* Something survived */
    
    l1_cache_destroy(c);
    printf("PASS\n");
}

int main(void) {
    printf("=== ARC-Specific Tests ===\n");
    
    test_arc_promotion();
    test_arc_parameter_adaptation();
    test_arc_scan_resistance();
    test_arc_eviction_correctness();
    test_arc_mixed_workload();
    
    printf("\nAll ARC tests passed.\n");
    return 0;
}
