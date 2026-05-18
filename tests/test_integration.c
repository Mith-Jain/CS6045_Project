/*
 * Integration tests for AdaptSwitch
 * Tests end-to-end packet processing through full pipeline
 */

#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <arpa/inet.h>

#include "adaptswitch.h"
#include "l1_cache.h"
#include "l2_cache.h"
#include "rule_table.h"
#include "io.h"

/* ── Test helpers ─────────────────────────────────────────────────────────── */

static flow_key_t make_key(const char *src, const char *dst,
                            uint8_t proto, uint16_t sp, uint16_t dp) {
    flow_key_t k = {0};
    inet_pton(AF_INET, src, &k.src_ip);
    inet_pton(AF_INET, dst, &k.dst_ip);
    k.proto    = proto;
    k.src_port = htons(sp);
    k.dst_port = htons(dp);
    return k;
}

static rule_t make_rule(const char *src_ip, int src_prefix,
                         const char *dst_ip, int dst_prefix,
                         uint8_t proto, uint16_t dport,
                         uint32_t priority, action_type_t action, uint32_t out_port) {
    rule_t r = {0};
    
    /* Set IP addresses */
    inet_pton(AF_INET, src_ip, &r.key.src_ip);
    inet_pton(AF_INET, dst_ip, &r.key.dst_ip);
    
    /* Convert prefix to mask - handle 0 prefix as wildcard */
    if (src_prefix > 0) {
        r.mask.src_ip = htonl(~((1u << (32 - src_prefix)) - 1));
        /* Apply mask to key for proper matching */
        r.key.src_ip &= r.mask.src_ip;
    } else {
        r.mask.src_ip = 0;  /* Wildcard */
    }
    
    if (dst_prefix > 0) {
        r.mask.dst_ip = htonl(~((1u << (32 - dst_prefix)) - 1));
        /* Apply mask to key for proper matching */
        r.key.dst_ip &= r.mask.dst_ip;
    } else {
        r.mask.dst_ip = 0;  /* Wildcard */
    }
    
    /* Set protocol */
    if (proto > 0) {
        r.key.proto = proto;
        r.mask.proto = 0xFF;
    } else {
        r.key.proto = 0;
        r.mask.proto = 0;  /* Wildcard */
    }
    
    /* Set destination port */
    if (dport > 0) {
        r.key.dst_port = htons(dport);
        r.mask.dst_port = 0xFFFF;
    } else {
        r.key.dst_port = 0;
        r.mask.dst_port = 0;  /* Wildcard */
    }
    
    r.priority = priority;
    r.action = action;
    r.out_port = out_port;
    
    return r;
}

/* ── Integration Tests ────────────────────────────────────────────────────── */

void test_cache_promotion_chain(void) {
    printf("[test_cache_promotion_chain] ");
    
    /* Setup: Create caches and rule table */
    l1_cache_t *l1 = l1_cache_create(64, POLICY_LRU);
    l2_cache_t *l2 = l2_cache_create(256);
    rule_table_t *rt = rule_table_create(16);
    
    assert(l1 && l2 && rt);
    
    /* Add simple catch-all rule for testing */
    rule_t r = {0};
    r.priority = 100;
    r.action = ACTION_FORWARD;
    r.out_port = 1;
    /* All masks = 0 means wildcard (matches everything) */
    
    int add_result = rule_table_add(rt, &r);
    assert(add_result == 0);
    
    /* Test 1: First packet (rule hit) */
    flow_key_t k1 = make_key("192.168.1.1", "10.0.0.5", 6, 12345, 80);
    
    /* Should miss L1 and L2, hit rule table */
    assert(l1_cache_lookup(l1, &k1) == NULL);
    assert(l2_cache_lookup(l2, &k1) == NULL);
    
    const rule_t *match = rule_table_lookup(rt, &k1);
    assert(match != NULL);
    assert(match->action == ACTION_FORWARD);
    assert(match->out_port == 1);
    
    /* Install into L2 (wildcard) */
    l2_cache_insert(l2, &r.key, &r.mask, r.action, r.out_port, r.priority);
    
    /* Install into L1 (exact) */
    l1_cache_insert(l1, &k1, match->action, match->out_port);
    
    /* Test 2: Second packet (same exact flow) - should hit L1 */
    cache_entry_t *e1 = l1_cache_lookup(l1, &k1);
    assert(e1 != NULL);
    assert(e1->action == ACTION_FORWARD);
    assert(e1->out_port == 1);
    
    /* Test 3: Different packet matching same rule - should hit L2 */
    flow_key_t k2 = make_key("192.168.1.2", "10.0.0.10", 6, 54321, 80);
    
    assert(l1_cache_lookup(l1, &k2) == NULL);  /* L1 miss (different exact flow) */
    
    l2_cache_entry_t *e2 = l2_cache_lookup(l2, &k2);
    assert(e2 != NULL);  /* L2 hit (matches wildcard) */
    assert(e2->action == ACTION_FORWARD);
    assert(e2->out_port == 1);
    
    /* Install into L1 */
    l1_cache_insert(l1, &k2, e2->action, e2->out_port);
    
    /* Test 4: Now should hit L1 */
    cache_entry_t *e3 = l1_cache_lookup(l1, &k2);
    assert(e3 != NULL);
    
    /* Cleanup */
    l1_cache_destroy(l1);
    l2_cache_destroy(l2);
    rule_table_destroy(rt);
    
    printf("PASS\n");
}

void test_wildcard_matching_priority(void) {
    printf("[test_wildcard_matching_priority] ");
    
    rule_table_t *rt = rule_table_create(16);
    l2_cache_t *l2 = l2_cache_create(256);
    
    /* Add simple rules with different priorities */
    rule_t r1 = {0};
    r1.priority = 10;
    r1.action = ACTION_FORWARD;
    r1.out_port = 1;
    
    rule_t r2 = {0};
    r2.priority = 50;
    r2.action = ACTION_FORWARD;
    r2.out_port = 2;
    
    rule_t r3 = {0};
    r3.priority = 100;
    r3.action = ACTION_DROP;
    r3.out_port = 0;
    
    rule_table_add(rt, &r1);
    rule_table_add(rt, &r2);
    rule_table_add(rt, &r3);
    
    /* Install into L2 */
    flow_key_t dummy_key = {0};
    flow_key_t dummy_mask = {0};
    l2_cache_insert(l2, &dummy_key, &dummy_mask, r1.action, r1.out_port, r1.priority);
    l2_cache_insert(l2, &dummy_key, &dummy_mask, r2.action, r2.out_port, r2.priority);
    l2_cache_insert(l2, &dummy_key, &dummy_mask, r3.action, r3.out_port, r3.priority);
    
    /* Test: Any packet should match (all wildcards) */
    flow_key_t k = make_key("1.2.3.4", "10.0.0.5", 6, 12345, 80);
    
    /* Rule table should return highest priority */
    const rule_t *match = rule_table_lookup(rt, &k);
    assert(match != NULL);
    assert(match->priority == 100);  /* Highest priority wins */
    
    /* L2 cache should also return highest priority */
    l2_cache_entry_t *e = l2_cache_lookup(l2, &k);
    assert(e != NULL);
    assert(e->priority == 100);
    
    /* Cleanup */
    rule_table_destroy(rt);
    l2_cache_destroy(l2);
    
    printf("PASS\n");
}

void test_l1_l2_interaction(void) {
    printf("[test_l1_l2_interaction] ");
    
    l1_cache_t *l1 = l1_cache_create(4, POLICY_LRU);  /* Small cache */
    l2_cache_t *l2 = l2_cache_create(16);
    
    /* Add catch-all wildcard entry to L2 */
    flow_key_t wc_key = {0};
    flow_key_t wc_mask = {0};  /* All zeros = wildcard */
    
    l2_cache_insert(l2, &wc_key, &wc_mask, ACTION_FORWARD, 1, 100);
    
    /* Add multiple exact flows to L1 */
    for (int i = 0; i < 10; i++) {
        flow_key_t k = make_key("10.0.0.1", "192.168.1.1", 6, i, 80);
        l1_cache_insert(l1, &k, ACTION_FORWARD, 1);
    }
    
    /* L1 should be full (capacity 4), some entries evicted */
    assert(l1_cache_size(l1) == 4);
    
    /* L2 should still have the wildcard entry */
    assert(l2_cache_size(l2) == 1);
    
    /* Evicted L1 entries should still match L2 wildcard */
    flow_key_t k_evicted = make_key("10.0.0.1", "192.168.1.1", 6, 0, 80);
    assert(l1_cache_lookup(l1, &k_evicted) == NULL);  /* L1 miss (evicted) */
    
    l2_cache_entry_t *e = l2_cache_lookup(l2, &k_evicted);
    assert(e != NULL);  /* L2 hit (wildcard matches) */
    
    /* Cleanup */
    l1_cache_destroy(l1);
    l2_cache_destroy(l2);
    
    printf("PASS\n");
}

void test_cache_thrashing(void) {
    printf("[test_cache_thrashing] ");
    
    l1_cache_t *c = l1_cache_create(4, POLICY_LRU);
    
    /* Access pattern exceeding capacity (adversarial for LRU) */
    int hits = 0, misses = 0;
    
    for (int round = 0; round < 10; round++) {
        for (int i = 0; i < 5; i++) {  /* 5 flows, capacity 4 */
            flow_key_t k = make_key("10.0.0.1", "192.168.1.1", 6, i, 80);
            
            if (l1_cache_lookup(c, &k)) {
                hits++;
            } else {
                misses++;
                l1_cache_insert(c, &k, ACTION_FORWARD, 1);
            }
        }
    }
    
    /* Should have low hit rate due to thrashing */
    double hit_rate = 100.0 * hits / (hits + misses);
    printf("(hit_rate=%.1f%%) ", hit_rate);
    
    /* With 5 flows and capacity 4, expect ~20% hit rate for LRU */
    assert(hit_rate < 50.0);
    
    /* Cache size should stay at capacity */
    assert(l1_cache_size(c) == 4);
    
    l1_cache_destroy(c);
    
    printf("PASS\n");
}

void test_empty_cache_operations(void) {
    printf("[test_empty_cache_operations] ");
    
    l1_cache_t *l1 = l1_cache_create(64, POLICY_LRU);
    l2_cache_t *l2 = l2_cache_create(256);
    
    flow_key_t k = make_key("10.0.0.1", "192.168.1.1", 6, 12345, 80);
    
    /* Lookup on empty cache */
    assert(l1_cache_lookup(l1, &k) == NULL);
    assert(l2_cache_lookup(l2, &k) == NULL);
    
    /* Invalidate on empty cache */
    assert(l1_cache_invalidate(l1, &k) == -1);
    
    /* Flush empty cache */
    l1_cache_flush(l1);
    l2_cache_flush(l2);
    assert(l1_cache_size(l1) == 0);
    assert(l2_cache_size(l2) == 0);
    
    l1_cache_destroy(l1);
    l2_cache_destroy(l2);
    
    printf("PASS\n");
}

/* ── Main ─────────────────────────────────────────────────────────────────── */

int main(void) {
    printf("=== Integration Tests ===\n");
    
    test_cache_promotion_chain();
    test_wildcard_matching_priority();
    test_l1_l2_interaction();
    test_cache_thrashing();
    test_empty_cache_operations();
    
    printf("\nAll integration tests passed.\n");
    return 0;
}
