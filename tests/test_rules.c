#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <arpa/inet.h>

#include "rule_table.h"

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

static void test_add_and_lookup(void) {
    rule_table_t *rt = rule_table_create(16);
    assert(rt);
    assert(rule_table_size(rt) == 0);

    /* add a rule: match all TCP to 192.168.1.0/24 port 80 → FORWARD port 1 */
    rule_t r = {0};
    inet_pton(AF_INET, "192.168.1.0", &r.key.dst_ip);
    r.mask.dst_ip  = htonl(0xFFFFFF00);    /* /24 */
    r.key.proto    = 6;
    r.mask.proto   = 0xFF;
    r.key.dst_port = htons(80);
    r.mask.dst_port = 0xFFFF;
    r.priority     = 100;
    r.action       = ACTION_FORWARD;
    r.out_port     = 1;

    assert(rule_table_add(rt, &r) == 0);
    assert(rule_table_size(rt) == 1);

    /* matching packet */
    flow_key_t k1 = make_key("10.0.0.1", "192.168.1.55", 6, 54321, 80);
    const rule_t *match = rule_table_lookup(rt, &k1);
    assert(match != NULL);
    assert(match->action   == ACTION_FORWARD);
    assert(match->out_port == 1);

    /* non-matching: wrong port */
    flow_key_t k2 = make_key("10.0.0.1", "192.168.1.55", 6, 54321, 443);
    assert(rule_table_lookup(rt, &k2) == NULL);

    /* non-matching: wrong subnet */
    flow_key_t k3 = make_key("10.0.0.1", "10.0.0.1", 6, 54321, 80);
    assert(rule_table_lookup(rt, &k3) == NULL);

    rule_table_destroy(rt);
    printf("[test_add_and_lookup]  PASS\n");
}

static void test_priority(void) {
    rule_table_t *rt = rule_table_create(16);
    assert(rt);

    /* low-priority default: forward all → port 0 */
    rule_t low = {0};
    low.priority = 1;
    low.action   = ACTION_FORWARD;
    low.out_port = 0;
    rule_table_add(rt, &low);

    /* high-priority rule: drop all TCP → 10.0.0.1:22 */
    rule_t hi = {0};
    inet_pton(AF_INET, "10.0.0.1", &hi.key.dst_ip);
    hi.mask.dst_ip  = 0xFFFFFFFF;
    hi.key.proto    = 6;
    hi.mask.proto   = 0xFF;
    hi.key.dst_port = htons(22);
    hi.mask.dst_port = 0xFFFF;
    hi.priority     = 200;
    hi.action       = ACTION_DROP;
    hi.out_port     = 0;
    rule_table_add(rt, &hi);

    flow_key_t k = make_key("1.2.3.4", "10.0.0.1", 6, 12345, 22);
    const rule_t *m = rule_table_lookup(rt, &k);
    assert(m != NULL);
    assert(m->action == ACTION_DROP);   /* high priority wins */

    rule_table_destroy(rt);
    printf("[test_priority]  PASS\n");
}

static void test_capacity_limit(void) {
    rule_table_t *rt = rule_table_create(2);
    rule_t r = {0};
    r.action = ACTION_FORWARD;

    assert(rule_table_add(rt, &r) == 0);
    assert(rule_table_add(rt, &r) == 0);
    assert(rule_table_add(rt, &r) == -1);   /* full */

    rule_table_destroy(rt);
    printf("[test_capacity_limit]  PASS\n");
}

int main(void) {
    printf("=== Rule table unit tests ===\n");
    test_add_and_lookup();
    test_priority();
    test_capacity_limit();
    printf("All rule table tests passed.\n");
    return 0;
}
