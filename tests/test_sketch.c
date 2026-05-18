#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>

#include "sketch.h"

static flow_key_t make_key(uint32_t src, uint32_t dst, uint8_t proto) {
    flow_key_t k = {0};
    k.src_ip = src; k.dst_ip = dst; k.proto = proto;
    return k;
}

static void test_basic_counting(void) {
    sketch_t *s = sketch_create(4, 512);
    assert(s);

    flow_key_t k1 = make_key(1, 2, 6);
    flow_key_t k2 = make_key(3, 4, 17);

    /* update k1 10 times, k2 once */
    for (int i = 0; i < 10; i++) sketch_update(s, &k1);
    sketch_update(s, &k2);

    float f1 = sketch_query(s, &k1);
    float f2 = sketch_query(s, &k2);

    printf("[test_basic_counting] f1=%.1f f2=%.1f\n", f1, f2);
    assert(f1 > f2);   /* k1 must be estimated higher than k2 */

    sketch_destroy(s);
    printf("  PASS\n");
}

static void test_epoch_rotation(void) {
    /* tiny epoch of 10 packets to trigger rotation easily */
    sketch_t *s = sketch_create(4, 512);
    assert(s);

    flow_key_t k = make_key(10, 20, 6);

    /* pump enough packets to force at least 2 rotations */
    for (int i = 0; i < (int)(SKETCH_EPOCH_PKTS * 2 + 5); i++)
        sketch_update(s, &k);

    uint64_t epochs = sketch_epoch_count(s);
    printf("[test_epoch_rotation] epochs=%lu\n", epochs);
    assert(epochs >= 2);

    sketch_destroy(s);
    printf("  PASS\n");
}

static void test_reset(void) {
    sketch_t *s = sketch_create(4, 512);
    assert(s);

    flow_key_t k = make_key(5, 6, 6);
    for (int i = 0; i < 50; i++) sketch_update(s, &k);
    float before = sketch_query(s, &k);
    assert(before > 0);

    sketch_reset(s);
    float after = sketch_query(s, &k);
    assert(after == 0.0f);

    sketch_destroy(s);
    printf("[test_reset] before=%.1f after=%.1f  PASS\n", before, after);
}

static void test_distinct_keys(void) {
    sketch_t *s = sketch_create(4, 1024);
    assert(s);

    /* hot flow: updated 1000x, cold flow: 1x */
    flow_key_t hot  = make_key(100, 200, 6);
    flow_key_t cold = make_key(101, 201, 6);

    for (int i = 0; i < 1000; i++) sketch_update(s, &hot);
    sketch_update(s, &cold);

    float fh = sketch_query(s, &hot);
    float fc = sketch_query(s, &cold);

    printf("[test_distinct_keys] hot=%.1f cold=%.1f\n", fh, fc);
    assert(fh > fc);

    sketch_destroy(s);
    printf("  PASS\n");
}

int main(void) {
    printf("=== Sketch unit tests ===\n");
    test_basic_counting();
    test_epoch_rotation();
    test_reset();
    test_distinct_keys();
    printf("All sketch tests passed.\n");
    return 0;
}
