#include <stdlib.h>
#include <string.h>
#include <stdio.h>

#include "sketch.h"

typedef struct
{
    uint32_t *cells;
    size_t rows;
    size_t cols;
} sketch_inst_t;

// count-min sketch with epoch rotation for freq estimation
struct sketch
{
    sketch_inst_t current;
    sketch_inst_t previous;
    size_t rows;
    size_t cols;
    uint64_t pkt_count;
    uint64_t epoch_count;
    size_t epoch_size;
    float alpha;
};

static const uint32_t SEEDS[] = {
    0x9e3779b9u, 0x517cc1b7u, 0x27d4eb2fu, 0x6c62272eu};

static uint32_t sketch_hash(const flow_key_t *key, uint32_t seed, size_t cols)
{
    const uint8_t *p = (const uint8_t *)key;
    uint32_t h = seed;
    for (size_t i = 0; i < sizeof(flow_key_t); i++)
    {
        h ^= p[i];
        h *= 16777619u;
        h ^= h >> 16;
    }
    return h % (uint32_t)cols;
}

static int inst_alloc(sketch_inst_t *s, size_t rows, size_t cols)
{
    s->rows = rows;
    s->cols = cols;
    s->cells = calloc(rows * cols, sizeof(uint32_t));
    return s->cells ? 0 : -1;
}

static void inst_free(sketch_inst_t *s)
{
    free(s->cells);
    s->cells = NULL;
}

static void inst_reset(sketch_inst_t *s)
{
    memset(s->cells, 0, s->rows * s->cols * sizeof(uint32_t));
}

static void inst_update(sketch_inst_t *s, const flow_key_t *key)
{
    for (size_t r = 0; r < s->rows; r++)
    {
        uint32_t col = sketch_hash(key, SEEDS[r % 4], s->cols);
        s->cells[r * s->cols + col]++;
    }
}

static uint32_t inst_query_min(const sketch_inst_t *s, const flow_key_t *key)
{
    uint32_t mn = UINT32_MAX;
    for (size_t r = 0; r < s->rows; r++)
    {
        uint32_t col = sketch_hash(key, SEEDS[r % 4], s->cols);
        uint32_t v = s->cells[r * s->cols + col];
        if (v < mn)
            mn = v;
    }
    return (mn == UINT32_MAX) ? 0 : mn;
}

// swap cur and prev epoch for decay
static void rotate(sketch_t *s)
{
    uint32_t *tmp = s->previous.cells;
    s->previous.cells = s->current.cells;
    s->current.cells = tmp;
    inst_reset(&s->current);

    s->pkt_count = 0;
    s->epoch_count++;
}

sketch_t *sketch_create(size_t rows, size_t cols)
{
    if (rows > 4)
        rows = 4;

    sketch_t *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;

    s->rows = rows;
    s->cols = cols;
    s->epoch_size = SKETCH_EPOCH_PKTS;
    s->alpha = SKETCH_DECAY_ALPHA;

    if (inst_alloc(&s->current, rows, cols) < 0 || inst_alloc(&s->previous, rows, cols) < 0)
    {
        inst_free(&s->current);
        inst_free(&s->previous);
        free(s);
        return NULL;
    }

    return s;
}

void sketch_destroy(sketch_t *s)
{
    if (!s)
        return;
    inst_free(&s->current);
    inst_free(&s->previous);
    free(s);
}

// incr counters and rotate if epoch threshold 
void sketch_update(sketch_t *s, const flow_key_t *key)
{
    inst_update(&s->current, key);
    s->pkt_count++;

    if (s->pkt_count >= s->epoch_size)
        rotate(s);
}

// weighted freq estimate from cur and prev epochs
float sketch_query(const sketch_t *s, const flow_key_t *key)
{
    uint32_t cur = inst_query_min(&s->current, key);
    uint32_t prev = inst_query_min(&s->previous, key);
    return (float)cur + s->alpha * (float)prev;
}

uint64_t sketch_epoch_count(const sketch_t *s) { return s->epoch_count; }

void sketch_reset(sketch_t *s)
{
    inst_reset(&s->current);
    inst_reset(&s->previous);
    s->pkt_count = 0;
    s->epoch_count = 0;
}
