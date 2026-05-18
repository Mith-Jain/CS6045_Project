#ifndef SKETCH_H
#define SKETCH_H
#include "adaptswitch.h"
typedef struct sketch sketch_t;

sketch_t *sketch_create(size_t rows, size_t cols);
void sketch_destroy(sketch_t *s);
void sketch_update(sketch_t *s, const flow_key_t *key);
float sketch_query(const sketch_t *s, const flow_key_t *key);
uint64_t sketch_epoch_count(const sketch_t *s);
void sketch_reset(sketch_t *s);
#endif
