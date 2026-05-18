#ifndef STATS_H
#define STATS_H

#include "adaptswitch.h"

void stats_reset(as_stats_t *s);

void stats_record_latency(as_stats_t *s, uint64_t ns);
void stats_print(const as_stats_t *s, const char *label);
void stats_print_csv_header(FILE *fp);
void stats_print_csv_row(const as_stats_t *s, const char *label, FILE *fp);
static inline double stats_l1_hit_rate(const as_stats_t *s) {
    uint64_t total = s->l1_hits + s->l1_misses;
    return total ? (double)s->l1_hits / total * 100.0 : 0.0;
}

static inline double stats_l2_hit_rate(const as_stats_t *s) {
    uint64_t total = s->l2_hits + s->l2_misses;
    return total ? (double)s->l2_hits / total * 100.0 : 0.0;
}

static inline double stats_avg_latency_ns(const as_stats_t *s) {
    return s->total_packets ? (double)s->total_lookup_ns / s->total_packets : 0.0;
}

#endif 
