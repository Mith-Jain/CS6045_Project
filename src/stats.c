#include <stdio.h>
#include <string.h>
#include "stats.h"

void stats_reset(as_stats_t *s) {
    memset(s, 0, sizeof(*s));
    s->min_lookup_ns = UINT64_MAX;
}

// track min/max/total for latency calculations
void stats_record_latency(as_stats_t *s, uint64_t ns) {
    s->total_lookup_ns += ns;
    if (ns < s->min_lookup_ns) s->min_lookup_ns = ns;
    if (ns > s->max_lookup_ns) s->max_lookup_ns = ns;
}

void stats_print(const as_stats_t *s, const char *label) {
    if (label) printf("=== %s ===\n", label);
    printf("  Packets total    : %lu\n",    s->total_packets);
    printf("  L1 hits          : %lu (%.2f%%)\n",s->l1_hits, stats_l1_hit_rate(s));
    printf("  L1 misses        : %lu\n",    s->l1_misses);
    printf("  L2 hits          : %lu (%.2f%%)\n",s->l2_hits, stats_l2_hit_rate(s));
    printf("  L2 misses        : %lu\n",    s->l2_misses);
    printf("  Rule hits        : %lu\n",    s->rule_hits);
    printf("  Rule misses      : %lu\n",    s->rule_misses);
    printf("  L1 evictions     : %lu\n",    s->evictions_l1);
    printf("  L2 evictions     : %lu\n",    s->evictions_l2);
    printf("  Avg latency (ns) : %.1f\n",   stats_avg_latency_ns(s));
    printf("  Min latency (ns) : %lu\n",    s->min_lookup_ns);
    printf("  Max latency (ns) : %lu\n",    s->max_lookup_ns);
}

void stats_print_csv_header(FILE *fp) {
    fprintf(fp,"label,total_pkts,""l1_hits,l1_misses,l1_hit_rate,""l2_hits,l2_misses,l2_hit_rate,""rule_hits,rule_misses,""evictions_l1,evictions_l2,""avg_latency_ns,min_latency_ns,max_latency_ns\n");
}

void stats_print_csv_row(const as_stats_t *s, const char *label, FILE *fp) {
    fprintf(fp,
        "%s,%lu,"
        "%lu,%lu,%.4f,"
        "%lu,%lu,%.4f,"
        "%lu,%lu,"
        "%lu,%lu,"
        "%.2f,%lu,%lu\n",
        label ? label : "unknown",
        s->total_packets,
        s->l1_hits, s->l1_misses, stats_l1_hit_rate(s),
        s->l2_hits, s->l2_misses, stats_l2_hit_rate(s),
        s->rule_hits, s->rule_misses,
        s->evictions_l1, s->evictions_l2,
        stats_avg_latency_ns(s), s->min_lookup_ns, s->max_lookup_ns);
}
