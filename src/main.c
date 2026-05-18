#define _POSIX_C_SOURCE 199309L
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <signal.h>
#include "adaptswitch.h"
#include "io.h"
#include "l1_cache.h"
#include "l2_cache.h"
#include "rule_table.h"
#include "stats.h"

// main switch state with two-level cache hierarchy
struct as_switch
{
    as_io_t *io;
    l1_cache_t *l1;
    l2_cache_t *l2;
    rule_table_t *rules;
    as_stats_t stats;
    policy_type_t policy;
    volatile bool running;
};

static as_switch_t *g_sw = NULL;

static void handle_sigint(int sig)
{
    (void)sig;
    if (g_sw)
        g_sw->running = false;
}

static inline uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

// packet processing pipeline
static void on_packet(const uint8_t *pkt, size_t len, void *user)
{
    as_switch_t *sw = (as_switch_t *)user;
    as_stats_t *st = &sw->stats;

    uint64_t t0 = now_ns();

    flow_key_t key;
    if (!io_parse_flow_key(pkt, len, &key))
    {
        return;
    }

    st->total_packets++;

    cache_entry_t *e = l1_cache_lookup(sw->l1, &key);
    if (e)
    {
        st->l1_hits++;
        goto done;
    }
    st->l1_misses++;

    l2_cache_entry_t *l2e = l2_cache_lookup(sw->l2, &key);
    if (l2e)
    {
        st->l2_hits++;
        int result = l1_cache_insert(sw->l1, &key, l2e->action, l2e->out_port);
        if (result == 1)
            st->evictions_l1++;
        goto done;
    }
    st->l2_misses++;

    const rule_t *r = rule_table_lookup(sw->rules, &key);
    if (r)
    {
        st->rule_hits++;
        int result = l2_cache_insert(sw->l2, &r->key, &r->mask, r->action, r->out_port, r->priority);
        if (result == 1)
            st->evictions_l2++;
        result = l1_cache_insert(sw->l1, &key, r->action, r->out_port);
        if (result == 1)
            st->evictions_l1++;
    }
    else
    {
        st->rule_misses++;
    }

done:;
    uint64_t elapsed = now_ns() - t0;
    stats_record_latency(st, elapsed);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [OPTIONS]\n"
            "  -f <file>      pcap trace file to replay\n"
            "  -i <iface>     live capture interface\n"
            "  -r <rules>     rule file to load\n"
            "  -p <policy>    eviction policy: lru | arc | sketch  (default: lru)\n"
            "  -c <capacity>  L1 cache capacity (default: %d)\n"
            "  -C <capacity>  L2 cache capacity (default: %d)\n"
            "  -n <count>     stop after N packets (default: 0 = unlimited)\n"
            "  -o <csv>       write stats to CSV file\n"
            "  -h             show this help\n",
            prog, L1_CACHE_CAPACITY, L2_CACHE_CAPACITY);
}

int main(int argc, char *argv[])
{
    const char *pcap_file = NULL;
    const char *iface = NULL;
    const char *rules_file = NULL;
    const char *csv_out = NULL;
    policy_type_t policy = POLICY_LRU;
    size_t l1_capacity = L1_CACHE_CAPACITY;
    size_t l2_capacity = L2_CACHE_CAPACITY;
    uint64_t max_packets = 0;

    for (int i = 1; i < argc; i++)
    {
        if (!strcmp(argv[i], "-f") && i + 1 < argc)
            pcap_file = argv[++i];
        else if (!strcmp(argv[i], "-i") && i + 1 < argc)
            iface = argv[++i];
        else if (!strcmp(argv[i], "-r") && i + 1 < argc)
            rules_file = argv[++i];
        else if (!strcmp(argv[i], "-o") && i + 1 < argc)
            csv_out = argv[++i];
        else if (!strcmp(argv[i], "-n") && i + 1 < argc)
            max_packets = (uint64_t)atoll(argv[++i]);
        else if (!strcmp(argv[i], "-c") && i + 1 < argc)
            l1_capacity = (size_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "-C") && i + 1 < argc)
            l2_capacity = (size_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "-p") && i + 1 < argc)
        {
            i++;
            if (!strcmp(argv[i], "arc"))
                policy = POLICY_ARC;
            else if (!strcmp(argv[i], "sketch"))
                policy = POLICY_SKETCH;
            else
                policy = POLICY_LRU;
        }
        else if (!strcmp(argv[i], "-h"))
        {
            usage(argv[0]);
            return 0;
        }
    }

    if (!pcap_file && !iface)
    {
        fprintf(stderr, "Error: specify -f <pcap> or -i <iface>\n");
        usage(argv[0]);
        return 1;
    }
    if (!rules_file)
    {
        fprintf(stderr, "Error: specify -r <rules>\n");
        usage(argv[0]);
        return 1;
    }

    srand(time(NULL));

    as_switch_t sw = {0};
    sw.policy = policy;
    sw.running = true;

    sw.rules = rule_table_create(1 << 20);
    if (!sw.rules)
    {
        fprintf(stderr, "rule_table_create failed\n");
        return 1;
    }

    int n = rule_table_load(sw.rules, rules_file);
    if (n < 0)
    {
        fprintf(stderr, "Failed to load rules from %s\n", rules_file);
        return 1;
    }
    printf("Loaded %d rules from %s\n", n, rules_file);

    sw.l1 = l1_cache_create(l1_capacity, policy);
    if (!sw.l1)
    {
        fprintf(stderr, "l1_cache_create failed\n");
        return 1;
    }
    printf("L1 cache: capacity=%zu policy=%s\n", l1_capacity, policy_name(policy));

    sw.l2 = l2_cache_create(l2_capacity);
    if (!sw.l2)
    {
        fprintf(stderr, "l2_cache_create failed\n");
        return 1;
    }
    printf("L2 cache: capacity=%zu\n", l2_capacity);

    if (pcap_file)
        sw.io = io_open_pcap(pcap_file);
    else
        sw.io = io_open_live(iface, 1518, 1);

    if (!sw.io)
        return 1;

    stats_reset(&sw.stats);
    g_sw = &sw;
    signal(SIGINT, handle_sigint);

    printf("Starting packet loop (max=%lu, 0=unlimited)...\n", max_packets);
    uint64_t processed = io_loop(sw.io, on_packet, &sw, max_packets);
    printf("Packet loop finished. Processed %lu packets.\n", processed);

    stats_print(&sw.stats, policy_name(policy));

    if (csv_out)
    {
        FILE *fp = fopen(csv_out, "w");
        if (fp)
        {
            stats_print_csv_header(fp);
            stats_print_csv_row(&sw.stats, policy_name(policy), fp);
            fclose(fp);
            printf("Stats written to %s\n", csv_out);
        }
    }

    io_print_stats(sw.io);
    io_close(sw.io);
    l1_cache_destroy(sw.l1);
    l2_cache_destroy(sw.l2);
    rule_table_destroy(sw.rules);

    return 0;
}
