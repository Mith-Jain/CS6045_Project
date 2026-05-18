#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include "rule_table.h"

struct rule_table
{
    rule_t *rules;
    size_t count;
    size_t capacity;
};

static uint32_t prefix_to_mask(int prefix)
{
    if (prefix == 0)
        return 0;
    return htonl(~((1u << (32 - prefix)) - 1));
}

// check packet against prefix/wildcard matching
static bool flow_matches_rule(const flow_key_t *key, const rule_t *rule)
{
    if ((key->src_ip & rule->mask.src_ip) != (rule->key.src_ip & rule->mask.src_ip))
        return false;
    if ((key->dst_ip & rule->mask.dst_ip) != (rule->key.dst_ip & rule->mask.dst_ip))
        return false;
    if (rule->mask.proto && key->proto != rule->key.proto)
        return false;
    if (rule->mask.src_port && key->src_port != rule->key.src_port)
        return false;
    if (rule->mask.dst_port && key->dst_port != rule->key.dst_port)
        return false;
    return true;
}

rule_table_t *rule_table_create(size_t max_rules)
{
    rule_table_t *rt = calloc(1, sizeof(*rt));
    if (!rt)
        return NULL;

    rt->rules = calloc(max_rules, sizeof(rule_t));
    if (!rt->rules)
    {
        free(rt);
        return NULL;
    }

    rt->capacity = max_rules;
    rt->count = 0;
    return rt;
}

void rule_table_destroy(rule_table_t *rt)
{
    if (!rt)
        return;
    free(rt->rules);
    free(rt);
}

int rule_table_add(rule_table_t *rt, const rule_t *rule)
{
    if (rt->count >= rt->capacity)
        return -1;
    rt->rules[rt->count++] = *rule;
    return 0;
}

/*
 Simple text format per line:
        src_ip/prefix dst_ip/prefix proto src_port dst_port priority action out_port
        Wildcard fields use 0/0 for IP, 0 for ports, * for proto.
 Example:
        10.0.0.0/8 0.0.0.0/0 6 80 0 100 FORWARD 1
*/
// parse CIDR notation and wildcards
int rule_table_load(rule_table_t *rt, const char *filename)
{
    FILE *fp = fopen(filename, "r");
    if (!fp)
    {
        perror("rule_table_load");
        return -1;
    }

    char line[256];
    int loaded = 0;

    while (fgets(line, sizeof(line), fp))
    {
        if (line[0] == '#' || line[0] == '\n')
            continue;

        char src_str[32], dst_str[32], proto_str[8], action_str[16];
        int src_prefix, dst_prefix;
        int src_port, dst_port, priority, out_port;

        int n = sscanf(line, "%31[^/]/%d %31[^/]/%d %7s %d %d %d %15s %d",
                       src_str, &src_prefix,
                       dst_str, &dst_prefix,
                       proto_str,
                       &src_port, &dst_port,
                       &priority,
                       action_str, &out_port);

        if (n != 10)
        {
            fprintf(stderr, "rule_table_load: bad line: %s", line);
            continue;
        }

        rule_t r = {0};

        inet_pton(AF_INET, src_str, &r.key.src_ip);
        inet_pton(AF_INET, dst_str, &r.key.dst_ip);
        r.mask.src_ip = prefix_to_mask(src_prefix);
        r.mask.dst_ip = prefix_to_mask(dst_prefix);

        if (strcmp(proto_str, "*") == 0)
        {
            r.key.proto = 0;
            r.mask.proto = 0;
        }
        else
        {
            r.key.proto = (uint8_t)atoi(proto_str);
            r.mask.proto = 0xFF;
        }

        r.key.src_port = htons((uint16_t)src_port);
        r.mask.src_port = src_port ? 0xFFFF : 0;
        r.key.dst_port = htons((uint16_t)dst_port);
        r.mask.dst_port = dst_port ? 0xFFFF : 0;

        r.priority = (uint32_t)priority;
        r.out_port = (uint32_t)out_port;

        if (strcmp(action_str, "FORWARD") == 0)
            r.action = ACTION_FORWARD;
        else if (strcmp(action_str, "DROP") == 0)
            r.action = ACTION_DROP;
        else if (strcmp(action_str, "FLOOD") == 0)
            r.action = ACTION_FLOOD;
        else
        {
            fprintf(stderr, "rule_table_load: unknown action '%s'\n", action_str);
            continue;
        }

        if (rule_table_add(rt, &r) < 0)
        {
            fprintf(stderr, "rule_table_load: table full at %d rules\n", loaded);
            break;
        }
        loaded++;
    }

    fclose(fp);
    return loaded;
}

// linear scan with prefetch, highest priority match
const rule_t *rule_table_lookup(rule_table_t *rt, const flow_key_t *key)
{
    const rule_t *best = NULL;
    for (size_t i = 0; i < rt->count; i++)
    {
        if (i + 1 < rt->count)
            __builtin_prefetch(&rt->rules[i + 1], 0, 0);

        const rule_t *r = &rt->rules[i];
        if (flow_matches_rule(key, r))
        {
            if (!best || r->priority > best->priority)
                best = r;
        }
    }
    return best;
}

size_t rule_table_size(const rule_table_t *rt)
{
    return rt->count;
}

void rule_table_print(const rule_table_t *rt)
{
    printf("Rule table: %zu / %zu entries\n", rt->count, rt->capacity);
    for (size_t i = 0; i < rt->count; i++)
    {
        const rule_t *r = &rt->rules[i];
        char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &r->key.src_ip, src, sizeof(src));
        inet_ntop(AF_INET, &r->key.dst_ip, dst, sizeof(dst));
        printf("  [%3zu] src=%-16s dst=%-16s proto=%3u sport=%5u dport=%5u "
               "pri=%4u act=%d out=%u\n",
               i, src, dst, r->key.proto,
               ntohs(r->key.src_port), ntohs(r->key.dst_port),
               r->priority, r->action, r->out_port);
    }
}
