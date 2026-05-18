#ifndef RULE_TABLE_H
#define RULE_TABLE_H
#include "adaptswitch.h"

typedef struct rule_table rule_table_t;

rule_table_t *rule_table_create(size_t max_rules);
void rule_table_destroy(rule_table_t *rt);
int rule_table_load(rule_table_t *rt, const char *filename);
int rule_table_add(rule_table_t *rt, const rule_t *rule);
const rule_t *rule_table_lookup(rule_table_t *rt, const flow_key_t *key);
size_t rule_table_size(const rule_table_t *rt);
void rule_table_print(const rule_table_t *rt);
#endif
