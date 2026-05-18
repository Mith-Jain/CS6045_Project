#ifndef ADAPTSWITCH_H
#define ADAPTSWITCH_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <time.h>

#define AS_VERSION_MAJOR 0
#define AS_VERSION_MINOR 1

#ifndef L1_CACHE_CAPACITY
#define L1_CACHE_CAPACITY   4096       
#endif

#ifndef L2_CACHE_CAPACITY
#define L2_CACHE_CAPACITY   65536      
#endif

#ifndef SKETCH_ROWS
#define SKETCH_ROWS         4          
#endif

#ifndef SKETCH_COLS
#define SKETCH_COLS         2048       
#endif

#ifndef SKETCH_EPOCH_PKTS
#define SKETCH_EPOCH_PKTS   100000     
#endif

#define SKETCH_DECAY_ALPHA  0.5f       

typedef struct {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;
    uint8_t  _pad[3];                  
} __attribute__((packed)) flow_key_t;

typedef enum {
    ACTION_FORWARD = 0,
    ACTION_DROP,
    ACTION_FLOOD,
} action_type_t;

typedef struct {
    flow_key_t      key;
    flow_key_t      mask;             
    action_type_t   action;
    uint32_t        out_port;
    uint32_t        priority;
} rule_t;

typedef struct cache_entry {
    flow_key_t          key;
    action_type_t       action;
    uint32_t            out_port;
    uint64_t            hits;          
    uint64_t            last_access;   
    bool                valid;
    bool                is_frequent;   

    struct cache_entry *prev;
    struct cache_entry *next;
} cache_entry_t;

typedef struct {
    uint64_t l1_hits;
    uint64_t l1_misses;
    uint64_t l2_hits;
    uint64_t l2_misses;
    uint64_t rule_hits;               
    uint64_t rule_misses;              
    uint64_t total_packets;
    uint64_t evictions_l1;
    uint64_t evictions_l2;

    uint64_t total_lookup_ns;
    uint64_t min_lookup_ns;
    uint64_t max_lookup_ns;
} as_stats_t;

typedef struct as_switch as_switch_t; 

typedef enum {
    POLICY_LRU = 0,
    POLICY_ARC,
    POLICY_SKETCH,
} policy_type_t;

static inline const char *policy_name(policy_type_t p) {
    switch (p) {
        case POLICY_LRU:    return "LRU";
        case POLICY_ARC:    return "ARC";
        case POLICY_SKETCH: return "SKETCH";
        default:            return "UNKNOWN";
    }
}

#endif
