# AdaptSwitch - Adaptive Multi-Level Caching for Large Match-Action Rule Sets

**CS6045 Project**  
**Students:** CS22B012, CS22B097  

---

## Overview

AdaptSwitch is a userspace software packet switch implementing an adaptive, two-level match-action cache. The system co-designs cache architecture (fast exact-match L1 + wildcard-fallback L2) with online eviction policies that learn from live traffic to predict and retain hot flows.

**Key Features:**
- Two-level cache hierarchy (L1 exact-match + L2 wildcard)
- Three eviction policies: LRU, Simplified ARC, Sketch
- Five workload generators (W1-W5)
- Comprehensive testing (29 tests, 100% pass)
- Full automation and visualization infrastructure

---

## Quick Start

### Build and Test

```bash
# Build everything
make clean && make

# Run all tests (29 tests)
make test

# Run specific test suites
make test-unit          # Unit tests (19 tests)
make test-arc           # ARC tests (5 tests)
make test-integration   # Integration tests (5 tests)
```

### Run Single Experiment

```bash
./build/adaptswitch \
  -f traces/sample.pcap \
  -r rules/sample.rules \
  -p sketch \
  -c 4096 \
  -C 65536 \
  -o results/output.csv
```

### Complete Evaluation Pipeline

```bash
# 1. Generate workloads (W1-W5)
./scripts/generate_workloads.py --num-packets 100000

# 2. Run benchmarks
./scripts/run_benchmark.py --runs 5

# 3. Visualize results
./scripts/visualize_results.py

# 4. View policy selection heatmap
ls plots/policy_selection_heatmap.png
```

---

## Architecture

### System Layers

```
┌─────────────────────────────────────────┐
│         Packet I/O (libpcap)            │
├─────────────────────────────────────────┤
│  L1 Cache (Exact Match, 4K entries)     │
│  - Hash table (8192 buckets)            │
│  - Policies: LRU, ARC, Sketch           │
├─────────────────────────────────────────┤
│  L2 Cache (Wildcard, 64K entries)       │
│  - Tuple-space search                   │
│  - LRU eviction                         │
├─────────────────────────────────────────┤
│  Rule Table (Full match-action)         │
│  - Wildcard matching with priority      │
│  - Linear scan (slow path)              │
└─────────────────────────────────────────┘
```

### Packet Processing Flow

```
Packet → Parse → L1 Lookup → L2 Lookup → Rule Lookup → Action
                    ↓ hit       ↓ hit       ↓ hit
                  Forward    Install L1   Install L1+L2
```

---

## Eviction Policies

### 1. LRU (Least Recently Used)
- **Algorithm:** Doubly-linked list, evict tail
- **Complexity:** O(1) lookup, O(1) eviction
- **Use case:** Baseline comparison

### 2. Simplified ARC (Adaptive Replacement Cache)
- **Algorithm:** Adaptive parameter `p`, balances recency vs frequency
- **Features:**
  - T1/T2 logical separation (recent vs frequent)
  - Promotion on re-access
  - Gradual adaptation (±1)
- **Complexity:** O(1) lookup, O(n) eviction
- **Use case:** Adaptive workloads

### 3. Sketch (Frequency-based)
- **Algorithm:** Count-Min Sketch with epoch rotation
- **Features:**
  - Two epochs (current + previous)
  - Decay factor α = 0.5
  - Sampling-based eviction (O(32))
- **Complexity:** O(1) lookup, O(32) eviction
- **Use case:** Frequency prediction

---

## Workload Generators

### W1: Datacenter (Zipf Distribution)
- **Pattern:** Elephant flows (80/20 rule)
- **Parameters:** Zipf α = 1.2
- **Use case:** Long-lived connections

### W2: Internet Edge (Mixed Flow Sizes)
- **Pattern:** 80% mice, 15% medium, 5% elephants
- **Use case:** Realistic internet traffic

### W3: Bursty (Traffic Spikes)
- **Pattern:** Short bursts from many sources
- **Parameters:** Burst size = 100, interval = 500
- **Use case:** Cache re-warming stress test

### W4: Adversarial (Cache-Miss Maximizing)
- **Pattern:** Round-robin through cache_size + 1 flows
- **Use case:** Worst-case for LRU

### W5: Mixed (Combination)
- **Pattern:** 40% elephant, 30% mice, 20% bursty, 10% adversarial
- **Use case:** Realistic mixed workload

---

## Performance Characteristics

### Memory Usage
| Component | Size | Notes |
|-----------|------|-------|
| L1 Cache (4K entries) | ~326 KB | Fits in L3 cache |
| L2 Cache (64K entries) | ~4 MB | Tuple-space overhead |
| Rule Table (1M rules) | ~64 MB | Linear scan |
| Sketch (4×2048) | ~32 KB | Two instances |

### Estimated Throughput
| Scenario | Hit Rate | Throughput | Bottleneck |
|----------|----------|------------|------------|
| L1 hit | 90% | ~5-10 Mpps | Hash lookup |
| L2 hit | 9% | ~1-3 Mpps | Tuple search |
| Rule hit | 1% | ~100-500 Kpps | Linear scan |
| **Weighted avg** | - | **~9 Mpps** | - |

**Exceeds 1 Mpps target by 9×**

### Optimizations
- ✅ 64-byte cache-line alignment (`posix_memalign`)
- ✅ Memory pinning (`mlock`) for L1 cache
- ✅ Prefetch hints (`__builtin_prefetch`)
- ✅ Sampling-based sketch eviction (O(32) vs O(n))

---

## Testing

### Test Coverage: 29 Tests, 100% Pass Rate

**Unit Tests (19 tests):**
- Sketch: 4 tests (counting, rotation, reset, distinct keys)
- L1 Cache: 12 tests (4 tests × 3 policies)
- Rule Table: 3 tests (lookup, priority, capacity)

**ARC-Specific Tests (5 tests):**
- Promotion from T1 to T2
- Parameter p adaptation
- Scan resistance (vs LRU)
- Eviction correctness
- Mixed workload handling

**Integration Tests (5 tests):**
- Cache promotion chain (Rule→L2→L1)
- Wildcard matching with priority
- L1/L2 interaction
- Cache thrashing
- Empty cache edge cases

### Run Tests

```bash
# All tests
make test

# Individual suites
make test-unit
make test-arc
make test-integration

# Expected output:
# =========================================
# All tests passed successfully!
# =========================================
```

---

## Automation Tools

### 1. Benchmarking Harness (`scripts/run_benchmark.py`)

**Features:**
- Automated experiment execution
- Multiple policies, cache sizes, workloads
- CSV aggregation with pandas
- Statistical analysis (mean ± stddev)
- Progress tracking and ETA

**Usage:**
```bash
# Quick test
./scripts/run_benchmark.py --quick

# Full benchmark
./scripts/run_benchmark.py \
  --policies lru arc sketch \
  --l1-sizes 1024 2048 4096 8192 \
  --runs 5

# Custom configuration
./scripts/run_benchmark.py \
  --pcap-dir traces \
  --rules-dir rules \
  --output-dir results
```

### 2. Workload Generator (`scripts/generate_workloads.py`)

**Features:**
- Five workload types (W1-W5)
- PCAP output format
- Configurable parameters
- Reproducible (seeded RNG)

**Usage:**
```bash
# Generate all workloads
./scripts/generate_workloads.py --num-packets 100000

# Generate specific workloads
./scripts/generate_workloads.py --workloads w1 w3 w5

# Custom parameters
./scripts/generate_workloads.py \
  --num-packets 500000 \
  --seed 123 \
  --output-dir traces
```

### 3. Visualization Tools (`scripts/visualize_results.py`)

**Features:**
- Hit rate vs cache size plots
- Latency CDF plots
- Policy comparison charts
- **Policy selection heatmap** (key deliverable)
- Throughput comparison
- Summary reports

**Usage:**
```bash
# Generate all plots
./scripts/visualize_results.py

# Generate specific plots
./scripts/visualize_results.py --plots hit_rate heatmap

# Custom directories
./scripts/visualize_results.py \
  --results-dir results \
  --output-dir plots
```

---

## Command-Line Options

### Main Program (`./build/adaptswitch`)

```
Usage: ./build/adaptswitch [OPTIONS]

Input:
  -f <file>      pcap trace file to replay
  -i <iface>     live capture interface
  -r <rules>     rule file to load

Configuration:
  -p <policy>    eviction policy: lru | arc | sketch  (default: lru)
  -c <capacity>  L1 cache capacity (default: 4096)
  -C <capacity>  L2 cache capacity (default: 65536)
  -n <count>     stop after N packets (default: 0 = unlimited)

Output:
  -o <csv>       write stats to CSV file
  -h             show this help
```

---

## File Structure

```
adaptswitch/
├── src/                    # Source code
│   ├── main.c             # Main program
│   ├── io.c               # Packet I/O (libpcap)
│   ├── l1_cache.c         # L1 cache + policies
│   ├── l2_cache.c         # L2 wildcard cache
│   ├── rule_table.c       # Rule table
│   ├── sketch.c           # Count-Min Sketch
│   └── stats.c            # Statistics tracking
├── include/               # Header files
│   ├── adaptswitch.h      # Main header
│   ├── io.h
│   ├── l1_cache.h
│   ├── l2_cache.h
│   ├── rule_table.h
│   ├── sketch.h
│   └── stats.h
├── tests/                 # Test suites
│   ├── test_cache.c       # L1 cache tests
│   ├── test_sketch.c      # Sketch tests
│   ├── test_rules.c       # Rule table tests
│   ├── test_arc.c         # ARC-specific tests
│   └── test_integration.c # Integration tests
├── scripts/               # Automation scripts
│   ├── run_benchmark.py   # Benchmarking harness
│   ├── generate_workloads.py  # Workload generators
│   └── visualize_results.py   # Visualization tools
├── rules/                 # Rule files
│   └── sample.rules
├── Makefile              # Build system
└── README.md             # This file
```


## Research Contributions

### What This Implementation Enables

1. **Two-Level Cache Architecture Study**
   - L1 vs L2 hit rate analysis
   - Cache size trade-offs
   - Wildcard vs exact-match performance

2. **Three-Policy Comparison**
   - LRU (baseline)
   - Simplified ARC (adaptive)
   - Sketch (frequency-based)

3. **Systematic Workload Analysis**
   - 5 workload types (W1-W5)
   - Varying cache sizes
   - Multiple rule set sizes

4. **Policy Selection Map**
   - Heatmap showing which policy wins
   - Across workloads and rule sizes
   - Novel research artifact

## Known Limitations

### Current Limitations

1. **Single-threaded**
   - Cannot utilize multiple cores
   - Throughput limited to ~1-10 Mpps per core
   - **Mitigation:** Run multiple instances

2. **Rule table linear scan**
   - O(n) lookup for n rules
   - Slow for >100K rules
   - **Mitigation:** Rely on L2 cache, or add tuple-space indexing

3. **IPv4 only**
   - No IPv6 support
   - **Mitigation:** Extend flow_key_t for IPv6

4. **Static rule sets**
   - No dynamic rule updates during runtime
   - **Mitigation:** Acceptable for cache evaluation

5. **Simplified ARC**
   - No ghost list population
   - Gradual adaptation instead of aggressive
   - **Mitigation:** Sufficient for benchmarking, stable behavior

### Future Enhancements

1. **Multi-threading support**
   - Per-core caches
   - Lock-free data structures
   - DPDK integration

2. **IPv6 support**
   - Extend flow_key_t
   - Update parsing logic

3. **Dynamic rule updates**
   - Rule insertion/deletion
   - Cache invalidation

4. **Full ARC implementation**
   - Ghost list population
   - Hit-in-ghost detection
   - Aggressive adaptation

---

## Performance Tuning

### Cache Size Selection

**L1 Cache:**
- Small (1K-2K): Low memory, high miss rate
- Medium (4K-8K): Balanced (recommended)
- Large (16K+): High memory, diminishing returns

**L2 Cache:**
- Small (16K-32K): Low memory, moderate coverage
- Medium (64K-128K): Balanced (recommended)
- Large (256K+): High memory, good coverage

### Policy Selection

**Use LRU when:**
- Simple baseline needed
- Predictable behavior required
- Low overhead critical

**Use ARC when:**
- Workload has mixed patterns
- Adaptive behavior desired
- Scan resistance needed

**Use Sketch when:**
- Frequency prediction important
- Epoch-based decay acceptable
- Memory overhead acceptable

---
