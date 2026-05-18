CC      := gcc
CFLAGS  := -Wall -Wextra -O2 -g \
            -I include \
            -DL1_CACHE_CAPACITY=4096 \
            -DL2_CACHE_CAPACITY=65536 \
            -DSKETCH_EPOCH_PKTS=100000

LDFLAGS := -lpcap

SRC     := $(wildcard src/*.c)
OBJ     := $(SRC:src/%.c=build/%.o)
BIN     := build/adaptswitch

# Ensure l2_cache.c is included
SRCS    := src/main.c src/io.c src/l1_cache.c src/l2_cache.c src/rule_table.c src/sketch.c src/stats.c
OBJS    := $(SRCS:src/%.c=build/%.o)

# ── default target ────────────────────────────────────────────────────────────
.PHONY: all clean test

all: $(BIN)

$(BIN): $(OBJS) | build
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	@echo "Build OK → $@"

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) -c -o $@ $<

build:
	mkdir -p build

# ── run with a pcap file ──────────────────────────────────────────────────────
# make run PCAP=path/to/trace.pcap RULES=rules/sample.rules POLICY=lru
PCAP   ?= traces/sample.pcap
RULES  ?= rules/sample.rules
POLICY ?= lru
N      ?= 0

run: $(BIN)
	$(BIN) -f $(PCAP) -r $(RULES) -p $(POLICY) -n $(N)

# ── benchmark all 3 policies against the same trace ──────────────────────────
bench: $(BIN)
	@echo "--- LRU ---"
	$(BIN) -f $(PCAP) -r $(RULES) -p lru    -n $(N) -o results/lru.csv
	@echo "--- ARC ---"
	$(BIN) -f $(PCAP) -r $(RULES) -p arc    -n $(N) -o results/arc.csv
	@echo "--- SKETCH ---"
	$(BIN) -f $(PCAP) -r $(RULES) -p sketch -n $(N) -o results/sketch.csv
	@echo "Results in results/"

# ── unit tests ────────────────────────────────────────────────────────────────
.PHONY: test-unit test-integration test-arc

test-unit: build/test_sketch build/test_cache build/test_rules
	@echo "Running unit tests..."
	./build/test_sketch
	./build/test_cache
	./build/test_rules
	@echo "All unit tests passed!"

build/test_sketch: tests/test_sketch.c src/sketch.c | build
	$(CC) $(CFLAGS) -o $@ $^

build/test_cache: tests/test_cache.c src/l1_cache.c src/sketch.c | build
	$(CC) $(CFLAGS) -o $@ $^

build/test_rules: tests/test_rules.c src/rule_table.c | build
	$(CC) $(CFLAGS) -o $@ $^

# ── ARC-specific tests ────────────────────────────────────────────────────────
build/test_arc: tests/test_arc.c src/l1_cache.c src/sketch.c | build
	$(CC) $(CFLAGS) -o $@ $^

test-arc: build/test_arc
	@echo "Running ARC-specific tests..."
	./build/test_arc
	@echo "All ARC tests passed!"

# ── integration tests ─────────────────────────────────────────────────────────
build/test_integration: tests/test_integration.c src/l1_cache.c src/l2_cache.c \
                        src/rule_table.c src/sketch.c src/io.c | build
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test-integration: build/test_integration
	@echo "Running integration tests..."
	./build/test_integration
	@echo "All integration tests passed!"

test: test-unit test-arc test-integration
	@echo ""
	@echo "========================================="
	@echo "All tests passed successfully!"
	@echo "========================================="

clean:
	rm -rf build results
