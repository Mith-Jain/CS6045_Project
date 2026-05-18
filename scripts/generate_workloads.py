#!/usr/bin/env python3
"""
Workload generators for AdaptSwitch evaluation.
Generates 5 workload types (W1-W5) as specified in the project.
"""

import random
import struct
import sys
from pathlib import Path
from typing import List, Tuple
import argparse

# Packet structure: Ethernet + IP + TCP/UDP
ETH_HEADER_SIZE = 14
IP_HEADER_SIZE = 20
TCP_HEADER_SIZE = 20
MIN_PACKET_SIZE = ETH_HEADER_SIZE + IP_HEADER_SIZE + TCP_HEADER_SIZE

class Flow:
    """Represents a 5-tuple flow"""
    def __init__(self, src_ip: str, dst_ip: str, proto: int, src_port: int, dst_port: int):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.proto = proto
        self.src_port = src_port
        self.dst_port = dst_port
    
    def __hash__(self):
        return hash((self.src_ip, self.dst_ip, self.proto, self.src_port, self.dst_port))
    
    def __eq__(self, other):
        return (self.src_ip == other.src_ip and self.dst_ip == other.dst_ip and
                self.proto == other.proto and self.src_port == other.src_port and
                self.dst_port == other.dst_port)

def ip_to_int(ip: str) -> int:
    """Convert IP string to integer"""
    parts = [int(p) for p in ip.split('.')]
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]

def int_to_ip(ip_int: int) -> str:
    """Convert integer to IP string"""
    return f"{(ip_int >> 24) & 0xFF}.{(ip_int >> 16) & 0xFF}.{(ip_int >> 8) & 0xFF}.{ip_int & 0xFF}"

def create_packet(flow: Flow, seq_num: int = 0) -> bytes:
    """Create a minimal TCP packet for the given flow"""
    packet = bytearray(MIN_PACKET_SIZE)
    
    # Ethernet header (14 bytes)
    packet[12:14] = struct.pack('!H', 0x0800)  # EtherType: IPv4
    
    # IP header (20 bytes)
    offset = ETH_HEADER_SIZE
    packet[offset] = 0x45  # Version 4, IHL 5
    packet[offset + 1] = 0  # DSCP/ECN
    struct.pack_into('!H', packet, offset + 2, MIN_PACKET_SIZE - ETH_HEADER_SIZE)  # Total length
    struct.pack_into('!H', packet, offset + 4, seq_num & 0xFFFF)  # Identification
    packet[offset + 9] = flow.proto  # Protocol
    struct.pack_into('!I', packet, offset + 12, ip_to_int(flow.src_ip))  # Source IP
    struct.pack_into('!I', packet, offset + 16, ip_to_int(flow.dst_ip))  # Dest IP
    
    # TCP/UDP header (20 bytes for TCP)
    offset = ETH_HEADER_SIZE + IP_HEADER_SIZE
    struct.pack_into('!H', packet, offset, flow.src_port)  # Source port
    struct.pack_into('!H', packet, offset + 2, flow.dst_port)  # Dest port
    
    if flow.proto == 6:  # TCP
        struct.pack_into('!I', packet, offset + 4, seq_num)  # Sequence number
        packet[offset + 12] = 0x50  # Data offset (5 words)
    
    return bytes(packet)

def generate_random_flow() -> Flow:
    """Generate a random flow"""
    src_ip = int_to_ip(random.randint(0x0A000000, 0x0AFFFFFF))  # 10.0.0.0/8
    dst_ip = int_to_ip(random.randint(0xC0A80000, 0xC0A8FFFF))  # 192.168.0.0/16
    proto = 6  # TCP
    src_port = random.randint(1024, 65535)
    dst_port = random.choice([80, 443, 22, 3306, 5432, 8080])
    return Flow(src_ip, dst_ip, proto, src_port, dst_port)

# ============================================================================
# W1: Datacenter-like (Zipf distribution - elephant flows)
# ============================================================================

def generate_w1_datacenter(num_packets: int, num_flows: int = 1000, alpha: float = 1.2) -> List[bytes]:
    """
    Generate datacenter-like workload with Zipf distribution.
    Most traffic comes from a small number of long-lived flows (elephant flows).
    
    Args:
        num_packets: Number of packets to generate
        num_flows: Total number of flows
        alpha: Zipf parameter (higher = more skewed, typical: 1.0-1.5)
    """
    print(f"Generating W1 (Datacenter): {num_packets} packets, {num_flows} flows, alpha={alpha}")
    
    # Generate flows
    flows = [generate_random_flow() for _ in range(num_flows)]
    
    # Compute Zipf weights: P(k) ∝ 1/k^alpha
    weights = [1.0 / (i + 1) ** alpha for i in range(num_flows)]
    total_weight = sum(weights)
    weights = [w / total_weight for w in weights]
    
    # Generate packets
    packets = []
    for i in range(num_packets):
        flow = random.choices(flows, weights=weights)[0]
        packets.append(create_packet(flow, i))
    
    print(f"  Top 10% flows generate ~{sum(weights[:num_flows//10])*100:.1f}% of traffic")
    return packets

# ============================================================================
# W2: Internet edge (CAIDA-like - mixed flow sizes)
# ============================================================================

def generate_w2_internet_edge(num_packets: int, num_flows: int = 5000) -> List[bytes]:
    """
    Generate internet edge workload with realistic flow size distribution.
    Many small flows (mice) and few large flows (elephants).
    
    Args:
        num_packets: Number of packets to generate
        num_flows: Total number of flows
    """
    print(f"Generating W2 (Internet Edge): {num_packets} packets, {num_flows} flows")
    
    # Generate flows with varying sizes
    # 80% of flows are "mice" (1-10 packets)
    # 15% are "medium" (11-100 packets)
    # 5% are "elephants" (100+ packets)
    
    flows = []
    flow_sizes = []
    
    mice_count = int(num_flows * 0.8)
    medium_count = int(num_flows * 0.15)
    elephant_count = num_flows - mice_count - medium_count
    
    for _ in range(mice_count):
        flows.append(generate_random_flow())
        flow_sizes.append(random.randint(1, 10))
    
    for _ in range(medium_count):
        flows.append(generate_random_flow())
        flow_sizes.append(random.randint(11, 100))
    
    for _ in range(elephant_count):
        flows.append(generate_random_flow())
        flow_sizes.append(random.randint(100, 1000))
    
    # Generate packets according to flow sizes
    packets = []
    flow_counters = [0] * num_flows
    
    for i in range(num_packets):
        # Choose flow weighted by remaining packets
        remaining = [max(0, flow_sizes[j] - flow_counters[j]) for j in range(num_flows)]
        if sum(remaining) == 0:
            # All flows exhausted, start over
            flow_counters = [0] * num_flows
            remaining = flow_sizes.copy()
        
        flow_idx = random.choices(range(num_flows), weights=remaining)[0]
        packets.append(create_packet(flows[flow_idx], flow_counters[flow_idx]))
        flow_counters[flow_idx] += 1
    
    print(f"  Mice: {mice_count}, Medium: {medium_count}, Elephants: {elephant_count}")
    return packets

# ============================================================================
# W3: Bursty (short spikes from many sources)
# ============================================================================

def generate_w3_bursty(num_packets: int, burst_size: int = 100, burst_interval: int = 500) -> List[bytes]:
    """
    Generate bursty workload with short traffic spikes.
    Forces cache to keep re-warming.
    
    Args:
        num_packets: Number of packets to generate
        burst_size: Packets per burst
        burst_interval: Packets between bursts (idle period)
    """
    print(f"Generating W3 (Bursty): {num_packets} packets, burst_size={burst_size}, interval={burst_interval}")
    
    packets = []
    packet_count = 0
    burst_count = 0
    
    while packet_count < num_packets:
        # Burst phase: many packets from new flows
        burst_flows = [generate_random_flow() for _ in range(burst_size)]
        for i, flow in enumerate(burst_flows):
            if packet_count >= num_packets:
                break
            packets.append(create_packet(flow, i))
            packet_count += 1
        
        burst_count += 1
        
        # Idle phase: background traffic from random flows
        idle_packets = min(burst_interval, num_packets - packet_count)
        for i in range(idle_packets):
            flow = generate_random_flow()
            packets.append(create_packet(flow, i))
            packet_count += 1
    
    print(f"  Generated {burst_count} bursts")
    return packets

# ============================================================================
# W4: Adversarial (cache-miss maximizing)
# ============================================================================

def generate_w4_adversarial(num_packets: int, cache_size: int = 4096) -> List[bytes]:
    """
    Generate adversarial workload designed to maximize cache misses.
    Accesses cache_size + 1 flows in round-robin (guarantees 100% miss rate for LRU).
    
    Args:
        num_packets: Number of packets to generate
        cache_size: Target cache size to defeat
    """
    print(f"Generating W4 (Adversarial): {num_packets} packets, cache_size={cache_size}")
    
    # Create cache_size + 1 flows
    num_flows = cache_size + 1
    flows = [generate_random_flow() for _ in range(num_flows)]
    
    # Access in round-robin to defeat LRU
    packets = []
    for i in range(num_packets):
        flow = flows[i % num_flows]
        packets.append(create_packet(flow, i // num_flows))
    
    print(f"  Using {num_flows} flows in round-robin (defeats LRU cache of size {cache_size})")
    return packets

# ============================================================================
# W5: Mixed (combination of above)
# ============================================================================

def generate_w5_mixed(num_packets: int) -> List[bytes]:
    """
    Generate mixed workload combining characteristics of W1-W4.
    - 40% elephant flows (Zipf)
    - 30% mice flows (many small)
    - 20% bursty traffic
    - 10% adversarial pattern
    
    Args:
        num_packets: Number of packets to generate
    """
    print(f"Generating W5 (Mixed): {num_packets} packets")
    
    packets = []
    
    # 40% elephant flows
    elephant_packets = generate_w1_datacenter(int(num_packets * 0.4), num_flows=500, alpha=1.5)
    packets.extend(elephant_packets)
    
    # 30% mice flows
    mice_packets = generate_w2_internet_edge(int(num_packets * 0.3), num_flows=2000)
    packets.extend(mice_packets)
    
    # 20% bursty
    bursty_packets = generate_w3_bursty(int(num_packets * 0.2), burst_size=50, burst_interval=200)
    packets.extend(bursty_packets)
    
    # 10% adversarial
    adv_packets = generate_w4_adversarial(int(num_packets * 0.1), cache_size=4096)
    packets.extend(adv_packets)
    
    # Shuffle to mix patterns
    random.shuffle(packets)
    packets = packets[:num_packets]  # Trim to exact size
    
    print(f"  Mixed: 40% elephant, 30% mice, 20% bursty, 10% adversarial")
    return packets

# ============================================================================
# PCAP writing
# ============================================================================

def write_pcap(packets: List[bytes], filename: str):
    """Write packets to PCAP file"""
    with open(filename, 'wb') as f:
        # PCAP global header
        f.write(struct.pack('<IHHIIII',
            0xa1b2c3d4,  # Magic number
            2, 4,        # Version 2.4
            0,           # Timezone (GMT)
            0,           # Timestamp accuracy
            65535,       # Snaplen
            1            # Network (Ethernet)
        ))
        
        # Write packets
        timestamp = 0
        for i, packet in enumerate(packets):
            # PCAP packet header
            f.write(struct.pack('<IIII',
                timestamp,           # Timestamp seconds
                i % 1000000,        # Timestamp microseconds
                len(packet),        # Captured length
                len(packet)         # Original length
            ))
            f.write(packet)
            
            # Increment timestamp every 1000 packets (1ms per packet)
            if i % 1000 == 0:
                timestamp += 1
    
    print(f"Wrote {len(packets)} packets to {filename}")

# ============================================================================
# Main
# ============================================================================

def main():
    parser = argparse.ArgumentParser(description='Generate workloads for AdaptSwitch')
    parser.add_argument('--output-dir', type=str, default='traces',
                        help='Output directory for PCAP files')
    parser.add_argument('--num-packets', type=int, default=100000,
                        help='Number of packets per workload')
    parser.add_argument('--workloads', nargs='+', default=['w1', 'w2', 'w3', 'w4', 'w5'],
                        help='Workloads to generate (w1, w2, w3, w4, w5)')
    parser.add_argument('--seed', type=int, default=42,
                        help='Random seed for reproducibility')
    
    args = parser.parse_args()
    
    # Set random seed
    random.seed(args.seed)
    
    # Create output directory
    output_dir = Path(args.output_dir)
    output_dir.mkdir(exist_ok=True)
    
    print(f"Generating workloads with {args.num_packets} packets each")
    print(f"Output directory: {output_dir}")
    print(f"Random seed: {args.seed}")
    print("=" * 60)
    
    # Generate workloads
    generators = {
        'w1': lambda: generate_w1_datacenter(args.num_packets),
        'w2': lambda: generate_w2_internet_edge(args.num_packets),
        'w3': lambda: generate_w3_bursty(args.num_packets),
        'w4': lambda: generate_w4_adversarial(args.num_packets),
        'w5': lambda: generate_w5_mixed(args.num_packets)
    }
    
    for workload in args.workloads:
        if workload not in generators:
            print(f"Unknown workload: {workload}")
            continue
        
        print(f"\n{workload.upper()}:")
        packets = generators[workload]()
        filename = output_dir / f"{workload}_datacenter.pcap"
        write_pcap(packets, str(filename))
    
    print("\n" + "=" * 60)
    print("Workload generation complete!")
    print(f"Generated {len(args.workloads)} workloads in {output_dir}/")

if __name__ == '__main__':
    main()
