#!/usr/bin/env python3
"""
Automated benchmarking harness for AdaptSwitch.
Runs experiments across policies, workloads, and configurations.
"""

import subprocess
import csv
import sys
import os
import pandas as pd
from pathlib import Path
from typing import List, Dict, Optional
import argparse
import time

# Configuration
POLICIES = ['lru', 'sketch']  # Add 'arc' when fully implemented
CACHE_SIZES_L1 = [1024, 2048, 4096, 8192]
CACHE_SIZES_L2 = [16384, 32768, 65536]
RUNS_PER_CONFIG = 5

def run_experiment(policy: str, pcap: str, rules: str, 
                   l1_size: int, l2_size: int, run_num: int,
                   output_dir: Path) -> Optional[Dict]:
    """Run single experiment and return stats."""
    
    pcap_name = Path(pcap).stem
    rules_name = Path(rules).stem
    output = output_dir / f"{policy}_l1{l1_size}_l2{l2_size}_{pcap_name}_{rules_name}_run{run_num}.csv"
    
    cmd = [
        './build/adaptswitch',
        '-f', pcap,
        '-r', rules,
        '-p', policy,
        '-c', str(l1_size),
        '-C', str(l2_size),
        '-o', str(output)
    ]
    
    print(f"[{run_num}/{RUNS_PER_CONFIG}] {policy} L1={l1_size} L2={l2_size} on {pcap_name}")
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        
        if result.returncode != 0:
            print(f"  ERROR: {result.stderr}")
            return None
        
        # Parse CSV output
        if output.exists():
            df = pd.read_csv(output)
            stats = df.iloc[0].to_dict()
            stats['policy'] = policy
            stats['l1_size'] = l1_size
            stats['l2_size'] = l2_size
            stats['workload'] = pcap_name
            stats['rules'] = rules_name
            stats['run'] = run_num
            return stats
        else:
            print(f"  ERROR: Output file not created")
            return None
            
    except subprocess.TimeoutExpired:
        print(f"  ERROR: Timeout after 300s")
        return None
    except Exception as e:
        print(f"  ERROR: {e}")
        return None

def aggregate_results(results: List[Dict]) -> pd.DataFrame:
    """Aggregate results and compute mean ± stddev."""
    if not results:
        return pd.DataFrame()
    
    df = pd.DataFrame(results)
    
    # Group by configuration
    group_cols = ['policy', 'l1_size', 'l2_size', 'workload', 'rules']
    grouped = df.groupby(group_cols)
    
    # Compute statistics
    stats = grouped.agg({
        'l1_hit_rate': ['mean', 'std', 'min', 'max'],
        'l2_hit_rate': ['mean', 'std', 'min', 'max'],
        'avg_latency_ns': ['mean', 'std', 'min', 'max'],
        'total_pkts': 'first',
        'evictions_l1': 'mean',
        'evictions_l2': 'mean'
    })
    
    return stats

def find_files(directory: Path, pattern: str) -> List[Path]:
    """Find files matching pattern in directory."""
    if not directory.exists():
        return []
    return list(directory.glob(pattern))

def main():
    parser = argparse.ArgumentParser(description='AdaptSwitch Benchmarking Harness')
    parser.add_argument('--pcap-dir', type=str, default='traces',
                        help='Directory containing pcap files')
    parser.add_argument('--rules-dir', type=str, default='rules',
                        help='Directory containing rule files')
    parser.add_argument('--output-dir', type=str, default='results',
                        help='Directory for output files')
    parser.add_argument('--policies', nargs='+', default=POLICIES,
                        help='Policies to test')
    parser.add_argument('--l1-sizes', nargs='+', type=int, default=CACHE_SIZES_L1,
                        help='L1 cache sizes to test')
    parser.add_argument('--l2-sizes', nargs='+', type=int, default=CACHE_SIZES_L2,
                        help='L2 cache sizes to test')
    parser.add_argument('--runs', type=int, default=RUNS_PER_CONFIG,
                        help='Runs per configuration')
    parser.add_argument('--quick', action='store_true',
                        help='Quick test (1 run, small caches)')
    
    args = parser.parse_args()
    
    # Setup directories
    pcap_dir = Path(args.pcap_dir)
    rules_dir = Path(args.rules_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(exist_ok=True)
    
    # Find input files
    pcap_files = find_files(pcap_dir, '*.pcap')
    rule_files = find_files(rules_dir, '*.rules')
    
    if not pcap_files:
        print(f"ERROR: No pcap files found in {pcap_dir}/")
        return 1
    
    if not rule_files:
        print(f"ERROR: No rule files found in {rules_dir}/")
        return 1
    
    print(f"Found {len(pcap_files)} pcap files and {len(rule_files)} rule files")
    
    # Quick mode
    if args.quick:
        args.policies = args.policies[:1]
        args.l1_sizes = [args.l1_sizes[0]]
        args.l2_sizes = [args.l2_sizes[0]]
        args.runs = 1
        print("Quick mode: 1 policy, 1 cache size, 1 run")
    
    # Run experiments
    results = []
    total_experiments = (len(args.policies) * len(args.l1_sizes) * len(args.l2_sizes) * 
                        len(pcap_files) * len(rule_files) * args.runs)
    
    print(f"\nRunning {total_experiments} experiments...")
    print("=" * 60)
    
    start_time = time.time()
    completed = 0
    
    for policy in args.policies:
        for l1_size in args.l1_sizes:
            for l2_size in args.l2_sizes:
                for pcap in pcap_files:
                    for rules in rule_files:
                        for run in range(1, args.runs + 1):
                            result = run_experiment(
                                policy, str(pcap), str(rules),
                                l1_size, l2_size, run, output_dir
                            )
                            if result:
                                results.append(result)
                            
                            completed += 1
                            elapsed = time.time() - start_time
                            rate = completed / elapsed if elapsed > 0 else 0
                            remaining = (total_experiments - completed) / rate if rate > 0 else 0
                            
                            print(f"  Progress: {completed}/{total_experiments} "
                                  f"({100*completed/total_experiments:.1f}%) "
                                  f"ETA: {remaining/60:.1f}min")
    
    print("=" * 60)
    print(f"\nCompleted {len(results)}/{total_experiments} experiments successfully")
    
    if not results:
        print("ERROR: No successful experiments")
        return 1
    
    # Save raw results
    raw_df = pd.DataFrame(results)
    raw_file = output_dir / 'raw_results.csv'
    raw_df.to_csv(raw_file, index=False)
    print(f"Raw results saved to {raw_file}")
    
    # Aggregate and save
    stats = aggregate_results(results)
    stats_file = output_dir / 'aggregated_stats.csv'
    stats.to_csv(stats_file)
    print(f"Aggregated stats saved to {stats_file}")
    
    # Print summary
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    
    for policy in args.policies:
        policy_results = [r for r in results if r['policy'] == policy]
        if policy_results:
            avg_l1_hit = sum(r['l1_hit_rate'] for r in policy_results) / len(policy_results)
            avg_l2_hit = sum(r['l2_hit_rate'] for r in policy_results) / len(policy_results)
            avg_latency = sum(r['avg_latency_ns'] for r in policy_results) / len(policy_results)
            
            print(f"\n{policy.upper()}:")
            print(f"  L1 Hit Rate: {avg_l1_hit:.2f}%")
            print(f"  L2 Hit Rate: {avg_l2_hit:.2f}%")
            print(f"  Avg Latency: {avg_latency:.1f} ns")
    
    print("\n" + "=" * 60)
    print(f"Total time: {(time.time() - start_time)/60:.1f} minutes")
    
    return 0

if __name__ == '__main__':
    sys.exit(main())
