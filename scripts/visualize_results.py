#!/usr/bin/env python3
"""
Visualization scripts for AdaptSwitch evaluation results.
Generates plots for hit rates, latency, throughput, and policy selection heatmap.
"""

import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np
from pathlib import Path
import argparse
import sys

# Set style
sns.set_style("whitegrid")
plt.rcParams['figure.figsize'] = (10, 6)
plt.rcParams['font.size'] = 11

def load_results(results_dir: Path) -> pd.DataFrame:
    """Load aggregated results from CSV"""
    results_file = results_dir / 'aggregated_stats.csv'
    if not results_file.exists():
        print(f"ERROR: Results file not found: {results_file}")
        print("Run benchmarks first: ./scripts/run_benchmark.py")
        sys.exit(1)
    
    df = pd.read_csv(results_file)
    print(f"Loaded {len(df)} result rows from {results_file}")
    return df

def plot_hit_rate_vs_cache_size(df: pd.DataFrame, output_dir: Path):
    """Plot L1 hit rate vs cache size for each policy"""
    print("Generating hit rate vs cache size plot...")
    
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
    
    # L1 hit rate
    for policy in df['policy'].unique():
        policy_data = df[df['policy'] == policy]
        grouped = policy_data.groupby('l1_size')['l1_hit_rate'].agg(['mean', 'std'])
        
        ax1.errorbar(grouped.index, grouped['mean'], yerr=grouped['std'],
                    marker='o', label=policy.upper(), capsize=5, linewidth=2)
    
    ax1.set_xlabel('L1 Cache Size (entries)')
    ax1.set_ylabel('L1 Hit Rate (%)')
    ax1.set_title('L1 Hit Rate vs Cache Size')
    ax1.legend()
    ax1.grid(True, alpha=0.3)
    
    # L2 hit rate
    for policy in df['policy'].unique():
        policy_data = df[df['policy'] == policy]
        grouped = policy_data.groupby('l2_size')['l2_hit_rate'].agg(['mean', 'std'])
        
        ax2.errorbar(grouped.index, grouped['mean'], yerr=grouped['std'],
                    marker='s', label=policy.upper(), capsize=5, linewidth=2)
    
    ax2.set_xlabel('L2 Cache Size (entries)')
    ax2.set_ylabel('L2 Hit Rate (%)')
    ax2.set_title('L2 Hit Rate vs Cache Size')
    ax2.legend()
    ax2.grid(True, alpha=0.3)
    
    plt.tight_layout()
    output_file = output_dir / 'hit_rate_vs_cache_size.png'
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"  Saved: {output_file}")
    plt.close()

def plot_latency_cdf(df: pd.DataFrame, output_dir: Path):
    """Plot latency CDF for each policy"""
    print("Generating latency CDF plot...")
    
    fig, ax = plt.subplots(figsize=(10, 6))
    
    for policy in df['policy'].unique():
        policy_data = df[df['policy'] == policy]
        latencies = policy_data['avg_latency_ns'].values
        
        # Sort latencies
        sorted_latencies = np.sort(latencies)
        cdf = np.arange(1, len(sorted_latencies) + 1) / len(sorted_latencies)
        
        ax.plot(sorted_latencies, cdf, label=policy.upper(), linewidth=2)
    
    ax.set_xlabel('Latency (ns)')
    ax.set_ylabel('CDF')
    ax.set_title('Cumulative Distribution of Lookup Latency')
    ax.legend()
    ax.grid(True, alpha=0.3)
    ax.set_xlim(left=0)
    
    plt.tight_layout()
    output_file = output_dir / 'latency_cdf.png'
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"  Saved: {output_file}")
    plt.close()

def plot_policy_comparison(df: pd.DataFrame, output_dir: Path):
    """Plot policy comparison across workloads"""
    print("Generating policy comparison plot...")
    
    if 'workload' not in df.columns:
        print("  Skipping: No workload column in results")
        return
    
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    
    # L1 Hit Rate by workload
    ax = axes[0, 0]
    workload_data = df.groupby(['workload', 'policy'])['l1_hit_rate'].mean().unstack()
    workload_data.plot(kind='bar', ax=ax, width=0.8)
    ax.set_xlabel('Workload')
    ax.set_ylabel('L1 Hit Rate (%)')
    ax.set_title('L1 Hit Rate by Workload')
    ax.legend(title='Policy')
    ax.grid(True, alpha=0.3, axis='y')
    
    # L2 Hit Rate by workload
    ax = axes[0, 1]
    workload_data = df.groupby(['workload', 'policy'])['l2_hit_rate'].mean().unstack()
    workload_data.plot(kind='bar', ax=ax, width=0.8)
    ax.set_xlabel('Workload')
    ax.set_ylabel('L2 Hit Rate (%)')
    ax.set_title('L2 Hit Rate by Workload')
    ax.legend(title='Policy')
    ax.grid(True, alpha=0.3, axis='y')
    
    # Average Latency by workload
    ax = axes[1, 0]
    workload_data = df.groupby(['workload', 'policy'])['avg_latency_ns'].mean().unstack()
    workload_data.plot(kind='bar', ax=ax, width=0.8)
    ax.set_xlabel('Workload')
    ax.set_ylabel('Average Latency (ns)')
    ax.set_title('Average Latency by Workload')
    ax.legend(title='Policy')
    ax.grid(True, alpha=0.3, axis='y')
    
    # Evictions by workload
    ax = axes[1, 1]
    workload_data = df.groupby(['workload', 'policy'])['evictions_l1'].mean().unstack()
    workload_data.plot(kind='bar', ax=ax, width=0.8)
    ax.set_xlabel('Workload')
    ax.set_ylabel('L1 Evictions')
    ax.set_title('L1 Evictions by Workload')
    ax.legend(title='Policy')
    ax.grid(True, alpha=0.3, axis='y')
    
    plt.tight_layout()
    output_file = output_dir / 'policy_comparison.png'
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"  Saved: {output_file}")
    plt.close()

def plot_policy_selection_heatmap(df: pd.DataFrame, output_dir: Path):
    """
    Generate policy selection heatmap showing which policy wins
    across workloads and rule set sizes.
    """
    print("Generating policy selection heatmap...")
    
    if 'workload' not in df.columns or 'rules' not in df.columns:
        print("  Skipping: Need workload and rules columns")
        return
    
    # Determine winner for each (workload, rules) combination
    # Winner = highest L1 hit rate
    winners = []
    workloads = sorted(df['workload'].unique())
    rule_sizes = sorted(df['rules'].unique())
    
    for workload in workloads:
        for rule_size in rule_sizes:
            subset = df[(df['workload'] == workload) & (df['rules'] == rule_size)]
            if len(subset) == 0:
                winners.append({'workload': workload, 'rules': rule_size, 'winner': 'none', 'hit_rate': 0})
                continue
            
            # Find policy with highest L1 hit rate
            best = subset.loc[subset['l1_hit_rate'].idxmax()]
            winners.append({
                'workload': workload,
                'rules': rule_size,
                'winner': best['policy'],
                'hit_rate': best['l1_hit_rate']
            })
    
    winners_df = pd.DataFrame(winners)
    
    # Create heatmap data
    # Map policies to numbers for coloring
    policy_map = {'lru': 0, 'arc': 1, 'sketch': 2, 'none': -1}
    heatmap_data = winners_df.pivot(index='workload', columns='rules', values='winner')
    heatmap_numeric = heatmap_data.applymap(lambda x: policy_map.get(x, -1))
    
    # Plot heatmap
    fig, ax = plt.subplots(figsize=(12, 8))
    
    # Custom colormap
    colors = ['lightgray', 'skyblue', 'lightcoral', 'lightgreen']
    cmap = plt.matplotlib.colors.ListedColormap(colors)
    
    sns.heatmap(heatmap_numeric, annot=heatmap_data, fmt='', cmap=cmap,
                cbar_kws={'label': 'Winning Policy'},
                linewidths=1, linecolor='white', ax=ax)
    
    ax.set_xlabel('Rule Set Size')
    ax.set_ylabel('Workload')
    ax.set_title('Policy Selection Map\n(Policy with Highest L1 Hit Rate)')
    
    # Custom colorbar labels
    colorbar = ax.collections[0].colorbar
    colorbar.set_ticks([-0.5, 0.5, 1.5, 2.5])
    colorbar.set_ticklabels(['None', 'LRU', 'ARC', 'Sketch'])
    
    plt.tight_layout()
    output_file = output_dir / 'policy_selection_heatmap.png'
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"  Saved: {output_file}")
    plt.close()
    
    # Also save as CSV
    csv_file = output_dir / 'policy_selection.csv'
    winners_df.to_csv(csv_file, index=False)
    print(f"  Saved: {csv_file}")

def plot_throughput_comparison(df: pd.DataFrame, output_dir: Path):
    """Plot estimated throughput comparison"""
    print("Generating throughput comparison plot...")
    
    # Estimate throughput from latency
    # Throughput (pps) ≈ 1 / (latency_ns / 1e9)
    df['estimated_throughput_mpps'] = 1000.0 / df['avg_latency_ns']
    
    fig, ax = plt.subplots(figsize=(10, 6))
    
    policy_throughput = df.groupby('policy')['estimated_throughput_mpps'].agg(['mean', 'std'])
    
    x = np.arange(len(policy_throughput))
    ax.bar(x, policy_throughput['mean'], yerr=policy_throughput['std'],
           capsize=5, alpha=0.7, color=['skyblue', 'lightcoral', 'lightgreen'])
    
    ax.set_xticks(x)
    ax.set_xticklabels([p.upper() for p in policy_throughput.index])
    ax.set_ylabel('Estimated Throughput (Mpps)')
    ax.set_title('Estimated Throughput by Policy')
    ax.grid(True, alpha=0.3, axis='y')
    
    plt.tight_layout()
    output_file = output_dir / 'throughput_comparison.png'
    plt.savefig(output_file, dpi=300, bbox_inches='tight')
    print(f"  Saved: {output_file}")
    plt.close()

def generate_summary_report(df: pd.DataFrame, output_dir: Path):
    """Generate text summary report"""
    print("Generating summary report...")
    
    report = []
    report.append("=" * 60)
    report.append("AdaptSwitch Evaluation Summary")
    report.append("=" * 60)
    report.append("")
    
    # Overall statistics
    report.append("Overall Statistics:")
    report.append(f"  Total experiments: {len(df)}")
    report.append(f"  Policies tested: {', '.join(df['policy'].unique())}")
    if 'workload' in df.columns:
        report.append(f"  Workloads: {', '.join(df['workload'].unique())}")
    report.append("")
    
    # Per-policy statistics
    report.append("Per-Policy Statistics:")
    for policy in sorted(df['policy'].unique()):
        policy_data = df[df['policy'] == policy]
        report.append(f"\n  {policy.upper()}:")
        report.append(f"    L1 Hit Rate: {policy_data['l1_hit_rate'].mean():.2f}% ± {policy_data['l1_hit_rate'].std():.2f}%")
        report.append(f"    L2 Hit Rate: {policy_data['l2_hit_rate'].mean():.2f}% ± {policy_data['l2_hit_rate'].std():.2f}%")
        report.append(f"    Avg Latency: {policy_data['avg_latency_ns'].mean():.1f} ns ± {policy_data['avg_latency_ns'].std():.1f} ns")
        report.append(f"    L1 Evictions: {policy_data['evictions_l1'].mean():.0f} ± {policy_data['evictions_l1'].std():.0f}")
    
    report.append("")
    report.append("=" * 60)
    
    # Write report
    report_file = output_dir / 'summary_report.txt'
    with open(report_file, 'w') as f:
        f.write('\n'.join(report))
    
    print(f"  Saved: {report_file}")
    
    # Also print to console
    print("\n" + '\n'.join(report))

def main():
    parser = argparse.ArgumentParser(description='Visualize AdaptSwitch results')
    parser.add_argument('--results-dir', type=str, default='results',
                        help='Directory containing results')
    parser.add_argument('--output-dir', type=str, default='plots',
                        help='Output directory for plots')
    parser.add_argument('--plots', nargs='+',
                        default=['hit_rate', 'latency', 'comparison', 'heatmap', 'throughput'],
                        help='Plots to generate')
    
    args = parser.parse_args()
    
    results_dir = Path(args.results_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(exist_ok=True)
    
    print(f"Loading results from {results_dir}")
    print(f"Output directory: {output_dir}")
    print("=" * 60)
    
    # Load results
    df = load_results(results_dir)
    
    # Generate plots
    plot_functions = {
        'hit_rate': plot_hit_rate_vs_cache_size,
        'latency': plot_latency_cdf,
        'comparison': plot_policy_comparison,
        'heatmap': plot_policy_selection_heatmap,
        'throughput': plot_throughput_comparison
    }
    
    for plot_name in args.plots:
        if plot_name in plot_functions:
            plot_functions[plot_name](df, output_dir)
        else:
            print(f"Unknown plot: {plot_name}")
    
    # Generate summary report
    generate_summary_report(df, output_dir)
    
    print("\n" + "=" * 60)
    print("Visualization complete!")
    print(f"Plots saved to {output_dir}/")

if __name__ == '__main__':
    main()
