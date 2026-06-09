#!/usr/bin/env python3
"""
Must-Gather Log Analyzer for AAP Kubernetes Pods.

This script analyzes envoy and nginx logs from must-gather directories,
focusing on HTTP errors (500, 502, 503, 504) and request latency.
Automatically discovers and analyzes all namespaces.

Usage:
  python analyze_mustgather.py /path/to/must-gather/
  python analyze_mustgather.py /path/to/must-gather/ --errors-only
  python analyze_mustgather.py /path/to/must-gather/ --start "2026-02-20 11:00:00"
  python analyze_mustgather.py /path/to/must-gather/ --namespace aap-live
"""
import os
import re
import argparse
from datetime import datetime, timezone
from collections import defaultdict
import statistics
from urllib.parse import urlparse

# Regex patterns for different log formats
ENVOY_LOG_REGEX = re.compile(
    r'(?P<container_ts>[\d\-T:.]+Z) \[(?P<envoy_ts>.*?)\] '
    r'"(?P<request>.*?)" (?P<status>\d+) (?P<flag>[\w\-]+) '
    r'(?P<bytes_recv>\d+) (?P<bytes_sent>\d+) (?P<duration>\d+) '
    r'(?P<resp_flags>[\w\-]+) "(?P<client_ip>.*?)" "(?P<user_agent>.*?)" '
    r'"(?P<request_id>.*?)" "(?P<upstream>.*?)" "(?P<extra>.*?)"'
)

NGINX_LOG_REGEX = re.compile(
    r'(?P<container_ts>[\d\-T:.]+Z) (?P<client_ip>[\d\.:a-fA-F]+) - (?P<remote_user>.*?) '
    r'\[(?P<time_local>.*?)\] "(?P<request>.*?)" (?P<status>\d+) (?P<bytes_sent>\d+) '
    r'"(?P<http_referer>.*?)" "(?P<http_user_agent>.*?)"'
)

ERROR_CODES = {500, 502, 503, 504}

def find_namespace_dirs(root_dir):
    """
    Finds all namespace directories in the must-gather.
    Returns a dict: {namespace_name: path_to_namespace/pods}
    """
    namespaces = {}
    abs_root_dir = os.path.abspath(root_dir)

    if not os.path.isdir(abs_root_dir):
        print(f"[Error] Directory not found: {abs_root_dir}")
        return namespaces

    # Check if we're already in a pods directory
    if os.path.basename(abs_root_dir) == 'pods':
        # Extract namespace from parent path
        parent = os.path.dirname(abs_root_dir)
        namespace = os.path.basename(parent)
        namespaces[namespace] = abs_root_dir
        return namespaces

    # Search for namespace directories
    for root, dirs, files in os.walk(abs_root_dir):
        # Look for 'namespaces' directory
        if 'namespaces' in dirs:
            namespaces_path = os.path.join(root, 'namespaces')
            # List all subdirectories in namespaces/
            for ns_name in os.listdir(namespaces_path):
                ns_path = os.path.join(namespaces_path, ns_name)
                if os.path.isdir(ns_path):
                    # Look for pods directory within namespace
                    pods_path = os.path.join(ns_path, 'pods')
                    if os.path.isdir(pods_path):
                        namespaces[ns_name] = pods_path
            # Don't recurse into namespaces dir
            break

    return namespaces

def find_pod_log_files(namespace_dirs, namespace_filter=None):
    """
    Recursively finds all log files in pod directories across namespaces.
    Returns list of tuples: (namespace, log_file_path)
    """
    log_files = []

    # Filter namespaces if requested
    if namespace_filter:
        namespace_dirs = {k: v for k, v in namespace_dirs.items() if k == namespace_filter}
        if not namespace_dirs:
            print(f"[Warning] Namespace '{namespace_filter}' not found")
            return log_files

    print(f"Searching for pod log files in {len(namespace_dirs)} namespace(s)...")
    for ns_name, pods_dir in sorted(namespace_dirs.items()):
        print(f"  - Namespace: {ns_name}")
        ns_log_count = 0

        for root, dirs, files in os.walk(pods_dir):
            for file in files:
                if file.endswith('.log'):
                    log_files.append((ns_name, os.path.join(root, file)))
                    ns_log_count += 1

        print(f"    Found {ns_log_count} log files")

    print(f"\nTotal: {len(log_files)} log files across all namespaces")
    return log_files

def extract_pod_info(log_path, pods_dir):
    """Extracts pod name and container name from the log file path."""
    rel_path = os.path.relpath(log_path, pods_dir)
    parts = rel_path.split(os.sep)

    # Typical structure: pod-name/container-name/container-name/logs/current.log
    if len(parts) >= 2:
        pod_name = parts[0]
        container_name = parts[1] if len(parts) > 1 else 'unknown'
        return pod_name, container_name
    return 'unknown', 'unknown'

def parse_envoy_line(line):
    """Parses an envoy access log line."""
    match = ENVOY_LOG_REGEX.match(line)
    if not match:
        return None

    data = match.groupdict()
    try:
        # Parse the container timestamp
        ts_str = data['container_ts'].replace('Z', '+00:00')
        timestamp = datetime.fromisoformat(ts_str)

        # Parse request
        request_parts = data['request'].split()
        if len(request_parts) < 2:
            return None

        method = request_parts[0]
        path = request_parts[1]

        # Generalize path
        parsed_url = urlparse(path)
        generalized_path = re.sub(r'/\d+', '/*', parsed_url.path)
        endpoint = f"{method} {generalized_path}"

        status = int(data['status'])
        latency_ms = int(data['duration'])

        return {
            'timestamp': timestamp,
            'endpoint': endpoint,
            'method': method,
            'path': path,
            'status': status,
            'latency_ms': latency_ms,
            'user_agent': data['user_agent'],
            'request_id': data['request_id'],
            'log_type': 'envoy'
        }
    except (ValueError, KeyError, IndexError):
        return None

def parse_nginx_line(line):
    """Parses an nginx access log line."""
    match = NGINX_LOG_REGEX.match(line)
    if not match:
        return None

    data = match.groupdict()
    try:
        # Parse the container timestamp
        ts_str = data['container_ts'].replace('Z', '+00:00')
        timestamp = datetime.fromisoformat(ts_str)

        # Parse request
        request_parts = data['request'].split()
        if len(request_parts) < 2:
            return None

        method = request_parts[0]
        path = request_parts[1]

        # Generalize path
        parsed_url = urlparse(path)
        generalized_path = re.sub(r'/\d+', '/*', parsed_url.path)
        endpoint = f"{method} {generalized_path}"

        status = int(data['status'])

        return {
            'timestamp': timestamp,
            'endpoint': endpoint,
            'method': method,
            'path': path,
            'status': status,
            'latency_ms': None,  # Nginx logs don't include latency by default
            'user_agent': data['http_user_agent'],
            'request_id': None,
            'log_type': 'nginx'
        }
    except (ValueError, KeyError, IndexError):
        return None

def analyze_logs(log_files, namespace_dirs, errors_only=False, start_time=None, end_time=None):
    """Analyzes pod log files for HTTP errors and latency."""
    all_requests = []
    error_requests = []
    stats_by_namespace = defaultdict(lambda: {'total': 0, 'errors': defaultdict(int)})
    stats_by_pod = defaultdict(lambda: {
        'total': 0,
        'errors': defaultdict(int),
        'endpoints': defaultdict(int)
    })
    stats_by_endpoint = defaultdict(lambda: {
        'total': 0,
        'errors': defaultdict(int),
        'latencies': [],
        'pods': set()
    })

    for namespace, log_file in log_files:
        pods_dir = namespace_dirs[namespace]
        pod_name, container_name = extract_pod_info(log_file, pods_dir)
        pod_full_name = f"{namespace}/{pod_name}"

        try:
            with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    # Try parsing as envoy first, then nginx
                    parsed = parse_envoy_line(line) or parse_nginx_line(line)

                    if not parsed:
                        continue

                    # Apply time filter
                    ts = parsed['timestamp']
                    if (start_time and ts < start_time) or (end_time and ts > end_time):
                        continue

                    # Add pod/container info
                    parsed['pod'] = pod_name
                    parsed['namespace'] = namespace
                    parsed['pod_full'] = pod_full_name
                    parsed['container'] = container_name

                    all_requests.append(parsed)

                    # Track stats
                    stats_by_namespace[namespace]['total'] += 1
                    stats_by_pod[pod_full_name]['total'] += 1
                    stats_by_pod[pod_full_name]['endpoints'][parsed['endpoint']] += 1

                    stats_by_endpoint[parsed['endpoint']]['total'] += 1
                    stats_by_endpoint[parsed['endpoint']]['pods'].add(pod_full_name)
                    if parsed['latency_ms'] is not None:
                        stats_by_endpoint[parsed['endpoint']]['latencies'].append(parsed['latency_ms'])

                    # Track errors
                    if parsed['status'] in ERROR_CODES:
                        stats_by_namespace[namespace]['errors'][parsed['status']] += 1
                        stats_by_pod[pod_full_name]['errors'][parsed['status']] += 1
                        stats_by_endpoint[parsed['endpoint']]['errors'][parsed['status']] += 1
                        error_requests.append(parsed)

        except Exception as e:
            print(f"[Warning] Error reading {log_file}: {e}")

    return all_requests, error_requests, stats_by_namespace, stats_by_pod, stats_by_endpoint

def print_error_report(error_requests):
    """Prints detailed report of HTTP errors."""
    if not error_requests:
        print("\n✓ No HTTP 500/502/503/504 errors found!")
        return

    print(f"\n{'='*100}")
    print(f"HTTP ERROR REPORT - Found {len(error_requests)} error responses")
    print(f"{'='*100}\n")

    # Group by status code
    by_status = defaultdict(list)
    for req in error_requests:
        by_status[req['status']].append(req)

    for status in sorted(by_status.keys()):
        reqs = by_status[status]
        print(f"\n{'─'*100}")
        print(f"HTTP {status} - {len(reqs)} occurrences")
        print(f"{'─'*100}")

        # Group by endpoint
        by_endpoint = defaultdict(list)
        for req in reqs:
            by_endpoint[req['endpoint']].append(req)

        for endpoint in sorted(by_endpoint.keys(), key=lambda e: len(by_endpoint[e]), reverse=True):
            ep_reqs = by_endpoint[endpoint]
            print(f"\n  Endpoint: {endpoint}")
            print(f"  Count: {len(ep_reqs)}")

            # Show first and last occurrence
            sorted_reqs = sorted(ep_reqs, key=lambda r: r['timestamp'])
            first = sorted_reqs[0]
            last = sorted_reqs[-1]

            print(f"  First: {first['timestamp'].strftime('%Y-%m-%d %H:%M:%S')} in {first['pod_full']}/{first['container']}")
            if len(sorted_reqs) > 1:
                print(f"  Last:  {last['timestamp'].strftime('%Y-%m-%d %H:%M:%S')} in {last['pod_full']}/{last['container']}")

            # Show unique pods affected
            pods = set(r['pod_full'] for r in ep_reqs)
            print(f"  Pods affected: {', '.join(sorted(pods))}")

def print_summary_report(all_requests, stats_by_namespace, stats_by_pod, stats_by_endpoint):
    """Prints overall summary statistics."""
    if not all_requests:
        print("\nNo requests found to analyze.")
        return

    print(f"\n{'='*100}")
    print(f"SUMMARY REPORT - {len(all_requests)} total requests analyzed")
    print(f"{'='*100}\n")

    # Time range
    timestamps = [r['timestamp'] for r in all_requests]
    print(f"Time Range: {min(timestamps).strftime('%Y-%m-%d %H:%M:%S')} to {max(timestamps).strftime('%Y-%m-%d %H:%M:%S')}")
    duration = (max(timestamps) - min(timestamps)).total_seconds()
    print(f"Duration: {duration:.0f} seconds ({duration/3600:.2f} hours)")
    print(f"Average RPS: {len(all_requests)/duration:.2f}" if duration > 0 else "")

    # Namespace stats
    if len(stats_by_namespace) > 1:
        print(f"\n{'─'*100}")
        print("Requests by Namespace:")
        print(f"{'─'*100}")
        for namespace in sorted(stats_by_namespace.keys()):
            stats = stats_by_namespace[namespace]
            total_errors = sum(stats['errors'].values())
            error_pct = (total_errors / stats['total'] * 100) if stats['total'] > 0 else 0
            print(f"  {namespace:60} {stats['total']:>8} requests, {total_errors:>6} errors ({error_pct:>5.2f}%)")
            if stats['errors']:
                error_breakdown = ', '.join([f"{code}:{count}" for code, count in sorted(stats['errors'].items())])
                print(f"    └─ Errors: {error_breakdown}")

    # Pod stats
    print(f"\n{'─'*100}")
    print("Requests by Pod:")
    print(f"{'─'*100}")
    for pod in sorted(stats_by_pod.keys(), key=lambda p: stats_by_pod[p]['total'], reverse=True):
        stats = stats_by_pod[pod]
        total_errors = sum(stats['errors'].values())
        error_pct = (total_errors / stats['total'] * 100) if stats['total'] > 0 else 0
        print(f"  {pod:75} {stats['total']:>8} requests, {total_errors:>6} errors ({error_pct:>5.2f}%)")
        if stats['errors']:
            error_breakdown = ', '.join([f"{code}:{count}" for code, count in sorted(stats['errors'].items())])
            print(f"    └─ Errors: {error_breakdown}")

    # Endpoint stats with latency
    print(f"\n{'─'*100}")
    print("Top Endpoints by Request Count:")
    print(f"{'─'*100}")
    top_endpoints = sorted(stats_by_endpoint.items(), key=lambda x: x[1]['total'], reverse=True)[:20]

    for endpoint, stats in top_endpoints:
        total_errors = sum(stats['errors'].values())
        error_pct = (total_errors / stats['total'] * 100) if stats['total'] > 0 else 0

        latency_str = ""
        if stats['latencies']:
            avg_lat = statistics.mean(stats['latencies'])
            p95_lat = sorted(stats['latencies'])[int(len(stats['latencies']) * 0.95)] if stats['latencies'] else 0
            latency_str = f"Latency: avg={avg_lat:.0f}ms, p95={p95_lat:.0f}ms"

        print(f"\n  {endpoint}")
        print(f"    Requests: {stats['total']}, Errors: {total_errors} ({error_pct:.1f}%)")
        if latency_str:
            print(f"    {latency_str}")
        if stats['errors']:
            error_breakdown = ', '.join([f"{code}:{count}" for code, count in sorted(stats['errors'].items())])
            print(f"    Error breakdown: {error_breakdown}")

def parse_datetime_input(datetime_str):
    """Parses datetime string in 'YYYY-MM-DD HH:MM:SS' format."""
    if not datetime_str:
        return None
    try:
        dt = datetime.strptime(datetime_str.strip(), '%Y-%m-%d %H:%M:%S')
        return dt.replace(tzinfo=timezone.utc)
    except ValueError as e:
        print(f"[Error] Invalid datetime format: {e}")
        return None

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Analyze envoy and nginx logs from AAP must-gather.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        'mustgather_dir',
        help='Path to must-gather directory (top-level or pods dir)\n'
             'Example: /path/to/must-gather.local.xxx/\n'
             'Or: /path/to/.../namespaces/aap-live/pods'
    )
    parser.add_argument(
        '--namespace',
        help='Analyze only a specific namespace\n'
             'Example: --namespace aap-live'
    )
    parser.add_argument(
        '--errors-only',
        action='store_true',
        help='Show only HTTP error report (500/502/503/504)'
    )
    parser.add_argument(
        '--start',
        help='Start time filter. Format: "YYYY-MM-DD HH:MM:SS"\n'
             'Example: "2026-02-20 11:00:00"'
    )
    parser.add_argument(
        '--end',
        help='End time filter. Format: "YYYY-MM-DD HH:MM:SS"\n'
             'Example: "2026-02-20 17:00:00"'
    )

    args = parser.parse_args()

    # Parse time filters
    start_time = parse_datetime_input(args.start)
    end_time = parse_datetime_input(args.end)

    # Find namespaces
    namespace_dirs = find_namespace_dirs(args.mustgather_dir)

    if not namespace_dirs:
        print("\n[Error] No namespace directories found in the provided path.")
        print("Please provide a path to a must-gather directory or a specific namespace/pods directory.")
        exit(1)

    # Find and analyze logs
    log_files = find_pod_log_files(namespace_dirs, args.namespace)

    if not log_files:
        print("\nNo log files found.")
    else:
        print(f"\nAnalyzing {len(log_files)} log files...")
        all_requests, error_requests, stats_by_namespace, stats_by_pod, stats_by_endpoint = analyze_logs(
            log_files, namespace_dirs, args.errors_only, start_time, end_time
        )

        # Print reports
        print_error_report(error_requests)

        if not args.errors_only:
            print_summary_report(all_requests, stats_by_namespace, stats_by_pod, stats_by_endpoint)

        print(f"\n{'='*100}\n")
