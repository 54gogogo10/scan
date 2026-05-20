#!/usr/bin/env python3
"""Port Scanner - Fast async TCP/UDP port scanner.

Single-file deployable. Run directly or build to .exe with PyInstaller.

Examples:
  python scan.py -t 192.168.1.0/24 -p 1-1024
  python scan.py -t 10.0.0.1,10.0.0.2 -p 22,80,443 -w 200 -r 1000
  python scan.py -t 192.168.1.1 -p 1-65535 --udp --timeout 1.0
"""

import argparse
import asyncio
import os
import sys
import textwrap

# Ensure the scanner package is importable when running as a script
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner.targets import parse_targets, parse_ports
from scanner.engine import Scanner, SERVICES, format_service


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scan",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Fast async TCP/UDP port scanner",
        epilog=textwrap.dedent("""\
            Examples:
              %(prog)s -t 192.168.1.0/24 -p 1-1024
              %(prog)s -t 10.0.0.1,10.0.0.2 -p 22,80,443,8000-9000
              %(prog)s -t example.com -p 1-65535 --udp -w 200
              %(prog)s -t 192.168.1.1 -p 1-1024 -r 500 -T 3.0
        """),
    )

    parser.add_argument(
        "-t", "--target",
        required=True,
        help="Target IP(s): single IP, CIDR, range (1.1.1.1-1.1.1.254), "
             "comma-separated mix, or hostname",
    )
    parser.add_argument(
        "-p", "--ports",
        required=True,
        help="Port(s): single (80), range (1-1024), list (22,80,443), "
             "or mixed (22,80,8000-9000)",
    )
    parser.add_argument(
        "--tcp",
        action="store_const",
        const="tcp",
        dest="protocol",
        default="tcp",
        help="TCP connect scan (default)",
    )
    parser.add_argument(
        "--udp",
        action="store_const",
        const="udp",
        dest="protocol",
        help="UDP scan",
    )
    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=500,
        help="Max concurrent connections (default: 500, max: 10000)",
    )
    parser.add_argument(
        "-r", "--rate",
        type=float,
        default=0,
        help="Max packets per second, 0 = unlimited (default: 0)",
    )
    parser.add_argument(
        "-T", "--timeout",
        type=float,
        default=2.0,
        help="Connection timeout in seconds (default: 2.0)",
    )
    parser.add_argument(
        "-o", "--output",
        help="Save results to file (CSV format)",
    )
    parser.add_argument(
        "-l", "--log",
        action="store_true",
        help="Save scan log to scan-YYYYMMDD-HHmmss.log",
    )

    return parser


def print_banner(targets, ports, protocol, workers, rate, timeout):
    """Print scan configuration banner."""
    print("=" * 56)
    print("  Port Scanner v1.0")
    print("=" * 56)
    print(f"  Targets:   {len(targets)} host(s)")
    print(f"  Ports:     {len(ports)} port(s)")
    print(f"  Protocol:  {protocol.upper()}")
    print(f"  Workers:   {workers}")
    print(f"  Rate:      {rate if rate > 0 else 'unlimited'} conn/s")
    print(f"  Timeout:   {timeout}s")
    print(f"  Total:     {len(targets) * len(ports):,} port(s) to scan")
    print("=" * 56)


def print_summary(stats):
    """Print scan results summary."""
    print()
    print("=" * 56)
    print("  Scan Complete")
    print("=" * 56)
    print(f"  Duration:    {stats.duration:.1f}s")
    print(f"  Scanned:     {stats.scanned:,} ports")
    print(f"  Open:        {stats.open}")
    if stats.closed:
        print(f"  Closed:      {stats.closed:,}")
    if stats.filtered:
        print(f"  Filtered:    {stats.filtered:,}")
    print("=" * 56)

    if stats.results:
        print()
        print("Open ports:")
        print("-" * 48)
        for r in stats.results:
            print(
                f"  {r.ip}:{r.port}/{r.protocol}{format_service(r.port)}"
            )


def save_log(targets, ports, protocol, workers, rate, timeout, stats):
    """Save scan report to a timestamped .log file."""
    ts = __import__("datetime").datetime.now().strftime("%Y%m%d-%H%M%S")
    path = f"scan-{ts}.log"
    with open(path, "w", encoding="utf-8") as f:
        f.write("=" * 56 + "\n")
        f.write("  Port Scanner v1.0\n")
        f.write("=" * 56 + "\n")
        f.write(f"  Targets:   {len(targets)} host(s)\n")
        f.write(f"  Ports:     {len(ports)} port(s)\n")
        f.write(f"  Protocol:  {protocol.upper()}\n")
        f.write(f"  Workers:   {workers}\n")
        f.write(f"  Rate:      {rate if rate > 0 else 'unlimited'} conn/s\n")
        f.write(f"  Timeout:   {timeout}s\n")
        f.write(f"  Total:     {len(targets) * len(ports):,} port(s) to scan\n")
        f.write("=" * 56 + "\n\n")
        f.write(f"  Duration:    {stats.duration:.1f}s\n")
        f.write(f"  Scanned:     {stats.scanned:,} ports\n")
        f.write(f"  Open:        {stats.open}\n")
        if stats.closed:
            f.write(f"  Closed:      {stats.closed:,}\n")
        if stats.filtered:
            f.write(f"  Filtered:    {stats.filtered:,}\n")
        if stats.results:
            f.write("\nOpen ports:\n")
            f.write("-" * 48 + "\n")
            for r in stats.results:
                f.write(
                    f"  {r.ip}:{r.port}/"
                    f"{r.protocol}{format_service(r.port)}\n"
                )
    return path


def save_csv(stats, path):
    """Save open port results to a CSV file."""
    import csv
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "port", "protocol", "state", "service"])
        for r in stats.results:
            writer.writerow([r.ip, r.port, r.protocol, r.state,
                             SERVICES.get(r.port, "")])


async def main_async(args):
    targets = parse_targets(args.target)
    ports = parse_ports(args.ports)

    print_banner(targets, ports, args.protocol, args.workers,
                 args.rate, args.timeout)
    print()

    scanner = Scanner(
        targets=targets,
        ports=ports,
        protocol=args.protocol,
        workers=args.workers,
        rate=args.rate,
        timeout=args.timeout,
    )

    try:
        stats = await scanner.run()
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return 1

    print_summary(stats)

    if args.log:
        try:
            log_path = save_log(targets, ports, args.protocol, args.workers,
                                args.rate, args.timeout, stats)
            print(f"\nLog saved to: {log_path}")
        except OSError as e:
            print(f"\nFailed to save log: {e}", file=sys.stderr)

    if args.output and stats.results:
        try:
            save_csv(stats, args.output)
            print(f"\nResults saved to: {args.output}")
        except OSError as e:
            print(f"\nFailed to save output: {e}")
            return 1

    return 0


def main():
    # Use SelectorEventLoop on Windows for better subprocess/compat
    # (ProactorEventLoop can have issues with some socket operations)
    if sys.platform == "win32":
        try:
            asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
        except AttributeError:
            pass

    parser = build_parser()
    args = parser.parse_args()

    exit_code = 1
    try:
        exit_code = asyncio.run(main_async(args))
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
    except Exception as e:
        print(f"Unexpected error: {e}", file=sys.stderr)
    finally:
        # Pause only when running interactively (double-click), not piped/GUI
        if sys.stdin.isatty():
            try:
                input("\nPress Enter to exit...")
            except (EOFError, KeyboardInterrupt):
                print()

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
