"""IP address and port range parsing."""

import ipaddress
import socket
from typing import List


def parse_targets(target_str: str) -> List[str]:
    """Parse target specification into a list of IP addresses.

    Supports:
      - Single IP:      192.168.1.1
      - CIDR notation:  192.168.1.0/24
      - IP range:       192.168.1.1-192.168.1.254
      - Comma-separated mix of the above
      - Hostname:       example.com  (resolved via DNS)
    """
    ips: List[str] = []
    for part in target_str.split(","):
        part = part.strip()
        if not part:
            continue

        if "/" in part:
            net = ipaddress.ip_network(part, strict=False)
            ips.extend(str(ip) for ip in net.hosts())
        elif "-" in part:
            start_str, end_str = part.split("-", 1)
            start_str, end_str = start_str.strip(), end_str.strip()
            ips.extend(_ip_range(start_str, end_str))
        else:
            ips.extend(_resolve(part.strip()))

    # Deduplicate while preserving order
    seen = set()
    unique = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            unique.append(ip)
    return unique


def _ip_range(start: str, end: str) -> List[str]:
    start_int = int(ipaddress.IPv4Address(start))
    end_int = int(ipaddress.IPv4Address(end))
    if end_int < start_int:
        raise ValueError(f"Invalid IP range: {start}-{end}")
    step = 1
    if end_int - start_int > 100000:
        raise ValueError(
            f"IP range too large ({end_int - start_int + 1} addresses). "
            f"Use CIDR notation for large ranges."
        )
    return [str(ipaddress.IPv4Address(i)) for i in range(start_int, end_int + 1, step)]


def _resolve(host: str) -> List[str]:
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        addrs = socket.getaddrinfo(host, None, socket.AF_INET)
        return list(set(a[4][0] for a in addrs))
    except socket.gaierror:
        raise ValueError(f"Cannot resolve hostname: {host}")


def parse_ports(port_str: str) -> List[int]:
    """Parse port specification into a sorted list of port numbers.

    Supports:
      - Single port:  80
      - Range:        1-1024
      - List:         22,80,443
      - Mixed:        22,80,443,8000-9000
    """
    ports: set[int] = set()
    for part in port_str.split(","):
        part = part.strip()
        if not part:
            continue

        if "-" in part:
            start_str, end_str = part.split("-", 1)
            start, end = int(start_str.strip()), int(end_str.strip())
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ValueError(f"Port out of valid range (1-65535): {part}")
            if end < start:
                raise ValueError(f"Invalid port range: {part}")
            total = end - start + 1
            if total > 100000:
                raise ValueError(
                    f"Port range too large ({total} ports). "
                    f"Limit to 100000 ports per scan."
                )
            ports.update(range(start, end + 1))
        else:
            port = int(part.strip())
            if not 1 <= port <= 65535:
                raise ValueError(f"Port out of valid range (1-65535): {part}")
            ports.add(port)

    return sorted(ports)
