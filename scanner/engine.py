"""Async TCP/UDP port scanning engine with rate limiting."""

import asyncio
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

# Common well-known port → service name mapping
SERVICES: Dict[int, str] = {
    7: "echo",
    20: "FTP-data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP-server",
    68: "DHCP-client",
    69: "TFTP",
    80: "HTTP",
    88: "Kerberos",
    110: "POP3",
    111: "RPC",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-ns",
    138: "NetBIOS-dgm",
    139: "NetBIOS-ssn",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-trap",
    179: "BGP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    515: "LPD",
    554: "RTSP",
    587: "SMTP-submit",
    636: "LDAPS",
    873: "Rsync",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1194: "OpenVPN",
    1433: "MSSQL",
    1521: "Oracle",
    1701: "L2TP",
    1723: "PPTP",
    1883: "MQTT",
    2049: "NFS",
    2375: "Docker",
    2376: "Docker-TLS",
    3128: "Squid",
    3306: "MySQL",
    3389: "RDP",
    4500: "IPSec-NAT",
    5000: "UPnP",
    5060: "SIP",
    5432: "PostgreSQL",
    5672: "AMQP",
    5900: "VNC",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
    6379: "Redis",
    6443: "K8s-API",
    7077: "Spark",
    8000: "HTTP-alt",
    8080: "HTTP-proxy",
    8443: "HTTPS-alt",
    8888: "HTTP-alt2",
    9000: "SonarQube",
    9090: "Prometheus",
    9200: "Elasticsearch",
    9300: "Elasticsearch-node",
    11211: "Memcached",
    27017: "MongoDB",
    27018: "MongoDB-shard",
    27019: "MongoDB-config",
    50000: "SAP",
    50070: "HDFS",
}


def format_service(port: int) -> str:
    """Return ' (servicename)' for known ports, empty string otherwise."""
    svc = SERVICES.get(port)
    return f" ({svc})" if svc else ""


@dataclass
class ScanResult:
    ip: str
    port: int
    protocol: str
    state: str  # open, closed, filtered, open|filtered


@dataclass
class ScanStats:
    targets: int = 0
    ports: int = 0
    total: int = 0
    scanned: int = 0
    open: int = 0
    closed: int = 0
    filtered: int = 0
    duration: float = 0.0
    results: List[ScanResult] = field(default_factory=list)


class RateLimiter:
    """Token-bucket rate limiter for asyncio."""

    def __init__(self, rate: float):
        self.rate = rate
        self.tokens = rate
        self.updated_at = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self):
        if self.rate <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            elapsed = now - self.updated_at
            self.tokens = min(self.rate, self.tokens + elapsed * self.rate)
            self.updated_at = now
            if self.tokens < 1:
                await asyncio.sleep((1 - self.tokens) / self.rate)
                self.tokens = 0
            else:
                self.tokens -= 1


class Scanner:
    """Async port scanner with configurable concurrency and rate limiting.

    Usage:
        scanner = Scanner(
            targets=["192.168.1.1"],
            ports=list(range(1, 1025)),
            protocol="tcp",
            workers=500,
            rate=0,      # 0 = unlimited
            timeout=2.0, # seconds
        )
        stats = asyncio.run(scanner.run())
    """

    def __init__(
        self,
        targets: List[str],
        ports: List[int],
        protocol: str = "tcp",
        workers: int = 500,
        rate: float = 0,
        timeout: float = 2.0,
        on_open: Optional[Callable] = None,
        on_progress: Optional[Callable] = None,
        on_done: Optional[Callable] = None,
    ):
        if protocol not in ("tcp", "udp"):
            raise ValueError(f"Unsupported protocol: {protocol}. Use 'tcp' or 'udp'.")
        if not targets:
            raise ValueError("No targets specified.")
        if not ports:
            raise ValueError("No ports specified.")

        self.targets = targets
        self.ports = ports
        self.protocol = protocol
        self.workers = max(1, min(workers, 10000))
        self.rate = rate
        self.timeout = timeout
        self.on_open = on_open
        self.on_progress = on_progress
        self.on_done = on_done
        self._cancel = threading.Event()
        self._progress_line = False

    def cancel(self):
        """Signal a running scan to stop."""
        self._cancel.set()

    async def _cancelled(self):
        """Check cancel flag; raise if set."""
        if self._cancel.is_set():
            raise asyncio.CancelledError("Scan cancelled by user")

    async def run(self) -> ScanStats:
        """Execute the scan and return statistics with results."""
        stats = ScanStats(
            targets=len(self.targets),
            ports=len(self.ports),
            total=len(self.targets) * len(self.ports),
        )

        semaphore = asyncio.Semaphore(self.workers)
        rate_limiter = RateLimiter(self.rate) if self.rate > 0 else None
        scanned = 0
        open_results: List[ScanResult] = []

        total = stats.total
        use_stdout = self.on_open is None

        async def scan_one(ip: str, port: int) -> ScanResult:
            nonlocal scanned
            try:
                async with semaphore:
                    if rate_limiter:
                        await rate_limiter.acquire()

                    result = (
                        await self._scan_tcp(ip, port)
                        if self.protocol == "tcp"
                        else await self._scan_udp(ip, port)
                    )

                    scanned += 1
                    if result.state == "open":
                        open_results.append(result)
                        if self.on_open:
                            self.on_open(result)
                        else:
                            if self._progress_line:
                                print()
                                self._progress_line = False
                            print(
                                f"[OPEN] {result.ip}:{result.port}/"
                                f"{result.protocol}{format_service(port)}"
                            )
                    elif scanned % 1000 == 0 or scanned == total:
                        pct = 100 * scanned / total
                        if self.on_progress:
                            self.on_progress(scanned, total, len(open_results))
                        else:
                            self._progress_line = (scanned < total)
                            print(
                                f"\r[SCAN] {scanned}/{total} ({pct:.1f}%) | "
                                f"open: {len(open_results)}",
                                end="" if scanned < total else "\n",
                                flush=True,
                            )
                    return result
            except asyncio.CancelledError:
                raise
            except Exception:
                scanned += 1
                return ScanResult(ip, port, self.protocol, "filtered")

        start_time = time.monotonic()

        # Build all coroutines as tasks so we can cancel them
        coros = [
            scan_one(ip, port) for ip in self.targets for port in self.ports
        ]

        try:
            if coros:
                tasks = [asyncio.ensure_future(c) for c in coros]
                for fut in asyncio.as_completed(tasks):
                    try:
                        await self._cancelled()
                        result = await fut
                    except asyncio.CancelledError:
                        for t in tasks:
                            t.cancel()
                        break
                    if result.state == "open":
                        stats.open += 1
                    elif result.state == "closed":
                        stats.closed += 1
                    else:
                        stats.filtered += 1
        except (asyncio.CancelledError, KeyboardInterrupt):
            pass

        stats.scanned = scanned
        stats.duration = time.monotonic() - start_time
        stats.results = open_results

        if self.on_done:
            self.on_done(stats)

        return stats

    async def _scan_tcp(self, ip: str, port: int) -> ScanResult:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port), timeout=self.timeout
            )
            writer.close()
            await writer.wait_closed()
            return ScanResult(ip, port, "tcp", "open")
        except asyncio.TimeoutError:
            return ScanResult(ip, port, "tcp", "filtered")
        except ConnectionRefusedError:
            return ScanResult(ip, port, "tcp", "closed")
        except OSError:
            return ScanResult(ip, port, "tcp", "filtered")

    async def _scan_udp(self, ip: str, port: int) -> ScanResult:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            sock.sendto(b"", (ip, port))
            await asyncio.wait_for(
                loop.sock_recv(sock, 2048), timeout=self.timeout
            )
            return ScanResult(ip, port, "udp", "open")
        except asyncio.TimeoutError:
            return ScanResult(ip, port, "udp", "open|filtered")
        except ConnectionRefusedError:
            return ScanResult(ip, port, "udp", "closed")
        except OSError:
            return ScanResult(ip, port, "udp", "filtered")
        finally:
            sock.close()
