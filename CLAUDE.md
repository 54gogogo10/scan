# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Run

```bash
# Run directly (Python 3.8+ with tkinter)
python scan.py -t <targets> -p <ports>      # CLI
python scan-gui.py                           # GUI

# Build standalone .exe
build.bat    # Builds both: dist\scan.exe (CLI) and dist\scan-gui.exe (GUI)
```

No external pip packages are required — CLI uses stdlib only; GUI uses stdlib `tkinter`. PyInstaller is only needed for .exe packaging. Spec files are regenerated on each build via `--clean`.

**CLI interactive pause:** `scan.py` has a `finally` block that calls `input("\nPress Enter to exit...")` — but only when `sys.stdin.isatty()` is true (double-click or interactive terminal). This is skipped when output is piped, so the CLI can be used in scripts.

**Windows event loop:** Both `scan.py` and `scan-gui.py` select `WindowsSelectorEventLoopPolicy` because `ProactorEventLoop` (the Windows default) has issues with some socket operations.

## Architecture

```
scan.py                  # CLI entry point (argparse) + output formatting
scan-gui.py              # Python tkinter GUI — dark theme, EN/CN i18n, real-time output
scan-gui.ps1             # PowerShell Windows Forms GUI (legacy)
scanner/
  __init__.py            # Package exports (Scanner, ScanResult, SERVICES, format_service, __version__)
  targets.py             # IP/port range parser: CIDR, ranges, comma-separated, hostname resolution
  engine.py              # Async scan engine + SERVICES dict + RateLimiter
```

- **Target parsing** (`targets.py`): Accepts single IPs, CIDR blocks, hyphenated ranges, comma-separated lists, and DNS hostnames. Port parsing handles the same patterns. Both have a 100k-entry hard limit.
- **Rate limiter** (`engine.py`): `RateLimiter` is a separate token-bucket class using `asyncio.Lock` for thread safety. Acquired before each connection attempt. Rate of `0` disables limiting entirely.
- **Scan engine** (`engine.py`): `Scanner` class uses `asyncio.Semaphore` for concurrency and an optional `RateLimiter` for connection pacing. Defaults: 500 workers (clamped 1–10000), 2.0s timeout, unlimited rate. Supports callbacks (`on_open`, `on_progress`, `on_done`) — when None, prints to stdout (CLI mode); when set, the GUI receives results without printing. `cancel()` sets a `threading.Event` checked before each completed future, which triggers `t.cancel()` on all pending tasks.
- **TCP scan** (`_scan_tcp`): `asyncio.open_connection` — returns `open` on success, `closed` on `ConnectionRefusedError`, `filtered` on timeout/other errors.
- **UDP scan** (`_scan_udp`): Sends empty datagram via `socket.sendto`, waits for response via `loop.sock_recv`. Returns `open` if data received, `open|filtered` on timeout (no response doesn't mean closed), `closed` on `ConnectionRefusedError` (ICMP port unreachable).
- **Data types** (`engine.py`): `ScanResult` (ip, port, protocol, state), `ScanStats` (counts + duration + list of open ScanResults), `SERVICES` (well-known port → service name dict used by both CLI and GUI for display).

## GUI threading model

Scanner runs in a background thread with its own asyncio event loop (`asyncio.new_event_loop()`). Results communicated to the main thread via `queue.Queue`:

```
Background thread (asyncio)          Main thread (tkinter)
─────────────────────────────        ─────────────────────
Scanner.run() → callbacks →          queue.Queue  ←  _poll_queue() via root.after(100)
  _on_open / _on_progress /             ↓
  _on_done → result_queue.put()     _handle_msg() → update UI widgets
```

- **Callbacks** fire from the background thread; they push messages onto the queue, never touch tkinter widgets directly.
- **Polling** runs every 100ms on the main thread via `tkinter`'s `after()`.
- **Keyboard shortcuts**: F5 starts scan, Escape stops it.
- **i18n**: Two parallel dictionaries (`T["en"]`, `T["zh"]`) with identical keys. `_apply_language()` rewrites all widget text. Preset port lists are per-language.
- **Auto-save**: On scan completion, output text is automatically saved to `scan-YYYYMMDD-HHmmss.log`. If a CSV output path was configured, results are also auto-saved.

## PowerShell GUI (legacy)

```
scan-gui.ps1               # Windows Forms GUI — requires PS 5.1+, no external modules
```

Launches `dist\scan.exe` (preferred) or falls back to `scan.py` + Python. Prefer `scan-gui.py` or `scan-gui.exe` for new usage.

## Testing

```bash
# Quick smoketest (local open ports)
python scan.py -t 127.0.0.1 -p 22,80,135,443,445 -T 1.0

# Rate-limited
python scan.py -t 127.0.0.1 -p 1-100 -w 10 -r 50

# UDP
python scan.py -t 8.8.8.8 -p 53 --udp

# Export results (CSV)
python scan.py -t 192.168.1.0/24 -p 1-1024 -o results.csv

# Save scan log
python scan.py -t 192.168.1.0/24 -p 1-1024 -l
```
