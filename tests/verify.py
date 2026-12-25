"""End-to-end check of Micro-IDS: real server, real TCP requests.

Usage: python tests/verify.py      (exit code 0 when everything passes)
No dependency beyond requirements.txt. Everything stays on 127.0.0.1.
"""
import io
import os
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles

import micro_ids as ids
from rich.console import Console

# Free port and muted display: this tests detection, not rendering.
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    ids.PORT = s.getsockname()[1]
_muted = Console(file=io.StringIO())
_Live = ids.Live
ids.console = _muted
ids.Live = lambda *a, **k: _Live(*a, **{**k, "console": _muted})
ids.os.system = lambda *_: 0


def send(path):
    """Send one request, return (severity, message) of the event it created."""
    before = len(ids.recent_events)
    with socket.create_connection((ids.HOST, ids.PORT), timeout=3) as c:
        c.sendall(f"GET {path} HTTP/1.1\r\nHost: test\r\n\r\n".encode())
        c.recv(1024)
    deadline = time.time() + 2
    while len(ids.recent_events) == before and time.time() < deadline:
        time.sleep(0.01)
    return ids.recent_events[-1][2:4]


# (name, path, expected severity)
CASES = [
    ("normal traffic", "/accueil", "INFO"),
    ("plain SQLi", "/?q=SELECT+a+FROM+b", "CRITICAL"),
    ("SQLi OR 1=1, %20-encoded", "/?id=1%20OR%201=1", "CRITICAL"),
    ("SQLi OR 1=1, +-encoded", "/?id=1+OR+1=1", "CRITICAL"),
    ("plain path traversal", "/d?f=../../etc/passwd", "CRITICAL"),
    ("encoded path traversal", "/d?f=%2e%2e%2f%2e%2e%2fsecret", "CRITICAL"),
    ("double-encoded path traversal", "/d?f=%252e%252e%252fsecret", "CRITICAL"),
    ("recon .env", "/.env", "WARNING"),
    ("recon wp-admin", "/wp-admin/", "WARNING"),
    ("false positive: ordinary sentence", "/?q=selected+items+from+paris", "INFO"),
]


def main():
    threading.Thread(target=ids.start_ids, daemon=True).start()
    time.sleep(0.5)
    results = []

    for name, path, expected in CASES:
        ids.ip_history.clear()
        got, _ = send(path)
        results.append((name, expected, got))

    # Threshold: 5 requests tolerated, the 6th triggers.
    ids.ip_history.clear()
    sev = [send("/test")[0] for _ in range(6)]
    results.append(("brute force: first 5", "INFO", "INFO" if set(sev[:5]) == {"INFO"} else "WARNING"))
    results.append(("brute force: 6th request", "WARNING", sev[5]))

    # A critical attack must not be hidden by the brute-force alert.
    got, _ = send("/d?f=../../etc/passwd")
    results.append(("critical attack during brute force", "CRITICAL", got))

    # Text from the network must not break the display (Rich markup injection).
    ids.ip_history.clear()
    send("/[/foo]")
    try:
        Console(file=io.StringIO(), width=150).print(ids.generate_dashboard())
        got = "DISPLAYED"
    except Exception as e:
        got = type(e).__name__
    results.append(("hostile text in the dashboard", "DISPLAYED", got))
    ids.recent_events.clear()

    # Alerts are shown in English first, then in French.
    ids.ip_history.clear()
    send("/d?f=../../etc/passwd")
    screen = io.StringIO()
    Console(file=screen, width=80).print(ids.generate_dashboard())
    text = screen.getvalue()
    english, french = text.find("CRITICAL ALERT"), text.find("ALERTE MAXIMALE")
    results.append(("bilingual alert", True, 0 <= english < french and "/etc/passwd" in text[french:]))
    ids.recent_events.clear()

    # A later warning must not replace a critical alert in the banner.
    ids.ip_history.clear()
    send("/d?f=../../etc/passwd")
    send("/wp-admin/")
    screen = io.StringIO()
    Console(file=screen, width=100, height=30).print(ids.generate_dashboard())
    banner = screen.getvalue().split("SOC Alert Center")[-1]
    results.append(("critical alert stays in the banner", True, "CRITICAL ALERT" in banner and "/etc/passwd" in banner))
    ids.recent_events.clear()

    # In a small window full of long requests, the newest one is still visible.
    for i in range(10):
        ids.ip_history.clear()
        send(f"/last{i}?" + "a" * 300)
    screen = io.StringIO()
    Console(file=screen, width=80, height=24).print(ids.generate_dashboard())
    rows = [line for line in screen.getvalue().splitlines() if "/last9" in line]
    visible = bool(rows) and all(text in rows[0] for text in (*ids.recent_events[-1][:2], "INFO"))
    results.append(("newest request fully described in a small window", True, visible))
    ids.recent_events.clear()

    # A client that resets the connection must not kill the server.
    ids.ip_history.clear()
    c = socket.create_connection((ids.HOST, ids.PORT))
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("HH" if os.name == "nt" else "ii", 1, 0))
    c.close()
    time.sleep(0.3)
    try:
        got = send("/accueil")[0]
    except OSError:
        got = "SERVER DOWN"
    results.append(("client reset", "INFO", got))

    # A silent client must not block the others (keep this one last).
    ids.ip_history.clear()
    with socket.create_connection((ids.HOST, ids.PORT)):
        time.sleep(0.2)
        try:
            got = send("/accueil")[0]
        except OSError:
            got = "BLOCKED"
    results.append(("silent client connected", "INFO", got))

    ok = 0
    for name, expected, got in results:
        good = expected == got
        ok += good
        print(f"{'OK  ' if good else 'FAIL'} {name}: expected {expected}, got {got}")
    print(f"\nSCORE {ok}/{len(results)}")
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
