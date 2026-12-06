#!/usr/bin/env python3
"""SYN-scan log forwarder for the honeypot.

Runs on the SERVER HOST as a systemd service. Reads the kernel ring buffer
(/dev/kmsg) for iptables LOG entries with prefix "HONEYPOT-SYN:" (written by
the honeypot-fw.sh INPUT-chain rule), parses the source IP and destination
port, filters out connections to open honeypot services (those are already
captured by cowrie/Apache/MySQL), and POSTs scan events to the AI agent's
/ingest endpoint.

Only SYN packets to CLOSED ports are forwarded - open-port connections
generate duplicate events with cowrie's own logs.

Stdlib only - no pip install needed.

Env:
    SCAN_AGENT_URL  agent ingest URL (default http://127.0.0.1:9000/ingest)
    SCAN_KMSG       kernel msg source (default /dev/kmsg)
    SCAN_LOG        optional log file for debugging (default none)
"""
import json
import os
import re
import time
from urllib.request import urlopen, Request

AGENT_URL = os.environ.get("SCAN_AGENT_URL", "http://127.0.0.1:9000/ingest")
KMSG_PATH = os.environ.get("SCAN_KMSG", "/dev/kmsg")
DEBUG_LOG = os.environ.get("SCAN_LOG", "")

# Ports that are intentionally open honeypot services - skip these
# (cowrie/Apache/MySQL already log connections to them).
OPEN_PORTS = set()
for p in os.environ.get(
        "SCAN_SKIP_PORTS",
        "22,2222,3306,5000,8080,8099,9000,11434,80,443").split(","):
    p = p.strip()
    if p.isdigit():
        OPEN_PORTS.add(int(p))

# iptables LOG format (after syslog prefix):
#   HONEYPOT-SYN: IN=eth0 OUT= MAC=... SRC=192.168.1.28 DST=192.168.1.4 \
#   PROTO=TCP SPT=54321 DPT=9999 WINDOW=1024 SYN
_SRC_RE = re.compile(r"\bSRC=(\d{1,3}(?:\.\d{1,3}){3})\b")
_DPT_RE = re.compile(r"\bDPT=(\d{1,5})\b")
_PROTO_RE = re.compile(r"\bPROTO=(\w+)\b")

_last_warn = 0.0


def _warn(msg):
    global _last_warn
    now = time.time()
    if now - _last_warn > 60:
        print("[scan-forwarder] %s" % msg, flush=True)
        _last_warn = now


def _forward(ip, port, proto):
    payload = json.dumps({
        "ip": ip,
        "type": "scan",
        "port": port,
        "proto": proto.lower(),
        "detail": "SYN probe to closed port %d" % port,
    }).encode("utf-8")
    req = Request(AGENT_URL, data=payload,
                  headers={"Content-Type": "application/json"})
    try:
        with urlopen(req, timeout=3.0) as resp:
            resp.read()
    except Exception as exc:
        _warn("forward failed for %s:%s - %s" % (ip, port, exc))


def _parse_kmsg_line(line):
    """Parse one /dev/kmsg line. Returns (ip, port, proto) or None."""
    if "HONEYPOT-SYN:" not in line:
        return None
    m_src = _SRC_RE.search(line)
    m_dpt = _DPT_RE.search(line)
    m_proto = _PROTO_RE.search(line)
    if not m_src or not m_dpt:
        return None
    ip = m_src.group(1)
    port = int(m_dpt.group(1))
    proto = m_proto.group(1).lower() if m_proto else "tcp"
    # Skip open honeypot service ports (already logged by the service)
    if port in OPEN_PORTS:
        return None
    # Skip loopback / link-local
    if ip.startswith(("127.", "169.254.")):
        return None
    return ip, port, proto


def main():
    print("[scan-forwarder] starting, agent=%s kmsg=%s skip=%s" % (
        AGENT_URL, KMSG_PATH, sorted(OPEN_PORTS)), flush=True)
    try:
        f = open(KMSG_PATH, "r", encoding="utf-8", errors="replace")
    except OSError as exc:
        print("[scan-forwarder] cannot open %s: %s" % (KMSG_PATH, exc),
              flush=True)
        return 1
    for line in f:
        parsed = _parse_kmsg_line(line)
        if parsed is None:
            continue
        ip, port, proto = parsed
        if DEBUG_LOG:
            try:
                with open(DEBUG_LOG, "a", encoding="utf-8") as dl:
                    dl.write("%s %s:%s/%s\n" % (
                        time.strftime("%Y-%m-%dT%H:%M:%S"), ip, port, proto))
            except OSError:
                pass
        _forward(ip, port, proto)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
