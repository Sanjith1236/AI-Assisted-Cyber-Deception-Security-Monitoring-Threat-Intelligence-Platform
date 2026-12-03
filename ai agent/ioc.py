"""IOC extraction from attacker events + Cowrie JSONL logs (stdlib-only).

Categories: urls, domains, ips (contacted by attackers), payload_paths,
credentials, dropped_files (url + sha256), ssh_banners.
Deterministic; each entry: value/count/ips/last_seen/sample.
"""
import glob
import ipaddress
import json
import os
import re
import time
from pathlib import Path
from urllib.parse import urlparse

STATE_DIR = Path(os.environ.get("STATE_DIR", "/var/lib/agent"))
ATTACKER_DIR = STATE_DIR / "attackers"
COWRIE_DIR = Path(os.environ.get("COWRIE_LOG_DIR", "/var/log/cowrie"))
MAX_ITEMS = 500
MAX_EVENTS_PER_FILE = 200000

URL_RE = re.compile(r"(?:https?|ftp)://[^\s'\"<>\\)]+", re.I)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    r"(?:com|net|org|ru|cn|xyz|top|info|biz|io|su|tk|cc|pw|onion|sh|py|exe|zip|gz|apk|php|html?)\b",
    re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PATH_RE = re.compile(r"(?:/tmp|/var/tmp|/dev/shm)/[A-Za-z0-9._\-]{2,80}")

NOISE_DOMAINS = {
    "ubuntu.com", "debian.org", "kernel.org", "gnu.org", "python.org",
    "pypi.org", "microsoft.com", "windows.com", "example.com",
    "logitrans.example", "localhost",
}
NOISE_IPS = {"0.0.0.0", "1.2.3.4", "255.255.255.255", "127.0.0.1"}


class _Bucket:
    def __init__(self, kind):
        self.kind = kind
        self.items = {}

    def add(self, value, ip="", ts="", sample=""):
        if not value:
            return
        value = str(value).strip()[:300]
        e = self.items.get(value)
        if e is None:
            if len(self.items) >= MAX_ITEMS:
                return
            e = {"value": value, "count": 0, "ips": set(), "last_seen": "",
                 "sample": ""}
            self.items[value] = e
        e["count"] += 1
        if ip:
            e["ips"].add(ip)
        if ts and ts > e["last_seen"]:
            e["last_seen"] = ts
        if sample and not e["sample"]:
            e["sample"] = str(sample)[:200]

    def sorted_list(self):
        out = []
        for e in sorted(self.items.values(), key=lambda x: -x["count"]):
            out.append({"value": e["value"], "count": e["count"],
                        "ips": sorted(e["ips"])[:8],
                        "last_seen": e["last_seen"],
                        "sample": e["sample"]})
        return out


def _clean_url(u):
    return u.rstrip(".,;:!?)\"'")


def _domain_noise(d):
    d = d.lower().rstrip(".")
    if d in NOISE_DOMAINS:
        return True
    for n in NOISE_DOMAINS:
        if d.endswith("." + n):
            return True
    return False


def _valid_public_ip(ip):
    if ip in NOISE_IPS:
        return False
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _cmd_iocs(text, src_ip, ts, buckets, attacker_ips):
    if not text:
        return
    for m in URL_RE.finditer(text):
        u = _clean_url(m.group(0))
        buckets["urls"].add(u, src_ip, ts, text)
        try:
            host = (urlparse(u).hostname or "").lower()
        except Exception:
            host = ""
        if host and not _domain_noise(host):
            buckets["domains"].add(host, src_ip, ts, text)
    for m in DOMAIN_RE.finditer(text):
        d = m.group(0).lower().rstrip(".")
        if not _domain_noise(d):
            buckets["domains"].add(d, src_ip, ts, text)
    for m in IPV4_RE.finditer(text):
        ip = m.group(0)
        if _valid_public_ip(ip) and ip != src_ip and ip not in attacker_ips:
            buckets["ips"].add(ip, src_ip, ts, text)
    for m in PATH_RE.finditer(text):
        buckets["payload_paths"].add(m.group(0), src_ip, ts, text)


def _cred_iocs(username, password, src_ip, ts, source, buckets):
    if username is None and password is None:
        return
    u = str(username) if username is not None else ""
    p = str(password) if password is not None else ""
    if not u and not p:
        return
    buckets["credentials"].add("%s:%s" % (u, p), src_ip, ts, source)


def _read_jsonl(path, limit=MAX_EVENTS_PER_FILE):
    try:
        f = open(path, "r", encoding="utf-8", errors="replace")
    except OSError:
        return
    with f:
        for i, line in enumerate(f):
            if i >= limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except Exception:
                continue


def build_iocs(days=0):
    buckets = {k: _Bucket(k) for k in (
        "urls", "domains", "ips", "payload_paths", "credentials",
        "dropped_files", "ssh_banners")}
    now_ms = int(time.time() * 1000)
    cutoff = now_ms - days * 86400 * 1000 if days > 0 else 0
    attackers_scanned = 0
    events_scanned = 0

    attacker_ips = set()
    try:
        attacker_ips = {p.name for p in ATTACKER_DIR.iterdir() if p.is_dir()}
    except OSError:
        pass

    # --- agent attacker events ------------------------------------------------
    try:
        dirs = sorted(p for p in ATTACKER_DIR.iterdir() if p.is_dir())
    except OSError:
        dirs = []
    for d in dirs:
        attackers_scanned += 1
        for e in _read_jsonl(d / "events.jsonl"):
            if cutoff and int(e.get("ts_ms", 0) or 0) < cutoff:
                continue
            events_scanned += 1
            t = e.get("type", "")
            ts = e.get("ts", "")
            ip = e.get("ip", "") or d.name
            if t == "cmd":
                _cmd_iocs(e.get("cmd", ""), ip, ts, buckets, attacker_ips)
            elif t == "auth":
                _cred_iocs(e.get("username"), e.get("password"), ip, ts,
                           "agent-auth", buckets)

    # --- cowrie JSONL logs ----------------------------------------------------
    cowrie_files = []
    if COWRIE_DIR.is_dir():
        cowrie_files = sorted(glob.glob(str(COWRIE_DIR / "cowrie.json*")),
                              reverse=True)
    for path in cowrie_files:
        for e in _read_jsonl(path):
            eid = e.get("eventid", "")
            ts = str(e.get("timestamp", ""))[:19]
            ip = e.get("src_ip", "")
            if cutoff and ts:
                try:
                    t_ms = int(time.mktime(time.strptime(ts, "%Y-%m-%dT%H:%M:%S"))
                               * 1000)
                    if t_ms < cutoff:
                        continue
                except ValueError:
                    pass
            events_scanned += 1
            if eid in ("cowrie.login.success", "cowrie.login.failed"):
                _cred_iocs(e.get("username"), e.get("password"), ip, ts,
                           "cowrie-ssh", buckets)
            elif eid == "cowrie.command.input":
                _cmd_iocs(e.get("input", ""), ip, ts, buckets, attacker_ips)
            elif "file_download" in eid:
                url = _clean_url(str(e.get("url", "")))
                sha = str(e.get("sha256", "") or e.get("shasum", "") or "")
                outfile = str(e.get("outfile", ""))
                buckets["dropped_files"].add(
                    "%s sha256=%s outfile=%s" % (url, sha or "?", outfile or "?"),
                    ip, ts, url)
                if url:
                    buckets["urls"].add(url, ip, ts, url)
            elif eid == "cowrie.client.version":
                ver = str(e.get("version", ""))
                if ver.startswith("SSH-"):
                    buckets["ssh_banners"].add(ver, ip, ts, ver)

    out = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "window_days": days,
           "attackers_scanned": attackers_scanned,
           "events_scanned": events_scanned,
           "cowrie_files": len(cowrie_files)}
    for k, b in buckets.items():
        out[k] = b.sorted_list()
    out["totals"] = {k: len(out[k]) for k in buckets}
    return out


def summarize(days=0, top=5):
    """Compact IOC summary for embedding into aggregate reports."""
    r = build_iocs(days=days)
    return {
        "totals": r["totals"],
        "top_urls": [x["value"] for x in r["urls"][:top]],
        "top_domains": [x["value"] for x in r["domains"][:top]],
        "top_credentials": [x["value"] for x in r["credentials"][:top]],
        "top_files": [x["value"] for x in r["dropped_files"][:top]],
    }
