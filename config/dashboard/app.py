from flask import Flask, jsonify, request, render_template
import json, os, glob, re, threading, time, urllib.request, urllib.parse

app = Flask(__name__)
LOG_DIR = os.environ.get("LOG_DIR", "/app/logs")
AGENT_URL = os.environ.get("AGENT_URL", "http://ai-agent:9000")
GEO_NEG_TTL = 30

GEO_MEM = {}
GEO_NEG = {}
GEO_LOCK = threading.Lock()


def _geo_unknown(status):
    return {"status": status, "country": "Unknown", "country_code": "",
            "city": "", "region": "", "latitude": 0.0, "longitude": 0.0,
            "timezone": "UTC", "source": "none"}

def geo_peek(ip):
    with GEO_LOCK:
        hit = GEO_MEM.get(ip)
        if hit is not None:
            return hit
        if ip in GEO_NEG and time.time() - GEO_NEG[ip] < GEO_NEG_TTL:
            return _geo_unknown("unknown")
    return None


def geo_for(ip):
    hit = geo_peek(ip)
    if hit is not None:
        return hit
    url = AGENT_URL.rstrip("/") + "/geo?ip=" + urllib.parse.quote(ip)
    try:
        with urllib.request.urlopen(url, timeout=4) as fh:
            res = json.load(fh)
        if not isinstance(res, dict) or "status" not in res:
            res = _geo_unknown("unavailable")
    except Exception:
        res = _geo_unknown("unavailable")
    status = res.get("status")
    with GEO_LOCK:
        if status in ("ok", "local", "reserved", "invalid"):
            GEO_MEM[ip] = res
        else:
            GEO_NEG[ip] = time.time()
    return res


ALERT_PATTERNS = [
    ("canary", re.compile(
        r"^\[(?P<ts>[^\]]+)\] CANARY HIT: IP=(?P<ip>\S+) URI=(?P<uri>\S+) UA=(?P<ua>.*)$")),
    ("api", re.compile(
        r"^\[(?P<ts>[^\]]+)\] API (?:ACCESS|TRACKING): (?P<ip>\S+) accessed (?P<rest>.*)$")),
]


def _parse_alert_file(path, kind, pattern):
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = pattern.search(line.rstrip("\n"))
                if m:
                    d = m.groupdict()
                    out.append({"ts": d["ts"], "ip": d["ip"], "type": kind,
                                "detail": d.get("uri") or d.get("rest") or "",
                                "ua": d.get("ua") or ""})
    except FileNotFoundError:
        pass
    return out

STARTUP_KEYWORDS = ["Reading configuration", "Python Version", "Twisted Version", "Cowrie Version", "Sensor UUID", "Loaded output engine", "starting up", "reactor class", "Starting factory", "Ready to accept"]

def is_useful_cowrie_entry(entry):
    msg = entry.get("message", "") or entry.get("raw", "")
    eventid = entry.get("eventid", "")
    if eventid:
        return True
    for kw in STARTUP_KEYWORDS:
        if kw in msg:
            return False
    return True


def is_login_attempt(entry):
    """True only for real login attempts. Excludes session.connect (which
    the dashboard's own service-health TCP checks generate every 30s)."""
    return entry.get("eventid", "") in ("cowrie.login.success",
                                        "cowrie.login.failed")


def cowrie_log_files():
    """Current + rotated cowrie JSON logs. Login attempts only survive in
    rotated files after cowrie's daily rotation, so both must be read."""
    out = []
    for d in [os.path.join(LOG_DIR, "cowrie"), os.path.join(LOG_DIR, "json")]:
        out.extend(sorted(glob.glob(os.path.join(d, "cowrie.json"))))
        out.extend(sorted(glob.glob(os.path.join(d, "cowrie.json.*"))))
    return [f for f in out if os.path.exists(f)]


def count_cowrie_logins():
    """Total real login attempts across current + rotated cowrie logs."""
    n = 0
    for f in cowrie_log_files():
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or "cowrie.login" not in line:
                        continue
                    try:
                        if is_login_attempt(json.loads(line)):
                            n += 1
                    except Exception:
                        pass
        except OSError:
            pass
    return n

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/logs")
def get_logs():
    service = request.args.get("service", "all")
    limit = int(request.args.get("limit", 100))
    logs = []

    if service in ("all", "cowrie"):
        for f in [os.path.join(LOG_DIR, "cowrie", "cowrie.json"), os.path.join(LOG_DIR, "json", "cowrie.json")]:
            if os.path.exists(f):
                try:
                    with open(f) as fh:
                        for line in fh:
                            line = line.strip()
                            if line:
                                try:
                                    entry = json.loads(line)
                                    entry["service"] = "cowrie"
                                    if is_useful_cowrie_entry(entry):
                                        logs.append(entry)
                                except:
                                    pass
                except:
                    pass

    if service in ("all", "wordpress"):
        for f in [os.path.join(LOG_DIR, "json", "wordpress.json"), os.path.join(LOG_DIR, "wordpress", "access.log")]:
            if os.path.exists(f):
                try:
                    with open(f) as fh:
                        for line in fh:
                            line = line.strip()
                            if line:
                                try:
                                    entry = json.loads(line)
                                    entry["service"] = "wordpress"
                                    logs.append(entry)
                                except:
                                    pass
                except:
                    pass

    if service in ("all", "mysql"):
        for f in glob.glob(os.path.join(LOG_DIR, "json", "mysql*.json")):
            if os.path.exists(f):
                try:
                    with open(f) as fh:
                        for line in fh:
                            line = line.strip()
                            if line:
                                try:
                                    entry = json.loads(line)
                                    entry["service"] = "mysql"
                                    logs.append(entry)
                                except:
                                    pass
                except:
                    pass

    if service in ("all", "docker-api"):
        for f in glob.glob(os.path.join(LOG_DIR, "json", "docker-api*.json")):
            if os.path.exists(f):
                try:
                    with open(f) as fh:
                        for line in fh:
                            line = line.strip()
                            if line:
                                try:
                                    entry = json.loads(line)
                                    entry["service"] = "docker-api"
                                    logs.append(entry)
                                except:
                                    pass
                except:
                    pass

    return jsonify(logs[-limit:])

@app.route("/api/stats")
def stats():
    result = {}

    cowrie_count = 0
    for f in [os.path.join(LOG_DIR, "cowrie", "cowrie.json"), os.path.join(LOG_DIR, "json", "cowrie.json")]:
        if os.path.exists(f):
            try:
                with open(f) as fh:
                    for line in fh:
                        line = line.strip()
                        if line:
                            try:
                                entry = json.loads(line)
                                if is_useful_cowrie_entry(entry):
                                    cowrie_count += 1
                            except:
                                pass
            except:
                pass
    result["cowrie"] = cowrie_count

    wp_count = 0
    for f in [os.path.join(LOG_DIR, "json", "wordpress.json"), os.path.join(LOG_DIR, "wordpress", "access.log")]:
        if os.path.exists(f):
            try:
                with open(f) as fh:
                    wp_count += sum(1 for _ in fh)
            except:
                pass
    result["wordpress"] = wp_count

    for service in ["mysql", "docker-api"]:
        count = 0
        for f in glob.glob(os.path.join(LOG_DIR, "json", f"{service}*.json")):
            if os.path.exists(f):
                try:
                    with open(f) as fh:
                        count += sum(1 for _ in fh)
                except:
                    pass
        result[service] = count

    return jsonify(result)

@app.route("/api/alerts")
def alerts():
    try:
        limit = min(int(request.args.get("limit", 200)), 500)
    except ValueError:
        limit = 200
    items = _parse_alert_file(os.path.join(LOG_DIR, "canary-access.log"),
                              *ALERT_PATTERNS[0])
    items += _parse_alert_file(os.path.join(LOG_DIR, "api-access.log"),
                               *ALERT_PATTERNS[1])
    items.sort(key=lambda a: a["ts"], reverse=True)
    items = items[:limit]

    deadline = time.monotonic() + 4.0
    spent = 0
    for a in items:
        cached = geo_peek(a["ip"])
        if cached is not None:
            a["geo"] = cached
            continue
        if spent >= 8 or time.monotonic() > deadline:
            a["geo"] = {"status": "pending", "country": "...", "city": ""}
            continue
        spent += 1
        a["geo"] = geo_for(a["ip"])
    return jsonify({"alerts": items, "geo_lookup_spent": spent})


# ------------------------------------------------- Phase 5: attacker intel

def _agent_get(path, timeout=6):
    url = AGENT_URL.rstrip("/") + path
    try:
        with urllib.request.urlopen(url, timeout=timeout) as fh:
            return json.load(fh), None
    except Exception as exc:
        return None, str(exc)


@app.route("/api/attackers")
def api_attackers():
    """Known attackers with meta + geo (5.1)."""
    data, err = _agent_get("/attackers")
    if data is None:
        return jsonify({"attackers": [], "error": err or "agent unreachable"})
    attackers = data.get("attackers", [])
    deadline = time.monotonic() + 3.0
    for a in attackers:
        g = a.get("geo")
        if isinstance(g, dict) and g.get("status") in ("ok", "local",
                                                       "reserved", "invalid"):
            continue
        if time.monotonic() > deadline:
            a["geo"] = geo_peek(a["ip"]) or {"status": "pending",
                                             "country": "...", "city": ""}
            continue
        a["geo"] = geo_for(a["ip"])
    return jsonify({"attackers": attackers, "now_ms": data.get("now_ms")})


@app.route("/api/live")
def api_live():
    """Merged live shell event feed (5.2). Cursor: after=ts_ms."""
    after = request.args.get("after", "0")
    limit = request.args.get("limit", "150")
    ip = request.args.get("ip", "")
    path = "/feed?after=%s&limit=%s" % (after, limit)
    if ip:
        path += "&ip=" + urllib.parse.quote(ip)
    data, err = _agent_get(path, timeout=5)
    if data is None:
        return jsonify({"events": [], "error": err or "agent unreachable"})
    return jsonify(data)


@app.route("/api/attackers/<ip>/report")
def api_report(ip):
    """Incident report for one attacker (5.4)."""
    data, err = _agent_get("/report?ip=" + urllib.parse.quote(ip), timeout=30)
    if data is None:
        return jsonify({"error": err or "agent unreachable", "ip": ip}), 502
    if "error" in data:
        return jsonify(data), 404
    return jsonify(data)


@app.route("/api/attackers/<ip>/events")
def api_attacker_events(ip):
    """Quick peek: recent events (cmds, scans, logins) for one attacker."""
    limit = min(int(request.args.get("limit", 200)), 1000)
    evs = _agent_events(ip, limit=limit)
    geo, _ = _agent_get("/geo?ip=" + urllib.parse.quote(ip), timeout=6)
    return jsonify({"ip": ip, "events": evs, "count": len(evs),
                    "geo": geo or {}})


def _ua_browser(ua):
    ua = ua or ""
    rules = [
        ("Edg", "Edge"), ("OPR", "Opera"), ("Chrome", "Chrome"),
        ("Firefox", "Firefox"), ("Safari", "Safari"),
        ("curl", "curl"), ("Wget", "wget"), ("python", "python"),
        ("Go-http", "Go client"), ("sqlmap", "sqlmap"), ("nikto", "Nikto"),
        ("wpscan", "WPScan"), ("masscan", "masscan"), ("nmap", "Nmap"),
        ("zgrab", "zgrab"), ("libwww", "libwww"), ("scrapy", "Scrapy"),
        ("HeadlessChrome", "Headless Chrome"),
    ]
    for key, name in rules:
        if key.lower() in ua.lower():
            return name
    return ua[:40] or "unknown"


def _ua_os(ua):
    ua = ua or ""
    rules = [
        ("Windows NT 10", "Windows 10/11"), ("Windows", "Windows"),
        ("Android", "Android"), ("iPhone|iPad|iOS", "iOS"),
        ("Mac OS X", "macOS"), ("Linux", "Linux"),
        ("CrOS", "ChromeOS"),
    ]
    for key, name in rules:
        if "|" in key:
            if any(k in ua for k in key.split("|")):
                return name
        elif key in ua:
            return name
    return ""


_fp_geo_cache = {}


def _fp_geo(ip):
    if ip in _fp_geo_cache:
        return _fp_geo_cache[ip]
    g, _ = _agent_get("/geo?ip=" + urllib.parse.quote(ip), timeout=6)
    g = g or {}
    if len(_fp_geo_cache) > 5000:
        _fp_geo_cache.clear()
    _fp_geo_cache[ip] = {
        "country": g.get("country", ""),
        "as_org": g.get("as_org", ""),
        "net_type": g.get("net_type", ""),
    }
    return _fp_geo_cache[ip]


@app.route("/api/fp")
def api_fp():
    """Browser fingerprint records collected by the wp beacon (fp.php)."""
    limit = min(int(request.args.get("limit", 200)), 500)
    lines = []
    base = os.path.join(LOG_DIR, "wordpress", "fp.jsonl")
    for p in (base + ".old", base):
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                lines.extend(fh.readlines())
        except OSError:
            pass
    rows = []
    for ln in lines[-limit:]:
        ln = ln.strip()
        if not ln:
            continue
        try:
            rec = json.loads(ln)
        except Exception:
            continue
        d = rec.get("d") or {}
        ua = rec.get("ua", "")
        row = {
            "ts": rec.get("ts", ""),
            "ip": rec.get("ip", ""),
            "browser": _ua_browser(ua),
            "os": _ua_os(ua),
            "tz": d.get("tz", ""),
            "lang": d.get("lang", ""),
            "screen": ("%sx%s" % (d.get("sw"), d.get("sh"))
                       if d.get("sw") else ""),
            "gpu": (d.get("gpu") or "")[:70],
            "fp": d.get("fp", ""),
            "mobile": bool(int(d.get("touch") or 0) > 0),
        }
        row.update(_fp_geo(row["ip"]))
        rows.append(row)
    rows.reverse()
    return jsonify({"rows": rows, "count": len(rows)})


# ------------------------------------------------- Sentinel dashboard API

def _read_jsonl_events(attacker_dir, cap=5000):
    """Read events.jsonl for one attacker, return list of parsed events."""
    out = []
    p = os.path.join(attacker_dir, "events.jsonl")
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    continue
    except OSError:
        pass
    return out[-cap:]


def _all_attackers_dirs():
    """List all attacker directories under STATE_DIR/attackers."""
    base = os.environ.get("AGENT_STATE", "/app/state") + "/attackers"
    # fallback: try the docker-mounted path
    if not os.path.isdir(base):
        base = "/var/lib/agent/attackers"
    if not os.path.isdir(base):
        return []
    try:
        return [d for d in os.listdir(base)
                if os.path.isdir(os.path.join(base, d))]
    except OSError:
        return []


def _agent_events(ip, limit=500):
    """Fetch events for one attacker via the agent /feed API."""
    data, err = _agent_get("/feed?ip=%s&limit=%d" % (
        urllib.parse.quote(ip), limit), timeout=6)
    if data is None:
        return []
    return data.get("events", [])


@app.route("/api/summary")
def api_summary():
    """KPI summary: counts by service + event type breakdown + trends."""
    # Raw log counts (existing sources)
    cowrie_count = count_cowrie_logins()
    wp_count = 0
    for f in [os.path.join(LOG_DIR, "json", "wordpress.json"),
              os.path.join(LOG_DIR, "wordpress", "access.log")]:
        if os.path.exists(f):
            try:
                with open(f) as fh:
                    wp_count += sum(1 for _ in fh)
            except Exception:
                pass
    mysql_count = 0
    for f in glob.glob(os.path.join(LOG_DIR, "json", "mysql*.json")):
        if os.path.exists(f):
            try:
                with open(f) as fh:
                    mysql_count += sum(1 for _ in fh)
            except Exception:
                pass

    # Agent-based counts
    attackers = _agent_get("/attackers")[0] or {}
    attacker_list = attackers.get("attackers", [])

    # Count event types across all attackers
    ev_counts = {"cmd": 0, "tool": 0, "auth": 0, "web": 0, "scan": 0, "mysql": 0}
    for a in attacker_list:
        m = a.get("meta", {})
        ev_counts["cmd"] += m.get("cmd_count", 0)
        ev_counts["tool"] += m.get("tool_count", 0)

    # Sample recent events for auth/web/scan counts (last 2000 per attacker)
    for a in attacker_list[:20]:
        ip = a.get("ip", "")
        evs = _agent_events(ip, limit=2000)
        for e in evs:
            t = e.get("type", "")
            if t in ev_counts and t not in ("cmd", "tool"):
                ev_counts[t] += 1

    # SSH attackers = IPs that actually got a shell session (cowrie) or ran commands.
    # Everything else in state is scan-only noise (internet-wide port scanners).
    shell_attackers = 0
    for a in attacker_list:
        m = a.get("meta", {})
        if m.get("sessions") or m.get("cmd_count", 0) > 0:
            if _is_genuine_public_ip(a.get("ip", "")):
                shell_attackers += 1
    scanner_ips = max(0, len(attacker_list) - shell_attackers)
    return jsonify({
        "ssh": cowrie_count,
        "wordpress": wp_count,
        "mysql": mysql_count + ev_counts.get("mysql", 0),
        "docker": 0,
        "shell_attackers": shell_attackers,
        "scanner_ips": scanner_ips,
        "events": ev_counts,
    })


@app.route("/api/distribution")
def api_distribution():
    """Attack distribution by service (for the donut/bar chart)."""
    counts = {"SSH": 0, "WordPress": 0, "MySQL": 0, "Shell": 0, "Scan": 0}
    counts["SSH"] = count_cowrie_logins()
    for f in [os.path.join(LOG_DIR, "json", "wordpress.json"),
              os.path.join(LOG_DIR, "wordpress", "access.log")]:
        if os.path.exists(f):
            try:
                with open(f) as fh:
                    counts["WordPress"] += sum(1 for _ in fh)
            except Exception:
                pass
    for f in glob.glob(os.path.join(LOG_DIR, "json", "mysql*.json")):
        if os.path.exists(f):
            try:
                with open(f) as fh:
                    counts["MySQL"] += sum(1 for _ in fh)
            except Exception:
                pass
    # Shell + scan from agent attackers
    attackers = _agent_get("/attackers")[0] or {}
    for a in attackers.get("attackers", [])[:20]:
        m = a.get("meta", {})
        counts["Shell"] += m.get("cmd_count", 0)
        ip = a.get("ip", "")
        evs = _agent_events(ip, limit=2000)
        for e in evs:
            if e.get("type") == "scan":
                counts["Scan"] += 1
            elif e.get("type") == "mysql":
                counts["MySQL"] += 1
    total = sum(counts.values()) or 1
    return jsonify({"counts": counts, "total": total})


def _is_genuine_public_ip(ip):
    """False for docker/private/loopback/link-local/test noise."""
    if not ip or ip in ("1.2.3.4", "0.0.0.0"):
        return False
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return False
    return not (
        a == 127 or a == 10 or a == 0
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or (a == 169 and b == 254)
        or (a == 100 and 64 <= b <= 127)  # tailscale
    )


@app.route("/api/top-ips")
def api_top_ips():
    """Top attacking IPs ranked by total event count (shell attackers only)."""
    attackers = _agent_get("/attackers")[0] or {}
    out = []
    for a in attackers.get("attackers", []):
        ip = a.get("ip", "")
        m = a.get("meta", {})
        # Genuine shell attackers only: real sessions or commands in the AI shell
        if not (m.get("sessions") or m.get("cmd_count", 0) > 0):
            continue
        if not _is_genuine_public_ip(ip):
            continue
        total = m.get("cmd_count", 0) + m.get("tool_count", 0)
        # Count auth/web/scan from events via agent API
        evs = _agent_events(ip, limit=2000)
        extra = sum(1 for e in evs if e.get("type") in ("auth", "web", "scan"))
        total += extra
        geo = a.get("geo") or {}
        out.append({
            "ip": ip, "events": total,
            "country": geo.get("country", "Unknown"),
            "country_code": geo.get("country_code", ""),
            "asn": geo.get("asn", ""),
            "as_org": geo.get("as_org", ""),
            "net_type": geo.get("net_type", ""),
            "last_seen": m.get("last_seen", "-"),
            "first_seen": m.get("first_seen", "-"),
            "cmd_count": m.get("cmd_count", 0),
            "tool_count": m.get("tool_count", 0),
        })
    out.sort(key=lambda x: -x["events"])
    return jsonify({"ips": out[:15]})


@app.route("/api/recent-logs")
def api_recent_logs():
    """Formatted recent logs across all sources (for the logs table)."""
    limit = min(int(request.args.get("limit", 50)), 200)
    logs = []

    # Cowrie events
    for f in [os.path.join(LOG_DIR, "cowrie", "cowrie.json"),
              os.path.join(LOG_DIR, "json", "cowrie.json")]:
        if os.path.exists(f):
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            e = json.loads(line)
                        except Exception:
                            continue
                        if not is_useful_cowrie_entry(e):
                            continue
                        eid = e.get("eventid", "")
                        ip = e.get("src_ip", "")
                        ts = e.get("timestamp", "")[:19].replace("T", " ")
                        if "login.success" in eid:
                            logs.append({"ts": ts, "service": "SSH", "type": "auth",
                                         "event": "Login successful",
                                         "ip": ip, "detail": e.get("message", ""),
                                         "severity": "high"})
                        elif "login.failed" in eid:
                            logs.append({"ts": ts, "service": "SSH", "type": "auth",
                                         "event": "Failed login",
                                         "ip": ip, "detail": e.get("message", ""),
                                         "severity": "medium"})
                        elif "session.connect" in eid:
                            logs.append({"ts": ts, "service": "SSH", "type": "connect",
                                         "event": "Connection established",
                                         "ip": ip, "detail": e.get("message", ""),
                                         "severity": "low"})
                        elif "command.input" in eid:
                            logs.append({"ts": ts, "service": "SSH", "type": "cmd",
                                         "event": "Command executed",
                                         "ip": ip, "detail": e.get("message", ""),
                                         "severity": "low"})
            except Exception:
                pass

    # WordPress access log (Apache common format)
    for f in [os.path.join(LOG_DIR, "wordpress", "access.log")]:
        if os.path.exists(f):
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        m = re.match(
                            r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d{3}) \d+ "([^"]*)" "([^"]*)"',
                            line.strip())
                        if not m:
                            continue
                        ip, ts_raw, method, path, status, ref, ua = m.groups()
                        # Convert Apache date to ISO
                        severity = "low"
                        suspicious = any(x in path.lower() for x in
                                         ["xmlrpc", "wp-login", "wp-config", ".env",
                                          "wp-content/plugins", ".git", "wp-cron",
                                          "setup-config", "admin-ajax"])
                        if suspicious:
                            severity = "medium"
                        if status.startswith("4") or status.startswith("5"):
                            severity = "medium" if severity == "low" else severity
                        logs.append({
                            "ts": ts_raw, "service": "WordPress", "type": "web",
                            "event": method + " " + path[:80],
                            "ip": ip, "detail": "HTTP " + status + " · " + ua[:60],
                            "severity": severity})
            except Exception:
                pass

    # Agent events (auth, web, scan from multi-source ingestion)
    attackers = _agent_get("/attackers")[0] or {}
    for a in attackers.get("attackers", [])[:30]:
        ip = a.get("ip", "")
        evs = _agent_events(ip, limit=300)
        for e in evs:
            t = e.get("type", "")
            if t == "scan":
                logs.append({
                    "ts": e.get("ts", ""), "service": "Network", "type": "scan",
                    "event": "SYN scan detected",
                    "ip": e.get("ip", ip),
                    "detail": "Port %s/%s" % (e.get("port", "?"), e.get("proto", "tcp")),
                    "severity": "high"})
            elif t == "auth" and e.get("event") == "login.failed":
                logs.append({
                    "ts": e.get("ts", ""), "service": "SSH", "type": "auth",
                    "event": "Failed login (ingested)",
                    "ip": e.get("ip", ip),
                    "detail": "User: " + str(e.get("username", "?")),
                    "severity": "medium"})
            elif t == "web" and any(x in str(e.get("path", "")).lower() for x in
                                    ["xmlrpc", "wp-login", ".env", ".git", "wp-config"]):
                logs.append({
                    "ts": e.get("ts", ""), "service": "WordPress", "type": "web",
                    "event": e.get("method", "GET") + " " + str(e.get("path", ""))[:80],
                    "ip": e.get("ip", ip),
                    "detail": "HTTP " + str(e.get("status", "?")) + " · " + str(e.get("user_agent", ""))[:60],
                    "severity": "medium"})

    # Sort by timestamp descending, return latest
    logs.sort(key=lambda x: x.get("ts", ""), reverse=True)
    return jsonify({"logs": logs[:limit]})


@app.route("/api/recent-alerts")
def api_recent_alerts():
    """Recent alerts for the dashboard alerts panel — merged from canary,
    API tracking, and agent events (login failures, scans, web attacks)."""
    limit = min(int(request.args.get("limit", 20)), 50)
    alerts = []

    # Canary + API alerts
    for kind, (k, pat) in zip(["canary", "api"], ALERT_PATTERNS):
        for path in [os.path.join(LOG_DIR, kind + "-access.log")]:
            items = _parse_alert_file(path, k, pat)
            for a in items:
                sev = "high" if kind == "canary" else "medium"
                alerts.append({
                    "ts": a["ts"], "ip": a["ip"], "type": a["type"],
                    "title": ("Canary file touched" if kind == "canary"
                              else "API endpoint accessed"),
                    "detail": a.get("detail", ""),
                    "severity": sev})

    # Agent-derived alerts: login failures, scans, web attacks, dir brute.
    # Wide window (1000) so burst floods (e.g. hydra) can't push scan/web
    # evidence out of view before thresholds are evaluated.
    attackers = _agent_get("/attackers")[0] or {}
    for a in attackers.get("attackers", [])[:30]:
        ip = a.get("ip", "")
        evs = _agent_events(ip, limit=1000)
        fail_count = sum(1 for e in evs
                         if e.get("type") == "auth" and e.get("event") == "login.failed")
        scan_count = sum(1 for e in evs if e.get("type") == "scan")
        web_evs = [e for e in evs if e.get("type") == "web"]
        exploit_paths = sum(1 for e in web_evs
                            if any(x in str(e.get("path", "")).lower()
                                   for x in ["xmlrpc", "wp-login", ".env",
                                             ".git", "wp-config", "wp-content/uploads"]))
        tool_hits = sum(1 for e in web_evs
                        if any(x in str(e.get("user_agent", "")).lower()
                               for x in ["wpscan", "ffuf", "dirb", "gobuster",
                                         "nikto", "nuclei", "sqlmap"]))
        distinct_paths = len({str(e.get("path", "")) for e in web_evs})
        mysql_hits = sum(1 for e in evs if e.get("type") == "mysql")
        last_ts = evs[-1].get("ts", "-") if evs else "-"
        if fail_count >= 3:
            alerts.append({"ts": last_ts, "ip": ip, "type": "ssh",
                           "title": "Multiple failed SSH logins",
                           "detail": "%d failed attempts" % fail_count,
                           "severity": "high"})
        if scan_count >= 3:
            alerts.append({"ts": last_ts, "ip": ip, "type": "scan",
                           "title": "Port scan detected",
                           "detail": "%d SYN probes to closed ports" % scan_count,
                           "severity": "high"})
        if exploit_paths >= 2:
            alerts.append({"ts": last_ts, "ip": ip, "type": "web",
                           "title": "Suspicious WordPress requests",
                           "detail": "%d exploit-path requests" % exploit_paths,
                           "severity": "medium"})
        if tool_hits >= 3:
            alerts.append({"ts": last_ts, "ip": ip, "type": "web",
                           "title": "Web scanner detected",
                           "detail": "%d requests with scanner user-agent" % tool_hits,
                           "severity": "high"})
        elif len(web_evs) >= 15 and distinct_paths >= 10:
            alerts.append({"ts": last_ts, "ip": ip, "type": "web",
                           "title": "Directory/content discovery",
                           "detail": "%d requests across %d distinct paths"
                                     % (len(web_evs), distinct_paths),
                           "severity": "medium"})
        if mysql_hits >= 3:
            alerts.append({"ts": last_ts, "ip": ip, "type": "mysql",
                           "title": "MySQL probing",
                           "detail": "%d MySQL connections" % mysql_hits,
                           "severity": "medium"})

    alerts.sort(key=lambda a: a.get("ts", ""), reverse=True)
    # Attach geo
    deadline = time.monotonic() + 3.0
    for a in alerts[:limit]:
        cached = geo_peek(a["ip"])
        if cached is not None:
            a["geo"] = cached
        elif time.monotonic() > deadline:
            a["geo"] = {"status": "pending", "country": "...", "city": ""}
        else:
            a["geo"] = geo_for(a["ip"])
    return jsonify({"alerts": alerts[:limit]})


@app.route("/api/service-health")
def api_service_health():
    """Health status of honeypot services (checks via Docker network hostnames)."""
    import socket as _socket

    def _check(host, port, timeout=1.5):
        try:
            s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            s.settimeout(timeout)
            result = s.connect_ex((host, port))
            s.close()
            return result == 0
        except Exception:
            return False

    # Use Docker Compose service names / container hostnames on the shared network
    services = [
        {"name": "SSH (Cowrie)", "host": "honeypot-cowrie-1", "port": 2222, "icon": "ssh"},
        {"name": "WordPress", "host": "honeypot-wordpress-1", "port": 80, "icon": "wp"},
        {"name": "MySQL", "host": "honeypot-mysql-honeypot-1", "port": 3306, "icon": "mysql"},
        {"name": "AI Agent", "host": "honeypot-ai-agent-1", "port": 9000, "icon": "agent"},
        {"name": "Dashboard", "host": "127.0.0.1", "port": 5000, "icon": "dash"},
    ]
    for svc in services:
        svc["up"] = _check(svc["host"], svc["port"])
        svc["status"] = "Running" if svc["up"] else "Down"
        del svc["host"]  # don't leak internal hostnames to frontend
    return jsonify({"services": services})


@app.route("/api/report/<period>")
def api_aggregate_report(period):
    """Proxy weekly/monthly aggregate reports from the agent."""
    if period not in ("weekly", "monthly"):
        return jsonify({"error": "unknown period"}), 404
    data, err = _agent_get("/report/%s" % period, timeout=25)
    if data is None:
        return jsonify({"error": err or "agent unreachable"}), 502
    return jsonify(data)


@app.route("/api/iocs")
def api_iocs():
    """Proxy IOC extraction from the agent (days=0 scans everything)."""
    days = request.args.get("days", "30")
    if not days.isdigit():
        days = "30"
    data, err = _agent_get("/iocs?days=%s" % days, timeout=40)
    if data is None:
        return jsonify({"error": err or "agent unreachable"}), 502
    return jsonify(data)


# ------------------------------------------------- Service Control Center

CONTROL_ALLOW = {
    "cowrie": {"label": "Cowrie (SSH Honeypot)", "facing": True, "order": 3},
    "wordpress": {"label": "WordPress Bait Site", "facing": True, "order": 2},
    "mysql-honeypot": {"label": "MySQL Honeypot DB", "facing": True, "order": 1},
    "ai-agent": {"label": "AI Agent (reports + fake shell)", "facing": False, "order": 0},
}
CONTROL_LOG_PATH = os.environ.get("CONTROL_LOG", "/app/control-audit.log")
_CONTROL_LOCK = threading.Lock()


def _docker_client():
    import docker
    return docker.from_env()


def _ctl_container(dclient, name):
    try:
        return dclient.containers.get("honeypot-%s-1" % name)
    except Exception:
        return None


def _ctl_log(action, name, detail=""):
    line = "%s  %s %s%s\n" % (
        time.strftime("%Y-%m-%d %H:%M:%S"), action, name,
        (" — " + detail) if detail else "")
    try:
        with _CONTROL_LOCK:
            with open(CONTROL_LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(line)
    except Exception:
        pass


def _ctl_state(container):
    if container is None:
        return "missing", "", ""
    state = (container.status or "").lower()
    started = (container.attrs.get("State", {}) or {}).get("StartedAt", "")
    uptime = ""
    if state == "running" and started:
        try:
            import datetime as _dt
            if "." in started:  # py3.9 fromisoformat chokes on nanoseconds
                head, rest = started.split(".", 1)
                started = head + "." + (rest.split("Z")[0][:6] or "000000") + "+00:00"
            elif started.endswith("Z"):
                started = started[:-1] + "+00:00"
            began = _dt.datetime.fromisoformat(started)
            secs = int((_dt.datetime.now(_dt.timezone.utc) - began).total_seconds())
            if secs >= 86400:
                uptime = "%dd %dh" % (secs // 86400, (secs % 86400) // 3600)
            elif secs >= 3600:
                uptime = "%dh %dm" % (secs // 3600, (secs % 3600) // 60)
            else:
                uptime = "%dm" % max(secs // 60, 0)
        except Exception:
            uptime = ""
    return state, uptime, started


@app.route("/api/services")
def api_services():
    """Service Control Center: status of allowlisted containers + audit tail."""
    try:
        dclient = _docker_client()
    except Exception as exc:
        return jsonify({"error": "docker unavailable: %s" % exc, "services": []}), 503
    out = []
    for name, meta in CONTROL_ALLOW.items():
        container = _ctl_container(dclient, name)
        state, uptime, _ = _ctl_state(container)
        out.append({
            "name": name,
            "label": meta["label"],
            "facing": meta["facing"],
            "state": state,
            "uptime": uptime,
            "can_control": True,
        })
    try:
        with open(CONTROL_LOG_PATH, encoding="utf-8", errors="replace") as fh:
            tail = fh.readlines()[-15:]
    except FileNotFoundError:
        tail = []
    facing = [s for s in out if s["facing"]]
    if facing and all(s["state"] == "running" for s in facing):
        mode = "armed"
    elif facing and all(s["state"] != "running" for s in facing):
        mode = "stealth"
    else:
        mode = "partial"
    return jsonify({"services": out, "mode": mode, "log": [l.rstrip() for l in tail]})


def _ctl_start(dclient, name):
    container = _ctl_container(dclient, name)
    if container is None:
        return False, "container not found"
    if (container.status or "").lower() == "running":
        return True, "already running"
    container.start()
    return True, "started"


def _ctl_stop(dclient, name):
    container = _ctl_container(dclient, name)
    if container is None:
        return False, "container not found"
    if (container.status or "").lower() != "running":
        return True, "already stopped"
    container.stop(timeout=10)
    return True, "stopped"


def _ctl_restart(dclient, name):
    container = _ctl_container(dclient, name)
    if container is None:
        return False, "container not found"
    container.restart(timeout=10)
    return True, "restarted"


@app.route("/api/services/<name>/<action>", methods=["POST"])
def api_service_action(name, action):
    """Start/stop/restart one allowlisted honeypot service."""
    if name not in CONTROL_ALLOW:
        return jsonify({"error": "service not in allowlist"}), 403
    if action not in ("start", "stop", "restart"):
        return jsonify({"error": "unknown action"}), 400
    try:
        dclient = _docker_client()
    except Exception as exc:
        return jsonify({"error": "docker unavailable: %s" % exc}), 503
    if action == "start":
        ok, detail = _ctl_start(dclient, name)
    elif action == "stop":
        ok, detail = _ctl_stop(dclient, name)
    else:
        ok, detail = _ctl_restart(dclient, name)
    _ctl_log(action.upper(), name, detail)
    return jsonify({"ok": ok, "detail": detail, "name": name, "action": action}), (200 if ok else 500)


@app.route("/api/services/mode/<mode>", methods=["POST"])
def api_service_mode(mode):
    """Master switch: armed = all attacker-facing up; stealth = all down."""
    if mode not in ("armed", "stealth"):
        return jsonify({"error": "unknown mode"}), 400
    try:
        dclient = _docker_client()
    except Exception as exc:
        return jsonify({"error": "docker unavailable: %s" % exc}), 503
    facing = [n for n, m in CONTROL_ALLOW.items() if m["facing"]]
    facing.sort(key=lambda n: CONTROL_ALLOW[n]["order"])  # mysql first on start
    results = []
    all_ok = True
    for name in facing:
        if mode == "armed":
            ok, detail = _ctl_start(dclient, name)
            if name == "mysql-honeypot" and ok:
                time.sleep(3)  # let MySQL accept connections before WordPress
        else:
            ok, detail = _ctl_stop(dclient, name)
        all_ok = all_ok and ok
        results.append({"name": name, "ok": ok, "detail": detail})
    _ctl_log("MODE", "all-facing", "set %s (%s)" % (mode, "; ".join(
        "%s=%s" % (r["name"], r["detail"]) for r in results)))
    return jsonify({"ok": all_ok, "mode": mode, "results": results}), (200 if all_ok else 500)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
