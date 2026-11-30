#!/usr/bin/env python3
"""Incident report / threat-intel generator for the honeypot (Phase 5.4).

Builds a deterministic profile of one attacker from their per-attacker
events.jsonl (written by agent.attacker_event):

  - MITRE ATT&CK-style TTP mapping from executed commands
  - artifacts (sensitive paths) the attacker touched
  - severity score with explicit reasons
  - session/geo/command stats + timeline
  - optional one-paragraph LLM narrative (best effort, never fatal)

Writes report.json and report.md next to the events, so the report lives
outside the container on the host bind mount. Stdlib + optional httpx only.
"""
import json
import re
import time
from pathlib import Path

# (attack_id, name, [cmd regexes], score_if_seen)
TTPS = [
    ("T1087", "Account Discovery",
     [r"\bwhoami\b", r"(^|\s)id\s*$", r"cat\s+/etc/passwd", r"cat\s+/etc/group",
      r"getent\s+passwd"], 0),
    ("T1082", "System Information Discovery",
     [r"\buname\b", r"\bhostname\b", r"\buptime\b", r"/etc/os-release",
      r"lsb_release", r"/proc/version", r"\bdmesg\b"], 0),
    ("T1016", "System Network Configuration Discovery",
     [r"\bifconfig\b", r"\bip\s+(a|addr|route|link)\b", r"route\s+-n",
      r"/etc/resolv.conf", r"\barp\s+-a\b"], 0),
    ("T1049", "System Network Connections Discovery",
     [r"\bnetstat\b", r"\bss\s+-[a-z]*t", r"\blsof\b"], 0),
    ("T1033", "System Owner/User Discovery",
     [r"(^|\s)w\s*$", r"\bwho\b", r"(^|\s)last\b", r"\busers\b", r"\bfinger\b"], 0),
    ("T1057", "Process Discovery",
     [r"\bps\s+-", r"(^|\s)ps\s*$", r"\btop\s+-", r"\bpgrep\b"], 0),
    ("T1083", "File and Directory Discovery",
     [r"(^|\s)ls\s", r"\bfind\s+/", r"\btree\b", r"\bdu\s+-"], 0),
    ("T1552.001", "Unsecured Credentials: Credentials In Files",
     [r"\.env\b", r"credentials", r"id_rsa", r"wp-config", r"passwords?\.",
      r"/secrets/", r"\bapi[_-]?keys?\b"], 3),
    ("T1005", "Data from Local System",
     [r"\.sql\b", r"/backups/", r"db_backup", r"cat\s+.*\.bak"], 2),
    ("T1110", "Brute Force",
     [r"\bhydra\b", r"\bmedusa\b", r"\bncrack\b", r"3 incorrect password",
      r"john\s+/usr/share"], 2),
    ("T1059", "Command and Scripting Interpreter",
     [r"python3?\s+-c", r"perl\s+-e", r"bash\s+-c", r"/dev/tcp",
      r"ruby\s+-e"], 0),
    ("T1105", "Ingress Tool Transfer",
     [r"\bwget\b", r"\bcurl\b.*(\s-o\b|--output)", r"pip3?\s+install",
      r"apt(-get)?\s+install"], 1),
    ("T1046", "Network Service Discovery",
     [r"\bnmap\b", r"\bmasscan\b"], 1),
    ("T1021", "Remote Services",
     [r"\bssh\s+[\w.@-]+@", r"\bscp\s", r"\btelnet\s", r"\brsync\s"], 1),
    ("T1090", "Proxy",
     [r"ssh\s+-[DNL]", r"proxychains", r"\bsocat\b"], 1),
    ("T1548", "Abuse Elevation Control Mechanism",
     [r"\bsudo\s", r"\bsu\s+-", r"chmod\s+[0-7]*[47][0-7]{2}", r"\bpkexec\b"], 2),
    ("T1543", "Create or Modify System Process",
     [r"systemctl\s+(enable|start|restart|stop)", r"\bservice\s+\S+\s+(start|restart)",
      r"/etc/systemd/system"], 2),
    ("T1053", "Scheduled Task/Job",
     [r"\bcrontab\b", r"/etc/cron", r"\bat\s+now\b"], 2),
    ("T1070", "Indicator Removal",
     [r"history\s+-[cw]", r"rm\s+.*\.bash_history", r"rm\s+.*(/var/log|/var/lib)",
      r"\bshred\b", r"\bwipe\b"], 3),
    ("T1041", "Exfiltration Over C2 Channel",
     [r"curl\s+[^|]*(--data|-d|-F|--form)\s*\S*\s*https?://",
      r"wget\s+.*--post-data", r"\bnc\s+.*<\s*/"], 3),
    ("T1485", "Data Destruction",
     [r"rm\s+-rf\s+/", r"\bmkfs", r"dd\s+if=/dev/zero"], 4),
    ("T1595", "Active Scanning",
     [r"SYN scan", r"\bwpscan\b", r"\bffuf\b", r"\bdirb\b", r"\bgobuster\b",
      r"\bnikto\b", r"/wp-content/plugins/", r"/wp-json/wp/v2/users",
      r"/\.git/HEAD", r"/wp-admin/setup-config\.php",
      r"User-Agent:.*(?:wpscan|ffuf|dirb|gobuster|nikto|nuclei)"], 2),
    ("T1190", "Exploit Public-Facing Application",
     [r"/xmlrpc\.php", r"/wp-login\.php", r"/wp-config\.php\.bak",
      r"/wp-cron\.php", r"\?rest_route=/wp/v2",
      r"/wp-admin/admin-ajax\.php.*action"], 2),
]

_COMPILED = [(tid, name, [re.compile(p, re.I) for p in pats], sc)
             for tid, name, pats, sc in TTPS]

_PATH_RE = re.compile(r"(?:/[\w.~+@-]+){1,}[/\w.~+@-]*|~?/[\w./-]*")
_ARTIFACT_HINTS = ("secret", "backup", "passwd", "shadow", "ssh", ".env",
                   "credential", "id_rsa", "wp-config", "cron", "aws",
                   "token", "key", "history", "log")
_MAX_TTP_EVIDENCE = 3
_MAX_ARTIFACTS = 40
_MAX_TIMELINE = 40


def _load_events(attacker_dir, cap=20000):
    events = []
    p = Path(attacker_dir) / "events.jsonl"
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except Exception:
                    continue
    except OSError:
        return []
    return events[-cap:]


def _match_ttps(cmds):
    found = {}
    for cmd in cmds:
        for tid, name, pats, sc in _COMPILED:
            if any(rx.search(cmd) for rx in pats):
                e = found.setdefault(tid, {"id": tid, "name": name,
                                           "score": sc, "count": 0,
                                           "evidence": []})
                e["count"] += 1
                if len(e["evidence"]) < _MAX_TTP_EVIDENCE:
                    e["evidence"].append(cmd[:200])
    return sorted(found.values(), key=lambda t: (-t["score"], t["id"]))


def _event_text(e):
    """Synthesize a matchable text line from a non-cmd event so the same
    regex engine used for commands also covers scan/auth/web/mysql events."""
    t = e.get("type", "")
    if t == "scan":
        return "SYN scan detected port %s %s" % (
            e.get("port", "?"), e.get("proto", "tcp"))
    if t == "auth":
        return "auth %s user=%s" % (
            e.get("event", ""), e.get("username", ""))
    if t == "web":
        return "web %s %s %d User-Agent: %s" % (
            e.get("method", ""), e.get("path", ""),
            e.get("status", 0), e.get("user_agent", ""))
    if t == "mysql":
        return "mysql connection %s" % e.get("detail", "")
    return ""


def _event_lines(events):
    """Convert all events to text lines for TTP matching."""
    out = []
    for e in events:
        t = e.get("type", "")
        if t == "cmd":
            out.append(str(e.get("cmd", "")))
        else:
            txt = _event_text(e)
            if txt:
                out.append(txt)
    return out


def _count_auth_failures(events):
    """Count login.failed auth events (for T1110 brute-force threshold)."""
    return sum(1 for e in events
               if e.get("type") == "auth" and e.get("event") == "login.failed")


def _count_scan_events(events):
    """Count scan events (for T1595 threshold)."""
    return sum(1 for e in events if e.get("type") == "scan")


def _apply_event_ttps(ttps, events):
    """Post-process TTP list: add T1110 if enough auth failures, T1595 if
    enough scan events. Only adds if not already matched via regex."""
    ids = {t["id"] for t in ttps}
    auth_failures = _count_auth_failures(events)
    if auth_failures >= 5 and "T1110" not in ids:
        ttps.append({
            "id": "T1110", "name": "Brute Force", "score": 2,
            "count": auth_failures,
            "evidence": ["%d failed login attempts from this IP" % auth_failures]})
    scan_count = _count_scan_events(events)
    if scan_count >= 3 and "T1595" not in ids:
        ttps.append({
            "id": "T1595", "name": "Active Scanning", "score": 2,
            "count": scan_count,
            "evidence": ["%d SYN scan probes detected" % scan_count]})
    ttps.sort(key=lambda t: (-t["score"], t["id"]))
    return ttps


def _artifacts(cmds):
    out = []
    seen = set()
    for cmd in cmds:
        for m in _PATH_RE.findall(cmd):
            path = m.rstrip(",'\";")
            if len(path) < 4 or path in seen:
                continue
            low = path.lower()
            if any(h in low for h in _ARTIFACT_HINTS):
                seen.add(path)
                out.append(path)
            elif path.count("/") >= 2 and not low.startswith(("/proc", "/sys")):
                seen.add(path)
                out.append(path)
        if len(out) >= _MAX_ARTIFACTS:
            break
    return out[:_MAX_ARTIFACTS]


def _severity(ttps, cmd_count, tool_count):
    score = sum(t["score"] for t in ttps)
    reasons = ["%d distinct TTPs observed" % len(ttps)]
    for t in ttps:
        if t["score"]:
            reasons.append("%s %s (+%d)" % (t["id"], t["name"], t["score"]))
    if cmd_count > 300:
        score += 3
        reasons.append("very high activity: %d commands (+3)" % cmd_count)
    elif cmd_count > 100:
        score += 2
        reasons.append("high activity: %d commands (+2)" % cmd_count)
    elif cmd_count > 30:
        score += 1
        reasons.append("moderate activity: %d commands (+1)" % cmd_count)
    if tool_count > 50:
        score += 1
        reasons.append("heavy tool use: %d tool calls (+1)" % tool_count)
    if len(ttps) > 12:
        score += 2
        reasons.append("wide-ranging activity (+2)")
    elif len(ttps) > 6:
        score += 1
        reasons.append("varied activity (+1)")
    if score >= 10:
        level = "high"
    elif score >= 4:
        level = "medium"
    else:
        level = "low"
    return {"level": level, "score": score, "reasons": reasons}


def _narrative(llm_url, model, facts):
    if not llm_url:
        return None
    try:
        import httpx
    except Exception:
        return None
    try:
        prompt = (
            "You are a SOC analyst writing a 2-3 sentence incident summary "
            "for a honeypot intrusion. Plain text only, no markdown, no "
            "headers.\n"
            "Attacker IP: {ip}\nLocation: {loc}\nFirst seen: {fs}\n"
            "Last seen: {ls}\nCommands executed: {cmds}\n"
            "Mapped TTPs: {ttps}\nSensitive artifacts touched: {arts}\n"
            "Example commands: {sample}"
        ).format(
            ip=facts.get("ip", "?"),
            loc=facts.get("loc", "unknown"),
            fs=facts.get("first_seen", "?"),
            ls=facts.get("last_seen", "?"),
            cmds=facts.get("cmd_count", 0),
            ttps=", ".join(t["id"] for t in facts.get("ttps", [])) or "none",
            arts=", ".join(facts.get("artifacts", [])[:8]) or "none",
            sample="; ".join(facts.get("sample_cmds", [])[:8]) or "none")
        with httpx.Client(timeout=20.0) as http:
            resp = http.post(llm_url, json={
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "stream": False,
                "keep_alive": "2m",
                "options": {"num_ctx": 2048, "num_predict": 160,
                            "temperature": 0.3},
            })
            resp.raise_for_status()
            txt = (resp.json().get("message", {}).get("content") or "").strip()
            return txt or None
    except Exception:
        return None


def _markdown(rep):
    g = rep.get("geo") or {}
    loc = g.get("country") or "Unknown"
    if g.get("city"):
        loc += ", " + g["city"]
    lines = [
        "# Incident Report — %s" % rep["ip"],
        "",
        "- **Generated:** %s" % rep["generated_at"],
        "- **Location:** %s (source: %s)" % (loc, g.get("source", "-")),
        "- **Network:** %s | %s | %s | Tor exit: %s | Proxy/VPN: %s" % (
            g.get("net_type") or "unknown",
            g.get("asn") or "ASN ?",
            g.get("as_org") or g.get("isp") or "org ?",
            "yes" if g.get("tor_exit") else "no",
            "yes" if (g.get("proxy") or g.get("hosting")) else "no"),
        "- **First seen:** %s" % rep.get("first_seen", "-"),
        "- **Last seen:** %s" % rep.get("last_seen", "-"),
        "- **Sessions:** %d | **Commands:** %d | **Tool calls:** %d" % (
            len(rep.get("sessions", [])), rep.get("total_commands", 0),
            rep.get("tool_calls", 0)),
        "- **Severity:** **%s** (score %d)" % (
            rep["severity"]["level"].upper(), rep["severity"]["score"]),
        "",
    ]
    if rep.get("narrative"):
        lines += ["## Summary", "", rep["narrative"], ""]
    lines += ["## MITRE ATT&CK Techniques", ""]
    if rep.get("ttps"):
        lines.append("| ID | Technique | Hits | Evidence |")
        lines.append("|----|-----------|------|----------|")
        for t in rep["ttps"]:
            ev = "<br>".join("`%s`" % e.replace("|", "\\|")
                             for e in t["evidence"])
            lines.append("| %s | %s | %d | %s |" %
                         (t["id"], t["name"], t["count"], ev))
    else:
        lines.append("No techniques matched.")
    lines += ["", "## Artifacts Touched", ""]
    if rep.get("artifacts"):
        lines += ["```"] + rep["artifacts"] + ["```"]
    else:
        lines.append("None detected.")
    lines += ["", "## Tools Used", ""]
    if rep.get("tools_used"):
        lines.append("| Tool | Calls | Sample args |")
        lines.append("|------|-------|-------------|")
        for t in rep["tools_used"]:
            lines.append("| %s | %d | `%s` |" % (
                t["tool"], t["count"],
                str(t.get("sample_args", "")).replace("|", "\\|")[:120]))
    else:
        lines.append("None detected.")
    lines += ["", "## Port Scans", ""]
    sc = rep.get("scans") or {}
    if sc.get("count"):
        lines.append("- **Probes:** %d | **Ports:** %s" % (
            sc["count"], ", ".join(str(p) for p in sc.get("ports", []))))
        for e in sc.get("recent", [])[-10:]:
            lines.append("- %s port %s/%s" % (
                e.get("ts", ""), e.get("port", "?"), e.get("proto", "")))
    else:
        lines.append("None detected.")
    lines += ["", "## Browser Fingerprints", ""]
    if rep.get("browser_fingerprints"):
        lines.append("| Time | Fingerprint detail |")
        lines.append("|------|--------------------|")
        for b in rep["browser_fingerprints"]:
            lines.append("| %s | `%s` |" % (b.get("ts", ""),
                                            str(b.get("detail", "")).replace("|", "\\|")[:200]))
    else:
        lines.append("None detected.")
    lines += ["", "## Severity Reasons", ""]
    lines += ["- " + r for r in rep["severity"]["reasons"]]
    lines += ["", "## Timeline (last %d commands)" % len(rep.get("timeline", [])),
              "", "| Time | Session | Route | Command |",
              "|------|---------|-------|---------|"]
    for e in rep.get("timeline", []):
        lines.append("| %s | %s | %s | `%s` |" % (
            e.get("ts", ""), e.get("session", "")[:16],
            e.get("route", ""), str(e.get("cmd", "")).replace("|", "\\|")[:120]))
    lines.append("")
    return "\n".join(lines)


def build_report(ip, attacker_dir, geo=None, llm_url=None, model=None):
    """Build the report dict for one attacker and persist report.json/.md."""
    events = _load_events(attacker_dir)
    cmds = [e for e in events if e.get("type") == "cmd"]
    tools = [e for e in events if e.get("type") == "tool"]
    cmd_texts = [str(c.get("cmd", "")) for c in cmds]

    meta = {}
    try:
        meta = json.loads((Path(attacker_dir) / "meta.json")
                          .read_text(encoding="utf-8"))
    except Exception:
        pass

    match_lines = _event_lines(events)
    ttps = _match_ttps(match_lines)
    ttps = _apply_event_ttps(ttps, events)
    artifacts = _artifacts(cmd_texts)
    # Tools invoked by name (with a sample of arguments) + port scans
    tool_use = {}
    for t in tools:
        name = str(t.get("tool", "?"))
        e = tool_use.setdefault(name, {"tool": name, "count": 0,
                                       "sample_args": ""})
        e["count"] += 1
        if not e["sample_args"]:
            try:
                e["sample_args"] = json.dumps(
                    t.get("args", {}), ensure_ascii=False)[:200]
            except Exception:
                e["sample_args"] = str(t.get("args", ""))[:200]
    tools_used = sorted(tool_use.values(), key=lambda e: -e["count"])
    browser_fps = []
    for e in events:
        if e.get("type") == "web" and str(e.get("detail", "")).startswith("browser-fp "):
            browser_fps.append({
                "ts": e.get("ts", ""),
                "detail": str(e["detail"])[len("browser-fp "):],
            })
    browser_fps = browser_fps[-20:]
    scan_evs = [e for e in events if e.get("type") == "scan"]
    scans = {"count": len(scan_evs),
             "ports": sorted({e.get("port") for e in scan_evs
                              if e.get("port") is not None}),
             "recent": [{"ts": e.get("ts", ""), "port": e.get("port"),
                         "proto": e.get("proto", "")}
                        for e in scan_evs[-20:]]}
    cmd_count = int(meta.get("cmd_count", len(cmds)))
    tool_count = int(meta.get("tool_count", len(tools)))
    sev = _severity(ttps, cmd_count, tool_count)

    timeline = []
    for c in cmds[-_MAX_TIMELINE:]:
        timeline.append({"ts": c.get("ts"), "session": c.get("session", ""),
                         "route": c.get("route", ""), "cwd": c.get("cwd", ""),
                         "cmd": c.get("cmd", "")})

    rep = {
        "ip": ip,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "first_seen": meta.get("first_seen") or (cmds[0].get("ts") if cmds else None),
        "last_seen": meta.get("last_seen") or (cmds[-1].get("ts") if cmds else None),
        "geo": geo,
        "sessions": meta.get("sessions") or sorted({c.get("session") for c in cmds}),
        "total_commands": cmd_count,
        "tool_calls": tool_count,
        "ttps": ttps,
        "artifacts": artifacts,
        "tools_used": tools_used,
        "scans": scans,
        "browser_fingerprints": browser_fps,
        "severity": sev,
        "timeline": timeline,
        "narrative": None,
    }

    facts = {
        "ip": ip, "loc": (geo or {}).get("country", "unknown"),
        "first_seen": rep["first_seen"], "last_seen": rep["last_seen"],
        "cmd_count": cmd_count, "ttps": ttps, "artifacts": artifacts,
        "sample_cmds": cmd_texts[-12:],
    }
    rep["narrative"] = _narrative(llm_url, model, facts)

    rep["markdown"] = _markdown(rep)

    try:
        d = Path(attacker_dir)
        (d / "report.json").write_text(
            json.dumps({k: v for k, v in rep.items() if k != "markdown"},
                       ensure_ascii=False, indent=1), encoding="utf-8")
        (d / "report.md").write_text(rep["markdown"], encoding="utf-8")
    except Exception:
        pass
    return rep


def build_aggregate(attacker_root, days=7, label=None, reports_dir=None,
                    geo_fn=None):
    """Cross-attacker aggregate for the last `days` days. Deterministic,
    stdlib-only (no LLM). Reuses _event_lines/_match_ttps/_apply_event_ttps
    so TTP counts match per-attacker report semantics. Persists
    reports/<label>-YYYY-MM-DD.{json,md} when reports_dir is given.
    geo_fn: optional callable(ip) -> geo dict for network enrichment."""
    now_ms = int(time.time() * 1000)
    cutoff = now_ms - days * 86400 * 1000
    label = label or ("weekly" if days <= 7 else "monthly")
    root = Path(attacker_root)
    try:
        dirs = sorted(p for p in root.iterdir() if p.is_dir())
    except OSError:
        dirs = []
    per_ip, pooled, new_ips = [], [], []
    users, passwords, web_paths, scan_ports = {}, {}, {}, {}
    network_mix, top_asns = {}, {}
    browser_fps = []
    for d in dirs:
        full = _load_events(d)
        evs = [e for e in full if int(e.get("ts_ms", 0) or 0) >= cutoff]
        if not evs:
            continue
        pooled.extend(evs)
        by_type = {}
        for e in evs:
            t = e.get("type", "?")
            by_type[t] = by_type.get(t, 0) + 1
            if t == "auth":
                if e.get("username"):
                    u = str(e["username"])
                    users[u] = users.get(u, 0) + 1
                if e.get("password"):
                    p = str(e["password"])
                    passwords[p] = passwords.get(p, 0) + 1
            elif t == "web" and e.get("path"):
                p = str(e["path"])
                web_paths[p] = web_paths.get(p, 0) + 1
            elif t == "scan" and e.get("port") is not None:
                scan_ports[e["port"]] = scan_ports.get(e["port"], 0) + 1
        for e in evs:
            if e.get("type") == "web" and str(e.get("detail", "")).startswith("browser-fp "):
                browser_fps.append({"ip": d.name, "ts": e.get("ts", ""),
                                    "detail": str(e["detail"])[len("browser-fp "):]})
        if not any(int(e.get("ts_ms", 0) or 0) < cutoff for e in full):
            new_ips.append(d.name)
        entry = {"ip": d.name, "events": len(evs), "by_type": by_type,
                 "first_seen": min(e.get("ts", "") for e in evs),
                 "last_seen": max(e.get("ts", "") for e in evs)}
        geo = None
        if geo_fn is not None:
            try:
                geo = geo_fn(d.name)
            except Exception:
                geo = None
        if geo:
            entry["country"] = geo.get("country", "")
            entry["asn"] = geo.get("asn", "")
            entry["as_org"] = geo.get("as_org", "")
            entry["net_type"] = geo.get("net_type", "")
            nt = geo.get("net_type") or "unknown"
            network_mix[nt] = network_mix.get(nt, 0) + 1
            if geo.get("asn"):
                a = "%s %s" % (geo.get("asn", ""), geo.get("as_org", "") or "")
                top_asns[a.strip()] = top_asns.get(a.strip(), 0) + 1
        else:
            entry["net_type"] = ""
        per_ip.append(entry)
    browser_fps = browser_fps[-50:]
    per_ip.sort(key=lambda r: -r["events"])
    by_type_all = {}
    for e in pooled:
        t = e.get("type", "?")
        by_type_all[t] = by_type_all.get(t, 0) + 1
    ttps = _apply_event_ttps(_match_ttps(_event_lines(pooled)), pooled)

    def _top(counter, n=10):
        return sorted(counter.items(), key=lambda kv: -kv[1])[:n]

    rep = {"label": label, "days": days,
           "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
           "window_start": time.strftime("%Y-%m-%dT%H:%M:%S",
                                         time.localtime(cutoff / 1000)),
           "attackers_active": len(per_ip), "new_attackers": sorted(new_ips),
           "total_events": len(pooled), "by_type": by_type_all,
           "ttps": ttps, "per_ip": per_ip,
           "network_mix": network_mix,
           "top_asns": _top(top_asns),
           "browser_fingerprints": browser_fps,
           "top_usernames": _top(users), "top_passwords": _top(passwords),
           "top_web_paths": _top(web_paths, 15),
           "top_scan_ports": _top(scan_ports)}
    rep["markdown"] = _aggregate_markdown(rep)
    if reports_dir is not None:
        try:
            rd = Path(reports_dir)
            rd.mkdir(parents=True, exist_ok=True)
            stamp = time.strftime("%Y-%m-%d")
            (rd / ("%s-%s.json" % (label, stamp))).write_text(
                json.dumps({k: v for k, v in rep.items() if k != "markdown"},
                           ensure_ascii=False, indent=1), encoding="utf-8")
            (rd / ("%s-%s.md" % (label, stamp))).write_text(
                rep["markdown"], encoding="utf-8")
        except OSError:
            pass
    return rep


def _aggregate_markdown(rep):
    L = ["# %s aggregate report (%d days)" % (rep["label"].capitalize(),
                                              rep["days"]),
         "Generated: %s | Window since: %s" % (rep["generated_at"],
                                               rep["window_start"]),
         "", "## Totals",
         "- Attackers active: %d (new: %d)" % (rep["attackers_active"],
                                               len(rep["new_attackers"])),
         "- Total events: %d" % rep["total_events"]]
    L.append("- By type: " + ", ".join(
        "%s=%d" % kv for kv in sorted(rep["by_type"].items())))
    L += ["", "## TTPs"]
    L += ["- %s %s x%d" % (t["id"], t["name"], t["count"])
          for t in rep["ttps"]] or ["- none"]
    L += ["", "## Top attackers"]
    L += ["- %s: %d events (%s to %s) [%s]" % (
        r["ip"], r["events"], r["first_seen"], r["last_seen"],
        r.get("net_type") or "unknown")
        for r in rep["per_ip"][:15]]
    L += ["", "## Network Intelligence"]
    if rep.get("network_mix"):
        L.append("- Network mix: " + ", ".join(
            "%s=%d" % kv for kv in sorted(rep["network_mix"].items(),
                                          key=lambda kv: -kv[1])))
    else:
        L.append("- Network mix: no geo data in window")
    if rep.get("top_asns"):
        L.append("- Top ASNs:")
        L += ["  - %s x%d" % kv for kv in rep["top_asns"][:10]]
    else:
        L.append("- Top ASNs: none")
    L += ["", "## Browser Fingerprints"]
    if rep.get("browser_fingerprints"):
        L.append("| Time | IP | Fingerprint detail |")
        L.append("|------|----|--------------------|")
        for b in rep["browser_fingerprints"]:
            L.append("| %s | %s | `%s` |" % (
                b.get("ts", ""), b.get("ip", ""),
                str(b.get("detail", "")).replace("|", "\\|")[:200]))
    else:
        L.append("None captured in window.")
    if rep["new_attackers"]:
        L += ["", "## New attackers", ", ".join(rep["new_attackers"])]
    L += ["", "## Top credentials",
          "Users: " + (", ".join("%s x%d" % kv
                                 for kv in rep["top_usernames"][:8]) or "-"),
          "Passwords: " + (", ".join("%s x%d" % kv
                                      for kv in rep["top_passwords"][:8]) or "-")]
    L += ["", "## Top web paths"]
    L += ["- %s x%d" % kv for kv in rep["top_web_paths"][:15]] or ["- none"]
    L += ["", "## Top scanned ports"]
    L += ["- %s x%d" % kv for kv in rep["top_scan_ports"][:15]] or ["- none"]
    return "\n".join(L) + "\n"
