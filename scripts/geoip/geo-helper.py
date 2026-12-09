#!/usr/bin/env python3
"""Online GeoIP fallback helper for the honeypot (Phase 5a, Level 2).

Runs on the SERVER HOST (NOT inside Docker). Containers call this when
their local db-ip database misses an IP; it asks ip-api.com exactly once
per IP and caches the answer permanently in a JSON file.

Stdlib only - no pip install needed.

Env:
    GEO_BIND   interface to bind (default 0.0.0.0 - answers only private
               clients, public clients get 403)
    GEO_PORT   port              (default 8099)
    GEO_CACHE  cache file        (default /home/user/honeypot/data/geo-override.json)
"""
import ipaddress
import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from urllib.request import urlopen, Request

BIND = os.environ.get("GEO_BIND", "0.0.0.0")
PORT = int(os.environ.get("GEO_PORT", "8099"))
CACHE_FILE = os.environ.get(
    "GEO_CACHE", "/home/user/honeypot/data/geo-override.json")
API_URL = ("http://ip-api.com/json/{ip}"
           "?fields=status,message,country,countryCode,regionName,city,lat,lon,"
           "timezone,as,isp,org,proxy,hosting,mobile")
API_TIMEOUT = 5
MAX_CACHE_ENTRIES = 50000
TOR_LIST = os.environ.get(
    "GEO_TOR_LIST", "/home/user/honeypot/data/tor-exits.txt")

_lock = threading.Lock()

_tor_set = set()
_tor_mtime = 0.0
_tor_lock = threading.Lock()


def _load_tor_list():
    """(Re)load the Tor exit-node list if the file changed. Never raises."""
    global _tor_set, _tor_mtime
    try:
        st = os.stat(TOR_LIST)
    except OSError:
        return
    if st.st_mtime == _tor_mtime:
        return
    try:
        s = set()
        with open(TOR_LIST, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line and not line.startswith("#"):
                    s.add(line)
        with _tor_lock:
            _tor_set = s
            _tor_mtime = st.st_mtime
        print("[geo-helper] loaded %d Tor exit nodes" % len(s), flush=True)
    except Exception as exc:
        print("[geo-helper] tor list load failed: %s" % exc, flush=True)


def _is_tor_exit(ip):
    _load_tor_list()
    with _tor_lock:
        return ip in _tor_set


def _load_cache():
    try:
        with open(CACHE_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            print("[geo-helper] loaded %d cached lookups" % len(data), flush=True)
            return data
    except FileNotFoundError:
        pass
    except Exception as exc:
        print("[geo-helper] cache load failed: %s" % exc, flush=True)
    return {}


_cache = _load_cache()


def _host_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return "127.0.0.1"


def _save_cache():
    try:
        os.makedirs(os.path.dirname(CACHE_FILE), exist_ok=True)
        tmp = CACHE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(_cache, fh)
        os.replace(tmp, CACHE_FILE)
    except Exception as exc:
        print("[geo-helper] cache save failed: %s" % exc, flush=True)


def _base(status, country, source="none"):
    return {"status": status, "country": country, "country_code": "",
            "city": "", "region": "", "latitude": 0.0, "longitude": 0.0,
            "timezone": "UTC", "source": source,
            "asn": "", "as_org": "", "isp": "",
            "proxy": False, "hosting": False, "mobile": False,
            "tor_exit": False}


def _classify(ip):
    """Public IPs -> None (go query); everything else -> terminal answer."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return _base("invalid", "Invalid IP")
    if addr.is_private:
        return _base("local", "Local network")
    if not addr.is_global:
        return _base("reserved", "Reserved (non-routable)")
    return None


def _query_api(ip):
    try:
        req = Request(API_URL.format(ip=ip),
                      headers={"User-Agent": "honeypot-geo/1.0"})
        with urlopen(req, timeout=API_TIMEOUT) as fh:
            data = json.load(fh)
    except Exception as exc:
        print("[geo-helper] ip-api request failed: %s" % exc, flush=True)
        return None
    if data.get("status") != "success":
        # never cache failures - we retry on the next sighting
        print("[geo-helper] ip-api no result for %s: %s"
              % (ip, data.get("message")), flush=True)
        return None
    res = _base("ok", data.get("country") or "Unknown", "ip-api")
    # ip-api "as" looks like "AS15169 Google LLC" -> split number + org
    as_raw = data.get("as") or ""
    asn, as_org = "", ""
    if as_raw.startswith("AS"):
        parts = as_raw.split(" ", 1)
        asn = parts[0]
        as_org = parts[1] if len(parts) > 1 else ""
    else:
        as_org = as_raw
    res.update({
        "country_code": data.get("countryCode") or "",
        "city": data.get("city") or "",
        "region": data.get("regionName") or "",
        "latitude": data.get("lat") or 0.0,
        "longitude": data.get("lon") or 0.0,
        "timezone": data.get("timezone") or "UTC",
        "asn": asn,
        "as_org": as_org or data.get("org") or "",
        "isp": data.get("isp") or "",
        "proxy": bool(data.get("proxy")),
        "hosting": bool(data.get("hosting")),
        "mobile": bool(data.get("mobile")),
    })
    return res


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        try:
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                with _lock:
                    n = len(_cache)
                _load_tor_list()
                with _tor_lock:
                    tn = len(_tor_set)
                self._send({"status": "ok", "cached": n, "bind": BIND,
                            "port": PORT, "cache_file": CACHE_FILE,
                            "tor_exits": tn, "tor_list": TOR_LIST})
                return
            if parsed.path == "/hostip":
                self._send({"status": "ok", "ip": _host_ip()})
                return
            if parsed.path != "/lookup":
                self._send({"status": "error",
                            "message": "use /health, /hostip or /lookup?ip=x"}, 404)
                return

            client = self.client_address[0]
            try:
                client_ok = ipaddress.ip_address(client).is_private
            except ValueError:
                client_ok = False
            if not client_ok:
                print("[geo-helper] REJECTED public client %s" % client,
                      flush=True)
                self._send({"status": "error", "message": "forbidden"}, 403)
                return

            ip = (parse_qs(parsed.query).get("ip", [""])[0] or "").strip()
            if not ip:
                self._send({"status": "error", "message": "missing ip"}, 400)
                return

            terminal = _classify(ip)
            if terminal is not None:
                self._send(terminal)
                return

            with _lock:
                cached = _cache.get(ip)
            if cached is not None:
                out = dict(cached)
                out["cached"] = True
                out["tor_exit"] = _is_tor_exit(ip)
                self._send(out)
                return

            res = _query_api(ip)
            if res is None:
                self._send(_base("unknown", "Unknown"))
                return
            res["tor_exit"] = _is_tor_exit(ip)

            with _lock:
                if len(_cache) < MAX_CACHE_ENTRIES:
                    _cache[ip] = res
                    _save_cache()
                else:
                    print("[geo-helper] cache full, not storing %s" % ip,
                          flush=True)
            out = dict(res)
            out["cached"] = False
            self._send(out)
            print("[geo-helper] %s -> %s, %s"
                  % (ip, res["country"], res["city"]), flush=True)
        except BrokenPipeError:
            pass
        except Exception as exc:
            print("[geo-helper] handler error: %s" % exc, flush=True)
            try:
                self._send({"status": "error", "message": "internal"}, 500)
            except Exception:
                pass


def main():
    server = ThreadingHTTPServer((BIND, PORT), Handler)
    print("[geo-helper] listening on %s:%d | cache=%s | upstream=ip-api.com"
          % (BIND, PORT, CACHE_FILE), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
