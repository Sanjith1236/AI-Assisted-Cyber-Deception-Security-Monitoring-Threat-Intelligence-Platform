"""GeoIP resolution for the honeypot (Phase 5a, Level 2 hybrid).

Layer 1: local db-ip City Lite .mmdb file - offline, instant, free.
Layer 2: host-side helper (scripts/geo-helper.py -> ip-api.com) for public
         IPs the local file misses. The helper caches results permanently,
         so every attacker IP is queried online at most once in its lifetime.

Only successful answers are cached here; failures are retried on the next
sighting so a temporary outage never becomes a permanent "Unknown".

Env:
    GEO_MMDB          path to the .mmdb file (read-only mount)
    GEO_HELPER_URL    e.g. http://geo-helper:8099/lookup  ("" disables layer 2)
    GEO_HELPER_TIMEOUT seconds to wait for the helper (default 2.5)
"""

import ipaddress
import os
import threading

import httpx

try:
    import geoip2.database
    from geoip2.errors import AddressNotFoundError
    HAVE_GEOIP2 = True
except Exception:
    HAVE_GEOIP2 = False

DEFAULT_MMDB = os.environ.get("GEO_MMDB", "/etc/geoip/dbip-city-lite.mmdb")
DEFAULT_ASN_MMDB = os.environ.get("GEO_ASN_MMDB",
                                  "/etc/geoip/dbip-asn-lite.mmdb")
DEFAULT_TOR_LIST = os.environ.get("GEO_TOR_LIST",
                                  "/etc/geoip/tor-exits.txt")
DEFAULT_HELPER = os.environ.get("GEO_HELPER_URL", "")
HELPER_TIMEOUT = float(os.environ.get("GEO_HELPER_TIMEOUT", "2.5"))

HOSTING_KEYS = (
    "amazon", "aws", "google", "digitalocean", "linode", "vultr", "hetzner",
    "ovh", "leaseweb", "contabo", "choopa", "psychz", "quadranet", "m247",
    "datacamp", "scaleway", "alibaba", "tencent", "microsoft", "oracle",
    "cloudflare", "azure", "hosting", "datacenter", "vps", "server",
    "the constant company", "i3d", "selectel", "bootline", "colocrossing",
)


def _result(ip, status, country, source="none"):
    return {"ip": ip, "status": status, "country": country, "country_code": "",
            "city": "", "region": "", "latitude": 0.0, "longitude": 0.0,
            "timezone": "UTC", "source": source,
            "asn": "", "as_org": "", "isp": "",
            "proxy": False, "hosting": False, "mobile": False,
            "tor_exit": False, "net_type": ""}


def _derive_net_type(res):
    """tor > proxy > hosting-flag > hosting-ASN-keyword > mobile > residential."""
    if res.get("tor_exit"):
        return "tor"
    if res.get("proxy"):
        return "proxy"
    if res.get("hosting"):
        return "datacenter"
    org = (res.get("as_org") or "").lower()
    for key in HOSTING_KEYS:
        if key in org:
            return "datacenter"
    if res.get("mobile"):
        return "mobile"
    if res.get("asn") or res.get("as_org"):
        return "residential"
    return "unknown"


def classify(ip):
    """Return a terminal result for non-public/invalid IPs, else None."""
    if not ip:
        return _result("", "invalid", "Invalid IP")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return _result(ip, "invalid", "Invalid IP")
    if addr.is_private:
        return _result(ip, "local", "Local network")
    if not addr.is_global:
        return _result(ip, "reserved", "Reserved (non-routable)")
    return None


class GeoIPResolver:
    def __init__(self, mmdb_path=None, helper_url=None, asn_mmdb_path=None,
                 tor_list_path=None):
        self.mmdb_path = mmdb_path if mmdb_path is not None else DEFAULT_MMDB
        self.asn_mmdb_path = (asn_mmdb_path if asn_mmdb_path is not None
                              else DEFAULT_ASN_MMDB)
        self.tor_list_path = (tor_list_path if tor_list_path is not None
                              else DEFAULT_TOR_LIST)
        self.helper_url = helper_url if helper_url is not None else DEFAULT_HELPER
        self.reader = None
        self.asn_reader = None
        self.reader_error = None
        self._cache = {}
        self._lock = threading.Lock()
        self._tor_set = set()
        self._tor_mtime = 0.0
        self._open_reader()

    def _open_reader(self):
        if not HAVE_GEOIP2:
            self.reader_error = "geoip2 library not installed"
            return
        if not os.path.exists(self.mmdb_path):
            self.reader_error = "mmdb file missing: %s" % self.mmdb_path
            return
        try:
            self.reader = geoip2.database.Reader(self.mmdb_path)
            self.reader_error = None
        except Exception as exc:
            self.reader = None
            self.reader_error = "mmdb open failed: %s" % exc
        # ASN database is optional (city data still works without it)
        if os.path.exists(self.asn_mmdb_path):
            try:
                self.asn_reader = geoip2.database.Reader(self.asn_mmdb_path)
            except Exception:
                self.asn_reader = None

    def status(self):
        return {"mmdb_ready": self.reader is not None,
                "mmdb_path": self.mmdb_path,
                "mmdb_error": self.reader_error,
                "asn_ready": self.asn_reader is not None,
                "asn_path": self.asn_mmdb_path,
                "tor_exits": len(self._tor_set),
                "helper_url": self.helper_url,
                "cached": len(self._cache)}

    def _load_tor_list(self):
        try:
            st = os.stat(self.tor_list_path)
        except OSError:
            return
        if st.st_mtime == self._tor_mtime:
            return
        try:
            s = set()
            with open(self.tor_list_path, encoding="utf-8",
                      errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        s.add(line)
            self._tor_set = s
            self._tor_mtime = st.st_mtime
        except OSError:
            pass

    def _is_tor_exit(self, ip):
        if not self.tor_list_path:
            return False
        self._load_tor_list()
        return ip in self._tor_set

    def _lookup_asn_mmdb(self, ip):
        """ASN + org from db-ip ASN Lite. Returns dict or None."""
        if self.asn_reader is None:
            return None
        try:
            asn = self.asn_reader.asn(ip)
        except Exception:
            return None
        num = getattr(asn, "autonomous_system_number", None)
        org = getattr(asn, "autonomous_system_organization", None) or ""
        if not num and not org:
            return None
        return {"asn": ("AS%s" % num) if num else "",
                "as_org": org, "isp": org}

    def _lookup_mmdb(self, ip):
        if self.reader is None:
            return None
        try:
            city = self.reader.city(ip)
        except (AddressNotFoundError, ValueError):
            return None
        except Exception:
            return None
        sub = city.subdivisions.most_specific
        res = _result(ip, "ok", city.country.name or "Unknown", "db-ip")
        res.update({
            "country_code": city.country.iso_code or "",
            "city": city.city.name or "",
            "region": sub.name or "",
            "latitude": city.location.latitude if city.location.latitude is not None else 0.0,
            "longitude": city.location.longitude if city.location.longitude is not None else 0.0,
            "timezone": city.location.time_zone or "UTC",
        })
        asn = self._lookup_asn_mmdb(ip)
        if asn:
            res.update(asn)
        return res

    def _lookup_helper(self, ip):
        if not self.helper_url:
            return None
        try:
            resp = httpx.get(self.helper_url, params={"ip": ip},
                             timeout=HELPER_TIMEOUT)
            if resp.status_code != 200:
                return None
            data = resp.json()
        except Exception:
            return None
        if data.get("status") != "ok":
            return None
        res = _result(ip, "ok", data.get("country") or "Unknown",
                      data.get("source") or "ip-api")
        res.update({
            "country_code": data.get("country_code") or "",
            "city": data.get("city") or "",
            "region": data.get("region") or "",
            "latitude": data.get("latitude") or 0.0,
            "longitude": data.get("longitude") or 0.0,
            "timezone": data.get("timezone") or "UTC",
            "asn": data.get("asn") or "",
            "as_org": data.get("as_org") or "",
            "isp": data.get("isp") or "",
            "proxy": bool(data.get("proxy")),
            "hosting": bool(data.get("hosting")),
            "mobile": bool(data.get("mobile")),
        })
        return res

    def resolve(self, ip):
        ip = (ip or "").strip()
        terminal = classify(ip)
        if terminal is not None:
            return terminal
        with self._lock:
            hit = self._cache.get(ip)
        if hit is not None:
            out = dict(hit)
            # Backfill ASN for entries cached before the ASN database existed
            if not out.get("asn") and not out.get("as_org"):
                asn = self._lookup_asn_mmdb(ip)
                if asn:
                    out.update(asn)
                    with self._lock:
                        self._cache[ip].update(asn)
            out["tor_exit"] = self._is_tor_exit(ip)
            out["net_type"] = _derive_net_type(out)
            out["cached"] = True
            return out
        res = self._lookup_mmdb(ip)
        if res is None:
            res = self._lookup_helper(ip)
            # helper already returns asn/as_org/isp/proxy/hosting/mobile
        if res is None:
            return _result(ip, "unknown", "Unknown")
        if not res.get("asn") and not res.get("as_org"):
            asn = self._lookup_asn_mmdb(ip)
            if asn:
                res.update(asn)
        res["tor_exit"] = self._is_tor_exit(ip)
        res["net_type"] = _derive_net_type(res)
        with self._lock:
            self._cache[ip] = dict(res)
        out = dict(res)
        out["cached"] = False
        return out

    def close(self):
        if self.reader is not None:
            try:
                self.reader.close()
            except Exception:
                pass


_resolver = None
_init_lock = threading.Lock()


def get_resolver():
    global _resolver
    if _resolver is None:
        with _init_lock:
            if _resolver is None:
                _resolver = GeoIPResolver()
    return _resolver
