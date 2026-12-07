#!/bin/bash
# Daily refresh of the Tor exit-node list from Tor Project's Onionoo API
# (the old check.torproject.org/torbulkexitlist.txt now returns 404).
# Used by geo-helper and the ai-agent to badge attacker IPs as TOR EXIT.
set -u
DEST="/home/ubuntu/honeypot/data/tor-exits.txt"
URL="https://onionoo.torproject.org/details?type=relay&flag=Exit"
RAW="$(mktemp)"
OUT="$(mktemp)"

cleanup() { rm -f "$RAW" "$OUT"; }
trap cleanup EXIT

if ! curl -fsSL --max-time 90 "$URL" -o "$RAW" || [ ! -s "$RAW" ]; then
    echo "[tor-refresh] download failed (onionoo.torproject.org unreachable)"
    exit 1
fi

python3 - "$RAW" "$OUT" <<'EOF'
import json, re, sys
raw, out = sys.argv[1], sys.argv[2]
try:
    data = json.load(open(raw))
except Exception as exc:
    print("[tor-refresh] bad json: %s" % exc)
    sys.exit(1)
ipv4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
ips = set()
for relay in data.get("relays", []):
    for addr in relay.get("or_addresses", []):
        host = addr.rsplit(":", 1)[0].strip("[]")
        if ipv4.match(host):
            ips.add(host)
with open(out, "w") as fh:
    for ip in sorted(ips):
        fh.write(ip + "\n")
print(len(ips))
EOF

count=$(grep -c . "$OUT" 2>/dev/null || echo 0)
if [ "$count" -gt 10 ]; then
    mv "$OUT" "$DEST"
    trap - EXIT
    rm -f "$RAW"
    chmod 644 "$DEST"
    echo "[tor-refresh] updated $DEST ($count exit nodes)"
    exit 0
fi
echo "[tor-refresh] list suspiciously small ($count), keeping old file"
exit 1
