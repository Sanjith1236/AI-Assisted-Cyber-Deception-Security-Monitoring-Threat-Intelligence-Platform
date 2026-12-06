#!/usr/bin/env python3
"""Add Phase 5a geo settings to docker-compose.yml (idempotent).

Adds to the ai-agent service:
    environment: GEO_MMDB, GEO_HELPER_URL
    volumes:     ./data:/etc/geoip:ro
    extra_hosts: geo-helper:host-gateway

Usage:  python3 scripts/patch-compose-geo.py [path/to/docker-compose.yml]
"""
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "docker-compose.yml"

try:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
except OSError as exc:
    print("ERROR: cannot read %s: %s" % (path, exc))
    sys.exit(1)

if "GEO_MMDB" in text:
    print("ALREADY PATCHED - nothing to do.")
    sys.exit(0)

lines = text.splitlines(keepends=True)
env_idx = vol_idx = None
env_indent = vol_indent = ""

for i, line in enumerate(lines):
    stripped = line.strip()
    if env_idx is None and re.match(r"^-\s*SERVER_IP=", stripped):
        env_idx = i
        env_indent = line[: len(line) - len(line.lstrip())]
    if vol_idx is None and stripped == "- ./ai-agent/state:/var/lib/agent":
        vol_idx = i
        vol_indent = line[: len(line) - len(line.lstrip())]

if env_idx is None or vol_idx is None:
    print("ERROR: anchors not found in %s" % path)
    print("  - SERVER_IP anchor:      %s" % ("found" if env_idx is not None else "MISSING"))
    print("  - ai-agent state volume: %s" % ("found" if vol_idx is not None else "MISSING"))
    print("Nearby lines for manual check:")
    for i, line in enumerate(lines, 1):
        if "SERVER_IP" in line or "ai-agent" in line or "environment" in line or "volumes" in line:
            print("  %d: %s" % (i, line.rstrip()))
    sys.exit(1)

env_insert = [
    env_indent + "- GEO_MMDB=/etc/geoip/dbip-city-lite.mmdb\n",
    env_indent + "- GEO_HELPER_URL=http://geo-helper:8099/lookup\n",
]
key_indent = vol_indent[:-2] if len(vol_indent) >= 2 else "    "
vol_insert = [
    vol_indent + "- ./data:/etc/geoip:ro\n",
    key_indent + "extra_hosts:\n",
    key_indent + '  - "geo-helper:host-gateway"\n',
]

# insert from the bottom up so earlier indexes stay valid
ins_at = vol_idx + 1
# extra_hosts must come AFTER the full volumes list: find first line whose
# indentation is <= service level and is not blank (next service/EOF)
j = ins_at
while j < len(lines):
    stripped = lines[j]
    if stripped.strip() == "":
        j += 1
        continue
    indent = len(stripped) - len(stripped.lstrip())
    if indent <= len(key_indent):
        break
    j += 1
lines[j:j] = vol_insert
lines[env_idx + 1 : env_idx + 1] = env_insert

new_text = "".join(lines)

try:
    import yaml
    yaml.safe_load(new_text)
    print("YAML parse: OK")
except ImportError:
    print("YAML parse: skipped (pyyaml not available)")
except Exception as exc:
    print("ERROR: patched file failed YAML parse: %s" % exc)
    sys.exit(1)

with open(path, "w", encoding="utf-8", newline="") as fh:
    fh.write(new_text)
print("PATCHED %s: added GEO_MMDB, GEO_HELPER_URL, geo volume, extra_hosts" % path)
