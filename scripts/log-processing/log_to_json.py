#!/usr/bin/env python3
import os
import json
import time
import re
import sys
from datetime import datetime

LOG_DIR = "/home/user/honeypot/logs"
JSON_DIR = os.path.join(LOG_DIR, "json")

SOURCES = {
    "cowrie": {
        "path": os.path.join(LOG_DIR, "cowrie", "cowrie.log"),
        "parser": "cowrie"
    },
    "wordpress": {
        "path": os.path.join(LOG_DIR, "wordpress", "access.log"),
        "parser": "apache"
    },
    "mysql": {
        "path": os.path.join(LOG_DIR, "mysql", "mysql.log"),
        "parser": "mysql"
    },
    "docker-api": {
        "path": os.path.join(LOG_DIR, "docker-api", "docker.log"),
        "parser": "docker"
    }
}

def parse_cowrie_line(line):
    pattern = r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})[\+\-]\d{4}\s+\[(\w+)\]\s+(.*)'
    match = re.match(pattern, line)
    if match:
        return {
            "service": "cowrie",
            "timestamp": match.group(1),
            "log_level": match.group(2),
            "message": match.group(3).strip()
        }
    return {"service": "cowrie", "raw": line.strip()}

def parse_apache_line(line):
    pattern = r'([\d\.\-]+)\s+-\s+-\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"'
    match = re.match(pattern, line)
    if match:
        return {
            "service": "wordpress",
            "remote_ip": match.group(1),
            "timestamp": match.group(2),
            "request": match.group(3),
            "status": int(match.group(4)),
            "bytes": int(match.group(5)),
            "referer": match.group(6),
            "user_agent": match.group(7)
        }
    return {"service": "wordpress", "raw": line.strip()}

def parse_mysql_line(line):
    pattern = r'(\d{6}\s+\d{2}:\d{2}:\d{2})\s+(\d+)\s+(.*)'
    match = re.match(pattern, line)
    if match:
        return {
            "service": "mysql",
            "timestamp": match.group(1),
            "thread_id": int(match.group(2)),
            "message": match.group(3).strip()
        }
    return {"service": "mysql", "raw": line.strip()}

def parse_docker_line(line):
    try:
        data = json.loads(line)
        data["service"] = "docker-api"
        return data
    except json.JSONDecodeError:
        return {"service": "docker-api", "raw": line.strip()}

PARSERS = {
    "cowrie": parse_cowrie_line,
    "apache": parse_apache_line,
    "mysql": parse_mysql_line,
    "docker": parse_docker_line
}

def get_offsets():
    offsets = {}
    offset_file = os.path.join(JSON_DIR, ".offsets")
    if os.path.exists(offset_file):
        with open(offset_file) as f:
            for line in f:
                if line.strip():
                    parts = line.strip().split(":")
                    if len(parts) == 2:
                        offsets[parts[0]] = int(parts[1])
    return offsets

def save_offsets(offsets):
    offset_file = os.path.join(JSON_DIR, ".offsets")
    with open(offset_file, "w") as f:
        for name, offset in offsets.items():
            f.write(f"{name}:{offset}\n")

def process_service(name, config, offsets):
    log_path = config["path"]
    parser = PARSERS[config["parser"]]
    json_path = os.path.join(JSON_DIR, f"{name}.json")

    if not os.path.exists(log_path):
        return False

    current_offset = offsets.get(name, 0)

    try:
        file_size = os.path.getsize(log_path)
        if file_size < current_offset:
            current_offset = 0
    except OSError:
        return False

    new_entries = []
    try:
        with open(log_path, "r", errors="replace") as f:
            f.seek(current_offset)
            for line in f:
                line = line.strip()
                if line:
                    parsed = parser(line)
                    parsed["timestamp"] = parsed.get("timestamp", datetime.now().isoformat())
                    new_entries.append(json.dumps(parsed))
            new_offset = f.tell()
    except Exception as e:
        print(f"[ERROR] Reading {log_path}: {e}", file=sys.stderr)
        return False

    if new_entries:
        with open(json_path, "a") as f:
            for entry in new_entries:
                f.write(entry + "\n")
        offsets[name] = new_offset
        save_offsets(offsets)
        print(f"[{name}] Processed {len(new_entries)} new entries")

    return True

def watch_mode():
    os.makedirs(JSON_DIR, exist_ok=True)
    offsets = get_offsets()
    print(f"Log processor started. Monitoring: {', '.join(SOURCES.keys())}")
    print(f"JSON output: {JSON_DIR}")

    while True:
        for name, config in SOURCES.items():
            process_service(name, config, offsets)
        time.sleep(2)

def one_shot():
    os.makedirs(JSON_DIR, exist_ok=True)
    offsets = get_offsets()
    total = 0
    for name, config in SOURCES.items():
        if process_service(name, config, offsets):
            total += 1
    print(f"Processed {total} services")

if __name__ == "__main__":
    if "--watch" in sys.argv:
        watch_mode()
    else:
        one_shot()
