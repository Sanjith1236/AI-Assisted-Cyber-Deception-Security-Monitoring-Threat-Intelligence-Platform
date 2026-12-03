#!/usr/bin/env python3
"""HTTP bridge: Cowrie shell session -> AI agent container.
Runs inside the Cowrie container. run() returns the output string, or None
to signal the caller to fall back to Cowrie's built-in command handling.
"""
import json
import os
import urllib.error
import urllib.request

AGENT_URL = os.environ.get("AI_AGENT_URL", "http://ai-agent:9000/cmd")
TIMEOUT = int(os.environ.get("AI_AGENT_TIMEOUT", "75"))


def run(stmt, session="default", client_ip=""):
    try:
        payload = {"session": session, "command": stmt}
        if client_ip:
            payload["client_ip"] = client_ip
        req = urllib.request.Request(
            AGENT_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("output", "")
    except Exception:
        return None
