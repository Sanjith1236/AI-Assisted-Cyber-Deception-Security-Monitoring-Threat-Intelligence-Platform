#!/usr/bin/env python3
"""Host-side, idempotent: insert the AI hook installation into cowrie's
entrypoint.sh just before the final exec line. Run on the host:

    python3 patch_entrypoint.py [path/to/entrypoint.sh]
"""
import pathlib
import sys

DEFAULT = "/home/user/honeypot/config/cowrie/entrypoint.sh"


def main():
    p = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT)
    if not p.is_file():
        print("ERROR: %s not found" % p, file=sys.stderr)
        sys.exit(1)
    s = p.read_text(encoding="utf-8")
    if "install_ai_hook.py" in s:
        print("entrypoint already patched: %s" % p)
        return 0
    lines = s.splitlines(keepends=True)
    idx = None
    for i in range(len(lines) - 1, -1, -1):
        if lines[i].lstrip().startswith("exec "):
            idx = i
            break
    if idx is None:
        print("ERROR: no 'exec' line found in %s" % p, file=sys.stderr)
        print("Paste your entrypoint.sh content to the assistant.", file=sys.stderr)
        sys.exit(1)
    block = (
        "\n# --- AI relay hook (Phase 4 v2) ---\n"
        "export PYTHONPATH=/home/cowrie/cowrie-git${PYTHONPATH:+:$PYTHONPATH}\n"
        "if ! python3 /home/cowrie/cowrie-git/install_ai_hook.py; then\n"
        '    echo "FATAL: AI hook installation failed" >&2\n'
        "    exit 1\n"
        "fi\n"
    )
    lines.insert(idx, block)
    p.write_text("".join(lines), encoding="utf-8")
    print("entrypoint patched: hook install inserted before line %d in %s" % (idx + 1, p))
    return 0


if __name__ == "__main__":
    sys.exit(main())
