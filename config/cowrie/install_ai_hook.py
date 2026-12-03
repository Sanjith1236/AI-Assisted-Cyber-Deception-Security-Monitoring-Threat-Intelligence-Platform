#!/usr/bin/env python3
"""Idempotently wrap Cowrie's raw-line entry points so every interactive shell
line is sent to the AI agent first, with Cowrie's original handler as fallback.

Targets the raw-line methods rather than the per-stage executor so full command lines - pipes, && chains, redirects - reach
the agent intact. Output is written via protocol.terminal (HoneyPotShell has no .write method), and a successful cd is mirrored into the shell's own cwd so the
prompt stays correct.

Run from the cowrie-git checkout (the entrypoint does this automatically).
Env overrides: AI_HOOK_FILE (path to python source),
AI_HOOK_METHOD (comma-separated method names; default lineReceived,queue_line).
Exit 0 = installed or already present; exit 1 = could not install (stderr).
"""
import ast
import os
import pathlib
import sys

MARKER = "# AI_RELAY_HOOK"
DEFAULT_FILE = "src/cowrie/shell/honeypot.py"
DEFAULT_METHODS = "lineReceived,queue_line"


def fail(msg):
    print("install_ai_hook: " + msg, file=sys.stderr)
    sys.exit(1)


def find_file():
    override = os.environ.get("AI_HOOK_FILE")
    if override:
        p = pathlib.Path(override)
        if not p.is_file():
            fail("AI_HOOK_FILE not found: %s" % p)
        return p
    p = pathlib.Path(DEFAULT_FILE)
    if p.is_file():
        return p
    candidates = []
    for q in pathlib.Path("src").rglob("*.py"):
        try:
            t = q.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if "command not found" in t and ".write(" in t:
            candidates.append(q)
    if len(candidates) == 1:
        return candidates[0]
    if not candidates:
        fail("no file with 'command not found' found under src/ - "
             "run: grep -rn 'command not found' src/ and report the output")
    fail("multiple candidate files, set AI_HOOK_FILE: " +
         ", ".join(str(c) for c in candidates))


def find_method(tree, name):
    for cls in ast.walk(tree):
        if isinstance(cls, ast.ClassDef):
            for fn in cls.body:
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name == name:
                    return cls, fn
    for fn in tree.body if isinstance(tree, ast.Module) else []:
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name == name:
            return None, fn
    return None, None


def describe_classes(tree):
    out = []
    for cls in ast.walk(tree):
        if isinstance(cls, ast.ClassDef):
            meths = [m.name for m in cls.body
                     if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
            out.append("%s(%s)" % (cls.name, ", ".join(meths[:15])))
    return " | ".join(out) or "none"


WRAPPER_TMPL = '''
{indent}# AI_RELAY_HOOK (installed automatically - do not edit by hand)
{indent}_ai_orig_{name} = {name}
{indent}def {name}(self, *args, **kwargs):
{indent}    line = args[0] if args else kwargs.get("line", "")
{indent}    if isinstance(line, str) and self._ai_relay_line(line):
{indent}        return None
{indent}    return self._ai_orig_{name}(*args, **kwargs)
'''

HELPER_TMPL = '''
{indent}def _ai_relay_line(self, line):
{indent}    """Send one raw shell line to the AI agent. True = fully handled."""
{indent}    try:
{indent}        if not getattr(self, "interactive", False):
{indent}            return False
{indent}        text = line.strip()
{indent}        if not text:
{indent}            return False
{indent}        first = text.split(" ")[0]
{indent}        if first in ("exit", "logout", "quit"):
{indent}            return False
{indent}        client_ip = ""
{indent}        try:
{indent}            client_ip = str(getattr(self.protocol, "realClientIP", "") or "")
{indent}        except Exception:
{indent}            client_ip = ""
{indent}        if not client_ip:
{indent}            try:
{indent}                client_ip = str(self.protocol.getProtoTransport().transport.getPeer().host or "")
{indent}            except Exception:
{indent}                client_ip = ""
{indent}        import ai_relay
{indent}        out = ai_relay.run(text, session=str(id(self)), client_ip=client_ip)
{indent}    except Exception:
{indent}        out = None
{indent}    if out is None:
{indent}        return False
{indent}    try:
{indent}        self.protocol.events.dispatch(
{indent}            "cowrie.command.input", "CMD: %(input)s", input=text
{indent}        )
{indent}    except Exception:
{indent}        pass
{indent}    if first == "cd" and out == "":
{indent}        try:
{indent}            import posixpath as _pp
{indent}            parts = text.split(None, 1)
{indent}            words = parts[1].split() if len(parts) > 1 else []
{indent}            target = ""
{indent}            for w in words:
{indent}                if w == "-":
{indent}                    target = "-"
{indent}                    break
{indent}                if w.startswith("-"):
{indent}                    continue
{indent}                target = w.strip("'\\\"")
{indent}                break
{indent}            home = self.user.get("home", "/")
{indent}            old = self.cwd
{indent}            if target == "-":
{indent}                self.cwd = getattr(self, "_ai_prev_cwd", home)
{indent}                self._ai_prev_cwd = old
{indent}            elif target:
{indent}                self._ai_prev_cwd = old
{indent}                if target.startswith("/"):
{indent}                    self.cwd = _pp.normpath(target)
{indent}                else:
{indent}                    self.cwd = _pp.normpath(_pp.join(old, target))
{indent}            else:
{indent}                self.cwd = home
{indent}        except Exception:
{indent}            pass
{indent}    if out:
{indent}        if not out.endswith("\\n"):
{indent}            out += "\\n"
{indent}        try:
{indent}            self.protocol.terminal.write(out.encode("utf-8", "replace"))
{indent}        except Exception:
{indent}            pass
{indent}    try:
{indent}        self.showPrompt()
{indent}    except Exception:
{indent}        pass
{indent}    return True
'''


def main():
    script_dir = pathlib.Path(__file__).resolve().parent
    if script_dir.name and (script_dir / "src").is_dir():
        os.chdir(script_dir)
    path = find_file()
    src = path.read_text(encoding="utf-8")
    if MARKER in src:
        print("install_ai_hook: already installed in %s" % path)
        return 0
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        fail("cannot parse %s: %s" % (path, e))

    names = [n.strip() for n in
             os.environ.get("AI_HOOK_METHOD", DEFAULT_METHODS).split(",")
             if n.strip()]
    found = []
    for n in names:
        cls, fn = find_method(tree, n)
        if fn is not None:
            found.append((cls, fn, n))
        else:
            print("install_ai_hook: method '%s' not present, skipping" % n)
    if not found:
        fail("none of [%s] found in %s; classes present: %s"
             % (",".join(names), path, describe_classes(tree)))

    lines = src.splitlines(keepends=True)
    helper_done = False
    for cls, fn, n in sorted(found, key=lambda t: t[1].end_lineno, reverse=True):
        indent = " " * fn.col_offset
        block = WRAPPER_TMPL.format(indent=indent, name=n)
        if not helper_done:
            block += HELPER_TMPL.format(indent=indent)
            helper_done = True
        lines[fn.end_lineno:fn.end_lineno] = [block]
    new_src = "".join(lines)
    try:
        ast.parse(new_src)
    except SyntaxError as e:
        fail("generated wrapper has a syntax error: %s" % e)
    backup = path.with_suffix(path.suffix + ".orig")
    if not backup.exists():
        backup.write_text(src, encoding="utf-8")
    path.write_text(new_src, encoding="utf-8")
    wrapped = ", ".join(
        "%s.%s" % (cls.name if cls else "<module>", n) for cls, fn, n in found)
    print("install_ai_hook: wrapped %s in %s (backup: %s)"
          % (wrapped, path, backup.name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
