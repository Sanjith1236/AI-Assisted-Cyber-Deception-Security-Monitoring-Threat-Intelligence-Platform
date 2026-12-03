#!/bin/bash
cd /home/cowrie/cowrie-git

# Ensure filesystem is in [shell] section (Cowrie reads from here)
grep -q "^\[shell\]" etc/cowrie.cfg || printf "\n[shell]\n" >> etc/cowrie.cfg
grep -q "filesystem = /home/cowrie/cowrie-git/etc/fs.pickle" etc/cowrie.cfg || \
  sed -i "/^\[shell\]/a filesystem = /home/cowrie/cowrie-git/etc/fs.pickle" etc/cowrie.cfg

# Build fs.pickle from bundled pickle + honeyfs
/home/cowrie/cowrie-env/bin/python3 << 'PYEOF'
import pickle
import os

bundled = '/home/cowrie/cowrie-git/src/cowrie/data/fs.pickle'
output = '/home/cowrie/cowrie-git/etc/fs.pickle'
honeyfs = '/home/cowrie/cowrie-git/honeyfs'

with open(bundled, 'rb') as f:
    fs = pickle.load(f)

# fs is root node: ['/', type, uid, gid, size, mode, mtime, children, lnk, x]
# Children live at index 7 (A_CONTENTS)
root_children = fs[7] if len(fs) > 7 and isinstance(fs[7], list) else []

def get_node(lst, name):
    for item in lst:
        if isinstance(item, list) and len(item) > 0 and item[0] == name:
            return item
    return None

def add_path(lst, parts, is_dir, content=None, size=0, perm=0o100644):
    if not parts:
        return
    name = parts[0]
    node = get_node(lst, name)
    if node is None:
        if len(parts) == 1:
            if is_dir:
                node = [name, 1, 1000, 1000, 4096, 0o40755, 0, [], None, None]
            else:
                # File: A_CONTENTS (index 7) holds bytes content
                node = [name, 2, 1000, 1000, size, perm, 0, content if content else b'', None, None]
            lst.append(node)
        else:
            node = [name, 1, 1000, 1000, 4096, 0o40755, 0, [], None, None]
            lst.append(node)
    if len(parts) > 1:
        if not isinstance(node[7], list):
            node[7] = []
        add_path(node[7], parts[1:], is_dir, content, size, perm)

for root, dirs, files in os.walk(honeyfs):
    rel = os.path.relpath(root, honeyfs)
    if rel == '.':
        continue
    parts = rel.split(os.sep)
    add_path(root_children, parts, True)
    for fname in files:
        fpath = os.path.join(root, fname)
        try:
            with open(fpath, 'rb') as f:
                content = f.read()
            add_path(root_children, parts + [fname], False, content, len(content), 0o100644)
        except Exception:
            pass

with open(output, 'wb') as f:
    pickle.dump(fs, f)

# Verify
d = pickle.load(open(output, 'rb'))
print('root len:', len(d))
print('deploy:', 'deploy' in str(d))
PYEOF

# Generate SSH host keys if they don't exist
if [ ! -f etc/ssh_host_rsa_key ]; then
    printf '\n\n' | /home/cowrie/cowrie-env/bin/ckeygen -t rsa -f etc/ssh_host_rsa_key -q 2>/dev/null || true
    printf '\n\n' | /home/cowrie/cowrie-env/bin/ckeygen -t ecdsa -f etc/ssh_host_ecdsa_key -q 2>/dev/null || true
    printf '\n\n' | /home/cowrie/cowrie-env/bin/ckeygen -t ed25519 -f etc/ssh_host_ed25519_key -q 2>/dev/null || true
fi

# Start Cowrie

# --- AI relay hook (Phase 4 v2) ---
export PYTHONPATH=/home/cowrie/cowrie-git${PYTHONPATH:+:$PYTHONPATH}
if ! python3 /home/cowrie/cowrie-git/install_ai_hook.py; then
    echo "FATAL: AI hook installation failed" >&2
    exit 1
fi
exec /home/cowrie/cowrie-env/bin/twistd -n -l var/log/cowrie/cowrie.log --pidfile "" cowrie
