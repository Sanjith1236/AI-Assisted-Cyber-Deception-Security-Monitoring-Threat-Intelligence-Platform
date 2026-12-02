#!/usr/bin/env python3
"""Build initial fake state for the AI honeypot agent. Run once on the host:

    python3 build_state.py

Reads cowrie-honeyfs/ and wordpress-bait/ (if present) so the shell world
matches the SSH honeypot filesystem and the WordPress bait files.
"""

import json
import os
import posixpath
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATE = ROOT / "state"
HONEYFS = ROOT.parent / "cowrie-honeyfs"
WPBAIT = ROOT.parent / "wordpress-bait"


def _detect_server_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return "127.0.0.1"


SERVER_IP = os.environ.get("SERVER_IP") or _detect_server_ip()
NOW = time.time() - 86400

fs = {}


def put(path, node):
    path = posixpath.normpath(path)
    parts = path.strip("/").split("/")
    cur = ""
    for part in parts[:-1]:
        cur += "/" + part
        if cur not in fs:
            fs[cur] = d(uid=0, gid=0)
    fs[path] = node


def f(content="", mode="0644", uid=0, gid=0, size=None, mtime=NOW):
    return {"type": "file", "content": content, "mode": mode, "uid": uid, "gid": gid,
            "size": len(content) if size is None else size, "mtime": mtime}


def d(mode="0755", uid=0, gid=0, mtime=NOW):
    return {"type": "dir", "content": "", "mode": mode, "uid": uid, "gid": gid,
            "size": 4096, "mtime": mtime}


def tree(base, src, uid=0, gid=0, mode="0644", exclude=()):
    """Copy a host directory tree into the fake filesystem."""
    copied = 0
    if not src.is_dir():
        return 0
    for p in sorted(src.rglob("*")):
        rel = p.relative_to(src).as_posix()
        low = rel.lower()
        if any(x in low for x in exclude):
            continue
        dest = posixpath.join(base, rel)
        if p.is_dir():
            put(dest, d(uid=uid, gid=gid))
        elif p.is_file():
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            put(dest, f(text, mode=mode, uid=uid, gid=gid, mtime=p.stat().st_mtime))
            copied += 1
    return copied


# Mode/owner values the honeyfs merge must not clobber (it stamps generic
# uid=1000 / 0644 defaults onto everything it copies).
SENSITIVE = {
    "/etc/shadow": {"mode": "0640", "uid": 0, "gid": 42},
    "/etc/gshadow": {"mode": "0640", "uid": 0, "gid": 42},
    "/etc/passwd": {"mode": "0644", "uid": 0, "gid": 0},
    "/etc/passwd-": {"mode": "0644", "uid": 0, "gid": 0},
    "/etc/group": {"mode": "0644", "uid": 0, "gid": 0},
    "/etc/sudoers": {"mode": "0440", "uid": 0, "gid": 0},
    "/etc/sudoers.d/deploy": {"mode": "0440", "uid": 0, "gid": 0},
    "/etc/ssh/sshd_config": {"mode": "0644", "uid": 0, "gid": 0},
    "/etc/ssh/ssh_host_rsa_key": {"mode": "0600", "uid": 0, "gid": 0},
    "/etc/ssh/ssh_host_ed25519_key": {"mode": "0600", "uid": 0, "gid": 0},
    "/etc/ssh/ssh_host_ecdsa_key": {"mode": "0600", "uid": 0, "gid": 0},
    "/root": {"mode": "0700", "uid": 0, "gid": 0},
    "/root/.ssh": {"mode": "0700", "uid": 0, "gid": 0},
    "/root/.ssh/id_rsa": {"mode": "0600", "uid": 0, "gid": 0},
    "/root/.bashrc": {"mode": "0640", "uid": 0, "gid": 0},
    "/root/.bash_history": {"mode": "0600", "uid": 0, "gid": 0},
    "/tmp": {"mode": "1777", "uid": 0, "gid": 0},
    "/var/tmp": {"mode": "1777", "uid": 0, "gid": 0},
    "/var/www/html": {"mode": "0755", "uid": 33, "gid": 33},
}


PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
_apt:x:100:65534::/nonexistent:/usr/sbin/nologin
systemd-network:x:101:101:systemd Network Management:/:/usr/sbin/nologin
systemd-resolve:x:102:102:systemd Resolver:/:/usr/sbin/nologin
messagebus:x:103:103::/nonexistent:/usr/sbin/nologin
sshd:x:104:65534::/run/sshd:/usr/sbin/nologin
deploy:x:1000:1000:Deployment User:/home/deploy:/bin/bash
mysql:x:111:120:MySQL Server,,,:/nonexistent:/bin/false
"""

SHADOW = """root:$6$Kf9pQ2rL$0U8yT5wE7iO1pA3sD5fG7hJ9kL2zX4cV6bN8mQ1rT0yU2iO4pA6sD8fG0hJ2kL4zX6cV:19800:0:99999:7:::
daemon:*:19793:0:99999:7:::
bin:*:19793:0:99999:7:::
sys:*:19793:0:99999:7:::
www-data:*:19793:0:99999:7:::
nobody:*:19793:0:99999:7:::
sshd:*:19793:0:99999:7:::
deploy:$6$Jd4hS8vC$9mQ1rT0yU2iO4pA6sD8fG0hJ2kL4zX6cV0bN2mQ4rT6yU8iO0pA2sD4fG6hJ8kL0zX:19799:0:99999:7:::
mysql:!*::::::::
"""

GROUP = """root:x:0:
daemon:x:1:
bin:x:2:
sys:x:3:
adm:x:4:
tty:x:5:
disk:x:6:
lp:x:7:
mail:x:8:
news:x:9:
uucp:x:10:
man:x:12:
proxy:x:13:
kmem:x:15:
dialout:x:20:
fax:x:21:
voice:x:22:
cdrom:x:24:
floppy:x:25:
tape:x:26:
sudo:x:27:
audio:x:29:
dip:x:30:
www-data:x:33:
backup:x:34:
operator:x:37:
list:x:38:
irc:x:39:
src:x:40:
shadow:x:42:
utmp:x:43:
video:x:44:
sasl:x:45:
plugdev:x:46:
staff:x:50:
games:x:60:
users:x:100:
nogroup:x:65534:
deploy:x:1000:
mysql:x:120:
"""

CPUINFO = """processor   : 0
vendor_id   : GenuineIntel
cpu family  : 6
model       : 79
model name  : Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
stepping    : 2
microcode   : 0xb00002e
cpu MHz     : 2399.996
cache size  : 35840 KB
physical id : 0
siblings    : 4
core id     : 0
cpu cores   : 2
flags       : fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm cpuid faulting pti ssbd ibrs ibpb stibp fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid rdseed adx smap xsaveopt clflushopt arat
bogomips    : 4799.99
clflush size: 64
cache_alignment : 64
address sizes   : 40 bits physical, 48 bits virtual

processor   : 1
vendor_id   : GenuineIntel
cpu family  : 6
model       : 79
model name  : Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz
stepping    : 2
cpu MHz     : 2399.996
cache size  : 35840 KB
flags       : fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm cpuid faulting pti ssbd ibrs ibpb stibp fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid rdseed adx smap xsaveopt clflushopt arat
bogomips    : 4799.99
"""

MEMINFO = """MemTotal:       16277164 kB
MemFree:         9540320 kB
MemAvailable:   11827480 kB
Buffers:          234512 kB
Cached:          2103448 kB
SwapCached:            0 kB
Active:          4219044 kB
Inactive:        2104312 kB
SwapTotal:       2097148 kB
SwapFree:        2097148 kB
Dirty:               412 kB
Writeback:             0 kB
AnonPages:       3110556 kB
Mapped:           812344 kB
Shmem:            319488 kB
Slab:             402112 kB
SUnreclaim:       281044 kB
SReclaimable:     121068 kB
"""

VERSION = "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-116) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Fri Jun 13 14:50:46 UTC 2025"

MOUNTS = """sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
udev /dev devtmpfs rw,nosuid,relatime,size=8016612k,nr_inodes=2004153,mode=755 0 0
tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=1607844k,mode=755 0 0
/dev/sda1 / ext4 rw,relatime,errors=remount-ro 0 0
tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0
/dev/sda2 /home ext4 rw,relatime 0 0
/dev/sr0 /media/cdrom udf,iso9660 ro,nosuid,nodev,iocharset=utf8 0 0
"""

FSTAB = """# /etc/fstab: static file system information.
UUID=8f3c2a1e-6b1d-4f7a-9c2e-1d3b5a7e9f01  /       ext4  errors=remount-ro  0 1
UUID=B4C1-52E9                             /boot/efi vfat  umask=0077        0 1
UUID=a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d  /home   ext4  defaults          0 2
/dev/sr0  /media/cdrom  udf,iso9660  user,noauto,exec,utf8  0 0
"""

CRONTAB = """# /etc/crontab: system-wide crontab
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

17 *    * * *   root    cd / && run-parts --report /etc/cron.hourly
25 6    * * *   root    test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )
47 6    * * 7   root    test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )
52 6    1 * *   root    test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.monthly )
"""

CRON_BACKUP = """# /etc/cron.d/backup-database
17 2 * * * root /usr/local/bin/backup-db.sh >> /var/log/backup.log 2>&1
"""

BACKUP_LOG = """2026-09-15 02:17:04 starting dump of wp_honeypot...
2026-09-15 02:17:06 dump complete: /var/backups/wp_honeypot_20260915.sql (14.2 MB)
2026-09-16 02:17:03 starting dump of wp_honeypot...
2026-09-16 02:17:05 dump complete: /var/backups/wp_honeypot_20260916.sql (14.3 MB)
2026-09-17 02:17:04 starting dump of wp_honeypot...
2026-09-17 02:17:06 dump complete: /var/backups/wp_honeypot_20260917.sql (14.3 MB)
"""

AUTH_LOG = """Sep 29 03:10:12 svr04 sshd[1344]: Failed password for invalid user admin from 45.148.10.9 port 40212 ssh2
Sep 29 03:10:15 svr04 sshd[1344]: Failed password for invalid user admin from 45.148.10.9 port 40212 ssh2
Sep 29 03:10:18 svr04 sshd[1344]: connection closed by authenticating user root 45.148.10.9 port 40212 [preauth]
Sep 29 04:22:51 svr04 sshd[1389]: Failed password for root from 185.220.101.47 port 51922 ssh2
Sep 29 04:22:55 svr04 sshd[1389]: Failed password for root from 185.220.101.47 port 51922 ssh2
Sep 30 02:17:06 svr04 CRON[1421]: pam_unix(cron:session): session opened for user root by (uid=0)
Sep 30 02:17:07 svr04 CRON[1421]: pam_unix(cron:session): session closed for user root
Sep 30 09:41:22 svr04 sshd[1502]: Accepted publickey for deploy from 192.168.1.14 port 51234 ssh2: RSA SHA256:9f8e7d6c5b4a39281706f5e4d3c2b1a0
Sep 30 09:41:22 svr04 sshd[1502]: pam_unix(sshd:session): session opened for user deploy by (uid=0)
Sep 30 09:58:03 svr04 sshd[1502]: pam_unix(sshd:session): session closed for user deploy
"""

SYSLOG = """Sep 30 02:17:03 svr04 systemd[1]: Started Daily apt download activities.
Sep 30 04:00:01 svr04 systemd[1]: Started Cleanup of Temporary Directories.
Sep 30 06:30:12 svr04 kernel: [  322.441022] IPv6: ADDRCONF(NETDEV_CHANGE): eth0: link becomes ready
Sep 30 09:41:22 svr04 systemd-logind[812]: New session 42 of user deploy.
Sep 30 09:58:04 svr04 systemd-logind[812]: Removed session 42.
"""

APACHE_ACCESS = """45.148.10.9 - - [30/Sep/2026:04:12:33 +0000] "GET /wp-login.php HTTP/1.1" 200 4312 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
45.148.10.9 - - [30/Sep/2026:04:12:35 +0000] "POST /wp-login.php HTTP/1.1" 200 4312 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
45.148.10.9 - - [30/Sep/2026:04:12:37 +0000] "POST /wp-login.php HTTP/1.1" 200 4312 "-" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
185.220.101.47 - - [30/Sep/2026:05:01:10 +0000] "GET /xmlrpc.php HTTP/1.1" 200 12 "-" "python-requests/2.31.0"
185.220.101.47 - - [30/Sep/2026:05:01:11 +0000] "POST /xmlrpc.php HTTP/1.1" 200 390 "-" "python-requests/2.31.0"
192.168.1.14 - - [30/Sep/2026:09:44:02 +0000] "GET / HTTP/1.1" 200 12516 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
"""

APACHE_ERROR = """[Sun Sep 29 22:14:03.118942 2026] [mpm_prefork:notice] [pid 903] AH00163: Apache/2.4.52 (Ubuntu) PHP/8.1.2 configured -- resuming normal operations
[Sun Sep 29 22:14:03.119011 2026] [core:notice] [pid 903] AH00094: Command line: '/usr/sbin/apache2 -k start'
[Tue Sep 30 04:12:37.991234 2026] [php8:error] [pid 912] [client 45.148.10.9:39812] PHP Warning:  mysqli_connect(): (HY000/1045): Access denied for user 'wp_admin'@'localhost' (using password: YES) in /var/www/html/wp-config.php on line 32
"""

WPROOT = """<?php
/**
 * The base configuration for WordPress
 */

define( 'DB_NAME', 'wp_honeypot' );
define( 'DB_USER', 'wp_admin' );
define( 'DB_PASSWORD', 'fake_db_pass_123' );
define( 'DB_HOST', 'localhost' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

define( 'AUTH_KEY',         'put your unique phrase here' );
define( 'SECURE_AUTH_KEY',  'put your unique phrase here' );
define( 'LOGGED_IN_KEY',    'put your unique phrase here' );
define( 'NONCE_KEY',        'put your unique phrase here' );
define( 'AUTH_SALT',        'put your unique phrase here' );
define( 'SECURE_AUTH_SALT', 'put your unique phrase here' );
define( 'LOGGED_IN_SALT',   'put your unique phrase here' );
define( 'NONCE_SALT',       'put your unique phrase here' );

$table_prefix = 'wp_';
define( 'WP_DEBUG', false );
define( 'WP_AUTO_UPDATE_CORE', 'minor' );

if ( ! defined( 'ABSPATH' ) ) {
    define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-settings.php';
"""

WP_INDEX = """<?php
/**
 * Front to the WordPress application. This file doesn't do anything, but loads
 * wp-blog-header.php which does and tells WordPress to load the theme.
 */
define( 'WP_USE_THEMES', true );
require __DIR__ . '/wp-blog-header.php';
"""

WP_LOGIN_HEAD = """<?php
/**
 * WordPress Login Screen
 */
require __DIR__ . '/wp-load.php';
nocache_headers();
$errors = new WP_Error();
if ( isset( $_GET['loggedout'] ) && 'true' === $_GET['loggedout'] ) {
    $errors->add( 'loggedout', __( 'You are now logged out.' ), 'message' );
}
$errors = apply_filters( 'login_errors', $errors );
"""

WP_XMLRPC = """<?php
/**
 * XML-RPC server-side implementation for WordPress.
 */
include_once ABSPATH . 'wp-includes/class-IXR.php';
include_once ABSPATH . 'wp-includes/class-wp-xmlrpc-server.php';
$requests = isset( $HTTP_RAW_POST_DATA ) ? $HTTP_RAW_POST_DATA : file_get_contents( 'php://input' );
$server = new wp_xmlrpc_server();
$result = $server->serve_request( $requests );
"""

DEPLOY_SH = """#!/bin/bash
set -e
APP_DIR=/var/www/html
echo "[deploy] pulling latest release..."
rsync -avz --delete build/ deploy@web02:$APP_DIR/
echo "[deploy] clearing cache..."
wp --path=$APP_DIR cache flush
echo "[deploy] restarting php-fpm..."
systemctl restart php8.1-fpm
echo "[deploy] done at $(date)"
"""

BASHRC_USER = """# ~/.bashrc: executed by bash(1) for non-login shells.

case $- in
    *i*) ;;
      *) return;;
esac
HISTCONTROL=ignoreboth
HISTSIZE=1000
HISTFILESIZE=2000
shopt -s histappend
shopt -s checkwinsize
PS1='\\u@\\h:\\w\\$ '
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
"""

BASH_HISTORY_DEPLOY = """cd /var/www/html
wp plugin list
wp theme list
mysql -u wp_admin -p
systemctl status apache2
tail -f /var/log/apache2/error.log
grep -r "DB_PASSWORD" /var/www/html/
scp /var/backups/wp_honeypot_20260917.sql deploy@10.0.0.25:/backups/
ls -la /opt/backup/
cat /opt/backup/credentials.txt
sudo systemctl restart mysql
"""

AUTH_KEYS = """ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDk8v9pL2mN4qR6sT8uV0wX1yZ3aB5cD7eF9gH1jK3lM5nO7pQ9rS1tU3vW5xY7zA2bC4dE6fG8hI0jK2lM4nP6qR8sT0uV2wX4yZ6 deploy@laptop
"""


def main():
    # root skeleton
    for p in ("/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/local/bin",
              "/usr/lib", "/usr/share", "/lib", "/boot", "/dev", "/dev/pts",
              "/proc", "/sys", "/etc", "/etc/apt", "/etc/apache2",
              "/etc/apache2/sites-enabled", "/etc/apache2/mods-enabled",
              "/etc/mysql", "/etc/mysql/mysql.conf.d", "/etc/ssh",
              "/etc/cron.d", "/etc/sudoers.d", "/etc/netplan", "/etc/profile.d",
              "/var", "/var/log", "/var/log/apache2", "/var/log/apt",
              "/var/backups", "/var/cache", "/var/lib", "/var/lib/mysql",
              "/var/www", "/var/www/html", "/var/www/html/wp-admin",
              "/var/www/html/wp-content", "/var/www/html/wp-content/themes",
              "/var/www/html/wp-content/themes/twentytwentythree",
              "/var/www/html/wp-content/plugins", "/var/www/html/wp-includes",
              "/var/www/html/wp-content/uploads", "/var/www/html/wp-content/uploads/2026",
              "/var/www/html/wp-content/uploads/2026/09",
              "/var/spool/cron", "/run", "/srv", "/opt", "/opt/backup",
              "/mnt", "/media", "/tmp", "/home",
              "/home/r.chen", "/home/j.patel", "/home/a.mueller",
              "/root", "/root/.ssh", "/usr/src", "/usr/local"):
        put(p, d())

    # ownership / permission overrides that must not inherit defaults
    put("/tmp", d(mode="1777"))
    put("/var/tmp", d(mode="1777"))
    put("/root", d(mode="0700"))
    put("/root/.ssh", d(mode="0700"))
    for hdir in ("/home/deploy", "/home/r.chen", "/home/j.patel", "/home/a.mueller"):
        put(hdir, d(uid=1000, gid=1000))
        put(hdir + "/.ssh", d(mode="0700", uid=1000, gid=1000))

    # core config files
    put("/etc/passwd", f(PASSWD))
    put("/etc/passwd-", f(PASSWD.replace("deploy:x:1000", "deploy:x:1000"), mtime=NOW - 86400 * 40))
    put("/etc/shadow", f(SHADOW, mode="0640"))
    put("/etc/group", f(GROUP))
    put("/etc/hostname", f("svr04\n"))
    put("/etc/hosts", f("127.0.0.1\tlocalhost\n127.0.1.1\tsvr04\n\n::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n"))
    put("/etc/resolv.conf", f("nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"))
    put("/etc/os-release", f('PRETTY_NAME="Ubuntu 22.04.4 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.4 LTS (Jammy Jellyfish)"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\nHOME_URL="https://www.ubuntu.com/"\nSUPPORT_URL="https://help.ubuntu.com/"\nBUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\nUBUNTU_CODENAME=jammy\n'))
    put("/etc/issue", f("Ubuntu 22.04.4 LTS \\n \\l\n"))
    put("/etc/motd", f("Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/advantage\n\n0 updates can be applied immediately.\n"))
    put("/etc/fstab", f(FSTAB))
    put("/etc/crontab", f(CRONTAB))
    put("/etc/cron.d/backup", f(CRON_BACKUP))
    put("/etc/sudoers.d/deploy", f("deploy ALL=(ALL:ALL) ALL\n", mode="0440"))
    put("/etc/netplan/01-netcfg.yaml", f("network:\n  version: 2\n  ethernets:\n    eth0:\n      dhcp4: true\n"))
    put("/etc/sysctl.conf", f("# sysctl configuration\nnet.ipv4.ip_forward = 0\nnet.ipv4.conf.all.rp_filter = 1\nfs.file-max = 515663\n"))
    put("/etc/ssh/sshd_config", f("# /etc/ssh/sshd_config\nPort 22\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nX11Forwarding yes\nUsePAM yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n", mode="0644"))

    # logs
    put("/var/log/auth.log", f(AUTH_LOG))
    put("/var/log/syslog", f(SYSLOG))
    put("/var/log/backup.log", f(BACKUP_LOG))
    put("/var/log/apache2/access.log", f(APACHE_ACCESS))
    put("/var/log/apache2/error.log", f(APACHE_ERROR))
    put("/var/log/apache2/other_vhosts_access.log", f(""))
    put("/var/log/dpkg.log", f("2026-09-15 02:10:41 upgrade libc6:amd64 2.35-0ubuntu3.8 2.35-0ubuntu3.9\n2026-09-15 02:10:48 configure libc6:amd64 2.35-0ubuntu3.9\n2026-09-18 11:03:12 install wordpress 6.6.1+dfsg1-1\n"))

    # proc
    put("/proc/cpuinfo", f(CPUINFO))
    put("/proc/meminfo", f(MEMINFO))
    put("/proc/version", f(VERSION + "\n"))
    put("/proc/mounts", f(MOUNTS))
    put("/proc/cmdline", f("BOOT_IMAGE=/boot/vmlinuz-5.15.0-91-generic root=UUID=8f3c2a1e-6b1d-4f7a-9c2e-1d3b5a7e9f01 ro quiet splash\n"))
    put("/proc/sys/kernel/hostname", f("svr04\n"))

    # binaries (sizes fake, content empty -> cat renders binary garbage)
    bins = {
        "/bin/bash": 1190416, "/bin/sh": 1256048, "/bin/ls": 141840, "/bin/cat": 35248,
        "/bin/cp": 141360, "/bin/mv": 141392, "/bin/rm": 35248, "/bin/mkdir": 89968,
        "/bin/touch": 35248, "/bin/chmod": 89936, "/bin/chown": 90336, "/bin/ln": 90000,
        "/bin/gzip": 70560, "/bin/tar": 419430, "/bin/date": 58840, "/bin/sleep": 31168,
        "/bin/ps": 150816, "/bin/pwd": 31000, "/bin/echo": 31000, "/bin/kill": 70480,
        "/bin/df": 53920, "/bin/du": 150640,
        "/usr/bin/python3": 5816, "/usr/bin/perl": 900440, "/usr/bin/vim": 1876656,
        "/usr/bin/nano": 287712, "/usr/bin/grep": 150992, "/usr/bin/sed": 113752,
        "/usr/bin/awk": 119848, "/usr/bin/find": 192728, "/usr/bin/ssh": 837456,
        "/usr/bin/scp": 100744, "/usr/bin/rsync": 165952, "/usr/bin/curl": 203144,
        "/usr/bin/wget": 1107808, "/usr/bin/nc": 41472, "/usr/bin/openssl": 746640,
        "/usr/bin/apt": 48960, "/usr/bin/apt-get": 48960, "/usr/bin/dpkg": 307816,
        "/usr/bin/git": 3117192, "/usr/bin/sudo": 171840, "/usr/bin/su": 51480,
        "/usr/bin/passwd": 59568, "/usr/bin/chsh": 47272, "/usr/bin/top": 63808,
        "/usr/bin/htop": 149760, "/usr/bin/less": 160776, "/usr/bin/more": 47352,
        "/usr/bin/head": 35240, "/usr/bin/tail": 43480, "/usr/bin/wc": 35240,
        "/usr/bin/sort": 142440, "/usr/bin/uniq": 43344, "/usr/bin/cut": 47328,
        "/usr/bin/tr": 47464, "/usr/bin/tee": 47336, "/usr/bin/xargs": 63832,
        "/usr/bin/env": 43272, "/usr/bin/which": 27160, "/usr/bin/timeout": 47280,
        "/usr/bin/crontab": 59400, "/usr/bin/systemctl": 248048, "/usr/bin/service": 47304,
        "/usr/bin/mysql": 1167744, "/usr/bin/mysqldump": 399208, "/usr/bin/php": 43760,
        "/usr/bin/node": 40923600, "/usr/bin/npm": 639848, "/usr/bin/nmap": 1048576,
        "/usr/bin/tcpdump": 557296, "/usr/bin/ping": 47344, "/usr/bin/traceroute": 51136,
        "/usr/bin/dig": 86352, "/usr/bin/nslookup": 86320, "/usr/bin/arp": 51232,
        "/usr/bin/ip": 1008, "/usr/bin/ss": 143848, "/usr/bin/netstat": 1008,
        "/usr/bin/vi": 73136, "/usr/bin/unzip": 175808, "/usr/bin/zip": 175808,
        "/usr/sbin/sshd": 868760, "/usr/sbin/apache2": 442432, "/usr/sbin/mysqld": 167972680,
        "/usr/sbin/cron": 89752, "/usr/sbin/rsyslogd": 648600, "/usr/sbin/nologin": 47328,
        "/usr/sbin/adduser": 116640, "/usr/sbin/useradd": 106416, "/usr/sbin/userdel": 106600,
        "/usr/sbin/visudo": 106416, "/usr/sbin/tcpd": 34984, "/usr/sbin/ifconfig": 1008,
        "/usr/sbin/ntpd": 638176, "/usr/sbin/updatedb": 63856,
    }
    for path, size in bins.items():
        put(path, f("", mode="0755", size=size))

    # wordpress shell tree (mirrors the HTTP honeypot)
    put("/var/www/html/wp-config.php", f(WPROOT))
    put("/var/www/html/index.php", f(WP_INDEX, size=1606))
    put("/var/www/html/wp-login.php", f(WP_LOGIN_HEAD, size=22671))
    put("/var/www/html/xmlrpc.php", f(WP_XMLRPC, size=3354))
    put("/var/www/html/wp-blog-header.php", f("<?php\ndefine('WP_USE_THEMES', true);\nrequire __DIR__ . '/wp-blog-header.php';\n", size=299))
    put("/var/www/html/wp-settings.php", f("<?php\n// WordPress settings bootstrap\nif ( ! defined( 'WPINC' ) ) {\n    define( 'WPINC', true );\n}\n", size=167700))
    put("/var/www/html/wp-load.php", f("<?php\n// Bootstrap WordPress\nrequire_once ABSPATH . 'wp-config.php';\n", size=4500))
    put("/var/www/html/.htaccess", f("# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n"))
    put("/var/www/html/wp-content/themes/twentytwentythree/style.css", f("/*\nTheme Name: Twenty Twenty-Three\n*/\n", size=5000))

    # /opt bait + deploy script
    put("/opt/backup/credentials.txt",
        f("analytics_db: Br!ghtLabs_2026\nftp_upload: ftp_svr04 / Tr@nsitFtp99\ngrafana_admin: adm1n_Graph2026\n"))
    put("/opt/backup/db_dump_20260915.sql",
        f("-- LogiTrans Global Inc. nightly export\nINSERT INTO shipments (id, client, origin, dest, value) VALUES\n (1, 'Acme Freight', 'HAM', 'RTM', 18400.00),\n (2, 'NordLink AB', 'GOT', 'CPH', 7250.50),\n (3, 'Valtra Oy', 'HEL', 'STO', 22190.75);\n", size=14123543))
    put("/opt/deploy/deploy.sh", f(DEPLOY_SH, mode="0755"))
    put("/usr/local/bin/backup-db.sh",
        f("#!/bin/bash\nmysqldump -u wp_admin -pfake_db_pass_123 wp_honeypot | gzip > /var/backups/wp_honeypot_$(date +%Y%m%d).sql.gz\n", mode="0755"))

    # home: deploy (Phase 3 honeyfs overlays this)
    put("/home/deploy/.bashrc", f(BASHRC_USER, uid=1000, gid=1000))
    put("/home/deploy/.profile", f("# ~/.profile\nif [ -n \"$BASH_VERSION\" ]; then\n    . ~/.bashrc\nfi\n\nPATH=\"$HOME/bin:$HOME/.local/bin:$PATH\"\nexport PATH\n", uid=1000, gid=1000))
    put("/home/deploy/.bash_history", f(BASH_HISTORY_DEPLOY, uid=1000, gid=1000))
    put("/home/deploy/.ssh/authorized_keys", f(AUTH_KEYS, mode="0600", uid=1000, gid=1000))
    put("/home/deploy/.ssh/known_hosts", f("10.0.0.25 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyForKnownHosts0000000000000000000000\n", mode="0600", uid=1000, gid=1000))

    for user, hist in (
        ("r.chen", "mysql -u analytics -p\nhtop\ntail -f /var/log/mysql/error.log\n"),
        ("j.patel", "cd /var/www/html\nwp plugin update --all\nsystemctl reload apache2\n"),
        ("a.mueller", "ssh deploy@10.0.0.24\ndf -h\n"),
    ):
        put("/home/%s/.bashrc" % user, f(BASHRC_USER, uid=1000, gid=1000))
        put("/home/%s/.bash_history" % user, f(hist, uid=1000, gid=1000))
        put("/home/%s/.ssh" % user, d(mode="0700", uid=1000, gid=1000))

    # root bait
    put("/root/.bashrc", f(BASHRC_USER))
    put("/root/.bash_history",
        f("cd /var/www/html\nwp config set WP_DEBUG false --type=constant\nmysql -u root -p\nmysqldump -u wp_admin -pfake_db_pass_123 wp_honeypot > /root/wp_backup.sql\ntar czf /root/www_backup_20260912.tar.gz /var/www/html\napt update && apt -y upgrade\nsystemctl restart apache2\n"))
    put("/root/.ssh/id_rsa",
        f("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAmFakeKeyForBaitOnlyDoNotUse000000000000000000000\n0000000000000000000000000000000000000000000000000000000000000000\n-----END RSA PRIVATE KEY-----\n", mode="0600"))

    # Phase 2 WordPress bait -> shell-visible under /var/www/html
    n_wp = tree("/var/www/html", WPBAIT, uid=33, gid=33, exclude=("canary",))

    # Phase 3 Cowrie honeyfs -> shell-visible at identical paths.
    # Copied as root/0644 defaults, then ownership + sensitive modes are
    # re-asserted so the honeyfs merge cannot clobber the permission model.
    n_hf = tree("/", HONEYFS, uid=0, gid=0)

    for p in list(fs):
        node = fs[p]
        if p.startswith("/home/") and len(p) > len("/home"):
            node["uid"] = node["gid"] = 1000
        if p.startswith("/var/www/") and len(p) > len("/var/www"):
            node["uid"] = node["gid"] = 33
        if node.get("type") == "file" and p.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/")):
            node["mode"] = "0755"
        if node.get("type") == "file" and "/.ssh/" in p:
            node["mode"] = "0600"
        if p.endswith("/.ssh"):
            node["mode"] = "0700"
    for p, attrs in SENSITIVE.items():
        if p in fs:
            fs[p].update(attrs)
    if "/etc/hostname" in fs:
        fs["/etc/hostname"]["content"] = "svr04\n"
    if "/etc/hosts" in fs:
        fs["/etc/hosts"]["content"] = "127.0.0.1\tlocalhost\n127.0.1.1\tsvr04\n\n::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n"

    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / "fakefs.json").write_text(json.dumps(fs, ensure_ascii=False), encoding="utf-8")

    netstate = {
        "listening": [
            {"proto": "tcp", "local": "0.0.0.0:22", "remote": "0.0.0.0:*", "state": "LISTEN", "pid": 812, "prog": "sshd"},
            {"proto": "tcp", "local": "0.0.0.0:80", "remote": "0.0.0.0:*", "state": "LISTEN", "pid": 903, "prog": "apache2"},
            {"proto": "tcp", "local": "0.0.0.0:443", "remote": "0.0.0.0:*", "state": "LISTEN", "pid": 903, "prog": "apache2"},
            {"proto": "tcp", "local": "0.0.0.0:8080", "remote": "0.0.0.0:*", "state": "LISTEN", "pid": 903, "prog": "apache2"},
            {"proto": "tcp", "local": "127.0.0.1:3306", "remote": "0.0.0.0:*", "state": "LISTEN", "pid": 944, "prog": "mysqld"},
            {"proto": "tcp", "local": "127.0.0.1:631", "remote": "0.0.0.0:*", "state": "LISTEN", "pid": 780, "prog": "cupsd"},
            {"proto": "udp", "local": "127.0.0.53:53", "remote": "0.0.0.0:*", "state": "UNCONN", "pid": 745, "prog": "systemd-resolve"},
            {"proto": "udp", "local": "0.0.0.0:68", "remote": "0.0.0.0:*", "state": "UNCONN", "pid": 722, "prog": "dhclient"},
        ],
        "established": [
            {"proto": "tcp", "local": "%s:22" % SERVER_IP, "remote": "{CLIENT}", "state": "ESTABLISHED", "pid": 1502, "prog": "sshd"},
            {"proto": "tcp", "local": "127.0.0.1:3306", "remote": "127.0.0.1:54322", "state": "ESTABLISHED", "pid": 944, "prog": "mysqld"},
            {"proto": "tcp", "local": "%s:80" % SERVER_IP, "remote": "{CLIENT}", "state": "TIME_WAIT", "pid": 0, "prog": ""},
        ],
    }
    (STATE / "netstate.json").write_text(json.dumps(netstate, indent=1), encoding="utf-8")

    procs = {
        "next_pid": 3100,
        "processes": [
            {"pid": 1, "user": "root", "cmd": "/sbin/init", "start": "Sep19", "tty": "?"},
            {"pid": 412, "user": "root", "cmd": "/usr/lib/systemd/systemd-journald", "start": "Sep19", "tty": "?"},
            {"pid": 558, "user": "root", "cmd": "/usr/sbin/cron -f -P", "start": "Sep19", "tty": "?"},
            {"pid": 601, "user": "root", "cmd": "/usr/sbin/rsyslogd -n", "start": "Sep19", "tty": "?"},
            {"pid": 722, "user": "root", "cmd": "/sbin/dhclient -4 -v eth0", "start": "Sep19", "tty": "?"},
            {"pid": 745, "user": "systemd-resolve", "cmd": "/usr/lib/systemd/systemd-resolved", "start": "Sep19", "tty": "?"},
            {"pid": 780, "user": "root", "cmd": "/usr/sbin/cupsd -l", "start": "Sep19", "tty": "?"},
            {"pid": 812, "user": "root", "cmd": "/usr/sbin/sshd -D [listener] 0 of 10-100 startups", "start": "Sep19", "tty": "?"},
            {"pid": 903, "user": "www-data", "cmd": "/usr/sbin/apache2 -k start", "start": "Sep19", "tty": "?"},
            {"pid": 944, "user": "mysql", "cmd": "/usr/sbin/mysqld --daemonize --pid-file=/var/run/mysqld/mysqld.pid", "start": "Sep19", "tty": "?"},
            {"pid": 1102, "user": "root", "cmd": "/usr/sbin/ntpd -p pool.ntp.org", "start": "Sep19", "tty": "?"},
        ],
    }
    (STATE / "procs.json").write_text(json.dumps(procs, indent=1), encoding="utf-8")

    print("state written to %s" % STATE)
    print("  fakefs entries : %d" % len(fs))
    print("  wordpress bait : %d files copied" % n_wp)
    print("  cowrie honeyfs : %d files copied" % n_hf)
    if not HONEYFS.is_dir():
        print("  WARNING: %s not found - SSH bait files missing from shell world" % HONEYFS)
    if not WPBAIT.is_dir():
        print("  WARNING: %s not found - WordPress bait files missing from shell world" % WPBAIT)
    if n_wp == 0 and WPBAIT.is_dir():
        print("  WARNING: no wp-bait files copied (all excluded?)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
