#!/bin/sh
S={IP}/12
iptables -C DOCKER-USER -s $S -j DROP 2>/dev/null || iptables -I DOCKER-USER -s $S -j DROP
iptables -C DOCKER-USER -s $S -d 172.16.0.0/12 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -s $S -d 172.16.0.0/12 -j ACCEPT
iptables -C DOCKER-USER -s $S -d 10.0.0.0/8 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -s $S -d 10.0.0.0/8 -j ACCEPT
iptables -C DOCKER-USER -s $S -d 172.31.0.0/16 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -s $S -d 172.31.0.0/16 -j ACCEPT
iptables -C DOCKER-USER -s $S -p tcp --dport 53 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -s $S -p tcp --dport 53 -j ACCEPT
iptables -C DOCKER-USER -s $S -p udp --dport 53 -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -s $S -p udp --dport 53 -j ACCEPT
iptables -C DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# --- Cloud hardening (wide-SG mode): protect host-bound services ---
# INPUT ordering note: each -I inserts at TOP, and the SYN-LOG block below
# runs LAST so it always ends up as rule #1 (log before any reject).
iptables -C INPUT -p tcp --dport 8099 ! -s 172.16.0.0/12 -j REJECT 2>/dev/null || iptables -I INPUT -p tcp --dport 8099 ! -s 172.16.0.0/12 -j REJECT
iptables -C INPUT -p tcp --dport 11434 ! -s 172.16.0.0/12 -j REJECT 2>/dev/null || iptables -I INPUT -p tcp --dport 11434 ! -s 172.16.0.0/12 -j REJECT
iptables -C INPUT -i lo -j ACCEPT 2>/dev/null || iptables -I INPUT -i lo -j ACCEPT
iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -I INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# DOCKER-USER: dashboard stays home-IP-only; agent API stays docker-internal
# dashboard:5000 — Tailscale tailnet only (immune to home-IP rotation; public stays dropped)
while :; do
    rule=$(iptables -S DOCKER-USER 2>/dev/null | grep -- '--dport 5000 -j DROP' | head -1)
    [ -z "$rule" ] && break
    eval "iptables -D DOCKER-USER ${rule#-A DOCKER-USER }"
done
iptables -C DOCKER-USER -p tcp --dport 5000 ! -s 100.64.0.0/10 -j DROP 2>/dev/null || iptables -I DOCKER-USER -p tcp --dport 5000 ! -s 100.64.0.0/10 -j DROP
iptables -C DOCKER-USER -p tcp --dport 9000 ! -s 172.16.0.0/12 -j DROP 2>/dev/null || iptables -I DOCKER-USER -p tcp --dport 9000 ! -s 172.16.0.0/12 -j DROP

# --- F4: SYN-scan detection (Phase 5b) ---
# Log every new TCP SYN to the kernel ring buffer so scan-forwarder can
# detect scans to closed ports (invisible at the application layer).
# Non-terminating: packet continues through the chain normally.
iptables -C INPUT -p tcp --syn -m state --state NEW \
  -j LOG --log-prefix "HONEYPOT-SYN: " --log-level 4 2>/dev/null || \
iptables -I INPUT -p tcp --syn -m state --state NEW \
  -j LOG --log-prefix "HONEYPOT-SYN: " --log-level 4
