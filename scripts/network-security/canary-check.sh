#!/bin/bash
# Canary API Key Monitor
# This script checks if canary API keys have been used

CANARY_LOG="/home/user/honeypot/logs/canary-access.log"

echo "=== Canary API Key Monitor ==="
echo "Checking for unauthorized access..."

# Check for canary key usage in logs
if [ -f "$CANARY_LOG" ]; then
    echo "Recent canary accesses:"
    tail -10 "$CANARY_LOG"
    echo ""
    echo "Total accesses: $(wc -l < "$CANARY_LOG")"
else
    echo "No canary access log found."
fi

echo ""
echo "Canary API Keys to monitor:"
echo "  sk_live_************************* (Primary)"
echo "  sk_live_************************* (Secondary)"
