#!/usr/bin/env bash
# =============================================================================
# generate.sh  —  Repeatable "web browsing" workload for the capture
#
# Usage:   sudo ./generate.sh [minutes]      (default 10)
#
# Run this WHILE Wireshark is capturing. It:
#   1. clears the ARP table and DNS cache so ARP + DNS exchanges are recorded
#   2. pings the default gateway and a public host        -> ICMP echo
#   3. runs a traceroute                                   -> ICMP time-exceeded,
#                                                            TTL / hop counts
#   4. loops over HTTPS and plain-HTTP sites with curl     -> DNS, TCP, TLS, HTTP
#      (plain-HTTP sites let us count requests vs "200 OK" and measure delay)
# The same script is run on each interface so the comparison is fair.
# =============================================================================
MINUTES="${1:-10}"
END=$(( $(date +%s) + MINUTES*60 ))

GATEWAY=$(route -n get default 2>/dev/null | awk '/gateway/{print $2}')
echo "Default gateway: ${GATEWAY:-unknown}"

echo "[1] Clearing ARP table and DNS cache"
arp -a -d 2>/dev/null
dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null

echo "[2] ICMP echo"
[ -n "$GATEWAY" ] && ping -c 5 "$GATEWAY"
ping -c 5 8.8.8.8

echo "[3] traceroute"
# 1 probe/hop, 1-s wait: mobile carriers often hide their routers (* * *),
# so keep this short; hop counts are estimated from TTLs in analyze.py anyway
traceroute -m 15 -q 1 -w 1 www.ncsu.edu

# Plain-HTTP sites (unencrypted -> HTTP fields visible) + common HTTPS sites
SITES=(
  http://neverssl.com http://httpforever.com http://example.com
  http://info.cern.ch http://www.columbia.edu/~fdc/sample.html
  https://www.ncsu.edu https://www.wikipedia.org https://www.github.com
  https://www.cnn.com https://www.bbc.com https://www.amazon.com
  https://www.reddit.com https://www.nytimes.com https://www.apple.com
)

echo "[4] Browsing loop for $MINUTES minute(s)"
round=0
while [ "$(date +%s)" -lt "$END" ]; do
  round=$((round+1))
  for url in "${SITES[@]}"; do
    # -o /dev/null discards the page; -w prints status code and total time
    curl -s -L -o /dev/null --max-time 10 \
         -w "round $round  %{http_code}  %{time_total}s  $url\n" "$url"
    sleep 1
  done
  # flush DNS every round so new lookups appear in the trace
  dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null
done
echo "Finished."