#!/usr/bin/env bash
# =============================================================================
# netinfo.sh  —  Record the network configuration of one capture (step 1)
#
# Usage:   ./netinfo.sh <interface> "<location>" > captures/<label>.netinfo.txt
#          e.g. ./netinfo.sh en0 "Hostel room, Wi-Fi 5 GHz"
#
# Writes "key: value" lines (interface, IP/MAC, MTU, gateway, DNS servers,
# time, location). analyze.py picks the file up automatically when it sits
# next to the matching .tsv and adds a "Capture configuration" table.
# =============================================================================
IFACE="${1:?usage: netinfo.sh <interface> [location]}"
LOCATION="${2:-unspecified}"

ifc=$(ifconfig "$IFACE" 2>/dev/null) || { echo "No such interface: $IFACE" >&2; exit 1; }

# Map the BSD name (en0) to its hardware-port name ("Wi-Fi", "USB 10/100/1000 LAN", "iPhone USB")
PORT=$(networksetup -listallhardwareports 2>/dev/null |
       awk -v d="$IFACE" '/^Hardware Port/{p=substr($0,16)} $0=="Device: "d{print p}')

GW_LINE=$(route -n get default 2>/dev/null)
DEF_IF=$(awk '/interface:/{print $2}' <<<"$GW_LINE")

echo "interface: $IFACE"
echo "hardware_port: ${PORT:-unknown}"
echo "mac: $(awk '/ether /{print $2; exit}' <<<"$ifc")"
echo "ipv4: $(awk '/inet /{print $2; exit}' <<<"$ifc")"
echo "netmask: $(awk '/inet /{print $4; exit}' <<<"$ifc")"
echo "ipv6_global: $(awk '/inet6 / && $2 !~ /^fe80/{print $2; exit}' <<<"$ifc")"
echo "mtu: $(awk '/mtu/{for(i=1;i<=NF;i++) if($i=="mtu") print $(i+1); exit}' <<<"$ifc")"
echo "media: $(awk -F': ' '/media:/{print $2; exit}' <<<"$ifc")"
echo "default_gateway: $(awk '/gateway:/{print $2}' <<<"$GW_LINE")"
echo "default_route_interface: $DEF_IF"
echo "dns_servers: $(scutil --dns 2>/dev/null | awk '/nameserver\[/{print $3}' | sort -u | paste -sd, -)"
echo "start_time_local: $(date '+%Y-%m-%d %H:%M:%S %Z')"
echo "location: $LOCATION"
echo "os: $(sw_vers -productName) $(sw_vers -productVersion)"

# Warn (on stderr, so it doesn't pollute the file) if traffic will not use this interface
if [ -n "$DEF_IF" ] && [ "$DEF_IF" != "$IFACE" ]; then
  echo "WARNING: default route uses $DEF_IF, not $IFACE — turn the other interface off," \
       "or the capture on $IFACE will be nearly empty." >&2
fi
