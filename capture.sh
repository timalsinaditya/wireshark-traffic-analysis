#!/usr/bin/env bash
# =============================================================================
# capture.sh  —  Run one complete trace: config record + capture + workload
#
# Usage:   sudo ./capture.sh <label> <interface> <browse|stream> [minutes] ["location"] [video-url]
#
#   Trace 1:  sudo ./capture.sh wifi_browse   en0 browse 10 "Lab, Wi-Fi"
#   Trace 2:  sudo ./capture.sh wifi_youtube  en0 stream 10 "Lab, Wi-Fi"
#   Trace 3:  sudo ./capture.sh wired_browse  en7 browse 10 "Lab, Ethernet"
#             (find the wired/USB-tether name with:  networksetup -listallhardwareports
#              and switch Wi-Fi OFF first so all traffic uses that interface)
#
# Produces:  captures/<label>.pcapng       the raw trace
#            captures/<label>.netinfo.txt  interface / IP / MAC / MTU / gateway / time
#
# browse = runs generate.sh (ARP flush, DNS flush, ping, traceroute, curl loop)
# stream = opens YouTube (or the 6th arg, a video URL) in your browser; start a long video, keep the tab in
#          front and the quality fixed (e.g. 1080p) for the whole capture.
# sudo is needed because /dev/bpf* (packet capture) and `arp -d` are root-only.
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

LABEL="${1:?label}"; IFACE="${2:?interface}"; MODE="${3:?browse|stream}"
MINUTES="${4:-10}"; LOCATION="${5:-unspecified}"
YOUTUBE_URL="${6:-https://www.youtube.com}"   # optional 6th arg: a specific video link

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo." >&2; exit 1; }
TSHARK="/Applications/Wireshark.app/Contents/MacOS/tshark"
[ -x "$TSHARK" ] || TSHARK="$(command -v tshark)"
USER_NAME="${SUDO_USER:-$USER}"

mkdir -p captures
PCAP="captures/$LABEL.pcapng"
./netinfo.sh "$IFACE" "$LOCATION" > "captures/$LABEL.netinfo.txt"
cat "captures/$LABEL.netinfo.txt"

SECS=$(( MINUTES * 60 ))
echo "== Capturing $SECS s on $IFACE -> $PCAP"
# -a duration stops automatically; -q keeps the console quiet.
# Capture filter: leave out SSH (port 22) so remote-terminal use during the
# capture does not mix into the measured workload.
CAPTURE_FILTER="not port 22"
echo "Capture filter: $CAPTURE_FILTER"
"$TSHARK" -i "$IFACE" -f "$CAPTURE_FILTER" -a "duration:$SECS" -q -w "$PCAP" &
TS_PID=$!
# even if interrupted (Ctrl-C), stop tshark and give the files back to the user
# (|| true on each step: under set -e a failing cleanup step would turn a
#  successful run into a non-zero exit, i.e. a false "trace reported an error")
trap 'kill "$TS_PID" 2>/dev/null || true; wait "$TS_PID" 2>/dev/null || true; chown "$USER_NAME" "$PCAP" "captures/$LABEL.netinfo.txt" 2>/dev/null || true' EXIT
sleep 3                                         # let tshark open the interface

case "$MODE" in
  browse)
    # generate.sh spends ~1 min on ping/traceroute, so give the loop the rest
    ./generate.sh "$(( MINUTES > 1 ? MINUTES - 1 : 1 ))" || true ;;
  stream)
    # flush caches so the DNS/ARP start-up of the stream is in the trace too
    arp -a -d >/dev/null 2>&1 || true
    dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true
    # open the browser as the normal user, not as root
    sudo -u "$USER_NAME" open "$YOUTUBE_URL"
    echo "Press PLAY now. Capture ends automatically in $MINUTES min." ;;
  *) echo "mode must be browse or stream" >&2; kill "$TS_PID"; exit 1 ;;
esac

wait "$TS_PID" || true
chown "$USER_NAME" "$PCAP" "captures/$LABEL.netinfo.txt"
echo "== Done: $PCAP ($(du -h "$PCAP" | cut -f1))"
echo "Next:  ./exports.sh captures/*.pcapng && python3 analyze.py captures/*.tsv --out results"
