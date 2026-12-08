#!/usr/bin/env bash
# =============================================================================
# run_all.sh  —  Guided run of all three traces (about 35 minutes)
#
# Usage:   sudo ./run_all.sh
#
#   Trace 1  wifi_browse   Wi-Fi (en0), scripted browsing      10 min
#   Trace 2  wifi_youtube  Wi-Fi (en0), YouTube streaming      10 min
#   Trace 3  usb_browse    USB tethering / Ethernet, browsing  10 min
#
# Between traces it pauses and tells you what to do. Wi-Fi is switched off
# automatically for trace 3 and switched back on at the end.
# Then it exports the fields with tshark and runs analyze.py.
# =============================================================================
set -uo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "Run with:  sudo ./run_all.sh"; exit 1; }
MIN="${MINUTES:-10}"
rm -f captures/*.pcapng captures/*.tsv captures/*.netinfo.txt   # old/partial attempts
USER_NAME="${SUDO_USER:-$USER}"
# keep the Mac awake (no display/idle/system sleep) until this script exits
caffeinate -dimsu -w $$ &

pause() { echo; read -r -p ">>> $1  [press Enter] " _; }
default_if() { route -n get default 2>/dev/null | awk '/interface:/{print $2}'; }

echo "== Wireshark project: 3 traces x $MIN min"
read -r -p "Location (e.g. 'Pulchowk Campus, Lalitpur — hostel room'): " LOC
LOC="${LOC:-unspecified}"
read -r -p "YouTube video link for trace 2 (Enter = open YouTube home and pick one): " VIDEO
VIDEO="${VIDEO:-https://www.youtube.com}"

# ---------------- Trace 1 ----------------
pause "TRACE 1 (Wi-Fi browsing): connect to Wi-Fi, close other apps/tabs that use the network"
./capture.sh wifi_browse en0 browse "$MIN" "$LOC, Wi-Fi" || echo "!! trace 1 reported an error"

# ---------------- Trace 2 ----------------
pause "TRACE 2 (Wi-Fi YouTube): the video opens in your browser — press PLAY at once, set a fixed quality (e.g. 1080p), keep the tab in front, don't touch anything for $MIN min"
./capture.sh wifi_youtube en0 stream "$MIN" "$LOC, Wi-Fi" "$VIDEO" || echo "!! trace 2 reported an error"
pause "Trace 2 done — pause/close the YouTube tab now"

# ---------------- Trace 3 ----------------
pause "TRACE 3 (second interface): plug an Ethernet cable from your Mac's adapter into the router, OR connect the iPhone by USB (Personal Hotspot ON, tap 'Trust'). Wi-Fi will be switched OFF next"
networksetup -setairportpower en0 off
echo "Wi-Fi off. Waiting for the wired/USB interface to become the default route..."
for i in $(seq 1 30); do
  IF=$(default_if)
  [ -n "$IF" ] && [ "$IF" != "en0" ] && break
  sleep 2
done
IF=$(default_if)
if [ -z "$IF" ] || [ "$IF" = "en0" ]; then
  echo "!! No other interface has internet. Available ports:"
  networksetup -listallhardwareports | grep -A1 "Hardware Port"
  read -r -p "Type the interface to capture on (e.g. en7), or Enter to abort: " IF
  [ -z "$IF" ] && { networksetup -setairportpower en0 on; exit 1; }
fi
PORT=$(networksetup -listallhardwareports | awk -v d="$IF" '/^Hardware Port/{p=substr($0,16)} $0=="Device: "d{print p}')
# name trace 3 after the kind of link actually used
case "$PORT" in *iPhone*|*iPad*) T3=usb_browse ;; *) T3=eth_browse ;; esac
echo "Using $IF ($PORT) -> trace label $T3"
./capture.sh "$T3" "$IF" browse "$MIN" "$LOC, $PORT" || echo "!! trace 3 reported an error"
networksetup -setairportpower en0 on
echo "Wi-Fi back on."

# ---------------- Export + analysis ----------------
echo "== Exporting fields with tshark"
sudo -u "$USER_NAME" ./exports.sh captures/wifi_browse.pcapng captures/wifi_youtube.pcapng "captures/$T3.pcapng"
echo "== Running analysis"
sudo -u "$USER_NAME" python3 analyze.py captures/wifi_browse.tsv captures/wifi_youtube.tsv "captures/$T3.tsv" --out results
chown -R "$USER_NAME" captures results 2>/dev/null
echo
echo "== ALL DONE. Tell Claude: 'captures finished'"
ls -lh captures results
