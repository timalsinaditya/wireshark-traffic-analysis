#!/usr/bin/env bash
# =============================================================================
# exports.sh  —  Convert Wireshark captures (.pcapng) into TSV tables
#
# Usage:   ./exports.sh captures/*.pcapng
# Output:  one <name>.tsv per capture, next to the .pcapng file
#
# Each row = one packet. Each column = one decoded header field. Fields that
# appear several times in a packet (e.g. TCP option kinds) are joined with ';'.
# The two-pass flag (-2) lets tshark fill in TCP analysis fields such as
# retransmissions and ACK round-trip times.
# =============================================================================
set -euo pipefail

# tshark ships inside Wireshark.app on macOS; fall back to whatever is on PATH.
TSHARK="/Applications/Wireshark.app/Contents/MacOS/tshark"
[ -x "$TSHARK" ] || TSHARK="$(command -v tshark)"

FIELDS=(
  # --- frame / link layer ---
  frame.number frame.time_epoch frame.len frame.protocols _ws.col.protocol
  eth.src eth.dst eth.type
  # --- network layer ---
  ip.src ip.dst ip.ttl ip.hdr_len ip.len ip.flags.df ip.proto
  ipv6.src ipv6.dst ipv6.hlim ipv6.plen
  # --- transport layer ---
  tcp.stream tcp.srcport tcp.dstport tcp.hdr_len tcp.len
  tcp.flags.syn tcp.flags.ack tcp.flags.fin tcp.flags.reset
  tcp.option_kind tcp.options.mss_val tcp.options.wscale.shift tcp.window_size
  tcp.analysis.retransmission tcp.analysis.fast_retransmission
  tcp.analysis.duplicate_ack tcp.analysis.out_of_order tcp.analysis.lost_segment
  tcp.analysis.ack_rtt
  udp.stream udp.srcport udp.dstport udp.length
  # --- application / control ---
  dns.flags.response dns.qry.name dns.qry.type dns.flags.rcode dns.time dns.a dns.aaaa
  http.request.method http.host http.request.full_uri http.response.code http.time
  tls.handshake.type tls.handshake.extensions_server_name
  arp.opcode arp.src.proto_ipv4 arp.dst.proto_ipv4
  icmp.type icmp.code icmp.seq icmp.resptime icmpv6.type
)

ARGS=()
for f in "${FIELDS[@]}"; do ARGS+=(-e "$f"); done

for pcap in "$@"; do
  out="${pcap%.*}.tsv"
  echo "Exporting $pcap -> $out"
  "$TSHARK" -2 -r "$pcap" -T fields "${ARGS[@]}" \
      -E header=y -E separator=/t -E quote=n -E occurrence=a -E aggregator=';' \
      > "$out"
done
echo "Done."