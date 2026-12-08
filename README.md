# Application- and Interface-Dependent Network Traffic: a Wireshark Study

Measurement and statistical analysis of laptop network traffic under different
applications (web browsing vs. YouTube streaming) and network interfaces
(home Wi-Fi vs. USB tethering to an iPhone on a cellular network).

**Author:** Aditya Timalsina · Course project, Option 3 (Wireshark-based data analysis) · December 2026

## Main findings

| | Browsing (Wi-Fi) | YouTube (Wi-Fi) | Browsing (iPhone USB) |
|---|---|---|---|
| Transport (share of bytes) | TCP 99.2% | QUIC/UDP 97.5% | TCP 99.4% |
| Dominant frame size | 1514 B | 1262 B | 1414–1494 B |
| Mean throughput | 2.27 Mbps | 1.13 Mbps | 2.92 Mbps |
| TCP handshake RTT (median) | 28.8 ms | 26.0 ms | 37.4 ms |
| DNS delay (median) | 21.5 ms | 21.2 ms | 6.9 ms |
| Hop count (median) | 9 | 9.5 | 9 |

- The **application** decides the transport protocol and packet sizes.
- The **interface** changes the first hop and the MTU: the cellular path behind
  USB tethering lowers the path MTU to 1430 B and adds about 9 ms to handshakes.
  The USB link itself is a faster, cleaner first hop than Wi-Fi.
- Over 83% of frames were IPv6, and most TCP connections ended with a RST.

The full report is in [`overleaf_report/main.tex`](overleaf_report/main.tex).

## Repository layout

| Path | Contents |
|---|---|
| `run_all.sh` | Guided run of all three 10-minute captures, then export and analysis (needs `sudo`) |
| `capture.sh` | One capture: records the configuration, runs `tshark` with filter `not port 22`, runs the workload |
| `netinfo.sh` | Records interface, IP/MAC, MTU, gateway, DNS servers, time and location |
| `generate.sh` | Browsing workload: ARP/DNS flush, ping, traceroute, `curl` loop over 14 sites |
| `exports.sh` | Exports 64 header fields per packet with `tshark -2 -T fields` |
| `analyze.py` | All statistics and figures (pandas, NumPy, Matplotlib) |
| `captures/*.netinfo.txt` | Configuration recorded for each trace |
| `results/` | `summary.md` (all tables), `stats.json`, figures |
| `overleaf_report/` | LaTeX source of the report and its figures (compile with pdfLaTeX) |

The raw traces (`captures/*.pcapng`, `*.tsv`, about 600 MB) are not included:
they exceed GitHub's file-size limit and contain the full packet contents of
the author's own traffic.

## Reproducing

Requirements: macOS, Wireshark (for `tshark`), Python 3 with
`pandas numpy matplotlib`.

```bash
pip3 install pandas numpy matplotlib
sudo ./run_all.sh            # 3 traces x 10 min; follow the prompts
# or, step by step:
./exports.sh captures/*.pcapng
python3 analyze.py captures/wifi_browse.tsv captures/wifi_youtube.tsv captures/usb_browse.tsv --out results
```

## Use of AI tools

The project idea, the proposal and all experiments (the three traffic captures)
were carried out by the author. An AI assistant (Claude, by Anthropic) was used
to help develop and debug the capture and analysis scripts, to assist with the
data analysis, and to draft and edit the report text, including grammar and
wording. The author reviewed the scripts, results and text, and is responsible
for the final content.
