# Trace analysis summary

## 0. Capture configuration (from netinfo.sh)
| | wifi_browse | wifi_youtube | usb_browse |
|---|---|---|---|
| interface | en0 | en0 | en7 |
| hardware_port | Wi-Fi | Wi-Fi | iPhone USB |
| mac | 2e:9b:f1:ed:87:46 | 2e:9b:f1:ed:87:46 | ee:81:50:a5:52:96 |
| ipv4 | 192.168.1.215 | 192.168.1.215 | 172.20.10.2 |
| netmask | 0xffffff00 | 0xffffff00 | 0xfffffff0 |
| ipv6_global | 2603:6081:24f0:19d0:1866:352:c520:593f | 2603:6081:24f0:19d0:1866:352:c520:593f | 2600:383:2b80:d39:14e0:7251:8d74:2e93 |
| mtu | 1500 | 1500 | 1500 |
| media | autoselect | autoselect | autoselect <full-duplex> |
| default_gateway | 192.168.1.1 | 192.168.1.1 | 172.20.10.1 |
| default_route_interface | en0 | en0 | en7 |
| dns_servers | 192.168.1.1,2603:6081:24f0:19d0::1 | 192.168.1.1,2603:6081:24f0:19d0::1 | 172.20.10.1,fe80::ec81:50ff:fe5a:b364%en7 |
| start_time_local | 2026-12-07 15:16:47 EST | 2026-12-07 15:58:39 EST | 2026-12-07 15:45:18 EST |
| location | Home, Raleigh NC, Wi-Fi | Home, Raleigh NC, Wi-Fi | Home, Raleigh NC, iPhone USB |
| os | macOS 26.6.2 | macOS 26.6.2 | macOS 26.6.2 |

## 0b. Key comparison
| | wifi_browse | wifi_youtube | usb_browse |
|---|---|---|---|
| Packets | 154226 | 79544 | 190244 |
| Avg throughput (Mbps) | 2.275 | 1.134 | 2.924 |
| Peak 1-s throughput (Mbps) | 62.7 | 52.2 | 63.2 |
| Down/up byte ratio | 37.7 | 28.1 | 54.6 |
| Mean frame length (B) | 1,104.9 | 1,065.2 | 1,152.7 |
| Frames >= 1400 B (%) | 70.8 | 1.258 | 78.8 |
| Median inter-arrival (ms) | 0.002 | 0.002 | 0.007 |
| TCP byte share (%) | 99.2 | 2.089 | 99.4 |
| UDP byte share (%) | 0.793 | 97.9 | 0.534 |
| QUIC byte share (%) | 0.370 | 97.5 | 0.302 |
| Top application (by bytes) | News (CNN/BBC/NYT) | YouTube / Google Video | News (CNN/BBC/NYT) |
| L2-L4 header overhead (%) | 7.426 | 5.880 | 7.118 |
| TCP connections opened (SYN) | 610 | 43 | 821 |
| TCP handshake RTT median (ms) | 28.8 | 26.0 | 37.4 |
| TCP retransmission (%) | 0.645 | 0.817 | 0.351 |
| DNS delay median (ms) | 21.5 | 21.2 | 6.937 |
| HTTP delay median (ms) | 110.2 | – | 98.6 |
| HTTP requests answered 200 OK (%) | 77.5 | – | 79.0 |
| ICMP echo RTT median (ms) | 23.4 | – | 12.4 |
| ARP resolution median (ms) | 0.086 | 0.078 | 0.521 |
| Hop count median | 9 | 9.500 | 9 |

## 1. General
| | packets | bytes | duration_s | avg_pkt_rate_pps | avg_throughput_Mbps | mean_frame_len_B | peak_1s_Mbps | down_up_byte_ratio |
|---|---|---|---|---|---|---|---|---|
| wifi_browse | 154,226 | 170,398,903 | 599.2 | 257.4 | 2.275 | 1,104.9 | 62.7 | 37.7 |
| wifi_youtube | 79,544 | 84,727,021 | 598.0 | 133.0 | 1.134 | 1,065.2 | 52.2 | 28.1 |
| usb_browse | 190,244 | 219,302,177 | 600.0 | 317.1 | 2.924 | 1,152.7 | 63.2 | 54.6 |

## 1b. Transport-layer shares (%)
| | wifi_browse | wifi_youtube | usb_browse |
|---|---|---|---|
| TCP pkt_% | 96.9 | 5.235 | 97.8 |
| TCP byte_% | 99.2 | 2.089 | 99.4 |
| UDP pkt_% | 2.900 | 94.4 | 2.066 |
| UDP byte_% | 0.793 | 97.9 | 0.534 |
| QUIC pkt_% | 0.644 | 92.5 | 0.716 |
| QUIC byte_% | 0.370 | 97.5 | 0.302 |
| non-TCP/UDP pkt_% | 0.174 | 0.352 | 0.182 |
| non-TCP/UDP byte_% | 0.013 | 0.027 | 0.026 |

## 2. Protocol mix (% of packets)
| | TCP | TLS | DNS | QUIC | MDNS | UDP | Other | HTTP | ICMPv6 | SSDP | ARP | ICMP | NTP | DHCP | NBNS |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| wifi_browse | 66.0 | 30.6 | 1.328 | 0.637 | 0.479 | 0.353 | 0.230 | 0.115 | 0.115 | 0.061 | 0.053 | 0.023 | – | – | – |
| wifi_youtube | 4.017 | 1.218 | 0.591 | 92.5 | 0.425 | 0.611 | 0.058 | – | 0.279 | 0.229 | 0.067 | – | 0.008 | – | – |
| usb_browse | 88.9 | 8.710 | 0.991 | 0.713 | 0.254 | 0.028 | 0.011 | 0.110 | 0.160 | 0.038 | 0.006 | 0.011 | – | 0.024 | 0.009 |

## 2b. Protocol mix (% of bytes)
| | TCP | TLS | DNS | QUIC | MDNS | UDP | Other | HTTP | ICMPv6 | SSDP | ARP | ICMP | NTP | DHCP | NBNS |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| wifi_browse | 59.4 | 39.5 | 0.164 | 0.367 | 0.158 | 0.086 | 0.282 | 0.042 | 0.012 | 0.011 | 0.002 | 0.002 | – | – | – |
| wifi_youtube | 1.500 | 0.589 | 0.083 | 97.5 | 0.108 | 0.107 | 0.006 | – | 0.024 | 0.039 | 0.003 | – | 0.001 | – | – |
| usb_browse | 90.5 | 8.893 | 0.120 | 0.300 | 0.094 | 0.003 | 0.014 | 0.035 | 0.013 | 0.006 | 0.000 | 0.001 | – | 0.007 | 0.001 |

## 2c. Packets containing each layer
| | Ethernet | IPv4 | IPv6 | ARP | TCP | UDP | ICMP | ICMPv6 | DNS | TLS | QUIC | HTTP |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| wifi_browse | 154226 | 25868 | 128275 | 82 | 149484 | 4473 | 36 | 177 | 2048 | 47681 | 993 | 178 |
| wifi_youtube | 79544 | 1437 | 78048 | 53 | 4164 | 75100 | 0 | 222 | 470 | 1095 | 73578 | 0 |
| usb_browse | 190244 | 30309 | 159923 | 12 | 185968 | 3930 | 21 | 304 | 1891 | 16649 | 1363 | 210 |

## 2d. Application mix (% of bytes)
| | wifi_browse | usb_browse | wifi_youtube |
|---|---|---|---|
| News (CNN/BBC/NYT) | 86.0 | 87.0 | – |
| GitHub | 6.564 | 5.917 | – |
| Apple / iCloud | 3.469 | 3.031 | 0.743 |
| Wikipedia | 1.613 | 1.447 | – |
| Other named web hosts | 0.923 | 0.801 | 2.039 |
| Plain-HTTP test sites | 0.354 | 0.323 | – |
| Google (other) | 0.228 | 0.007 | 0.273 |
| Reddit | 0.182 | 0.166 | – |
| Local services (mDNS/SSDP/NTP) | 0.168 | 0.101 | 0.148 |
| DNS | 0.164 | 0.120 | 0.083 |
| Amazon / AWS | 0.132 | 0.966 | – |
| Unidentified TCP/UDP | 0.111 | 0.009 | 0.077 |
| University site | 0.081 | 0.069 | – |
| YouTube / Google Video | 0.035 | 0.008 | 96.6 |
| Network control (ARP/ICMP/DHCP) | 0.016 | 0.021 | 0.027 |
| Other | 0.000 | 0.009 | 0.000 |

Application mix (% of packets):
| | wifi_browse | usb_browse | wifi_youtube |
|---|---|---|---|
| News (CNN/BBC/NYT) | 78.5 | 81.2 | – |
| GitHub | 6.257 | 6.116 | – |
| Apple / iCloud | 3.872 | 3.723 | 2.038 |
| Wikipedia | 2.155 | 1.959 | – |
| Other named web hosts | 3.152 | 2.360 | 5.029 |
| Plain-HTTP test sites | 0.980 | 0.939 | – |
| Google (other) | 0.287 | 0.011 | 0.424 |
| Reddit | 0.478 | 0.486 | – |
| Local services (mDNS/SSDP/NTP) | 0.539 | 0.302 | 0.661 |
| DNS | 1.328 | 0.991 | 0.591 |
| Amazon / AWS | 0.422 | 1.245 | – |
| Unidentified TCP/UDP | 1.353 | 0.114 | 0.660 |
| University site | 0.372 | 0.331 | – |
| YouTube / Google Video | 0.075 | 0.015 | 90.2 |
| Network control (ARP/ICMP/DHCP) | 0.191 | 0.201 | 0.346 |
| Other | 0.001 | 0.007 | 0.008 |

Top hosts by volume (MB): **wifi_browse**: {'www.cnn.com': 131.854, 'www.bbc.com': 14.421, 'github.com': 11.073, 'www.apple.com': 5.375, 'www.wikipedia.org': 2.749, 'claude.ai': 0.89, 'storage.googleapis.com': 0.342, 'www.reddit.com': 0.309, 'httpforever.com': 0.284, 'www.amazon.com': 0.225}; **wifi_youtube**: {'rr3---sn-p5qlsnd6.googlevideo.com': 33.654, 'rr1---sn-qjp5q5-55.googlevideo.com': 23.315, 'rr2---sn-p5qlsn76.googlevideo.com': 21.079, 'www.youtube.com': 1.67, 'rr1---sn-qjp5q5-54.googlevideo.com': 1.652, 'claude.ai': 0.833, 'mask.icloud.com': 0.282, 'i.ytimg.com': 0.257, 'main.vscode-cdn.net': 0.219, 'yt3.ggpht.com': 0.176}; **usb_browse**: {'www.cnn.com': 173.83, 'www.bbc.com': 16.74, 'github.com': 12.844, 'www.apple.com': 6.27, 'www.wikipedia.org': 3.174, 'www.amazon.com': 2.119, 'api.anthropic.com': 0.718, 'www.reddit.com': 0.363, 'httpforever.com': 0.33, 'www.nytimes.com': 0.228}

## 2e. Frame formats (Ethernet II EtherTypes)
| | wifi_browse | wifi_youtube | usb_browse |
|---|---|---|---|
| Ethernet II frames | 154,225 | 79,538 | 190,244 |
| EtherType IPv6 % | 83.2 | 98.1 | 84.1 |
| EtherType IPv4 % | 16.8 | 1.807 | 15.9 |
| EtherType ARP % | 0.053 | 0.067 | 0.006 |

## 2f. MTU and datagram size
| | wifi_browse | wifi_youtube | usb_browse |
|---|---|---|---|
| interface_mtu_B (netinfo) | 1,500 | 1,500 | 1,500 |
| largest_IP_datagram_received_B | 1,500 | 1,500 | 1,430 |
| largest_IP_datagram_sent_B | 1,500 | 1,500 | 1,480 |
| largest_frame_B | 1,514 | 1,514 | 1,494 |
| sent_frames_gt_1514 (TSO) | 0 | 0 | 0 |
| received_frames_at_1514_% | 77.8 | 0.200 | 0 |

## 3. Packet-length PDF (% of packets per 100-B bin)
| | 0-99 | 100-199 | 200-299 | 300-399 | 400-499 | 500-599 | 600-699 | 700-799 | 800-899 | 900-999 | 1000-1099 | 1100-1199 | 1200-1299 | 1300-1399 | 1400-1499 | >=1500 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| wifi_browse | 24.9 | 2.580 | 0.260 | 0.260 | 0.150 | 0.130 | 0.060 | 0.100 | 0.080 | 0.060 | 0.060 | 0.030 | 0.470 | 0.050 | 11.8 | 59.0 |
| wifi_youtube | 13.1 | 3.010 | 0.500 | 0.210 | 0.150 | 0.170 | 0.160 | 0.160 | 0.080 | 0.150 | 0.080 | 0.090 | 80.7 | 0.190 | 1.010 | 0.250 |
| usb_browse | 17.2 | 1.860 | 0.220 | 0.230 | 0.150 | 0.080 | 0.110 | 0.020 | 0.060 | 0.090 | 0.040 | 0.040 | 0.990 | 0.050 | 78.8 | 0 |

## 3b. Packet-length statistics (bytes)
| | n | mean | std | min | median | p95 | max |
|---|---|---|---|---|---|---|---|
| wifi_browse | 154,226 | 1,104.9 | 636.7 | 20 | 1,514 | 1,514 | 1,514 |
| wifi_youtube | 79,544 | 1,065.2 | 436.0 | 20 | 1,262 | 1,262 | 1,514 |
| usb_browse | 190,244 | 1,152.7 | 526.1 | 42 | 1,414 | 1,444 | 1,494 |

Frames > 1514 B (TCP segmentation offload, captured before the NIC splits them): wifi_browse=0, wifi_youtube=0, usb_browse=0

## 4. Inter-arrival time (ms)
| | n | mean | std | min | median | p95 | max | cv |
|---|---|---|---|---|---|---|---|---|
| wifi_browse | 154,225 | 3.885 | 33.8 | 0 | 0.002 | 9.345 | 3,017.1 | 8.705 |
| wifi_youtube | 79,543 | 7.518 | 70.1 | 0 | 0.002 | 4.672 | 3,485.2 | 9.327 |
| usb_browse | 190,243 | 3.154 | 33.2 | 0.001 | 0.007 | 2.642 | 1,365.1 | 10.5 |

## 5. Header overhead
| | tcp_header_bytes_% | udp_header_bytes_% | tcp_pure_ack_% | header_bytes | payload_bytes | mean_ip_hdr_B | mean_tcp_hdr_B | ipv4_DF_set_% |
|---|---|---|---|---|---|---|---|---|
| wifi_browse | 7.331 | 19.3 | 24.5 | 12,652,066 | 157,725,285 | 20 | 32.3 | 97.3 |
| wifi_youtube | 18.8 | 5.605 | 57.9 | 4,980,860 | 79,723,605 | 20 | 30.8 | 70.9 |
| usb_browse | 7.061 | 17.7 | 16.4 | 15,606,168 | 203,638,805 | 20 | 32.0 | 21.8 |

## 6. TCP option usage — wifi_browse
| | all_tcp_% | syn_% |
|---|---|---|
| NOP | 98.7 | 99.9 |
| MSS | 0.618 | 100 |
| Window Scale | 0.617 | 99.9 |
| SACK permitted | 0.617 | 99.9 |
| SACK | 2.585 | 0 |
| Timestamps | 98.7 | 99.9 |
| MPTCP | 0 | 0 |
| TFO | 0.004 | 0.649 |

MSS values in SYNs: {1460: 352, 1440: 336, 1432: 112, 1400: 41, 1360: 38, 1340: 32, 1344: 7, 1220: 5, 1384: 1}

Window-scale shift values in SYNs: {6.0: 611, 9.0: 136, 7.0: 62, 13.0: 59, 10.0: 38, 8.0: 10, 11.0: 7}

## 6. TCP option usage — wifi_youtube
| | all_tcp_% | syn_% |
|---|---|---|
| NOP | 87.4 | 100 |
| MSS | 2.065 | 100 |
| Window Scale | 2.065 | 100 |
| SACK permitted | 2.065 | 100 |
| SACK | 1.249 | 0 |
| Timestamps | 87.4 | 100 |
| MPTCP | 0 | 0 |
| TFO | 0 | 0 |

MSS values in SYNs: {1460: 29, 1440: 28, 1432: 16, 1400: 5, 1360: 3, 1220: 2, 1420: 1, 1410: 1, 1344: 1}

Window-scale shift values in SYNs: {6: 49, 8: 16, 9: 8, 13: 6, 7: 6, 12: 1}

## 6. TCP option usage — usb_browse
| | all_tcp_% | syn_% |
|---|---|---|
| NOP | 99.5 | 100 |
| MSS | 0.639 | 100 |
| Window Scale | 0.639 | 100 |
| SACK permitted | 0.639 | 100 |
| SACK | 0.054 | 0 |
| Timestamps | 99.5 | 100 |
| MPTCP | 0 | 0 |
| TFO | 0 | 0 |

MSS values in SYNs: {1460: 450, 1370: 371, 1390: 185, 1360: 117, 1340: 53, 1220: 9, 1344: 3}

Window-scale shift values in SYNs: {6: 821, 9: 157, 13: 75, 7: 73, 10: 44, 8: 14, 11: 3, 12: 1}

## 7. TCP connections
| | streams | SYN | SYN-ACK | FIN | RST | handshake_success_% | retransmission_% | fast_retransmission_% | duplicate_ack_% | out_of_order_% | lost_segment_% |
|---|---|---|---|---|---|---|---|---|---|---|---|
| wifi_browse | 383 | 610 | 314 | 684 | 241 | 89.2 | 0.645 | 0.364 | 3.760 | 0.367 | 0.263 |
| wifi_youtube | 71 | 43 | 43 | 96 | 46 | 100 | 0.817 | 0 | 4.155 | 0.024 | 0.360 |
| usb_browse | 450 | 821 | 367 | 967 | 383 | 82.5 | 0.351 | 0 | 0.094 | 0.003 | 0.004 |

## 7b. TCP handshake RTT (ms)
| | n | mean | std | min | median | p95 | max |
|---|---|---|---|---|---|---|---|
| wifi_browse | 314 | 141.8 | 591.5 | 13.9 | 28.8 | 112.9 | 4,118.6 |
| wifi_youtube | 43 | 34.5 | 26.2 | 4.739 | 26.0 | 100.9 | 104.9 |
| usb_browse | 367 | 206.9 | 878.3 | 17.5 | 37.4 | 153.3 | 7,126.1 |

## 7c. TCP ACK RTT (ms)
| | n | mean | std | min | median | p95 | max |
|---|---|---|---|---|---|---|---|
| wifi_browse | 24,158 | 6.054 | 71.3 | 0.009 | 0.051 | 31.8 | 4,118.6 |
| wifi_youtube | 1,172 | 34.8 | 43.8 | 0.014 | 24.7 | 127.3 | 164.2 |
| usb_browse | 27,034 | 7.932 | 108.4 | 0.015 | 0.069 | 39.3 | 7,126.1 |

## 7d. TCP teardown
| | graceful_FIN_close | RST_close | laptop_sends_first_FIN | server_sends_first_FIN |
|---|---|---|---|---|
| wifi_browse | 127 | 200 | 246 | 62 |
| wifi_youtube | 24 | 28 | 14 | 26 |
| usb_browse | 137 | 231 | 290 | 59 |

## 7e. Observed TCP FSM paths (connections) — wifi_browse
Rows = how the connection opened, columns = how it closed.
| | FIN both ways (4-way close) | FIN then RST | RST abort | still open at capture end |
|---|---|---|---|---|
| SYN → SYN/ACK → ACK (3-way) | 121 | 183 | 7 | 3 |
| SYN, no SYN/ACK (failed) | 0 | 0 | 0 | 38 |
| opened before capture | 6 | 8 | 2 | 15 |

## 7e. Observed TCP FSM paths (connections) — wifi_youtube
Rows = how the connection opened, columns = how it closed.
| | FIN both ways (4-way close) | FIN then RST | RST abort | still open at capture end |
|---|---|---|---|---|
| SYN → SYN/ACK → ACK (3-way) | 15 | 9 | 8 | 11 |
| opened before capture | 9 | 9 | 2 | 8 |

## 7e. Observed TCP FSM paths (connections) — usb_browse
Rows = how the connection opened, columns = how it closed.
| | FIN both ways (4-way close) | FIN then RST | RST abort | still open at capture end |
|---|---|---|---|---|
| SYN → SYN/ACK → ACK (3-way) | 136 | 213 | 5 | 13 |
| SYN, no SYN/ACK (failed) | 0 | 0 | 12 | 66 |
| opened before capture | 1 | 1 | 0 | 3 |

## 8. DNS
| | queries | responses | answered_% |
|---|---|---|---|
| wifi_browse | 1,032 | 1,016 | 98.4 |
| wifi_youtube | 235 | 235 | 100 |
| usb_browse | 943 | 948 | 100 |

| | n | mean | std | min | median | p95 | max |
|---|---|---|---|---|---|---|---|
| wifi_browse | 1,016 | 39.6 | 138.7 | 1.862 | 21.5 | 86.7 | 2,187.2 |
| wifi_youtube | 235 | 24.4 | 18.7 | 1.854 | 21.2 | 46.4 | 153.3 |
| usb_browse | 943 | 23.8 | 35.5 | 1.019 | 6.937 | 76.8 | 490.1 |

Query types: wifi_browse: {'AAAA': 468, 'A': 360, 'PTR': 128, 'HTTPS': 76}; wifi_youtube: {'AAAA': 79, 'HTTPS': 70, 'A': 68, 'PTR': 18}; usb_browse: {'AAAA': 457, 'A': 360, 'PTR': 71, 'HTTPS': 55}

Response codes: wifi_browse: {'NOERROR': 896, 'NXDOMAIN': 120}; wifi_youtube: {'NOERROR': 217, 'NXDOMAIN': 18}; usb_browse: {'NOERROR': 877, 'NXDOMAIN': 71}

## 9. HTTP (plain-text only)
| | requests | responses | ok_% |
|---|---|---|---|
| wifi_browse | 89 | 88 | 77.5 |
| wifi_youtube | 0 | 0 | 0 |
| usb_browse | 105 | 105 | 79.0 |

| | n | mean | std | min | median | p95 | max |
|---|---|---|---|---|---|---|---|
| wifi_browse | 88 | 110.0 | 127.5 | 27.3 | 110.2 | 247.4 | 1,090.6 |
| wifi_youtube | 0 | – | – | – | – | – | – |
| usb_browse | 105 | 104.5 | 90.3 | 24.5 | 98.6 | 166.4 | 871.3 |

Status codes: wifi_browse: {200: 69, 403: 19}; wifi_youtube: {}; usb_browse: {200: 83, 403: 22}

## 10. TLS
- **wifi_browse**: {'client_hello': 258, 'server_hello': 254, 'top_sni': {'www.bbc.com': 19, 'www.wikipedia.org': 19, 'www.github.com': 19, 'github.com': 19, 'www.cnn.com': 19, 'www.ncsu.edu': 19, 'www.amazon.com': 19, 'www.reddit.com': 19, 'www.nytimes.com': 19, 'www.apple.com': 19}}
- **wifi_youtube**: {'client_hello': 72, 'server_hello': 72, 'top_sni': {'spclient.wg.spotify.com': 7, 'gue1-spclient.spotify.com': 5, 'gateway.icloud.com': 4, 'api.anthropic.com': 3, 'bam.nr-data.net': 3, 'main.vscode-cdn.net': 3, 'mask.icloud.com': 3, 'update.code.visualstudio.com': 2, 'swallow.apple.com': 2, 'tether.edge.apple': 2}}
- **usb_browse**: {'client_hello': 284, 'server_hello': 284, 'top_sni': {'www.reddit.com': 22, 'www.ncsu.edu': 22, 'www.apple.com': 22, 'www.nytimes.com': 22, 'www.amazon.com': 22, 'www.bbc.com': 22, 'www.cnn.com': 22, 'github.com': 22, 'www.github.com': 22, 'www.wikipedia.org': 22}}

## 11. ARP
| | requests | replies | gratuitous | unanswered |
|---|---|---|---|---|
| wifi_browse | 41 | 41 | 1 | 2 |
| wifi_youtube | 24 | 29 | 1 | 1 |
| usb_browse | 9 | 3 | 0 | 2 |

| | n | mean | std | min | median | p95 | max |
|---|---|---|---|---|---|---|---|
| wifi_browse | 23 | 16.4 | 37.2 | 0.039 | 0.086 | 102.1 | 144.9 |
| wifi_youtube | 23 | 17.6 | 45.4 | 0.036 | 0.078 | 99.7 | 189.8 |
| usb_browse | 3 | 0.633 | 0.195 | 0.519 | 0.521 | 0.824 | 0.858 |

## 12. ICMP message types
| | Echo request | Echo reply | Time exceeded | Dest. unreachable (port) |
|---|---|---|---|---|
| wifi_browse | 10 | 10 | 9 | 7 |
| wifi_youtube | – | – | – | – |
| usb_browse | 10 | 10 | 1 | – |

ICMP echo (ping) RTT (ms):
| | n | mean | std | min | median | p95 | max |
|---|---|---|---|---|---|---|---|
| wifi_browse | 10 | 22.5 | 10.2 | 7.074 | 23.4 | 36.5 | 40.5 |
| wifi_youtube | 0 | – | – | – | – | – | – |
| usb_browse | 10 | 16.1 | 16.8 | 0.521 | 12.4 | 37.3 | 37.7 |

ICMPv6 types: wifi_browse: {135: 61, 136: 61, 128: 20, 129: 20, 1: 11, 134: 4}; wifi_youtube: {135: 91, 136: 91, 128: 18, 129: 18, 134: 3, 1: 1}; usb_browse: {135: 142, 136: 142, 1: 11, 134: 8, 143: 1}

## 13. Hop count
| | hosts | n | mean | std | min | median | p95 | max |
|---|---|---|---|---|---|---|---|---|
| wifi_browse | 123 | 123 | 10.4 | 4.303 | 0 | 9 | 17.9 | 22 |
| wifi_youtube | 64 | 64 | 10.6 | 5.290 | 0 | 9.500 | 18 | 26 |
| usb_browse | 103 | 103 | 10.3 | 3.682 | 0 | 9 | 17 | 21 |

Inferred initial TTLs: wifi_browse: {64: 91, 255: 20, 128: 12}; wifi_youtube: {64: 44, 255: 11, 128: 9}; usb_browse: {64: 87, 255: 10, 128: 6}
