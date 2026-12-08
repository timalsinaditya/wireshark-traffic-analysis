#!/usr/bin/env python3
"""
analyze.py — Statistical analysis of Wireshark traces (ECE 570 project, Option 3)

Input : TSV files produced by exports.sh (one per capture / scenario).
        The file name (without extension) is used as the scenario label,
        e.g. wifi_youtube.tsv -> "wifi_youtube".
Output: <out>/summary.md   all tables (protocol mix, length PDF, TCP/DNS/HTTP/
                           ARP/ICMP metrics, overhead, options, interface compare)
        <out>/stats.json   the same numbers in machine-readable form
        <out>/fig*.png     candidate figures (300 dpi, 10-pt fonts, half-page size)

Usage : python3 analyze.py captures/*.tsv --out results

Requirements: pandas, numpy, matplotlib   (pip3 install pandas numpy matplotlib)
"""
import argparse
import ipaddress
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")                     # render to files, no window needed
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

# ---------------------------------------------------------------------------
# Plot style: the report requires legends in ~10 pt and figures <= half page.
# ---------------------------------------------------------------------------
plt.rcParams.update({
    "font.size": 10, "axes.titlesize": 10, "axes.labelsize": 10,
    "legend.fontsize": 9, "xtick.labelsize": 9, "ytick.labelsize": 9,
    "figure.figsize": (6.5, 3.0), "figure.dpi": 100, "savefig.dpi": 300,
    "axes.grid": True, "grid.alpha": 0.3, "axes.spines.top": False,
    "axes.spines.right": False,
    # colour-blind-checked categorical palette, always used in this fixed order
    "axes.prop_cycle": matplotlib.cycler(color=[
        "#2a78d6", "#eb6834", "#1baf7a", "#eda100",
        "#e87ba4", "#008300", "#6250d6", "#e34948"]),
})

TCP_OPTION_NAMES = {1: "NOP", 2: "MSS", 3: "Window Scale", 4: "SACK permitted",
                    5: "SACK", 8: "Timestamps", 30: "MPTCP", 34: "TFO"}
ICMP_NAMES = {0: "Echo reply", 3: "Dest. unreachable", 5: "Redirect",
              8: "Echo request", 11: "Time exceeded"}
DNS_TYPES = {1: "A", 28: "AAAA", 5: "CNAME", 65: "HTTPS", 12: "PTR",
             16: "TXT", 33: "SRV", 64: "SVCB"}
UNREACH_CODES = {0: "net", 1: "host", 3: "port", 4: "frag. needed", 13: "admin"}
ETH_TYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP",
             0x888E: "EAPOL (802.1X)", 0x8100: "802.1Q VLAN"}

# Application classification: a flow's host name (TLS/QUIC SNI, HTTP Host, or
# the DNS name that resolved to the remote IP) is matched against these
# keywords, first match wins. Edit the list to fit the sites in your workload.
APP_RULES = [
    ("YouTube / Google Video", ("googlevideo", "youtube", "ytimg", "ggpht", "youtu.be")),
    ("Google (other)",         ("google", "gstatic", "gvt1", "gvt2", "doubleclick", "googleapis")),
    ("Wikipedia",              ("wikipedia", "wikimedia")),
    ("GitHub",                 ("github",)),
    ("Amazon / AWS",           ("amazon", "cloudfront", "aws", "media-amazon", "ssl-images-amazon")),
    ("Apple / iCloud",         ("apple", "icloud", "mzstatic", "aaplimg", "cdn-apple")),
    ("Microsoft",              ("microsoft", "msn.", "live.com", "azure", "office", "bing")),
    ("News (CNN/BBC/NYT)",     ("cnn", "bbc", "nytimes", "nyt.com", "turner")),
    ("Reddit",                 ("reddit", "redd.it")),
    ("CDN (Akamai/Fastly/CF)", ("akamai", "fastly", "cloudflare")),
    ("Plain-HTTP test sites",  ("neverssl", "httpforever", "example.com", "info.cern.ch", "columbia.edu")),
    ("University site",        ("ncsu.edu",)),
]
CONTROL_PROTOS = {"ARP", "ICMP", "ICMPv6", "IGMP", "DHCP"}
LOCAL_SERVICE_PROTOS = {"MDNS", "SSDP", "LLMNR", "NBNS", "NTP"}


# ===========================================================================
# Loading helpers
# ===========================================================================
def first(v):
    """Fields that occur several times are joined with ';' — keep the first."""
    if pd.isna(v):
        return np.nan
    return str(v).split(";")[0]


def num(series):
    """Convert a (possibly ';'-joined) column to float, first occurrence only."""
    return pd.to_numeric(series.map(first), errors="coerce")


def flag(series):
    """Boolean header flag: tshark prints 1/0 or True/False depending on version."""
    return series.map(first).isin(["1", "True"])


def app_of(host):
    """Map a host name to an application class using APP_RULES (None = no match)."""
    h = str(host).lower()
    for app, keys in APP_RULES:
        if any(k in h for k in keys):
            return app
    return None


def ethertype(v):
    try:
        n = int(str(v), 16) if str(v).lower().startswith("0x") else int(v)
    except ValueError:
        return "Other"
    return ETH_TYPES.get(n, f"0x{n:04x}")


def read_netinfo(path):
    """Parse the 'key: value' file written by netinfo.sh (empty dict if absent)."""
    if not path.exists():
        return {}
    out = {}
    for line in path.read_text().splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            out[k.strip()] = v.strip()
    return out


def load(path):
    df = pd.read_csv(path, sep="\t", dtype=str, quoting=3,
                     on_bad_lines="skip", low_memory=False)
    df["t"] = num(df["frame.time_epoch"])
    df = df.dropna(subset=["t"]).sort_values("t").reset_index(drop=True)
    df["rel_t"] = df["t"] - df["t"].iloc[0]          # seconds since start
    df["len"] = num(df["frame.len"])
    df["protos"] = df["frame.protocols"].fillna("")
    return df


def local_ip(df):
    """The capturing host = the private IPv4 address that sends most packets."""
    src = df["ip.src"].dropna().map(first)
    src = src[src.map(lambda a: ipaddress.ip_address(a).is_private)]
    return src.value_counts().idxmax() if len(src) else None


def top_protocol(col):
    """Normalise Wireshark's 'Protocol' column into report-friendly classes."""
    p = str(col).upper()
    if p.startswith("TLS") or p == "SSL":
        return "TLS"
    if p.startswith("HTTP") and p != "HTTP":
        return "HTTP"                 # HTTP/XML, HTTP/JSON ...
    if p in ("TCP", "UDP", "QUIC", "DNS", "MDNS", "ARP", "ICMP", "ICMPV6",
             "HTTP", "SSDP", "NTP", "DHCP", "LLMNR", "NBNS", "IGMPV3", "STUN"):
        return p.replace("ICMPV6", "ICMPv6").replace("IGMPV3", "IGMP")
    if "QUIC" in p:
        return "QUIC"
    return "Other"


def stats(x):
    """Descriptive statistics used throughout the report."""
    x = pd.Series(x).dropna().astype(float)
    if x.empty:
        return {"n": 0}
    return {"n": int(len(x)), "mean": x.mean(), "std": x.std(ddof=1) if len(x) > 1 else 0.0,
            "min": x.min(), "median": x.median(), "p95": x.quantile(0.95), "max": x.max()}


# ===========================================================================
# Per-scenario analysis
# ===========================================================================
def analyze(df, name):
    r = {"scenario": name}
    me = local_ip(df)
    r["local_ip"] = me
    dur = df["rel_t"].iloc[-1]

    # ---------- 1. Overall volume & throughput ----------
    r["general"] = {
        "packets": int(len(df)), "bytes": int(df["len"].sum()),
        "duration_s": dur,
        "avg_pkt_rate_pps": len(df) / dur if dur else np.nan,
        "avg_throughput_Mbps": df["len"].sum() * 8 / dur / 1e6 if dur else np.nan,
        "mean_frame_len_B": df["len"].mean(),
    }
    ipsrc = df["ip.src"].map(first)
    ipdst = df["ip.dst"].map(first)
    # Direction: the laptop's MAC is the source MAC of packets sent from its IPv4
    # address. Using MACs also classifies IPv6 and ARP frames; fall back to IPv4
    # addresses if the link has no Ethernet header (e.g. a utun interface).
    esrc, edst = df["eth.src"].map(first), df["eth.dst"].map(first)
    macs = esrc[ipsrc == me].dropna()
    my_mac = macs.mode().iloc[0] if len(macs) else None
    if my_mac:
        df["dir"] = np.where(esrc == my_mac, "up", np.where(edst == my_mac, "down", "other"))
    else:
        df["dir"] = np.where(ipsrc == me, "up", np.where(ipdst == me, "down", "other"))
    src_any = ipsrc.fillna(df["ipv6.src"].map(first))
    dst_any = ipdst.fillna(df["ipv6.dst"].map(first))
    df["remote"] = np.where(df["dir"] == "up", dst_any, src_any)
    sec = df["rel_t"].astype(int)
    tp = (df.groupby([sec, "dir"])["len"].sum().unstack(fill_value=0) * 8 / 1e6)
    tp = tp.reindex(range(int(dur) + 1), fill_value=0)
    r["throughput_series"] = tp
    r["general"]["peak_1s_Mbps"] = tp.sum(axis=1).max()
    r["general"]["down_up_byte_ratio"] = (
        df.loc[df.dir == "down", "len"].sum() / max(df.loc[df.dir == "up", "len"].sum(), 1))

    # ---------- 2. Protocol mix ----------
    df["proto"] = df["_ws.col.protocol"].map(top_protocol)
    mix = df.groupby("proto").agg(packets=("len", "size"), bytes=("len", "sum"))
    mix["pkt_%"] = 100 * mix.packets / mix.packets.sum()
    mix["byte_%"] = 100 * mix.bytes / mix.bytes.sum()
    r["protocol_mix"] = mix.sort_values("packets", ascending=False)

    # protocol presence per layer (a packet counts once for each layer it has)
    layers = {"Ethernet": "eth", "IPv4": ":ip:", "IPv6": ":ipv6", "ARP": ":arp",
              "TCP": ":tcp", "UDP": ":udp", "ICMP": ":icmp:", "ICMPv6": "icmpv6",
              "DNS": ":dns", "TLS": ":tls", "QUIC": ":quic", "HTTP": ":http"}
    p = df["protos"] + ":"
    r["layer_counts"] = {k: int(p.str.contains(v, regex=False).sum()) for k, v in layers.items()}

    # transport-layer shares (QUIC is a subset of UDP)
    is_tcp, is_udp = p.str.contains(":tcp:", regex=False), p.str.contains(":udp:", regex=False)
    is_quic = p.str.contains(":quic:", regex=False)
    tot_b = df["len"].sum()
    r["transport"] = {
        f"{n} {u}": (100 * m.mean() if u == "pkt_%" else 100 * df.loc[m, "len"].sum() / tot_b)
        for n, m in [("TCP", is_tcp), ("UDP", is_udp), ("QUIC", is_quic),
                     ("non-TCP/UDP", ~(is_tcp | is_udp))]
        for u in ("pkt_%", "byte_%")}

    # ---------- 2d. Application mix ----------
    # flow id = TCP or UDP stream index; a flow's host name comes from the SNI in
    # its TLS/QUIC ClientHello, the HTTP Host header, or a DNS answer for its remote IP
    tcps, udps = df["tcp.stream"].map(first), df["udp.stream"].map(first)
    df["flow"] = ("t" + tcps).where(tcps.notna(), ("u" + udps).where(udps.notna()))
    named = df["tls.handshake.extensions_server_name"].map(first).fillna(df["http.host"].map(first))
    flow_host = pd.DataFrame({"flow": df["flow"], "h": named}).dropna().groupby("flow")["h"].first()
    dns_map = {}
    resp = df[flag(df["dns.flags.response"])]
    for name, a4, a6 in zip(resp["dns.qry.name"].map(first), resp["dns.a"], resp["dns.aaaa"]):
        for addr in f"{a4};{a6}".split(";"):
            if addr and addr != "nan":
                dns_map.setdefault(addr, name)
    df["host"] = df["flow"].map(flow_host).fillna(df["remote"].map(dns_map))

    # classify each distinct host once (fast even for ~1M-packet streaming traces)
    host_app = {h: app_of(h) for h in df["host"].dropna().unique()}
    by_host = df["host"].map(host_app)
    fallback = np.where(df["host"].notna(), "Other named web hosts",
                        np.where(df["flow"].notna(), "Unidentified TCP/UDP", "Other"))
    df["app"] = np.select(
        [df["proto"] == "DNS", df["proto"].isin(CONTROL_PROTOS),
         df["proto"].isin(LOCAL_SERVICE_PROTOS), by_host.notna()],
        ["DNS", "Network control (ARP/ICMP/DHCP)", "Local services (mDNS/SSDP/NTP)",
         by_host.astype(object)], default=fallback)
    apps = df.groupby("app").agg(packets=("len", "size"), bytes=("len", "sum"))
    apps["pkt_%"] = 100 * apps.packets / apps.packets.sum()
    apps["byte_%"] = 100 * apps.bytes / apps.bytes.sum()
    r["app_mix"] = apps.sort_values("bytes", ascending=False)
    r["top_hosts_MB"] = (df.groupby("host")["len"].sum().sort_values(ascending=False)
                         .head(10) / 1e6).round(3).to_dict()

    # ---------- 2e. Frame formats and MTU ----------
    et = df["eth.type"].map(first).dropna().map(ethertype)
    r["frame_formats"] = {"Ethernet II frames": int(len(et)),
                          **{f"EtherType {k} %": 100 * v / max(len(et), 1)
                             for k, v in et.value_counts().items()}}
    dlen = num(df["ip.len"]).fillna(num(df["ipv6.plen"]) + 40)   # IP datagram size
    up, down = df["dir"] == "up", df["dir"] == "down"
    r["mtu"] = {
        "interface_mtu_B (netinfo)": np.nan,          # filled in from netinfo in main()
        "largest_IP_datagram_received_B": dlen[down].max(),
        "largest_IP_datagram_sent_B": dlen[up].max(),
        "largest_frame_B": df["len"].max(),
        "sent_frames_gt_1514 (TSO)": int((df.loc[up, "len"] > 1514).sum()),
        "received_frames_at_1514_%": 100 * (df.loc[down, "len"] == 1514).mean() if down.any() else np.nan,
    }

    # ---------- 3. Packet-length distribution (PDF / CDF) ----------
    bins = list(range(0, 1600, 100)) + [np.inf]
    labels = [f"{a}-{a+99}" for a in range(0, 1500, 100)] + [">=1500"]
    cnt = pd.cut(df["len"], bins=bins, right=False, labels=labels).value_counts(sort=False)
    r["length_pdf"] = (100 * cnt / cnt.sum()).round(2)
    r["length_stats"] = stats(df["len"])
    r["jumbo_frames_gt1514"] = int((df["len"] > 1514).sum())  # TSO/GSO artefact
    r["lengths"] = df["len"].values

    # ---------- 4. Inter-arrival times ----------
    iat = df["t"].diff().dropna() * 1000           # ms
    r["iat_ms"] = stats(iat)
    r["iat_ms"]["cv"] = r["iat_ms"]["std"] / r["iat_ms"]["mean"] if r["iat_ms"]["mean"] else np.nan
    r["iat_values"] = iat.values

    # ---------- 5. Header overhead ----------
    tcp = df[df["protos"].str.contains(":tcp", regex=False)].copy()
    udp = df[df["protos"].str.contains(":udp", regex=False)].copy()
    tcp_pl = num(tcp["tcp.len"]).fillna(0)
    udp_pl = (num(udp["udp.length"]) - 8).clip(lower=0).fillna(0)
    hdr_tcp = (tcp["len"] - tcp_pl).sum()
    hdr_udp = (udp["len"] - udp_pl).sum()
    r["overhead"] = {
        "tcp_header_bytes_%": 100 * hdr_tcp / tcp["len"].sum() if len(tcp) else np.nan,
        "udp_header_bytes_%": 100 * hdr_udp / udp["len"].sum() if len(udp) else np.nan,
        "tcp_pure_ack_%": 100 * (tcp_pl == 0).mean() if len(tcp) else np.nan,
        "header_bytes": float(hdr_tcp + hdr_udp),
        "payload_bytes": float(tcp_pl.sum() + udp_pl.sum()),
        "mean_ip_hdr_B": num(df["ip.hdr_len"]).mean(),
        "mean_tcp_hdr_B": num(tcp["tcp.hdr_len"]).mean(),
        "ipv4_DF_set_%": 100 * (df["ip.flags.df"].map(first).dropna().isin(["1", "True"])).mean(),
    }

    # ---------- 6. TCP options ----------
    kinds = tcp["tcp.option_kind"].fillna("")
    syn = (tcp["tcp.flags.syn"].map(first).isin(["1", "True"]))
    opt = {}
    for k, nm in TCP_OPTION_NAMES.items():
        has = kinds.map(lambda s: str(k) in s.split(";"))
        opt[nm] = {"all_tcp_%": 100 * has.mean() if len(tcp) else 0,
                   "syn_%": 100 * has[syn].mean() if syn.any() else 0}
    r["tcp_options"] = opt
    r["mss_values"] = num(tcp.loc[syn, "tcp.options.mss_val"]).value_counts().to_dict()
    r["wscale_values"] = num(tcp.loc[syn, "tcp.options.wscale.shift"]).value_counts().to_dict()

    # ---------- 7. TCP connection behaviour ----------
    ack = tcp["tcp.flags.ack"].map(first).isin(["1", "True"])
    tcp["stream"] = num(tcp["tcp.stream"])
    syn_only = tcp[syn & ~ack].groupby("stream")["t"].min()
    syn_ack = tcp[syn & ack].groupby("stream")["t"].min()
    hs = (syn_ack - syn_only).dropna() * 1000
    retx = tcp["tcp.analysis.retransmission"].notna()
    pct = lambda col: 100 * tcp[col].notna().mean() if len(tcp) else np.nan

    # ---------- 7d. TCP connection life-cycle: which FSM paths were observed ----------
    fin, rst = flag(tcp["tcp.flags.fin"]), flag(tcp["tcp.flags.reset"])
    g = pd.DataFrame({"stream": tcp["stream"], "syn": syn & ~ack, "synack": syn & ack,
                      "fin_up": fin & (tcp["dir"] == "up"), "fin_down": fin & (tcp["dir"] == "down"),
                      "rst": rst,
                      "t_fin_up": tcp["t"].where(fin & (tcp["dir"] == "up")),
                      "t_fin_down": tcp["t"].where(fin & (tcp["dir"] == "down"))})
    per = g.groupby("stream").agg(syn=("syn", "any"), synack=("synack", "any"),
                                  fin_up=("fin_up", "any"), fin_down=("fin_down", "any"),
                                  rst=("rst", "any"), t_up=("t_fin_up", "min"),
                                  t_down=("t_fin_down", "min"))
    opening = np.select([per.syn & per.synack, per.syn],
                        ["SYN → SYN/ACK → ACK (3-way)", "SYN, no SYN/ACK (failed)"],
                        "opened before capture")
    closing = np.select([per.rst & (per.fin_up | per.fin_down), per.rst,
                         per.fin_up & per.fin_down, per.fin_up | per.fin_down],
                        ["FIN then RST", "RST abort", "FIN both ways (4-way close)",
                         "FIN one way (half-closed)"], "still open at capture end")
    r["tcp_fsm"] = pd.crosstab(pd.Series(opening, name="open"),
                               pd.Series(closing, name="close")).to_dict(orient="index")
    both = per.dropna(subset=["t_up", "t_down"])
    r["tcp_teardown"] = {
        "graceful_FIN_close": int((per.fin_up & per.fin_down & ~per.rst).sum()),
        "RST_close": int(per.rst.sum()),
        "laptop_sends_first_FIN": int((both.t_up < both.t_down).sum()),
        "server_sends_first_FIN": int((both.t_down < both.t_up).sum()),
    }
    r["tcp"] = {
        "streams": int(tcp["stream"].nunique()),
        "SYN": int((syn & ~ack).sum()), "SYN-ACK": int((syn & ack).sum()),
        "FIN": int(tcp["tcp.flags.fin"].map(first).isin(["1", "True"]).sum()),
        "RST": int(tcp["tcp.flags.reset"].map(first).isin(["1", "True"]).sum()),
        "handshake_success_%": 100 * len(hs) / max(len(syn_only), 1),
        "retransmission_%": 100 * retx.mean() if len(tcp) else np.nan,
        "fast_retransmission_%": pct("tcp.analysis.fast_retransmission"),
        "duplicate_ack_%": pct("tcp.analysis.duplicate_ack"),
        "out_of_order_%": pct("tcp.analysis.out_of_order"),
        "lost_segment_%": pct("tcp.analysis.lost_segment"),
        "handshake_rtt_ms": stats(hs),
        "ack_rtt_ms": stats(num(tcp["tcp.analysis.ack_rtt"]) * 1000),
        "window_size_B": stats(num(tcp["tcp.window_size"])),
    }
    r["hs_values"] = hs.values

    # ---------- 8. DNS ----------
    dns = df[df["protos"].str.contains(":dns", regex=False)]
    q = dns[dns["dns.flags.response"].map(first).isin(["0", "False"])]
    a = dns[dns["dns.flags.response"].map(first).isin(["1", "True"])]
    dt = num(a["dns.time"]) * 1000
    rc = num(a["dns.flags.rcode"]).value_counts().rename({0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN"})
    qt = num(q["dns.qry.type"]).map(lambda v: DNS_TYPES.get(int(v), str(int(v))) if pd.notna(v) else v)
    r["dns"] = {"queries": int(len(q)), "responses": int(len(a)),
                "answered_%": 100 * dt.notna().sum() / max(len(q), 1),
                "rcode": rc.to_dict(), "qtype": qt.value_counts().to_dict(),
                "delay_ms": stats(dt)}
    r["dns_values"] = dt.dropna().values

    # ---------- 9. HTTP (unencrypted only) ----------
    # HTTP over TCP only: SSDP (UPnP discovery) also uses HTTP syntax over UDP
    # (M-SEARCH/NOTIFY) and is never answered, which would distort the 200-OK share.
    over_tcp = df["protos"].str.contains(":tcp:", regex=False)
    req = df.loc[over_tcp, "http.request.method"].dropna()
    code = num(df.loc[over_tcp, "http.response.code"]).dropna()
    ht = num(df.loc[over_tcp, "http.time"]) * 1000
    r["http"] = {"requests": int(len(req)), "methods": req.map(first).value_counts().to_dict(),
                 "responses": int(len(code)),
                 "codes": code.astype(int).value_counts().to_dict(),
                 "ok_%": 100 * (code == 200).sum() / max(len(req), 1),
                 "delay_ms": stats(ht)}
    r["http_values"] = ht.dropna().values

    # ---------- 10. TLS ----------
    hstype = df["tls.handshake.type"].fillna("")
    r["tls"] = {"client_hello": int(hstype.str.split(";").map(lambda l: "1" in l).sum()),
                "server_hello": int(hstype.str.split(";").map(lambda l: "2" in l).sum()),
                "top_sni": df["tls.handshake.extensions_server_name"].dropna()
                             .map(first).value_counts().head(10).to_dict()}

    # ---------- 11. ARP: requests, replies, resolution time ----------
    arp = df[df["arp.opcode"].notna()].copy()
    arp["op"] = num(arp["arp.opcode"])
    res = []
    pending = {}
    for _, row in arp.iterrows():
        if row.op == 1:                                    # who-has <dst>?
            pending.setdefault(row["arp.dst.proto_ipv4"], row.t)
        elif row.op == 2 and row["arp.src.proto_ipv4"] in pending:   # <src> is-at
            res.append((row.t - pending.pop(row["arp.src.proto_ipv4"])) * 1000)
    gratuitous = (arp["arp.src.proto_ipv4"] == arp["arp.dst.proto_ipv4"]).sum()
    r["arp"] = {"requests": int((arp.op == 1).sum()), "replies": int((arp.op == 2).sum()),
                "gratuitous": int(gratuitous), "unanswered": len(pending),
                "resolution_ms": stats(res)}
    r["arp_values"] = np.array(res)

    # ---------- 12. ICMP ----------
    it, ic = num(df["icmp.type"]), num(df["icmp.code"])
    ok = it.notna()
    names = [ICMP_NAMES.get(t, str(t)) + (f" ({UNREACH_CODES.get(c, c)})" if t == 3 else "")
             for t, c in zip(it[ok].astype(int), ic[ok].fillna(-1).astype(int))]
    r["icmp"] = {"types": pd.Series(names, dtype=object).value_counts().to_dict(),
                 "echo_rtt_ms": stats(num(df["icmp.resptime"])),
                 "icmpv6_types": num(df["icmpv6.type"]).dropna().astype(int).value_counts().to_dict()}

    # ---------- 13. Hop count from TTL ----------
    # Senders start at 64 (Linux/macOS), 128 (Windows) or 255 (routers);
    # hops = nearest initial TTL above the observed value - observed value.
    # IPv6 hop limit is used the same way for IPv6 senders.
    inc = df[df["dir"] == "down"].copy()
    inc["ttl"] = num(inc["ip.ttl"]).fillna(num(inc["ipv6.hlim"]))
    inc["src"] = inc["ip.src"].map(first).fillna(inc["ipv6.src"].map(first))
    per_host = inc.dropna(subset=["ttl"]).groupby("src")["ttl"].agg(lambda s: s.mode().iloc[0])
    init = per_host.map(lambda t: next(i for i in (32, 64, 128, 255) if t <= i))
    hops = (init - per_host).astype(int)
    r["hops"] = {"hosts": int(len(hops)), **stats(hops),
                 "initial_ttl": init.value_counts().to_dict()}
    r["hop_values"] = hops.values
    return r


# ===========================================================================
# Figures (one panel each — the report allows at most 6 figures + tables)
# ===========================================================================
def save(fig, out, name):
    fig.tight_layout()
    fig.savefig(out / name, bbox_inches="tight")
    plt.close(fig)


def ecdf(ax, x, label, **kw):
    x = np.sort(np.asarray(x, dtype=float))
    if len(x):
        ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", label=label, **kw)


def figures(results, out):
    names = [r["scenario"] for r in results]

    # Fig 1 — protocol mix (% of packets): the 7 largest protocols, the rest folded into "Other"
    mix = pd.concat({r["scenario"]: r["protocol_mix"]["pkt_%"] for r in results}, axis=1).fillna(0)
    order = mix.max(axis=1).sort_values(ascending=False).index
    top, rest = [p for p in order if p != "Other"][:7], None
    rest = mix.drop(top).sum()
    mix = pd.concat([mix.loc[top], rest.to_frame("Other").T])
    fig, ax = plt.subplots()
    mix.plot.bar(ax=ax, width=0.8, edgecolor="white", linewidth=0.8)
    ax.set_ylabel("Share of packets (%)"); ax.set_xlabel("")
    ax.set_title("Protocol mix by scenario (Wireshark top-level protocol)")
    ax.tick_params(axis="x", rotation=0); ax.grid(axis="x", visible=False)
    ax.legend(title=None, ncol=min(len(names), 3))
    save(fig, out, "fig1_protocol_mix.png")

    # Fig 2 — packet length CDF
    fig, ax = plt.subplots()
    for r in results:
        ecdf(ax, r["lengths"], r["scenario"])
    ax.set_xlabel("Frame length (bytes)"); ax.set_ylabel("CDF")
    biggest = max(r["lengths"].max() for r in results)
    if biggest > 1600:      # TSO "super-frames" present -> log axis shows both regimes
        ax.set_xscale("log"); ax.axvline(1514, ls="--", c="gray", lw=0.8)
        ax.text(1514, 0.05, " 1514 B (Ethernet MTU)", fontsize=8, color="gray")
    else:
        ax.set_xlim(0, 1600)
    ax.set_title("Packet-length distribution"); ax.legend()
    save(fig, out, "fig2_length_cdf.png")

    # Fig 3 — throughput over time: one panel per scenario (shared axes), 5-s averages
    fig, axes = plt.subplots(len(results), 1, sharex=True, sharey=True,
                             figsize=(6.5, 1.2 * len(results) + 0.8))
    axes = np.atleast_1d(axes)
    for i, (ax, r) in enumerate(zip(axes, results)):
        ts = r["throughput_series"]
        tot = ts.sum(axis=1)
        avg5 = tot.groupby(tot.index // 5).mean()
        ax.fill_between(avg5.index * 5, avg5.values, step="post", color=f"C{i}", alpha=0.25, lw=0)
        ax.step(avg5.index * 5, avg5.values, where="post", color=f"C{i}", lw=1)
        ax.axhline(tot.mean(), color="#555", lw=0.8, ls="--")
        ax.text(0.99, 0.95, f"{r['scenario']}  (mean {tot.mean():.2f} Mbps)",
                transform=ax.transAxes, ha="right", va="top", fontsize=9, zorder=5,
                bbox=dict(boxstyle="round,pad=0.25", fc="white", ec="#cccccc", lw=0.6))
        ax.set_ylabel("Mbps")
    axes[-1].set_xlabel("Time since capture start (s)")
    axes[0].set_title("Throughput over time (5-s averages; dashed = 10-min mean)")
    save(fig, out, "fig3_throughput.png")

    # Fig 4 — delay CDFs, one panel per request/response type, one line per scenario
    kinds = [("dns_values", "DNS query → response"), ("hs_values", "TCP SYN → SYN/ACK"),
             ("http_values", "HTTP request → response"), ("arp_values", "ARP request → reply")]
    fig, axes = plt.subplots(2, 2, figsize=(6.5, 4.6))
    for ax, (k, lab) in zip(axes.ravel(), kinds):
        for i, r in enumerate(results):
            v = r[k]
            if len(v):
                ecdf(ax, v, f"{r['scenario']} (n={len(v)})", color=f"C{i}")
        ax.set_xscale("log"); ax.set_title(lab, fontsize=9.5)
        ax.set_ylim(0, 1.02); ax.legend(fontsize=7, loc="lower right")
    for ax in axes[1]:
        ax.set_xlabel("Delay (ms, log scale)")
    for ax in axes[:, 0]:
        ax.set_ylabel("CDF")
    save(fig, out, "fig4_delay_cdf.png")

    # Fig 5 — hop count to remote hosts
    fig, ax = plt.subplots()
    maxh = max([r["hop_values"].max() for r in results if len(r["hop_values"])] + [1])
    bins = np.arange(-0.5, maxh + 1.5)
    ax.hist([r["hop_values"] for r in results], bins=bins, label=names, density=True)
    ax.set_xlabel("Estimated hop count (initial TTL − observed TTL)")
    ax.set_ylabel("Fraction of hosts"); ax.set_title("Hop-count distribution"); ax.legend()
    save(fig, out, "fig5_hop_count.png")

    # Fig 6 — inter-arrival time CCDF (burstiness)
    fig, ax = plt.subplots()
    for r in results:
        x = np.sort(r["iat_values"]); x = x[x > 0]
        if len(x):
            ax.step(x, 1 - np.arange(len(x)) / len(x), where="post", label=r["scenario"])
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.set_xlabel("Packet inter-arrival time (ms)"); ax.set_ylabel("P(IAT > x)")
    ax.set_title("Inter-arrival time CCDF"); ax.legend()
    save(fig, out, "fig6_interarrival_ccdf.png")

    # Fig 7 — header vs payload bytes
    fig, ax = plt.subplots()
    h = [r["overhead"]["header_bytes"] / 1e6 for r in results]
    p = [r["overhead"]["payload_bytes"] / 1e6 for r in results]
    ax.bar(names, p, label="Payload"); ax.bar(names, h, bottom=p, label="Headers (L2–L4)")
    for i, (hh, pp) in enumerate(zip(h, p)):
        ax.text(i, hh + pp, f"{100*hh/(hh+pp):.1f}% hdr", ha="center", va="bottom", fontsize=9)
    ax.set_ylabel("MB"); ax.set_title("Header overhead"); ax.legend()
    save(fig, out, "fig7_overhead.png")

    # Fig 8 — application mix (% of bytes), one stacked bar per scenario.
    # The 7 largest applications overall keep fixed colours; the rest fold into "Other".
    am = pd.concat({r["scenario"]: r["app_mix"]["byte_%"] for r in results}, axis=1).fillna(0)
    top = am.sum(axis=1).sort_values(ascending=False).index[:7]
    am = pd.concat([am.loc[top], am.drop(top).sum().to_frame("All other").T])
    fig, ax = plt.subplots(figsize=(5.2, 0.45 * len(names) + 1.5))
    left = np.zeros(len(names))
    for i, app in enumerate(am.index):
        color = "#9a9a94" if app == "All other" else f"C{i}"
        ax.barh(names, am.loc[app].values, left=left, color=color,
                edgecolor="white", linewidth=1, label=app)
        left += am.loc[app].values
    ax.invert_yaxis(); ax.set_xlim(0, 100); ax.grid(axis="y", visible=False)
    ax.set_xlabel("Share of bytes (%)"); ax.set_title("Application mix by scenario")
    ax.legend(fontsize=8, loc="center left", bbox_to_anchor=(1.01, 0.5), frameon=False)
    save(fig, out, "fig8_application_mix.png")


# ===========================================================================
# Markdown summary
# ===========================================================================
def fmt(v):
    if isinstance(v, (float, np.floating)) and float(v).is_integer():
        return f"{int(v):,}"
    if isinstance(v, (float, np.floating)):
        return f"{v:.3f}" if abs(v) < 10 else f"{v:,.1f}"
    return str(v)


def table(d):
    """dict-of-dicts {row: {col: val}} -> markdown table"""
    df = pd.DataFrame(d).T
    cols = list(df.columns)
    lines = ["| | " + " | ".join(map(str, cols)) + " |", "|---" * (len(cols) + 1) + "|"]
    for idx, row in df.iterrows():
        lines.append(f"| {idx} | " + " | ".join(fmt(row[c]) if pd.notna(row[c]) else "–" for c in cols) + " |")
    return "\n".join(lines)


def by_metric(per_scenario):
    """{scenario: {metric: v}} -> table with metrics as rows, scenarios as columns."""
    rows = {}
    for sc, d in per_scenario.items():
        for k, v in d.items():
            rows.setdefault(k, {})[sc] = v
    return table(rows)


def key_metrics(r):
    """Headline numbers for the browsing-vs-streaming and Wi-Fi-vs-wired comparison."""
    med = lambda d: d.get("median", np.nan)
    h, p = r["overhead"]["header_bytes"], r["overhead"]["payload_bytes"]
    return {
        "Packets": r["general"]["packets"],
        "Avg throughput (Mbps)": r["general"]["avg_throughput_Mbps"],
        "Peak 1-s throughput (Mbps)": r["general"]["peak_1s_Mbps"],
        "Down/up byte ratio": r["general"]["down_up_byte_ratio"],
        "Mean frame length (B)": r["general"]["mean_frame_len_B"],
        "Frames >= 1400 B (%)": 100 * np.mean(r["lengths"] >= 1400),
        "Median inter-arrival (ms)": med(r["iat_ms"]),
        "TCP byte share (%)": r["transport"]["TCP byte_%"],
        "UDP byte share (%)": r["transport"]["UDP byte_%"],
        "QUIC byte share (%)": r["transport"]["QUIC byte_%"],
        "Top application (by bytes)": r["app_mix"].index[0] if len(r["app_mix"]) else "–",
        "L2-L4 header overhead (%)": 100 * h / (h + p) if h + p else np.nan,
        "TCP connections opened (SYN)": r["tcp"]["SYN"],
        "TCP handshake RTT median (ms)": med(r["tcp"]["handshake_rtt_ms"]),
        "TCP retransmission (%)": r["tcp"]["retransmission_%"],
        "DNS delay median (ms)": med(r["dns"]["delay_ms"]),
        "HTTP delay median (ms)": med(r["http"]["delay_ms"]),
        "HTTP requests answered 200 OK (%)": r["http"]["ok_%"] if r["http"]["requests"] else np.nan,
        "ICMP echo RTT median (ms)": med(r["icmp"]["echo_rtt_ms"]),
        "ARP resolution median (ms)": med(r["arp"]["resolution_ms"]),
        "Hop count median": r["hops"].get("median", np.nan),
    }


def summary(results, out):
    S = lambda key: {r["scenario"]: r[key] for r in results}
    md = ["# Trace analysis summary\n"]
    if any(r["config"] for r in results):
        md += ["## 0. Capture configuration (from netinfo.sh)", by_metric(S("config")), ""]
    md += ["## 0b. Key comparison", by_metric({r["scenario"]: key_metrics(r) for r in results}), ""]
    md += ["## 1. General", table(S("general")), ""]
    md += ["## 1b. Transport-layer shares (%)", by_metric(S("transport")), ""]
    md += ["## 2. Protocol mix (% of packets)",
           table({r["scenario"]: r["protocol_mix"]["pkt_%"].to_dict() for r in results}), ""]
    md += ["## 2b. Protocol mix (% of bytes)",
           table({r["scenario"]: r["protocol_mix"]["byte_%"].to_dict() for r in results}), ""]
    md += ["## 2c. Packets containing each layer", table(S("layer_counts")), ""]
    md += ["## 2d. Application mix (% of bytes)",
           by_metric({r["scenario"]: r["app_mix"]["byte_%"].to_dict() for r in results}), "",
           "Application mix (% of packets):",
           by_metric({r["scenario"]: r["app_mix"]["pkt_%"].to_dict() for r in results}), "",
           "Top hosts by volume (MB): " + "; ".join(f"**{r['scenario']}**: {r['top_hosts_MB']}" for r in results), ""]
    md += ["## 2e. Frame formats (Ethernet II EtherTypes)", by_metric(S("frame_formats")), ""]
    md += ["## 2f. MTU and datagram size", by_metric(S("mtu")), ""]
    md += ["## 3. Packet-length PDF (% of packets per 100-B bin)",
           table({r["scenario"]: r["length_pdf"].to_dict() for r in results}), ""]
    md += ["## 3b. Packet-length statistics (bytes)", table(S("length_stats")),
           "", "Frames > 1514 B (TCP segmentation offload, captured before the NIC splits them): " +
           ", ".join(f"{r['scenario']}={r['jumbo_frames_gt1514']}" for r in results), ""]
    md += ["## 4. Inter-arrival time (ms)", table(S("iat_ms")), ""]
    md += ["## 5. Header overhead", table(S("overhead")), ""]
    for r in results:
        md += [f"## 6. TCP option usage — {r['scenario']}", table(r["tcp_options"]),
               f"\nMSS values in SYNs: {r['mss_values']}",
               f"\nWindow-scale shift values in SYNs: {r['wscale_values']}", ""]
    md += ["## 7. TCP connections",
           table({r["scenario"]: {k: v for k, v in r["tcp"].items() if not isinstance(v, dict)} for r in results}), ""]
    md += ["## 7b. TCP handshake RTT (ms)", table({r["scenario"]: r["tcp"]["handshake_rtt_ms"] for r in results}), ""]
    md += ["## 7c. TCP ACK RTT (ms)", table({r["scenario"]: r["tcp"]["ack_rtt_ms"] for r in results}), ""]
    md += ["## 7d. TCP teardown", table(S("tcp_teardown")), ""]
    for r in results:
        md += [f"## 7e. Observed TCP FSM paths (connections) — {r['scenario']}",
               "Rows = how the connection opened, columns = how it closed.",
               table(r["tcp_fsm"]) if r["tcp_fsm"] else "(no TCP)", ""]
    md += ["## 8. DNS", table({r["scenario"]: {k: v for k, v in r["dns"].items() if not isinstance(v, dict)} for r in results}),
           "", table({r["scenario"]: r["dns"]["delay_ms"] for r in results}),
           "", "Query types: " + "; ".join(f"{r['scenario']}: {r['dns']['qtype']}" for r in results),
           "", "Response codes: " + "; ".join(f"{r['scenario']}: {r['dns']['rcode']}" for r in results), ""]
    md += ["## 9. HTTP (plain-text only)",
           table({r["scenario"]: {k: v for k, v in r["http"].items() if not isinstance(v, dict)} for r in results}),
           "", table({r["scenario"]: r["http"]["delay_ms"] for r in results}),
           "", "Status codes: " + "; ".join(f"{r['scenario']}: {r['http']['codes']}" for r in results), ""]
    md += ["## 10. TLS", "\n".join(f"- **{r['scenario']}**: {r['tls']}" for r in results), ""]
    md += ["## 11. ARP", table({r["scenario"]: {k: v for k, v in r["arp"].items() if not isinstance(v, dict)} for r in results}),
           "", table({r["scenario"]: r["arp"]["resolution_ms"] for r in results}), ""]
    md += ["## 12. ICMP message types", table({r["scenario"]: r["icmp"]["types"] for r in results}),
           "", "ICMP echo (ping) RTT (ms):", table({r["scenario"]: r["icmp"]["echo_rtt_ms"] for r in results}),
           "", "ICMPv6 types: " + "; ".join(f"{r['scenario']}: {r['icmp']['icmpv6_types']}" for r in results), ""]
    md += ["## 13. Hop count", table({r["scenario"]: {k: v for k, v in r["hops"].items() if k != "initial_ttl"} for r in results}),
           "", "Inferred initial TTLs: " + "; ".join(f"{r['scenario']}: {r['hops']['initial_ttl']}" for r in results), ""]
    (out / "summary.md").write_text("\n".join(md))

    # JSON copy (drop raw arrays / frames)
    def clean(o):
        if isinstance(o, dict):
            return {str(k): clean(v) for k, v in o.items()}
        if isinstance(o, pd.DataFrame):
            return clean(o.to_dict())
        if isinstance(o, pd.Series):
            return clean(o.to_dict())
        if isinstance(o, (np.integer,)):
            return int(o)
        if isinstance(o, (np.floating, float)):
            return None if np.isnan(o) else float(o)
        return o
    keep = [{k: clean(v) for k, v in r.items()
             if not k.endswith("_values") and k not in ("lengths", "throughput_series")} for r in results]
    (out / "stats.json").write_text(json.dumps(keep, indent=2, default=str))


# ===========================================================================
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tsv", nargs="+", help="TSV files from exports.sh")
    ap.add_argument("--out", default="results", help="output folder")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)

    results = []
    for f in a.tsv:
        print(f"Analysing {f} ...")
        r = analyze(load(f), Path(f).stem)
        # captures/<label>.netinfo.txt written by capture.sh / netinfo.sh
        r["config"] = read_netinfo(Path(f).with_name(Path(f).stem + ".netinfo.txt"))
        r["mtu"]["interface_mtu_B (netinfo)"] = pd.to_numeric(pd.Series([r["config"].get("mtu")]),
                                                                 errors="coerce").iloc[0]
        results.append(r)
    figures(results, out)
    summary(results, out)
    print(f"Wrote {out/'summary.md'}, {out/'stats.json'} and figures to {out}/")


if __name__ == "__main__":
    main()