#!/usr/bin/env python3
import os
import re
import numpy as np
from scapy.all import rdpcap, TCP, IP, Raw

NAT = "198.51.100.7"
PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture-1.pcap")

XTRACE_RE = re.compile(rb"X-Trace:\s*(\d+)-([0-9a-fA-F]{6})")


def get_tsval(tcp):
    for k, v in tcp.options:
        if k == "Timestamp":
            return v[0]
    return None


def get_opt(tcp, name):
    for k, v in tcp.options:
        if k == name:
            return v
    return None


def opt_order(tcp):
    return tuple(k for k, _ in tcp.options)


def main():
    pkts = rdpcap(PCAP)

    # group packets into connections by client SYN
    conns = {}
    port_active = {}
    next_id = 0

    for p in pkts:
        if IP not in p or TCP not in p:
            continue
        tcp = p[TCP]
        flags = tcp.flags
        if p[IP].src == NAT:                      # client -> server
            sport = tcp.sport
            if (flags & 0x3F) == 0x02:            # pure SYN -> new connection
                cid = next_id
                next_id += 1
                port_active[sport] = cid
                conns[cid] = {
                    "sport": sport,
                    "t": float(p.time),
                    "tsval": get_tsval(tcp),
                    "ttl": p[IP].ttl,
                    "win": tcp.window,
                    "mss": get_opt(tcp, "MSS"),
                    "wscale": get_opt(tcp, "WScale"),
                    "optorder": opt_order(tcp),
                    "pieces": {},
                }
            if Raw in p and sport in port_active:
                cid = port_active[sport]
                m = XTRACE_RE.search(bytes(p[Raw].load))
                if m:
                    n = int(m.group(1))
                    frag = m.group(2).decode().lower()
                    conns[cid]["pieces"][n] = frag
                if b"POST /admin/login" in bytes(p[Raw].load):
                    conns[cid]["admin"] = True

    all_conns = list(conns.values())

    # locate the admin connection
    admin = next(c for c in all_conns if c.get("admin"))

    # isolate the admin PC by its timestamp clock
    ts_conns = [c for c in all_conns if c["tsval"] is not None]
    t = np.array([c["t"] for c in ts_conns], dtype=np.float64)
    ts = np.array([c["tsval"] for c in ts_conns], dtype=np.float64)

    t0 = admin["t"]
    ts0 = admin["tsval"]
    dt = t - t0
    dts = ts - ts0

    TS_MOD = 2 ** 32
    dts_unwrapped = np.where(dts < -TS_MOD / 2, dts + TS_MOD, dts)

    best = None
    for i in range(len(ts_conns)):
        if abs(dt[i]) < 1e-6:
            continue
        hz = dts_unwrapped[i] / dt[i]
        if hz <= 0 or hz > 5000:
            continue
        pred = hz * dt
        resid = dts_unwrapped - pred
        tol = 2.0 + 0.001 * np.abs(dt)
        inliers = np.abs(resid) <= tol
        n_in = int(inliers.sum())
        if best is None or n_in > best[0]:
            best = (n_in, hz, inliers.copy())

    n_in, hz, inliers = best
    ts_selected = [ts_conns[i] for i in range(len(ts_conns)) if inliers[i]]

    # cross-check with the p0f-style SYN signature
    sig = (admin["ttl"], admin["win"], admin["mss"],
           admin["wscale"], admin["optorder"])
    sig_selected = [c for c in all_conns
                    if (c["ttl"], c["win"], c["mss"], c["wscale"],
                        c["optorder"]) == sig]

    ts_ports = {c["sport"] for c in ts_selected}
    sig_ports = {c["sport"] for c in sig_selected}
    print("timestamp clock and p0f signature agree on",
          len(ts_ports & sig_ports), "connections")

    selected = ts_selected

    # reassemble token from the selected PC's X-Trace pieces
    pieces = {}
    for c in selected:
        for n, frag in c["pieces"].items():
            pieces[n] = frag

    token = "".join(pieces[n] for n in range(1, 9))
    flag = "netsec{%s}" % token
    print("FLAG:", flag)


if __name__ == "__main__":
    main()
