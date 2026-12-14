#!/usr/bin/env python3
import os
import re
import sys
from collections import defaultdict
from scapy.all import rdpcap, Dot11, Dot11CCMP

PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture-1.pcap")
KNOWN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "expense-form.txt")

TODS = 0x1  # to_DS bit (client -> AP)
PAYLOAD_OFFSET = 48  # LLC/SNAP(8) + IPv4(20) + TCP(20)
MIC_LEN = 8


def ccmp_pn(c):
    return ((c.PN5 << 40) | (c.PN4 << 32) | (c.PN3 << 24) |
            (c.PN2 << 16) | (c.PN1 << 8) | c.PN0)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def looks_like_http(data):
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return False
    if not all(c in "\r\n\t" or 32 <= ord(c) < 127 for c in text):
        return False
    return bool(re.match(r"^(GET|POST|PUT|HEAD) ", text)) and "HTTP/1." in text


def collect_client_frames(pkts):
    assoc = defaultdict(list)
    for idx, p in enumerate(pkts):
        if not p.haslayer(Dot11CCMP):
            continue
        d = p[Dot11]
        if (d.FCfield & 0x3) != TODS:
            continue  # only client -> AP frames
        c = p[Dot11CCMP]
        body = bytes(c.data)
        assoc[(d.addr1, d.addr2)].append((idx, ccmp_pn(c), body))
    return assoc


def crib_drag(x, known):
    n = len(x) - MIC_LEN
    for o in range(0, n):
        m = min(len(known), n - o)
        if m < 16:  # too little overlap to judge
            continue
        rec = xor(x[o:o + m], known[:m])
        payload = rec[max(0, PAYLOAD_OFFSET - o):]
        if looks_like_http(payload):
            return o, payload
    return None


def main():
    pkts = rdpcap(PCAP)
    known = open(KNOWN, "rb").read()
    assoc = collect_client_frames(pkts)

    reused = []       # (bssid, pn, idxA, idxB)
    recovered = None  # (idxA, idxB, pn, offset, payload)

    for (bssid, client), frames in assoc.items():
        by_pn = defaultdict(list)
        for idx, pn, body in frames:
            by_pn[pn].append((idx, body))
        for pn, lst in sorted(by_pn.items()):
            if len(lst) < 2:
                continue
            for i in range(len(lst)):
                for j in range(i + 1, len(lst)):
                    (ia, ba), (ib, bb) = lst[i], lst[j]
                    reused.append((bssid, pn, ia, ib))
                    n = min(len(ba), len(bb))
                    if n <= PAYLOAD_OFFSET:
                        continue  # both header-only (ACK/keepalive): useless
                    x = xor(ba[:n], bb[:n])
                    hit = crib_drag(x, known)
                    if hit and recovered is None:
                        off, payload = hit
                        recovered = (ia, ib, pn, off, payload)

    if recovered is None:
        sys.exit(1)

    ia, ib, pn, off, payload = recovered

    text = payload.decode("ascii", "replace")

    m = re.search(r"netsec\{[0-9a-fA-F]+\}", text)
    if not m:
        sys.exit(1)
    pw = re.search(r"password=([^&\s]+)", text)
    if pw:
        pass
    print("FLAG =", m.group(0))


if __name__ == "__main__":
    main()
