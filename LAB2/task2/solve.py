#!/usr/bin/env python3
import os
import hashlib

from scapy.all import rdpcap
from scapy.layers.tls.all import TLS  # noqa: F401 ensure TLS layer loaded
from scapy.layers.tls.handshake import TLSClientHello
from scapy.layers.tls.extensions import (
    TLS_Ext_ServerName,
    TLS_Ext_ALPN,
    TLS_Ext_SignatureAlgorithms,
    TLS_Ext_SupportedVersions,
)

PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture-1.pcap")
C2_DOMAIN = "syncbridge.example"

# GREASE values per RFC 8701
GREASE = {(x << 8) | x for x in range(0x0A, 0xFF + 1, 0x10)}


def is_grease(v):
    return v in GREASE


def sha12(s):
    return hashlib.sha256(s.encode()).hexdigest()[:12]


def ja4_version(v):
    return {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}.get(v, "00")


def get_sni(ch):
    for ext in ch.ext or []:
        if isinstance(ext, TLS_Ext_ServerName):
            for sn in ext.servernames or []:
                try:
                    return sn.servername.decode()
                except Exception:
                    return bytes(sn.servername).decode(errors="replace")
    return None


def get_alpn(ch):
    for ext in ch.ext or []:
        if isinstance(ext, TLS_Ext_ALPN):
            protos = ext.protocols or []
            if protos:
                p = protos[0].protocol
                try:
                    return p.decode()
                except Exception:
                    return bytes(p).decode(errors="replace")
    return None


def get_supported_versions(ch):
    for ext in ch.ext or []:
        if isinstance(ext, TLS_Ext_SupportedVersions):
            return list(ext.versions or [])
    return []


def get_sigalgs(ch):
    for ext in ch.ext or []:
        if isinstance(ext, TLS_Ext_SignatureAlgorithms):
            return list(ext.sig_algs or [])
    return []


def compute_ja4(ch):
    ciphers = [c for c in (ch.ciphers or []) if not is_grease(c)]  # GREASE removed
    ext_types = [e.type for e in (ch.ext or []) if not is_grease(e.type)]  # GREASE removed

    # JA4 part a: version, SNI flag, counts, ALPN
    sup = [v for v in get_supported_versions(ch) if not is_grease(v)]
    if sup:
        highest = max(sup)  # higher protocol value = newer version
    else:
        highest = ch.version  # fall back to record/hello version
    ver = ja4_version(highest)

    sni = get_sni(ch)
    sni_flag = "d" if sni is not None else "i"

    nciph = f"{min(len(ciphers), 99):02d}"
    nexts = f"{min(len(ext_types), 99):02d}"

    alpn = get_alpn(ch)
    if alpn:
        alpn_fc = alpn[0] + alpn[-1]
    else:
        alpn_fc = "00"

    a = f"t{ver}{sni_flag}{nciph}{nexts}{alpn_fc}"

    # JA4 part b: sorted cipher list
    sorted_ciphers = sorted(ciphers)
    b_str = ",".join(f"{c:04x}" for c in sorted_ciphers)
    b = sha12(b_str)

    # JA4 part c: sorted ext types + sigalgs
    c_exts = sorted(t for t in ext_types if t not in (0x0000, 0x0010))  # excl SNI and ALPN
    c_ext_str = ",".join(f"{t:04x}" for t in c_exts)
    sigalgs = [s for s in get_sigalgs(ch) if not is_grease(s)]
    sig_str = ",".join(f"{s:04x}" for s in sigalgs)
    c = sha12(c_ext_str + "_" + sig_str)

    return f"{a}_{b}_{c}", sni


def main():
    pkts = rdpcap(PCAP)
    hellos = []
    idx = 0
    for pkt in pkts:
        if not pkt.haslayer(TLS):
            continue
        tls = pkt[TLS]
        for msg in getattr(tls, "msg", []) or []:
            if isinstance(msg, TLSClientHello):
                ja4, sni = compute_ja4(msg)
                hellos.append((idx, ja4, sni))
                idx += 1

    # group hellos by JA4 fingerprint
    groups = {}
    for i, ja4, sni in hellos:
        groups.setdefault(ja4, []).append((i, sni))

    # find the C2 group by its SNI
    c2_ja4 = None
    for i, ja4, sni in hellos:
        if sni and (sni == C2_DOMAIN or sni.endswith("." + C2_DOMAIN)):
            c2_ja4 = ja4
    if c2_ja4 is None:
        return

    malware = groups[c2_ja4]  # already in capture order
    labels = []
    for i, sni in malware:
        first_label = sni.split(".")[0] if sni else ""
        labels.append(first_label)

    token = "".join(labels)
    print(f"Flag: netsec{{{token}}}")


if __name__ == "__main__":
    main()
