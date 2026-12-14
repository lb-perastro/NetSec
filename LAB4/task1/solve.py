#!/usr/bin/env python3
import os
from scapy.all import rdpcap
from scapy.layers.bluetooth4LE import (
    BTLE, BTLE_ADV_IND, BTLE_CONNECT_REQ,
)
from scapy.layers.bluetooth import (
    EIR_CompleteLocalName, EIR_ShortenedLocalName,
    ATT_Read_By_Type_Response, ATT_Handle_Value_Notification,
)

PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "capture-1.pcap")
TARGET_NAME = b"ENV-MeetingRoom"
LOG_UUID = "6e400001-b5a3-f393-e0a9-e50e24dc4179"


def uuid_le_to_str(b: bytes) -> str:
    h = b[::-1].hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def main():
    pkts = rdpcap(PCAP)

    # map advertised name to AdvA
    devices = {}  # AdvA -> name
    for p in pkts:
        if p.haslayer(BTLE_ADV_IND):
            adv = p[BTLE_ADV_IND]
            name = None
            for e in adv.data:
                if e.haslayer(EIR_CompleteLocalName):
                    name = e[EIR_CompleteLocalName].local_name
                elif e.haslayer(EIR_ShortenedLocalName):
                    name = e[EIR_ShortenedLocalName].local_name
            devices.setdefault(adv.AdvA, name)

    target_adva = next(a for a, n in devices.items() if n == TARGET_NAME)

    # find connection access address
    conn_aa = None
    for p in pkts:
        if p.haslayer(BTLE_CONNECT_REQ):
            cr = p[BTLE_CONNECT_REQ]
            if cr.AdvA == target_adva:
                conn_aa = cr.AA
    # find Log Data value handle
    log_value_handle = None
    for p in pkts:
        if p.haslayer(ATT_Read_By_Type_Response) and p[BTLE].access_addr == conn_aa:
            rsp = p[ATT_Read_By_Type_Response]
            for h in rsp.handles:
                val = bytes(h.value)
                if len(val) == 19:  # props(1)+vhandle(2)+uuid128(16)
                    vhandle = int.from_bytes(val[1:3], "little")
                    uuid = uuid_le_to_str(val[3:19])
                    if uuid == LOG_UUID:
                        log_value_handle = vhandle
    # reassemble log from notifications
    chunks = {}  # seq -> text
    for p in pkts:
        if (p.haslayer(ATT_Handle_Value_Notification)
                and p[BTLE].access_addr == conn_aa):
            n = p[ATT_Handle_Value_Notification]
            if n.gatt_handle != log_value_handle:
                continue
            value = bytes(n.value)
            seq = int.from_bytes(value[:2], "little")
            text = value[2:]
            chunks[seq] = text  # dedup by seq (duplicates overwrite identically)

    log = b"".join(chunks[s] for s in sorted(chunks))

    # extract the flag
    import re
    m = re.search(rb"netsec\{[0-9a-fA-F]+\}", log)
    flag = m.group(0).decode() if m else "<not found>"
    print(f"\nFLAG: {flag}")


if __name__ == "__main__":
    main()
