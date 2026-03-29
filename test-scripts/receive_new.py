#!/usr/bin/env python3
"""
Flow receiver and FCT logger for HULA / fat-tree experiments.

Key features:
- Logs per-flow FCT based on first/last packet arrival times.
- Adds an "IdealFCT_ms" column that estimates flow completion time assuming:
    * 3-level fat-tree topology
    * All links have 0.5 ms latency
    * All links have 5 Mbps maximum throughput
  The ideal FCT model is:
      FCT_ideal = hops * 0.5 ms + (bytes * 8 / (5 Mbps))   [converted to ms]
- Classifies flows as Small/Medium/Large based on source port ranges used
  by send_new.py:
      small  -> sport in [10000, 11000)
      medium -> sport in [20000, 21000)
      large  -> sport in [30000, 31000)
"""

import sys
import os
import time
import csv
import threading
from typing import Dict, Tuple

from scapy.all import sniff, get_if_list, IP, TCP, Raw


def get_if() -> str:
    ifs = get_if_list()
    for i in ifs:
        if i != "lo":
            return i
    return "eth0"


flows: Dict[Tuple[str, str, int, int], Dict] = {}
csv_file = "flow_statistics_fattree.csv"
SERVER_DPORT = 1234

# HULA multipath can cause packets to arrive out of order.
# We wait some time after seeing a FIN before closing the flow record.
GRACE_PERIOD = 1.5
IDLE_TIMEOUT = 5.0

# Fat-tree topology parameters from the figure description.
LINK_LATENCY_MS = 0.5
LINK_RATE_MBPS = 5.0

# Default number of hops between hosts in a 3-level fat-tree. For hosts in
# different pods, a typical path is:
#   host -> edge -> agg -> core -> agg -> edge -> host  => 6 hops.
DEFAULT_HOPS = 6


def classify_flow_type(sport: int) -> str:
    """
    Recover flow type based on the source-port ranges used in send_new.py.
    """
    if 10000 <= sport < 11000:
        return "small"
    if 20000 <= sport < 21000:
        return "medium"
    if 30000 <= sport < 31000:
        return "large"
    return "unknown"


def ideal_fct_ms(bytes_count: int, hops: int = DEFAULT_HOPS) -> float:
    """
    Compute an ideal FCT (ms) assuming:
      - hops * 0.5 ms propagation delay
      - 5 Mbps bottleneck throughput on each hop
    """
    propagation_ms = hops * LINK_LATENCY_MS
    # Transmission time over the bottleneck link.
    tx_seconds = (bytes_count * 8.0) / (LINK_RATE_MBPS * 1e6)
    tx_ms = tx_seconds * 1000.0
    return propagation_ms + tx_ms


if not os.path.exists(csv_file):
    with open(csv_file, "w", newline="") as f:
        csv.writer(f).writerow(
            [
                "FlowID",
                "Type",
                "StartTime",
                "EndTime",
                "FCT_ms",
                "IdealFCT_ms",
                "Bytes",
            ]
        )


def handle_pkt(pkt) -> None:
    if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
        return
    if pkt[TCP].dport != SERVER_DPORT:
        return

    # Identify flow by 5-tuple
    fid = (pkt[IP].src, pkt[IP].dst, pkt[TCP].sport, pkt[TCP].dport)
    p_time = float(pkt.time)

    if pkt.haslayer(Raw):
        p_len = len(pkt[Raw].load)
    else:
        p_len = len(pkt[TCP].payload)

    if fid not in flows:
        # Ignore FINs that arrive for already-deleted flows (prevent duplicates)
        if pkt[TCP].flags & 0x01:
            return

        flows[fid] = {
            "start": p_time,
            "bytes": 0,
            "last": p_time,
            "done": False,
            "finish_triggered_at": None,
            "type": classify_flow_type(pkt[TCP].sport),
        }

    flows[fid]["bytes"] += p_len
    flows[fid]["last"] = p_time

    # If FIN is seen, start the grace period timer
    if pkt[TCP].flags & 0x01:
        if not flows[fid]["done"]:
            flows[fid]["done"] = True
            flows[fid]["finish_triggered_at"] = time.time()


def cleaner_thread() -> None:
    while True:
        now = time.time()
        for fid in list(flows.keys()):
            data = flows[fid]
            should_log = False

            # Scenario 1: FIN received + Grace Period passed
            if data["done"] and (now - data["finish_triggered_at"]) > GRACE_PERIOD:
                should_log = True

            # Scenario 2: Flow timed out (no FIN seen)
            elif (now - data["last"]) > IDLE_TIMEOUT:
                should_log = True

            if should_log:
                fct_ms_val = (data["last"] - data["start"]) * 1000.0
                ideal_ms_val = ideal_fct_ms(data["bytes"])

                with open(csv_file, "a", newline="") as f:
                    csv.writer(f).writerow(
                        [
                            str(fid),
                            data["type"],
                            data["start"],
                            data["last"],
                            fct_ms_val,
                            ideal_ms_val,
                            data["bytes"],
                        ]
                    )

                print(
                    f"Flow {fid[2]} ({data['type']}) -> {data['bytes']} bytes | "
                    f"FCT: {fct_ms_val:.2f} ms | Ideal: {ideal_ms_val:.2f} ms"
                )
                del flows[fid]

        time.sleep(0.5)


def main() -> None:
    iface = get_if()
    print(
        f"Receiver (fat-tree model) active on {iface}. "
        f"Logging to {csv_file} with 0.5 ms / 5 Mbps assumptions."
    )
    threading.Thread(target=cleaner_thread, daemon=True).start()
    sniff(iface=iface, prn=handle_pkt, store=0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit()
