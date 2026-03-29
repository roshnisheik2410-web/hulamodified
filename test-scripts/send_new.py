#!/usr/bin/env python3
"""
Traffic generator for FCT experiments using a 3-level fat-tree topology.

Model taken from the paper text and Table 2:
- Hosts that are farthest apart form pairs and transmit three types of TCP
  flows in parallel: Small, Medium, Large.
- Small/Medium/Large flow counts in a "batch" of 40 flows:
    Small  : 8  (20%)
    Medium : 28 (70%)
    Large  : 4  (10%)
- Each flow has a predetermined amount of data so that, under ideal
  conditions, the flow completes in 30 seconds.
- Per-flow maximum Tx rates (Table 2, "One flow"):
    Small  : 62.5 Kbps
    Medium : 125  Kbps
    Large  : 2500 Kbps

From this we derive the payload size for each flow type:
    size_bytes = rate_kbps * 1000 * 30 s / 8
and a total of 40 flows per "round". If we continuously start flows so that
on average there are 40 concurrently active flows, the aggregate rate is
14 Mbps, i.e., 100% offered load.

For an offered load L in [0.1, 0.9], the aggregate flow arrival rate is:
    lambda_total(L) = L * (40 flows / 30 s)
and the mean interarrival time between successive flows is:
    E[ interarrival | L ] = 1 / lambda_total = 0.75 / L seconds.

This script:
- Generates flows with the Table 2 size distribution (Small/Medium/Large).
- Takes a --load argument (10–90 percent) and converts it into the mean
  interarrival time according to the model above.
- Keeps TCP semantics with a final FIN packet for accurate FCT measurement.

Use with receive_new.py, which computes FCT and an ideal FCT using the
0.5 ms / 5 Mbps fat-tree assumptions.
"""

import argparse
import time
import socket
from typing import List, Dict

from scapy.all import sendp, get_if_list, get_if_hwaddr, Ether, IP, TCP, Raw


def get_if() -> str:
    ifs = get_if_list()
    for i in ifs:
        if i != "lo":
            return i
    return "eth0"


# Flow mix from Table 2 (base counts and per-flow maximum Tx rate).
BASE_FLOW_TYPES = [
    # name,   count, rate_kbps (per-flow)
    ("small", 8, 62.5),
    ("medium", 28, 125.0),
    ("large", 4, 2500.0),
]

FLOW_DURATION_SEC = 30.0  # Under ideal conditions each flow finishes in 30 s.
BASE_TOTAL_FLOWS = 40     # 8 + 28 + 4
FULL_LOAD_INTERARRIVAL = FLOW_DURATION_SEC / BASE_TOTAL_FLOWS  # 30 / 40 = 0.75 s


def build_flow_plan() -> List[Dict]:
    """
    Build the fixed list of 40 flows to send in this experiment, each with:
        - type: "small" | "medium" | "large"
        - size_bytes: payload size based on rate and fixed 30 s duration
    """
    plan: List[Dict] = []
    for name, base_count, rate_kbps in BASE_FLOW_TYPES:
        count = base_count  # exactly 8 / 28 / 4 flows
        # size = rate * time; convert Kbps -> bytes, using 30 s duration.
        size_bytes = int(rate_kbps * 1000.0 * FLOW_DURATION_SEC / 8.0)
        size_bytes = max(size_bytes, 100)  # Avoid degenerate tiny flows
        for _ in range(count):
            plan.append(
                {
                    "type": name,
                    "size_bytes": size_bytes,
                }
            )
    return plan


def send_flow(
    dst_ip: str,
    iface: str,
    sport: int,
    dport: int,
    dst_mac: str,
    size: int,
    flow_type: str,
    seq_start: int,
) -> None:
    """
    Send a single TCP flow with total payload size size bytes and finish
    with a FIN packet so the receiver can measure FCT.
    """
    mss = 1400
    seq = seq_start
    src_mac = get_if_hwaddr(iface)
    sent_bytes = 0

    # DATA PHASE
    while sent_bytes < size:
        p_size = min(mss, size - sent_bytes)
        pkt = (
            Ether(src=src_mac, dst=dst_mac)
            / IP(dst=dst_ip)
            / TCP(sport=sport, dport=dport, seq=seq, flags="PA")
            / Raw(load=b"X" * p_size)
        )

        # Recompute checksums in kernel/NIC
        del pkt[IP].chksum
        del pkt[TCP].chksum
        sendp(pkt, iface=iface, verbose=False)

        sent_bytes += p_size
        seq += p_size

    # FIN PHASE (crucial for FCT measurement)
    fin = Ether(src=src_mac, dst=dst_mac) / IP(dst=dst_ip) / TCP(
        sport=sport, dport=dport, seq=seq, flags="FA"
    )
    del fin[IP].chksum
    del fin[TCP].chksum
    sendp(fin, iface=iface, verbose=False)

    print(
        f"[FLOW {flow_type.upper()}] sport={sport} size={size} bytes sent to {dst_ip}"
    )


def port_for_flow_type(flow_type: str, index: int) -> int:
    """
    Encode flow type into non-overlapping source-port ranges so the receiver
    can recover the type from sport:
        small  -> 10000-10999
        medium -> 20000-20999
        large  -> 30000-30999
    """
    base = {"small": 10000, "medium": 20000, "large": 30000}.get(flow_type, 40000)
    return base + (index % 1000)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Send 40 TCP flows (8 small, 28 medium, 4 large) using the "
            "Table 2 mix for FCT experiments, with deterministic timing."
        )
    )
    parser.add_argument("destination", help="Target server IP address")
    parser.add_argument(
        "--load",
        type=float,
        default=50.0,
        help=(
            "Offered network load in percent (10–90). "
            "Converted to mean interarrival using the 30 s / 40-flow model."
        ),
    )
    parser.add_argument("--dport", type=int, default=1234)
    parser.add_argument("--dstmac", default="00:00:00:00:00:01")
    args = parser.parse_args()

    iface = get_if()

    # Determine our own IP (for logging only).
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 1))
        my_ip = s.getsockname()[0]
    except Exception:
        my_ip = "127.0.0.1"
    finally:
        s.close()

    # Destination must be provided explicitly; no randomness.
    dst_ip = socket.gethostbyname(args.destination)

    flow_plan = build_flow_plan()
    total_flows = len(flow_plan)

    # Derive interarrival from offered load (deterministic, no randomness).
    load_fraction = max(min(args.load, 90.0), 10.0) / 100.0
    mean_interarrival = FULL_LOAD_INTERARRIVAL / load_fraction
    load_used = load_fraction * 100.0

    print(
        f"[{my_ip}] FCT Test: Sending {total_flows} flows to {dst_ip} "
        f"(flow_duration={FLOW_DURATION_SEC}s)"
    )
    print(
        f"Offered load ≈ {load_used:.1f}% -> mean interarrival ≈ {mean_interarrival:.3f} s"
    )

    # Send all 40 flows sequentially with deterministic interarrival spacing.
    for idx, flow in enumerate(flow_plan):
    for idx, flow in enumerate(flow_plan):
        flow_type = flow["type"]
        size = flow["size_bytes"]
        sport = port_for_flow_type(flow_type, idx)
        seq_start = 1000 + idx * 10000

        send_flow(
            dst_ip=dst_ip,
            iface=iface,
            sport=sport,
            dport=args.dport,
            dst_mac=args.dstmac,
            size=size,
            flow_type=flow_type,
            seq_start=seq_start,
        )

        # Sleep between flow starts to achieve the desired load.
        if idx < total_flows - 1:
            time.sleep(mean_interarrival)

    print("All flows sent.")


if __name__ == "__main__":
    main()
