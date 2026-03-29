#!/usr/bin/env python3
"""
HULA probe sender for switch_mod_ready_to_copy.p4.


Sends the exact 15-byte hula_t header expected by switch_mod_ready_to_copy.p4:
    bit<24> dst_tor;
    bit<32> path_congestion;   // congestion_t
    bit<32> path_latency;       // latency_t
    bit<32> path_score;


Switches update these fields along the path and use them for FCT-optimized load balancing.
Probes are sent periodically (default 1 second) as multicast packets.
"""


import sys
import time
import argparse


from scapy.all import sendp, get_if_list, get_if_hwaddr, get_if_addr, bind_layers
from scapy.all import Packet, BitField, Raw
from scapy.all import Ether, IP


# Protocol number for HULA (must match P4 PROTO_HULA = 0x42)
PROTO_HULA = 0x42




def get_if():
    """Find the first non-loopback interface, preferring eth0."""
    ifs = get_if_list()
    iface = None
    for i in ifs:
        if "eth0" in i:
            iface = i
            break
    if not iface:
        for i in ifs:
            if i != "lo":
                iface = i
                break
    if not iface:
        print("Cannot find suitable network interface", file=sys.stderr)
        sys.exit(1)
    return iface




# HULA header matching switch_mod_ready_to_copy.p4 hula_t (15 bytes only)
class Hula(Packet):
    """
    HULA probe header for switch_mod_ready_to_copy.p4.
    Fields: dst_tor, path_congestion, path_latency, path_score (15 bytes total).
    Switches update these along the path.
    """
    name = "Hula"
    fields_desc = [
        BitField("dst_tor", 0, 24),
        BitField("path_congestion", 0, 32),
        BitField("path_latency", 0, 32),
        BitField("path_score", 0, 32),
    ]




bind_layers(IP, Hula, proto=PROTO_HULA)




def main():
    parser = argparse.ArgumentParser(
        description="Send HULA probes for switch_mod_ready_to_copy.p4 path discovery"
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Probe interval in seconds (default: 1.0)",
    )
    parser.add_argument(
        "--dst-tor",
        type=int,
        default=None,
        help="Destination ToR ID (default: derived from source IP third octet)",
    )
    parser.add_argument(
        "--multicast-dst",
        type=str,
        default="224.0.0.1",
        help="Multicast destination IP (default: 224.0.0.1)",
    )
    args = parser.parse_args()


    iface = get_if()
    hw_if = get_if_hwaddr(iface)
    src_ip = get_if_addr(iface) or "10.0.0.1"


    if args.dst_tor is None:
        try:
            dst_tor = int(src_ip.split(".")[2])
        except (IndexError, ValueError):
            print(
                f"Warning: Could not parse dst_tor from IP {src_ip}, using 0",
                file=sys.stderr,
            )
            dst_tor = 0
    else:
        dst_tor = args.dst_tor


    print(f"Sending HULA probes (switch_mod_ready_to_copy.p4) on interface {iface}")
    print(f"  Source IP: {src_ip}")
    print(f"  Destination ToR: {dst_tor}")
    print(f"  Multicast destination: {args.multicast_dst}")
    print(f"  Probe interval: {args.interval} seconds")
    print("Press Ctrl+C to stop")


    pkt = Ether(src=hw_if, dst="ff:ff:ff:ff:ff:ff")
    pkt = pkt / IP(src=src_ip, dst=args.multicast_dst, proto=PROTO_HULA)
    pkt = pkt / Hula(
        dst_tor=dst_tor,
        path_congestion=0,
        path_latency=0,
        path_score=0,
    )
    pkt = pkt / Raw("HULA probe packet")


    try:
        while True:
            sendp(pkt, iface=iface, verbose=False)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped sending probes")




if __name__ == "__main__":
    main()
