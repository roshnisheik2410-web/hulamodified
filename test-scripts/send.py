#!/usr/bin/env python3
import argparse
import time
import random
import socket
import numpy as np
import threading
from scapy.all import sendp, get_if_list, get_if_hwaddr, Ether, IP, TCP, Raw

def get_if():
    ifs = get_if_list()
    for i in ifs:
        if i != "lo": return i
    return "eth0"

# Traffic distribution (Data Center Workload)
flow_sizes_bytes = [0, 10000, 20000, 30000, 50000, 80000, 200000, 1000000, 2000000, 5000000, 10000000, 30000000]
cdf_values = [0.0, 0.15, 0.20, 0.30, 0.40, 0.53, 0.60, 0.70, 0.80, 0.90, 0.97, 1.0]

def sample_flow_size():
    u = random.random()
    size = int(np.interp(u, cdf_values, flow_sizes_bytes))
    return max(size, 100)

def send_flow(dst_ip, iface, sport, dport, dst_mac):
    size = sample_flow_size()
    mss = 1400
    seq = random.randint(1000, 10000)
    src_mac = get_if_hwaddr(iface)
    sent_bytes = 0

    # DATA PHASE
    while sent_bytes < size:
        p_size = min(mss, size - sent_bytes)
        pkt = (Ether(src=src_mac, dst=dst_mac) /
               IP(dst=dst_ip) /
               TCP(sport=sport, dport=dport, seq=seq, flags="PA") /
               Raw(load=b"X" * p_size))
        
        del pkt[IP].chksum
        del pkt[TCP].chksum
        sendp(pkt, iface=iface, verbose=False)
        
        sent_bytes += p_size
        seq += p_size
   
    # FIN PHASE (Crucial for FCT measurement)
    fin = (Ether(src=src_mac, dst=dst_mac) / IP(dst=dst_ip) /
           TCP(sport=sport, dport=dport, seq=seq, flags="FA"))
    del fin[IP].chksum
    del fin[TCP].chksum
    sendp(fin, iface=iface, verbose=False)

def connection_worker(dst_ip, iface, args, thread_id):
    count = args.num_flows // 3
    # Use a completely unique port range for every thread and flow
    # This provides the entropy HULA needs to balance paths
    start_port = 10000 + (thread_id * 5000)
    
    for i in range(count):
        unique_sport = start_port + i
        send_flow(dst_ip, iface, unique_sport, args.dport, args.dstmac)
        
        if args.interarrival > 0:
            time.sleep(random.expovariate(1.0 / args.interarrival))

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", help="Target IP or 'random'")
    parser.add_argument("num_flows", type=int, help="Total flows to send")
    parser.add_argument("--interarrival", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--dport", type=int, default=1234)
    parser.add_argument("--dstmac", default="00:00:00:00:00:01")
    args = parser.parse_args()

    random.seed(args.seed)
    np.random.seed(args.seed)
    iface = get_if()
   
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try: 
        s.connect(('8.8.8.8', 1))
        my_ip = s.getsockname()[0]
    except: 
        my_ip = "127.0.0.1"
    finally: 
        s.close()

    if args.destination == "random":
        all_ips = ["10.0.100.2", "10.0.101.4", "10.0.102.6", "10.0.103.8"]
        possible = [ip for ip in all_ips if ip != my_ip]
        dst_ip = random.choice(possible)
    else:
        dst_ip = socket.gethostbyname(args.destination)

    print(f"[{my_ip}] HULA Load Balancing Test: Sending {args.num_flows} flows to {dst_ip}")
    
    threads = [threading.Thread(target=connection_worker, args=(dst_ip, iface, args, i)) for i in range(3)]
    for t in threads: t.start()
    for t in threads: t.join()
    print("Done.")

if __name__ == "__main__":
   main()

