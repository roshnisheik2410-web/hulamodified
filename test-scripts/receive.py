#!/usr/bin/env python3
import sys, os, time, csv, threading
from scapy.all import sniff, get_if_list, IP, TCP, Raw

def get_if():
    ifs = get_if_list()
    for i in ifs:
        if i != "lo": return i
    return "eth0"

flows = {} 
csv_file = "flow_statistics.csv"
SERVER_DPORT = 1234

# HULA multipath can cause packets to arrive out of order.
# We wait 1.5 seconds after seeing a FIN before closing the flow record.
GRACE_PERIOD = 1.5
IDLE_TIMEOUT = 5.0

if not os.path.exists(csv_file):
    with open(csv_file, "w", newline="") as f:
        csv.writer(f).writerow(["FlowID", "StartTime", "EndTime", "FCT_ms", "Bytes"])

def handle_pkt(pkt):
    if not (pkt.haslayer(IP) and pkt.haslayer(TCP)): return
    if pkt[TCP].dport != SERVER_DPORT: return
    
    # Identify flow by 5-tuple
    fid = (pkt[IP].src, pkt[IP].dst, pkt[TCP].sport, pkt[TCP].dport)
    p_time = float(pkt.time)
    
    p_len = 0
    if pkt.haslayer(Raw):
        p_len = len(pkt[Raw].load)
    else:
        p_len = len(pkt[TCP].payload)

    if fid not in flows:
        # Ignore FINs that arrive for already-deleted flows (prevent duplicates)
        if pkt[TCP].flags & 0x01: return 
        
        flows[fid] = {
            "start": p_time, 
            "bytes": 0, 
            "last": p_time, 
            "done": False, 
            "finish_triggered_at": None
        }
    
    flows[fid]["bytes"] += p_len
    flows[fid]["last"] = p_time

    # If FIN is seen, start the grace period timer
    if pkt[TCP].flags & 0x01:
        if not flows[fid]["done"]:
            flows[fid]["done"] = True
            flows[fid]["finish_triggered_at"] = time.time()

def cleaner_thread():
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
                fct_ms = (data["last"] - data["start"]) * 1000
                with open(csv_file, "a", newline="") as f:
                    csv.writer(f).writerow([str(fid), data["start"], data["last"], fct_ms, data["bytes"]])
                print(f"Flow {fid[2]} -> {data['bytes']} bytes | FCT: {fct_ms:.2f}ms")
                del flows[fid]
        time.sleep(0.5)

def main():
    iface = get_if()
    print(f"Receiver active on {iface}. Waiting for HULA traffic...")
    threading.Thread(target=cleaner_thread, daemon=True).start()
    sniff(iface=iface, prn=handle_pkt, store=0)

if __name__ == "__main__": 
    try:
        main()
    except KeyboardInterrupt:
        sys.exit()

