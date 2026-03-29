#!/usr/bin/env python3
import argparse
import os
import sys
import grpc
import networkx as nx

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'utils/'))
import p4runtime_lib.helper
from p4runtime_lib.switch import ShutdownAllSwitchConnections
from switch_utils import printGrpcError, load_topology, run_ssc_cmd

debug = False

def mcast_grp_command(mcast_id, port_ids, handle_id):
    port_seq = " ".join(str(e) for e in port_ids)
    return f"mc_mgrp_create {mcast_id}\nmc_node_create 0 {port_seq}\nmc_node_associate {mcast_id} {handle_id}"

def install_smart_mcast(mn_topo, switches):
    def is_upstream(x, y):
        try:
            return x[0] == y[0] and int(x[1:]) < int(y[1:])
        except: return False

    G = nx.Graph()
    G.add_edges_from(mn_topo.links())

    for switch in mn_topo.switches():
        command = ""
        adjacents = [a for _, a in G.edges(switch)]
        for adj in adjacents:
            mcast_adjs = [a for a in adjacents if not is_upstream(switch, a)] if is_upstream(switch, adj) else [a for a in adjacents if a != adj]
            if not mcast_adjs: continue
            mcast_ports = [mn_topo.port(switch, a)[0] for a in mcast_adjs]
            ingress_port = mn_topo.port(switch, adj)[0]
            command += mcast_grp_command(ingress_port, mcast_ports, switches[switch].getAndUpdateHandleId()) + "\n"
        
        if command: run_ssc_cmd(switch, command)

def install_hula_logic(switches, p4info_helper):
    for sw_name, sw_obj in switches.items():
        sw_obj.WriteTableEntry(p4info_helper.buildTableEntry(
            table_name="MyIngress.hula_logic",
            match_fields={"hdr.ipv4.protocol": 0x42},
            action_name="MyIngress.hula_handle_probe"
        ))
        sw_obj.WriteTableEntry(p4info_helper.buildTableEntry(
            table_name="MyIngress.hula_logic",
            match_fields={"hdr.ipv4.protocol": 0x06},
            action_name="MyIngress.hula_handle_data_packet"
        ))

def install_tables(mn_topo, switches, p4info_helper):
    install_hula_logic(switches, p4info_helper)
    for host in mn_topo.hosts():
        host_ip = mn_topo.nodeInfo(host)['ip'].split('/')[0]
        tor_name = next(v for u, v in mn_topo.links() if u == host)
        dst_tor_id = int(tor_name[1:])
        edge_port = mn_topo.port(tor_name, host)[0]

        switches[tor_name].WriteTableEntry(p4info_helper.buildTableEntry(
            table_name="MyIngress.edge_forward",
            match_fields={"hdr.ipv4.dstAddr": host_ip},
            action_name="MyIngress.simple_forward",
            action_params={"port": edge_port}
        ))

        for sw_name, sw_obj in switches.items():
            sw_obj.WriteTableEntry(p4info_helper.buildTableEntry(
                table_name="MyIngress.get_dst_tor",
                match_fields={"hdr.ipv4.dstAddr": host_ip},
                action_name="MyIngress.set_dst_tor",
                action_params={"dst_tor": dst_tor_id, "self_id": int(sw_name[1:])}
            ))

def main(p4info_file_path, bmv2_file_path, topo_file_path):
    p4info_helper = p4runtime_lib.helper.P4InfoHelper(p4info_file_path)
    try:
        switches, mn_topo = load_topology(topo_file_path)
        for bmv2_switch in switches.values():
            bmv2_switch.MasterArbitrationUpdate()
            bmv2_switch.SetForwardingPipelineConfig(p4info=p4info_helper.p4info, bmv2_json_file_path=bmv2_file_path)
        install_smart_mcast(mn_topo, switches)
        install_tables(mn_topo, switches, p4info_helper)
        print("Logic installed successfully.")
    except Exception as e: print(e)
    ShutdownAllSwitchConnections()

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--p4info', default='./build/switch.p4info')
    parser.add_argument('--bmv2-json', default='./build/switch.json')
    parser.add_argument('--topo', default='topology.json')
    args = parser.parse_args()
    main(args.p4info, args.bmv2_json, args.topo)
