#!/usr/bin/env python3
"""
Benchmark script for switch_mod_ready_to_copy.p4.
Snapshots best_hop, port_util, min_path_score, and min_path_latency from switches.
Copy this file to your project and run with: python3 benchmark_ready_to_copy.py -n <count>
"""

import argparse
import sys
import os
import grpc
import re
import json
from time import sleep

sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'utils/'))

import p4runtime_lib.helper
from p4runtime_lib.switch import ShutdownAllSwitchConnections
from p4runtime_lib.convert import decodeMac, decodeIPv4
from switch_utils import printGrpcError, load_topology, run_ssc_cmd

switch_reg = re.compile(r"^s(\d+)$")

# ToR indices used in topology (e.g. s100..s103, s202, s206, etc.)
TOR_INDICES = [100, 101, 102, 103, 104, 105, 106, 107]
PORT_INDICES = [0, 1, 2, 3, 4, 5, 6]


def generate_register_reads(register_name, indices):
    cmd = ""
    for idx in indices:
        cmd += "register_read MyIngress.%s %d\n" % (register_name, idx)
    return cmd


snapshot_best_hop_cmd = generate_register_reads('best_hop', TOR_INDICES)
snapshot_port_util_cmd = generate_register_reads('port_util', PORT_INDICES)
# switch_mod_ready_to_copy.p4: path score and latency per ToR
snapshot_min_path_score_cmd = generate_register_reads('min_path_score', TOR_INDICES)
snapshot_min_path_latency_cmd = generate_register_reads('min_path_latency', TOR_INDICES)

# Match CLI output like "best_hop[100] = 2" or "MyIngress.best_hop[100] = 2"
process_best_hop_regex = re.compile(r"hop\[(\d+)\]\s*=\s*(\d+)")
process_port_util_regex = re.compile(r"util\[(\d+)\]\s*=\s*(\d+)")
process_min_path_score_regex = re.compile(r"min_path_score\[(\d+)\]\s*=\s*(\d+)")
process_min_path_latency_regex = re.compile(r"min_path_latency\[(\d+)\]\s*=\s*(\d+)")


def process_and_output(output, reg):
    result = {}
    #for line in output.split("\n"):
    for line in output.decode('utf-8').split("\n"):
        match = reg.search(line)
        if match:
            result[match.group(1)] = match.group(2)
    return result


def benchmark(mn_topo, switches, bench_switches, interval, count):
    data = []
    c = count
    while c > 0:
        snapshot = {
            'count': count - c,
            'best_hops': {},
            'port_util': {},
            'min_path_score': {},
            'min_path_latency': {},
        }
        for switch in bench_switches:
            out = run_ssc_cmd(switch, snapshot_best_hop_cmd, False)
            snapshot['best_hops'][switch] = process_and_output(out, process_best_hop_regex)

            out = run_ssc_cmd(switch, snapshot_port_util_cmd, False)
            snapshot['port_util'][switch] = process_and_output(out, process_port_util_regex)

            out = run_ssc_cmd(switch, snapshot_min_path_score_cmd, False)
            snapshot['min_path_score'][switch] = process_and_output(out, process_min_path_score_regex)

            out = run_ssc_cmd(switch, snapshot_min_path_latency_cmd, False)
            snapshot['min_path_latency'][switch] = process_and_output(out, process_min_path_latency_regex)

        c -= 1
        data.append(snapshot.copy())
        sleep(interval)

    return data


def main(p4info_file_path, bmv2_file_path, topo_file_path, bench_switches, interval, count):
    p4info_helper = p4runtime_lib.helper.P4InfoHelper(p4info_file_path)

    try:
        switches, mn_topo = load_topology(topo_file_path)

        for bmv2_switch in switches.values():
            bmv2_switch.MasterArbitrationUpdate()
            print("Established as controller for %s" % bmv2_switch.name)

        bs = bench_switches
        if len(bs) == 0:
            bs = mn_topo.switches()

        data = benchmark(mn_topo, switches, bs, interval, count)
        print(json.dumps(data, sort_keys=True, indent=2, separators=(',', ': ')))

    except KeyboardInterrupt:
        print("Shutting down.")
    except grpc.RpcError as e:
        printGrpcError(e)

    ShutdownAllSwitchConnections()


def get_args():
    parser = argparse.ArgumentParser()
    parser.add_argument('-s', '--switches', help='List of switches to snapshot',
                        nargs='+', required=False, default=[])
    parser.add_argument('-t', '--snap-interval', help='Snapshot interval in seconds',
                        type=float, required=False, default=1)
    parser.add_argument('-n', '--snap-count', help='Number of snapshots to take',
                        type=int, required=True)
    parser.add_argument('--p4info', help='p4info from compiled switch_mod_ready_to_copy.p4',
                        type=str, action="store", required=False,
                        default='./build/switch.p4info')
    parser.add_argument('--bmv2-json', help='BMv2 JSON from compiled switch_mod_ready_to_copy.p4',
                        type=str, action="store", required=False,
                        default='./build/switch.json')
    parser.add_argument('--topo', help='Topology file',
                        type=str, action="store", required=False,
                        default='topology.json')
    return parser, parser.parse_args()


if __name__ == '__main__':
    parser, args = get_args()

    if not os.path.exists(args.p4info):
        parser.print_help()
        print("\np4info file not found: %s\nHave you compiled switch_mod_ready_to_copy.p4?" % args.p4info)
        parser.exit(1)
    if not os.path.exists(args.bmv2_json):
        parser.print_help()
        print("\nBMv2 JSON file not found: %s\nHave you compiled switch_mod_ready_to_copy.p4?" % args.bmv2_json)
        parser.exit(1)
    if not os.path.exists(args.topo):
        parser.print_help()
        print("\nTopology file not found: %s" % args.topo)
        parser.exit(1)

    main(args.p4info, args.bmv2_json, args.topo, args.switches, args.snap_interval, args.snap_count)
