
/* -- P4_16 -- */
/* FCT-optimized HULA: path score = congestion + latency (favors low-latency paths),
 * first packet + uninitialized hop use best path, latency tie-break, ECN for TCP.
 * Use this program (not switch.p4) when measuring Flow Completion Time. */
#include <core.p4>
#include <v1model.p4>

typedef bit<9>  egressSpec_t;
typedef bit<48> macAddr_t;
typedef bit<32> ip4Addr_t;
typedef bit<9> port_id_t;
typedef bit<8> util_t;
typedef bit<24> tor_id_t;
typedef bit<48> time_t;
typedef bit<32> latency_t;
typedef bit<32> congestion_t;

/* Constants about the topology and switches. */
const port_id_t NUM_PORTS = 255;
const tor_id_t NUM_TORS = 512;
const bit<32> EGDE_HOSTS = 4;

/* Declaration for the various packet types. */
const bit<16> TYPE_IPV4 = 0x800;
const bit<8> PROTO_HULA = 0x42;
const bit<8> PROTO_TCP = 0x06;

/* Tracking things for flowlets */
// Slightly shorter timeout → react faster to new good paths without being too aggressive.
const time_t FLOWLET_TOUT = 48w80000;
const util_t PROBE_FREQ_FACTOR = 6;
const time_t KEEP_ALIVE_THRESH = 48w1 << PROBE_FREQ_FACTOR;
const time_t PROBE_FREQ = 48w1 << PROBE_FREQ_FACTOR; // Here for documentation. Unused.

// Smoothing: higher alpha = faster reaction to queue buildup → better FCT
// 14/16 weight on new samples keeps it responsive but not too noisy.
const bit<8> SMOOTHING_ALPHA = 14;

// Path score weights: stronger latency bias for best FCT (short flows dominate)
const bit<32> WEIGHT_CONG = 1;  // Weight for congestion
const bit<32> WEIGHT_LAT = 8;   // Weight for latency (higher = better short-flow FCT)
// Queue penalty: how strongly instantaneous egress queue depth pushes traffic away from deep queues.
const bit<32> QUEUE_PENALTY = 256;

// ECN: mark CE when egress queue exceeds this (packets) → reduces bufferbloat, better FCT.
// Slightly earlier marking than 4K keeps RTT and queueing delay lower.
const bit<19> ECN_QUEUE_THRESHOLD = 3072;

// Cap for inter-packet delta: at low load, gaps are large; truncating to 8b made path metrics wrong → high FCT.
// Works at all loads: high (small delta, no cap hit), medium/low (capped delta, correct metrics).
const bit<32> DELTA_T_CAP = 32w1000000;   // max delta for hop_latency (e.g. ~1s in us)
const bit<32> DELTA_UTIL_CAP = 32w4095;   // max delta for util: (util+len)<<6 >= 4096 when len>=64, so no underflow

// When no probe has set best_hop for a dst_tor, best_hop is 0 → egress to port 0 often drops flows.
// Use this port instead so flows are not lost before first probe arrives (control plane can use 1 or first uplink).
const port_id_t FALLBACK_EGRESS = 1;

// Flowlet table size; larger = fewer hash collisions and fewer flows lost or misrouted.
const bit<32> FLOWLET_TABLE_SIZE = 4096;

/***
* H E A D E R S  ***
***/

header hula_t {
    bit<24> dst_tor;
    congestion_t path_congestion;
    latency_t path_latency;  // Added to track cumulative path latency
    bit<32> path_score;      // Added to track cumulative path score for better decision making
}

header ethernet_t {
    macAddr_t dstAddr;
    macAddr_t srcAddr;
    bit<16>   etherType;
}

header ipv4_t {
    bit<4>    version;
    bit<4>    ihl;
    bit<8>    diffserv;
    bit<16>   totalLen;
    bit<16>   identification;
    bit<3>    flags;
    bit<13>   fragOffset;
    bit<8>    ttl;
    bit<8>    protocol;
    bit<16>   hdrChecksum;
    ip4Addr_t srcAddr;
    ip4Addr_t dstAddr;
}

header tcp_t {
  bit<16> srcPort;
  bit<16> dstPort;
  bit<32> seq;
  bit<32> ack;
  bit<4> dataofs;
  bit<3> reserved;
  bit<9> flags;
  bit<32> window;
  bit<16> chksum;
  bit<16> urgptr;
}

struct metadata {
    bit<9> nxt_hop;
    bit<32> self_id;
    bit<32> dst_tor;
}

struct headers {
    ethernet_t   ethernet;
    ipv4_t       ipv4;
    tcp_t        tcp;
    hula_t       hula;
}

/***
* P A R S E R  ***
***/

parser MyParser(packet_in packet,
                out headers hdr,
                inout metadata meta,
                inout standard_metadata_t standard_metadata) {

    state start {
        transition parse_ethernet;
    }

    state parse_ethernet {
        packet.extract(hdr.ethernet);
        transition select(hdr.ethernet.etherType) {
            TYPE_IPV4: parse_ipv4;
            default: accept;
        }
    }

    state parse_ipv4 {
        packet.extract(hdr.ipv4);
        transition select(hdr.ipv4.protocol) {
          PROTO_HULA: parse_hula;
          PROTO_TCP: parse_tcp;
          default: accept;
        }
    }

    state parse_hula {
        packet.extract(hdr.hula);
        transition accept;
    }

    state parse_tcp {
        packet.extract(hdr.tcp);
        transition accept;
    }

}

/***
*   C H E C K S U M    V E R I F I C A T I O N   **
***/

control MyVerifyChecksum(inout headers hdr, inout metadata meta) {
    apply {  }
}

/***
*  I N G R E S S   P R O C E S S I N G   **
***/

control MyIngress(inout headers hdr,
                  inout metadata meta,
                  inout standard_metadata_t standard_metadata) {

    /* Registers to keep track of utilization and congestion. **/

    // Keep track of the port utilization
    register<util_t>((bit<32>) NUM_PORTS) port_util;
    // Last time port_util was updated for a port.
    register<time_t>((bit<32>) NUM_PORTS) port_util_last_updated;
    // Keep track of the last time a probe from dst_tor came.
    register<time_t>((bit<32>) NUM_TORS) update_time;
    // Best hop for for each tor
    register<port_id_t>((bit<32>) NUM_TORS) best_hop;
    // Last time a packet from a flowlet was observed.
    register<time_t>((bit<32>) FLOWLET_TABLE_SIZE) flowlet_time;
    // The next hop a flow should take.
    register<port_id_t>((bit<32>) FLOWLET_TABLE_SIZE) flowlet_hop;
    // Keep track of the minimum path score (weighted combination of congestion and latency)
    register<bit<32>>((bit<32>) NUM_TORS) min_path_score;
    // Latency of the path that achieved min_path_score (for tie-break: prefer lower latency for FCT)
    register<latency_t>((bit<32>) NUM_TORS) min_path_latency;
    // Hop latency per port
    register<latency_t>((bit<32>) NUM_PORTS) hop_latency;
    // Smoothed hop latency per port (using EMA)
    register<latency_t>((bit<32>) NUM_PORTS) smoothed_hop_latency;
    // Congestion score per port
    register<congestion_t>((bit<32>) NUM_PORTS) congestion_score;

    action drop() {
        mark_to_drop(standard_metadata);
    }

    /**/

    /* Core HULA logic **/

    action hula_handle_probe() {
        time_t curr_time = standard_metadata.ingress_global_timestamp;
        bit<32> dst_tor = (bit<32>) hdr.hula.dst_tor;

        congestion_t tx_cong;
        latency_t hl;
        bit<32> mps;   // min path score
        latency_t mpl; // min path latency (for tie-break)
        time_t up_time;

        congestion_score.read(tx_cong, (bit<32>) standard_metadata.ingress_port);
        smoothed_hop_latency.read(hl, (bit<32>) standard_metadata.ingress_port);
        min_path_score.read(mps, dst_tor);
        min_path_latency.read(mpl, dst_tor);
        update_time.read(up_time, dst_tor);

        // Accumulate path latency
        hdr.hula.path_latency = hdr.hula.path_latency + hl;

        // Update path congestion if current link is worse
        if(hdr.hula.path_congestion < tx_cong) {
            hdr.hula.path_congestion = tx_cong;
        }

        // Path score with stronger latency weight in probe (better FCT for short flows)
        bit<32> new_score = (bit<32>)hdr.hula.path_congestion * WEIGHT_CONG + (bit<32>)hdr.hula.path_latency * WEIGHT_LAT;
        hdr.hula.path_score = new_score;

        // Update best hop if new path has lower score, or same score but lower latency (tie-break for FCT), or timeout
        bool score_better = (new_score < mps);
        bool tie_latency_lower = (new_score == mps && (bit<32>)hdr.hula.path_latency < (bit<32>)mpl);
        bool keepalive = (curr_time - up_time > KEEP_ALIVE_THRESH);
        bool update_cond = score_better || tie_latency_lower || keepalive;

        mps = update_cond ? new_score : mps;
        min_path_score.write(dst_tor, mps);
        mpl = update_cond ? (latency_t)hdr.hula.path_latency : mpl;
        min_path_latency.write(dst_tor, mpl);

        up_time = update_cond ? curr_time : up_time;
        update_time.write(dst_tor, up_time);

        port_id_t bh_temp;
        best_hop.read(bh_temp, dst_tor);
        bh_temp = update_cond ? standard_metadata.ingress_port : bh_temp;
        best_hop.write(dst_tor, bh_temp);

        hdr.hula.path_score = mps;
    }

    action hula_handle_data_packet() {
        time_t curr_time = standard_metadata.ingress_global_timestamp;

        bit<32> flow_hash;
        hash(flow_hash, HashAlgorithm.csum16, 32w0, {
            hdr.ipv4.srcAddr,
            hdr.ipv4.dstAddr,
            hdr.ipv4.protocol,
            hdr.tcp.srcPort,
            hdr.tcp.dstPort
        }, (bit<32>)FLOWLET_TABLE_SIZE - 1);

        time_t flow_t;
        port_id_t current_hop;
        port_id_t best_h;
        port_id_t next_hop;

        // Read last seen time and current assigned hop for this flowlet
        flowlet_time.read(flow_t, flow_hash);
        flowlet_hop.read(current_hop, flow_hash);

        best_hop.read(best_h, meta.dst_tor);

        // Use best_hop if flowlet timeout expired, first packet (flow_t == 0), or current_hop uninitialized (0)
        // If best_hop is 0 (no probe seen for this dst_tor), use FALLBACK_EGRESS so flows are not lost.
        if (curr_time - flow_t > FLOWLET_TOUT || flow_t == 0 || current_hop == 0) {
            next_hop = (best_h == 0) ? FALLBACK_EGRESS : best_h;
        } else {
            next_hop = current_hop;
        }

        flowlet_hop.write(flow_hash, next_hop);
        flowlet_time.write(flow_hash, curr_time);

        standard_metadata.egress_spec = (egressSpec_t) next_hop;
    }

    table hula_logic {
        key = {
          hdr.ipv4.protocol: exact;
        }
        actions = {
          hula_handle_probe;
          hula_handle_data_packet;
          drop;
        }
        size = 4;
        default_action = drop();
    }

    /***/

    /* Implement mapping from dstAddr to dst_tor **/
    // Uses the destination address to compute the destination tor and the id of
    // current switch. The table is configured by the control plane.
    action set_dst_tor(tor_id_t dst_tor, tor_id_t self_id) {
        meta.dst_tor = (bit<32>) dst_tor;
        meta.self_id = (bit<32>) self_id;
    }

    // Used when matching a probe packet.
    action dummy_dst_tor() {
        meta.dst_tor = 0;
        meta.self_id = 1;
    }

    table get_dst_tor {
        key= {
          hdr.ipv4.dstAddr: exact;
        }
        actions = {
          set_dst_tor;
          dummy_dst_tor;
        }
        default_action = dummy_dst_tor();
    }

    /*/

    /* Implement forwarding for edge nodes. **/
    action simple_forward(egressSpec_t port) {
        standard_metadata.egress_spec = port;
    }

    table edge_forward {
        key = {
          hdr.ipv4.dstAddr: exact;
        }
        actions = {
          simple_forward;
          drop;
        }
        size = EGDE_HOSTS;
        default_action = drop();
    }

    /**/

    action update_ingress_statistics() {
      util_t util;
      time_t last_update;
      latency_t smoothed_lat;
      bit<32> raw_delta;
      bit<32> delta_lat;
      bit<32> delta_util;
      bit<32> util32;

      time_t curr_time = standard_metadata.ingress_global_timestamp;
      bit<32> port = (bit<32>) standard_metadata.ingress_port;

      port_util.read(util, port);
      port_util_last_updated.read(last_update, port);

      // At low load (e.g. 10%), inter-packet gap is large. Truncating to bit<8> made delta_t
      // wrap (e.g. 100000 -> 72), so hop_latency and util were wrong → bad path choice → high FCT.
      // Use 32-bit delta and cap so path metrics reflect reality.
      raw_delta = (bit<32>)(curr_time - last_update);
      delta_lat = raw_delta > DELTA_T_CAP ? DELTA_T_CAP : raw_delta;
      delta_util = raw_delta > DELTA_UTIL_CAP ? DELTA_UTIL_CAP : raw_delta;

      util32 = (((bit<32>) standard_metadata.packet_length + (bit<32>) util) << PROBE_FREQ_FACTOR) - delta_util;
      util32 = util32 >> PROBE_FREQ_FACTOR;
      util = (util32 > 32w255) ? (util_t)255 : (util_t)util32;

      port_util.write(port, util);
      port_util_last_updated.write(port, curr_time);

      hop_latency.write(port, (latency_t) delta_lat);

      smoothed_hop_latency.read(smoothed_lat, port);
      smoothed_lat = ((smoothed_lat * ((bit<32>)16 - (bit<32>)SMOOTHING_ALPHA)) + ((latency_t)delta_lat * (bit<32>)SMOOTHING_ALPHA)) >> 4;
      smoothed_hop_latency.write(port, smoothed_lat);

      congestion_t cong = (congestion_t) util + smoothed_lat;
      congestion_score.write(port, cong);
    }

    apply {
        if (hdr.ipv4.isValid()) {
            get_dst_tor.apply();
            update_ingress_statistics();
            if (meta.dst_tor == meta.self_id) {
                edge_forward.apply();
            } else {
                hula_logic.apply();
            }
            if (hdr.hula.isValid()) {
                standard_metadata.mcast_grp = (bit<16>)standard_metadata.ingress_port;
            }
        }
    }
}



/***
*  E G R E S S   P R O C E S S I N G   **
***/

control MyEgress(inout headers hdr,
                 inout metadata meta,
                 inout standard_metadata_t standard_metadata) {
    apply {
        // ECN: TCP only when queue deep → bufferbloat reduction, better FCT (probes not marked)
        if (hdr.ipv4.isValid() && hdr.ipv4.protocol == PROTO_TCP &&
            (bit<19>)standard_metadata.enq_qdepth > ECN_QUEUE_THRESHOLD) {
            hdr.ipv4.diffserv = (hdr.ipv4.diffserv & 0xFC) | 0x03;  // CE (11), keep DSCP
        }

        // For HULA probes, fold current egress queue depth into path_congestion so path score
        // explicitly avoids heavily queued links (better FCT under incast / bursts).
        if (hdr.hula.isValid()) {
            congestion_t q_penalty = (congestion_t)((bit<32>)standard_metadata.enq_qdepth * QUEUE_PENALTY);
            hdr.hula.path_congestion = hdr.hula.path_congestion + q_penalty;
        }
    }
}

/***
*   C H E C K S U M    C O M P U T A T I O N   **
***/

control MyComputeChecksum(inout headers  hdr, inout metadata meta) {
     apply {
        update_checksum(
            hdr.ipv4.isValid(),
            { hdr.ipv4.version,
              hdr.ipv4.ihl,
              hdr.ipv4.diffserv,
              hdr.ipv4.totalLen,
              hdr.ipv4.identification,
              hdr.ipv4.flags,
              hdr.ipv4.fragOffset,
              hdr.ipv4.ttl,
              hdr.ipv4.protocol,
              hdr.ipv4.srcAddr,
              hdr.ipv4.dstAddr },
            hdr.ipv4.hdrChecksum,
            HashAlgorithm.csum16);
    }
}

/***
*  D E P A R S E R  ***
***/

control MyDeparser(packet_out packet, in headers hdr) {
    apply {
        packet.emit(hdr.ethernet);
        packet.emit(hdr.ipv4);
        packet.emit(hdr.tcp);
        packet.emit(hdr.hula);
    }
}

/***
*  S W I T C H  ***
***/

V1Switch(
MyParser(),
MyVerifyChecksum(),
MyIngress(),
MyEgress(),
MyComputeChecksum(),
MyDeparser()
) main;

