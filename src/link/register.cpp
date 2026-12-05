// ============================================================================
// register.cpp - registers the data link demos with the CLI
// ============================================================================

#include "demos.hpp"

#include "netproto/core/registry.hpp"

namespace netproto {

void register_link_demos(Registry& r) {
    using namespace link;
    r.add({"errordetect", "link", "Parity, 2-D parity, Internet checksum, CRC-8/16/32, Hamming(7,4): detection matrix",
           "--trials N     random messages per cell of the detection matrix (default 2000)\n"
           "--text STR     message to protect in the walkthrough (default \"HELLO\")",
           demo_errordetect, true});
    r.add({"framing", "link", "Byte and bit stuffing, HDLC (I/S/U) and PPP (RFC 1662) frames with FCS-16",
           "--seed N       picks the bit that is corrupted in the FCS check", demo_framing, true});
    r.add({"arq", "link", "Stop-and-Wait, Go-Back-N, Selective Repeat over a lossy channel; efficiency tables",
           "--proto P      sw | gbn | sr | all (default all)\n"
           "--frames N     frames to deliver (default 100)\n"
           "--loss P       loss probability of data frames and ACKs (default 0.3)\n"
           "--window W     sender window for GBN / SR (default 4)\n"
           "--prop S       one-way propagation delay in seconds (default 0.05)\n"
           "--tx S         frame transmission time in seconds (default 0.01)\n"
           "--runs N       seeds averaged in the tables (default 5)\n"
           "--trace        print every event of one small run (10 frames) instead of the tables",
           demo_arq, true});
    r.add({"ethernet", "link", "Ethernet II / 802.3 frames, CRC-32 FCS, padding, size limits, pcap",
           "--payload N    payload bytes of the first frame (default 16)\n"
           "--pcap PATH    capture file (default captures/ethernet.pcap)",
           demo_ethernet, true});
    r.add({"arp", "link", "ARP request/reply, cache aging, gratuitous ARP and RARP on a simulated LAN, pcap",
           "--ttl S        ARP cache lifetime in seconds (default 30)\n"
           "--pcap PATH    capture file (default captures/arp.pcap)",
           demo_arp, true});
    r.add({"switch", "link", "Learning bridge: MAC table, flooding, forwarding, filtering, host move, ageing",
           "--ageing S     MAC table ageing time in seconds (default 60)", demo_switch, true});
    r.add({"stp", "link", "Spanning Tree (802.1D): BPDUs, root election, port roles, blocked links, failover",
           "--topo T       triangle | square | mesh | ladder (default triangle)\n"
           "--root N       make bridge N the root by giving it priority 4096 (default: lowest MAC wins)\n"
           "--fail L       index of a link to fail at --fail-at (default: none)\n"
           "--fail-at S    time of the failure in seconds (default 60)\n"
           "--run S        simulated seconds in total (default 120)\n"
           "--verbose      trace every BPDU\n"
           "--quiet        do not trace role and state changes\n"
           "--pcap PATH    capture of all BPDUs (default captures/stp.pcap)",
           demo_stp, true});
}

} // namespace netproto
