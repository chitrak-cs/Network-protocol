// ============================================================================
// demo_switching.cpp - "netproto switching": virtual circuits vs datagrams
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/network/demos.hpp"
#include "netproto/network/switching.hpp"
#include <algorithm>

namespace netproto::network {

namespace {

std::string join_path(const std::vector<std::string>& p) {
    std::string s;
    for (size_t i = 0; i < p.size(); ++i) s += (i ? " > " : "") + p[i];
    return s;
}

std::string join_vcis(const std::vector<int>& v) {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) s += (i ? " " : "") + std::to_string(v[i]);
    return s;
}

void print_tables(const VirtualCircuitNet& vc, const Topology& topo) {
    for (const std::string& n : topo.nodes()) {
        if (n[0] != 'S') continue;
        std::vector<VcEntry> t = vc.table(n);
        if (t.empty()) continue;
        sayln("  " + color::BOLD + n + color::RESET + "  (in node, in VCI) -> (out node, out VCI)");
        for (const VcEntry& e : t)
            sayln("      (" + e.in_node + ", " + std::to_string(e.in_vci) + ") -> (" + e.out_node + ", " + std::to_string(e.out_vci) + ")   circuit " +
                  std::to_string(e.circuit));
    }
}

} // namespace

int demo_switching(const Args& a) {
    int packets = std::max(2, a.get_int("packets", 6));
    int fail_after = a.get_int("fail-after", 3);

    Topology topo;
    topo.add_link("H1", "S1", 1);
    topo.add_link("S1", "S2", 2);
    topo.add_link("S1", "S3", 5);
    topo.add_link("S2", "S3", 1);
    topo.add_link("S2", "S4", 2);
    topo.add_link("S3", "S4", 2);
    topo.add_link("S4", "H2", 1);
    topo.add_link("H3", "S3", 1);

    heading("Topology (link delay in ms)");
    for (const Link& l : topo.links()) sayln("  " + l.a + " -- " + l.b + "  " + fmt(l.delay_ms, 0) + " ms");

    heading("Virtual circuits: SETUP installs a table entry in every switch");
    VirtualCircuitNet vc(topo);
    Circuit c1, c2;
    double setup1 = 0, setup2 = 0;
    std::string err;
    if (!vc.setup("H1", "H2", c1, &setup1, &err) || !vc.setup("H3", "H2", c2, &setup2, &err)) {
        sayln(color::RED + err + color::RESET);
        return 1;
    }
    sayln("  circuit 1: " + join_path(c1.path) + "   VCIs per link: " + join_vcis(c1.vcis) + "   setup " + fmt(setup1, 0) + " ms (round trip)");
    sayln("  circuit 2: " + join_path(c2.path) + "   VCIs per link: " + join_vcis(c2.vcis) + "   setup " + fmt(setup2, 0) + " ms");
    print_tables(vc, topo);

    heading("Sending " + std::to_string(packets) + " packets H1 -> H2; link S2-S4 fails after packet " + std::to_string(fail_after));
    DatagramNet dg(topo);
    Table t({"pkt", "mode", "path", "VCIs on the links", "latency", "result"});
    int circuit_id = c1.id;
    bool resetup_done = false;
    for (int seq = 1; seq <= packets; ++seq) {
        if (seq == fail_after + 1) {
            topo.set_link_state("S2", "S4", false);
            t.row({"", color::YELLOW + "--" + color::RESET, "link S2-S4 goes down", "", "", ""});
        }
        PacketTrace v = vc.send(circuit_id, seq);
        t.row({std::to_string(seq), "VC", join_path(v.path), join_vcis(v.vcis), v.delivered ? fmt(v.latency_ms, 0) + " ms" : "-",
               v.delivered ? "delivered" : "LOST: " + v.note});
        PacketTrace d = dg.send("H1", "H2", seq);
        t.row({"", "datagram", join_path(d.path), "(dest addr in header)", d.delivered ? fmt(d.latency_ms, 0) + " ms" : "-",
               d.delivered ? (seq > fail_after ? "delivered, rerouted" : "delivered") : "LOST: " + d.note});
        if (!v.delivered && !resetup_done) {      // sender notices the loss and sets the circuit up again
            vc.teardown(circuit_id);
            Circuit n;
            double ms = 0;
            if (vc.setup("H1", "H2", n, &ms)) {
                circuit_id = n.id;
                resetup_done = true;
                t.row({"", "VC", "re-SETUP " + join_path(n.path), join_vcis(n.vcis), fmt(ms, 0) + " ms", "new circuit " + std::to_string(n.id)});
            }
        }
    }
    t.print();

    heading("Comparison");
    sayln("  per-packet header   VC: 2 bytes (VCI)       datagram: 4+ bytes (destination address)");
    sayln("  per-switch state    VC: one entry per circuit datagram: routing table only");
    sayln("  setup delay         VC: 1 round trip        datagram: none");
    sayln("  link failure        VC: circuit lost, re-setup   datagram: routed around it");
    sayln("  packet order        VC: always in order     datagram: may reorder when paths change");
    return 0;
}

} // namespace netproto::network
