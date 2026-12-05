// ============================================================================
// demo_igmp.cpp - "netproto igmp": IGMPv2 queries, reports, suppression, leave
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/network/demos.hpp"
#include "netproto/network/igmp.hpp"
#include <algorithm>

namespace netproto::network {

int demo_igmp(const Args& a) {
    int hosts = std::min(8, std::max(2, a.get_int("hosts", 3)));
    Simulator sim;
    Rng rng(uint64_t(a.get_int("seed", 1)));
    sim.set_trace(true);
    IgmpLan lan(sim, rng, hosts);
    PcapWriter pcap(a.get_string("pcap", "captures/igmp.pcap"), LinkType::RAW_IP);
    lan.set_tap([&](const Bytes& b, double t) { if (pcap.ok()) pcap.write(b, t); });

    Ipv4Addr g1 = ipv4(224, 1, 1, 1), g2 = ipv4(239, 10, 0, 5);
    heading("IGMPv2 on a LAN: router 192.168.1.1 and " + std::to_string(hosts) + " hosts");
    sayln("  group " + ipv4_to_string(g1) + " -> Ethernet " + mac_to_string(multicast_mac(g1)) +
          ", group " + ipv4_to_string(g2) + " -> " + mac_to_string(multicast_mac(g2)));
    sayln();

    lan.start();
    sim.schedule(1.0, [&] { lan.host_join(0, g1); });
    sim.schedule(2.0, [&] { lan.host_join(1, g1); });      // second member of the same group
    sim.schedule(3.0, [&] { lan.host_join(hosts - 1, g2); });
    sim.schedule(140.0, [&] { lan.host_leave(hosts - 1, g2); });   // sole member leaves: router must verify
    sim.schedule(200.0, [&] { lan.host_leave(1, g1); });
    sim.schedule(260.0, [&] { lan.host_leave(0, g1); });
    sim.run(300.0);

    heading("Summary at t=300 s");
    kv("reports sent", std::to_string(lan.reports_sent()));
    kv("reports suppressed", std::to_string(lan.reports_suppressed()));
    kv("leave messages", std::to_string(lan.leaves_sent()));
    kv("router groups", lan.router_groups().empty() ? "(none)" : "");
    for (const auto& kvp : lan.router_groups()) kv("  " + ipv4_to_string(kvp.first), "expires at t=" + fmt(kvp.second, 1) + " s");
    if (pcap.ok()) kv("pcap", pcap.path() + " (" + std::to_string(pcap.count()) + " packets)");
    return 0;
}

} // namespace netproto::network
