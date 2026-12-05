// ============================================================================
// demos_b.cpp - ethernet, arp, switch and stp demos
// ============================================================================

#include "demos.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/link/arp.hpp"
#include "netproto/link/bridge.hpp"
#include "netproto/link/ethernet.hpp"
#include "netproto/link/stp.hpp"

#include <algorithm>
#include <cstdio>
#include <memory>

namespace netproto::link {

namespace {

std::string hex_u(uint32_t v, int digits) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%0*X", digits, v);
    return buf;
}

std::string join_ints(const std::vector<int>& v, const std::string& sep = ", ") {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) s += (i ? sep : "") + std::to_string(v[i]);
    return s;
}

} // namespace

// ============================================================================
// ethernet
// ============================================================================

int demo_ethernet(const Args& args) {
    size_t payload_len = size_t(std::max(0, std::min(1500, args.get_int("payload", 16))));
    std::string pcap_path = args.get_string("pcap", "captures/ethernet.pcap");
    MacAddr dst = make_mac(0x0b), src = make_mac(0x0a);

    heading("Ethernet II frame (IEEE 802.3, EtherType >= 0x0600)");
    Bytes payload;
    std::string base = "Hello, Ethernet! ";
    while (payload.size() < payload_len) payload.push_back(uint8_t(base[payload.size() % base.size()]));
    auto f = eth2_encode(dst, src, ETHERTYPE_LOCAL_EXPERIMENTAL, payload);
    kv("destination", mac_to_string(dst));
    kv("source", mac_to_string(src));
    kv("EtherType", hex_u(ETHERTYPE_LOCAL_EXPERIMENTAL, 4) + " (" + ethertype_name(ETHERTYPE_LOCAL_EXPERIMENTAL) + ")");
    kv("payload", std::to_string(payload.size()) + " bytes" + (payload.size() < ETH_MIN_PAYLOAD ? ", padded with " + std::to_string(ETH_MIN_PAYLOAD - payload.size()) + " zero bytes to 46" : ""));
    kv("frame size", std::to_string(f->size()) + " bytes (14 header + payload/pad + 4 FCS)");
    say(hex_dump(*f));
    uint32_t fcs = crc32_ieee(f->data(), f->size() - 4);
    kv("FCS", hex_u(fcs, 8) + " = CRC-32 of the first " + std::to_string(f->size() - 4) + " bytes, sent least significant byte first");
    kv("CRC over whole frame", hex_u(crc32_ieee(*f), 8) + "   (a good frame always leaves the residue 0x2144DF1C)");
    auto d = eth_decode(*f);
    kv("decoded", std::string(d->is_8023 ? "802.3 length" : "Ethernet II type") + " " + hex_u(d->type_or_len, 4) + ", fcs " + (d->fcs_ok ? "ok" : "BAD"));

    Bytes bad = *f;
    bad[20] ^= 0x04;
    auto db = eth_decode(bad);
    kv("one bit flipped", std::string("fcs ") + (db->fcs_ok ? "ok" : "BAD: the NIC silently discards the frame"));

    heading("IEEE 802.3 frame with LLC (the field is a length <= 1500)");
    Bytes data = to_bytes("LLC test frame");
    auto g = eth8023_encode(dst, src, 0xAA, 0xAA, 0x03, data);   // SNAP-style SAPs
    auto dg = eth_decode(*g);
    kv("length field", std::to_string(dg->type_or_len) + " = 3 (LLC) + " + std::to_string(data.size()) + " data");
    kv("LLC", "DSAP " + hex_u(dg->dsap, 2) + " SSAP " + hex_u(dg->ssap, 2) + " control " + hex_u(dg->control, 2));
    kv("padding removed", std::to_string(dg->pad) + " bytes (the length field says where the data ends)");
    say(hex_dump(*g));

    heading("Size limits");
    Table lim({"payload", "result", "frame"});
    for (size_t n : {size_t(0), size_t(45), size_t(46), size_t(1500), size_t(1501)}) {
        auto x = eth2_encode(dst, src, ETHERTYPE_IPV4, Bytes(n, 0x55));
        lim.row({std::to_string(n), x ? "ok" : "rejected (> 1500, the MTU)", x ? std::to_string(x->size()) + " bytes" : "-"});
    }
    lim.print();
    sayln("  Minimum frame 64 bytes = 512 bits = the slot time at 10 Mb/s: a sender is still transmitting when");
    sayln("  a collision from the far end of a 2.5 km segment returns, so CSMA/CD can detect it.");

    heading("Efficiency on the wire (8 B preamble+SFD, 12 B inter-frame gap)");
    Table e({"payload", "frame", "wire bytes", "efficiency", "frames/s @10M", "frames/s @100M"});
    for (size_t n : {size_t(1), size_t(46), size_t(100), size_t(512), size_t(1000), size_t(1500)}) {
        size_t wire = eth_wire_bytes(n);
        size_t frame = std::max(n, ETH_MIN_PAYLOAD) + ETH_HEADER + ETH_FCS;
        e.row({std::to_string(n), std::to_string(frame), std::to_string(wire), fmt(100 * eth_efficiency(n), 1) + "%",
               std::to_string(long(10e6 / (8.0 * double(wire)))), std::to_string(long(100e6 / (8.0 * double(wire))))});
    }
    e.print();

    heading("pcap");
    PcapWriter pcap(pcap_path, LinkType::ETHERNET);
    if (!pcap.ok()) {
        sayln("  cannot write " + pcap_path);
        return 1;
    }
    double t = 0;
    for (const Bytes& frame : {*eth2_encode(dst, src, ETHERTYPE_LOCAL_EXPERIMENTAL, payload, false),
                               *eth2_encode(src, dst, ETHERTYPE_LOCAL_EXPERIMENTAL, to_bytes("reply"), false),
                               *eth8023_encode(dst, src, 0xAA, 0xAA, 0x03, data, false),
                               *eth2_encode(MAC_BROADCAST, src, ETHERTYPE_LOCAL_EXPERIMENTAL, to_bytes("broadcast"), false)}) {
        pcap.write(frame, t);
        t += 0.001;
    }
    kv("written", pcap.path() + " (" + std::to_string(pcap.count()) + " frames, LinkType ETHERNET, no FCS)");
    return 0;
}

// ============================================================================
// arp
// ============================================================================

namespace {
void print_cache(const ArpHost& h) {
    Table t({"IP address", "MAC address", "expires in"});
    for (const ArpCacheEntry& e : h.cache()) t.row({ipv4_to_string(e.ip), mac_to_string(e.mac), fmt(e.remaining, 1) + " s"});
    sayln(color::BOLD + "  ARP cache of " + h.name() + " (" + ipv4_to_string(h.ip()) + ")" + color::RESET);
    if (h.cache().empty()) sayln("    (empty)");
    else t.print();
}
} // namespace

int demo_arp(const Args& args) {
    double ttl = args.get_double("ttl", 30.0);
    std::string pcap_path = args.get_string("pcap", "captures/arp.pcap");

    Simulator sim;
    sim.set_trace(true);
    Lan lan(sim);
    PcapWriter pcap(pcap_path, LinkType::ETHERNET);
    if (pcap.ok()) lan.set_pcap(&pcap);

    ArpHost a(sim, lan, "A", make_mac(1), ipv4(10, 0, 0, 1));
    ArpHost b(sim, lan, "B", make_mac(2), ipv4(10, 0, 0, 2));
    ArpHost c(sim, lan, "C", make_mac(3), ipv4(10, 0, 0, 3));
    ArpHost srv(sim, lan, "RARP-server", make_mac(4), ipv4(10, 0, 0, 4));
    ArpHost diskless(sim, lan, "diskless", make_mac(5), 0);
    for (ArpHost* h : {&a, &b, &c}) h->set_cache_ttl(ttl);
    srv.add_rarp_entry(make_mac(5), ipv4(10, 0, 0, 55));
    uint16_t seq = 0;
    auto ping = [&](ArpHost& from, Ipv4Addr to) { from.send_ip(to, make_demo_ping(from.ip(), to, ++seq)); };

    heading("LAN: A=10.0.0.1 B=10.0.0.2 C=10.0.0.3, RARP server .4, diskless host (no IP)");
    sayln("  cache lifetime " + fmt(ttl, 0) + " s; every frame is also written to " + pcap_path + "\n");

    sim.schedule_at(0.0, [&] { sayln(color::BOLD_CYAN + "-- 1. A pings B: the MAC is unknown, so ARP runs first" + color::RESET); ping(a, b.ip()); });
    sim.schedule_at(1.0, [&] { sayln(color::BOLD_CYAN + "-- 2. A pings B again: cache hit, no ARP traffic" + color::RESET); ping(a, b.ip()); });
    sim.schedule_at(2.0, [&] { sayln(color::BOLD_CYAN + "-- 3. A pings 10.0.0.99: nobody owns it, 3 requests then give up" + color::RESET); ping(a, ipv4(10, 0, 0, 99)); });
    sim.schedule_at(6.0, [&] {
        sayln(color::BOLD_CYAN + "-- 4. B's network card is replaced; it announces itself with a gratuitous ARP" + color::RESET);
        b.set_mac(make_mac(0x22));
        b.announce();
    });
    sim.schedule_at(7.0, [&] { sayln(color::BOLD_CYAN + "-- 5. A pings B: the cache was refreshed, the frame goes to the new MAC" + color::RESET); ping(a, b.ip()); });
    sim.schedule_at(8.0, [&] { print_cache(a); print_cache(c); });
    sim.schedule_at(8.0 + ttl + 1.0, [&] {
        sayln(color::BOLD_CYAN + "-- 6. " + fmt(ttl, 0) + " s later the entry has aged out: A must ask again" + color::RESET);
        ping(a, b.ip());
    });
    sim.schedule_at(10.0 + ttl + 1.0, [&] { sayln(color::BOLD_CYAN + "-- 7. RARP: a diskless host knows only its MAC and asks for an IP address" + color::RESET); diskless.rarp_request(); });
    sim.run();

    heading("Result");
    print_cache(a);
    Table s({"host", "requests sent", "replies sent", "IPv4 received"});
    for (ArpHost* h : {&a, &b, &c, &srv})
        s.row({h->name(), std::to_string(h->requests_sent), std::to_string(h->replies_sent), std::to_string(h->ip_received)});
    s.print();
    kv("diskless host IP", ipv4_to_string(diskless.ip()) + " (learned by RARP)");
    kv("frames on the LAN", std::to_string(lan.frames()));
    if (pcap.ok()) kv("pcap", pcap.path() + " (" + std::to_string(pcap.count()) + " frames)");
    return 0;
}

// ============================================================================
// switch
// ============================================================================

int demo_switch(const Args& args) {
    double ageing = args.get_double("ageing", 60.0);
    LearningBridge sw(4, ageing);
    // Ports: 0=A, 1=B, 2=C, 3=a hub with D and E behind it.
    struct Host { const char* name; MacAddr mac; int port; };
    Host A{"A", make_mac(0xA), 0}, B{"B", make_mac(0xB), 1}, C{"C", make_mac(0xC), 2}, D{"D", make_mac(0xD), 3}, E{"E", make_mac(0xE), 3};
    auto who = [&](const MacAddr& m) -> std::string {
        if (m == MAC_BROADCAST) return "broadcast";
        for (const Host* h : {&A, &B, &C, &D, &E})
            if (h->mac == m) return h->name;
        return "?";
    };
    double now = 0;
    auto send = [&](const Host& from, const MacAddr& to, const char* note) {
        auto d = sw.process(from.port, to, from.mac, now);
        std::string out = d.out_ports.empty() ? "-" : "port " + join_ints(d.out_ports);
        char line[160];
        std::snprintf(line, sizeof(line), "  t=%5.0f  %-3s -> %-9s in port %d: %-8s %s", now, from.name, who(to).c_str(), from.port,
                      LearningBridge::kind_name(d.kind), out.c_str());
        sayln(std::string(line) + (note[0] ? "   # " + std::string(note) : ""));
    };
    auto table = [&] {
        Table t({"MAC", "host", "port", "idle (s)"});
        for (const auto& e : sw.table(now)) t.row({mac_to_string(e.mac), who(e.mac), std::to_string(e.port), fmt(e.age, 0)});
        sayln(color::DIM + "  MAC table at t=" + fmt(now, 0) + " (ageing time " + fmt(ageing, 0) + " s)" + color::RESET);
        if (sw.table(now).empty()) sayln("    (empty)");
        else t.print();
    };

    heading("4-port learning bridge: A, B, C on ports 0-2, a hub with D and E on port 3");
    send(A, B.mac, "B is unknown: flood. The bridge learns A.");
    send(B, A.mac, "A is known: forward to port 0 only. Learns B.");
    send(A, B.mac, "both known now");
    table();
    now = 1;
    send(D, E.mac, "E unknown: flood. Learns D on port 3.");
    send(E, D.mac, "D is on the arrival port: the hub already delivered it, FILTER");
    send(C, MAC_BROADCAST, "broadcasts are always flooded");
    now = 2;
    table();
    now = 10;
    sayln(color::BOLD_CYAN + "-- B is unplugged from port 1 and plugged into port 2" + color::RESET);
    B.port = 2;
    send(B, C.mac, "source seen on a new port: the entry for B moves");
    send(A, B.mac, "frames to B now go to port 2");
    table();
    now = 10 + ageing + 1;
    sayln(color::BOLD_CYAN + "-- " + fmt(ageing + 1, 0) + " s of silence: entries not refreshed within " + fmt(ageing, 0) + " s are forgotten" + color::RESET);
    sw.age(now);
    table();
    send(A, B.mac, "table is empty again: flood");

    heading("Counters");
    kv("learned", std::to_string(sw.learned));
    kv("station moves", std::to_string(sw.moved));
    kv("aged out", std::to_string(sw.aged_out));
    kv("flooded", std::to_string(sw.flooded));
    kv("forwarded", std::to_string(sw.forwarded));
    kv("filtered", std::to_string(sw.filtered));
    sayln("  Each switch port is its own collision domain; the hub on port 3 is one shared domain,");
    sayln("  which is why D <-> E traffic is filtered instead of copied to the other ports.");
    return 0;
}

// ============================================================================
// stp
// ============================================================================

namespace {

struct Topo {
    int bridges;
    std::vector<std::pair<int, int>> links;
};

bool make_topo(const std::string& name, Topo& t) {
    if (name == "triangle") t = {3, {{0, 1}, {1, 2}, {0, 2}}};
    else if (name == "square") t = {4, {{0, 1}, {1, 2}, {2, 3}, {3, 0}}};
    else if (name == "mesh") t = {4, {{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}}};
    else if (name == "ladder") t = {6, {{0, 1}, {1, 2}, {3, 4}, {4, 5}, {0, 3}, {1, 4}, {2, 5}}};
    else return false;
    return true;
}

void print_stp(const StpNetwork& net, Simulator& sim, const std::string& title) {
    heading(title + "   (t = " + fmt(sim.now(), 1) + " s)");
    Table t({"bridge", "bridge ID", "port", "link", "cost", "role", "state"});
    for (size_t b = 0; b < net.bridge_count(); ++b) {
        bool first = true;
        int pi = 0;
        for (const auto& p : net.ports(int(b))) {
            std::string role = stp_role_name(p.role);
            if (p.role == StpRole::ALTERNATE) role = color::BOLD_RED + role + color::RESET;
            t.row({first ? "B" + std::to_string(b) + (net.root_port(int(b)) < 0 && net.root_bridge() == int(b) ? " (ROOT)" : "") : "",
                   first ? net.bridge_id(int(b)).str() : "", std::to_string(++pi), net.link_name(p.link), std::to_string(p.cost),
                   role, stp_state_name(p.state)});
            first = false;
        }
    }
    t.print();
    int root = net.root_bridge();
    kv("root bridge", root < 0 ? "not agreed yet" : "B" + std::to_string(root) + "  " + net.bridge_id(root).str());
    std::vector<int> blocked = net.blocked_links(), fwd = net.forwarding_links();
    std::string bl, fl;
    for (int l : blocked) bl += (bl.empty() ? "" : ", ") + net.link_name(l) + " [" + std::to_string(l) + "]";
    for (int l : fwd) fl += (fl.empty() ? "" : ", ") + net.link_name(l);
    kv("blocked links", bl.empty() ? "none" : bl);
    kv("forwarding links", std::to_string(fwd.size()) + (fl.empty() ? "" : ": " + fl));
}

} // namespace

int demo_stp(const Args& args) {
    std::string topo_name = args.get_string("topo", "triangle");
    Topo topo;
    if (!make_topo(topo_name, topo)) {
        sayln("unknown --topo '" + topo_name + "' (triangle, square, mesh, ladder)");
        return 2;
    }
    int root_choice = args.get_int("root", -1);
    int fail = args.get_int("fail", -1);
    double fail_at = args.get_double("fail-at", 60.0);
    double total = args.get_double("run", 120.0);
    std::string pcap_path = args.get_string("pcap", "captures/stp.pcap");
    if (fail >= int(topo.links.size())) {
        sayln("--fail must be a link index 0.." + std::to_string(topo.links.size() - 1));
        return 2;
    }

    Simulator sim;
    sim.set_trace(!args.flag("quiet"));
    StpNetwork net(sim);
    PcapWriter pcap(pcap_path, LinkType::ETHERNET);
    if (pcap.ok()) net.set_pcap(&pcap);
    net.set_verbose(args.flag("verbose"));
    for (int i = 0; i < topo.bridges; ++i)
        net.add_bridge(i == root_choice ? 0x1000 : 0x8000, make_mac(uint32_t(0x100 + i)));
    heading("Topology '" + topo_name + "': " + std::to_string(topo.bridges) + " bridges, " + std::to_string(topo.links.size()) + " links of cost 19 (100 Mb/s)");
    for (size_t i = 0; i < topo.links.size(); ++i) {
        net.add_link(topo.links[i].first, topo.links[i].second, 19);
        sayln("  link " + std::to_string(i) + ": B" + std::to_string(topo.links[i].first) + " - B" + std::to_string(topo.links[i].second));
    }
    sayln("  hello 2 s, max age 20 s, forward delay 15 s; every bridge starts out believing it is the root\n");
    net.start();

    heading("Convergence trace");
    double first_stop = fail >= 0 ? std::min(fail_at, total) : total;
    sim.run(first_stop);
    print_stp(net, sim, "Spanning tree");
    kv("BPDUs sent so far", std::to_string(net.bpdus_sent()));

    if (fail >= 0 && fail_at < total) {
        sayln("");
        heading("Failing link " + std::to_string(fail) + " (" + net.link_name(fail) + ")");
        net.set_link_up(fail, false);
        sim.run(total);
        print_stp(net, sim, "Spanning tree after the failure");
        kv("BPDUs sent in total", std::to_string(net.bpdus_sent()));
    }
    if (pcap.ok()) kv("pcap", pcap.path() + " (" + std::to_string(pcap.count()) + " BPDUs, destination 01:80:c2:00:00:00)");
    return 0;
}

} // namespace netproto::link
