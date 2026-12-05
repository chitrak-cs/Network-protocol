// ============================================================================
// demo_nat.cpp - "netproto nat": NAPT table, rewriting, RFC 1624 checksums
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/network/demos.hpp"
#include "netproto/network/ipv4.hpp"
#include "netproto/network/nat.hpp"

namespace netproto::network {

static std::string port_pair(uint8_t proto, const Bytes& wire) {
    Ipv4Packet p;
    decode_ipv4(wire, p);
    ByteReader r(p.payload);
    if (proto == PROTO_ICMP) {
        r.skip(4);
        return "id " + std::to_string(r.u16());
    }
    uint16_t s = r.u16(), d = r.u16();
    return std::to_string(s) + " -> " + std::to_string(d);
}

int demo_nat(const Args& a) {
    PcapWriter pcap(a.get_string("pcap", "captures/nat.pcap"), LinkType::RAW_IP);
    double clock = 0;
    auto cap = [&](const Bytes& b) { pcap.write(b, clock += 0.001); };

    NatConfig cfg;
    cfg.outside_ip = ipv4(203, 0, 113, 5);
    Nat nat(cfg);
    Ipv4Addr h1 = ipv4(192, 168, 1, 10), h2 = ipv4(192, 168, 1, 11), h3 = ipv4(192, 168, 1, 12);
    Ipv4Addr dns = ipv4(8, 8, 8, 8), web = ipv4(93, 184, 216, 34);

    heading("NAPT (RFC 3022): inside 192.168.1.0/24 shares 203.0.113.5");

    auto show = [&](const char* what, const Bytes& before, const NatResult& r, double now) {
        Ipv4Packet b, f;
        decode_ipv4(before, b);
        if (!r.ok) {
            sayln("  " + color::YELLOW + std::string(what) + color::RESET + " dropped: " + r.reason);
            return;
        }
        decode_ipv4(r.packet, f);
        cap(before);
        cap(r.packet);
        bool valid = packet_checksums_ok(r.packet);
        sayln("  " + color::BOLD + what + color::RESET + color::DIM + "  (t=" + fmt(now, 0) + "s)" + color::RESET);
        sayln("      before  " + ipv4_to_string(b.h.src) + " -> " + ipv4_to_string(b.h.dst) + "  " +
              port_pair(b.h.protocol, before));
        sayln("      after   " + ipv4_to_string(f.h.src) + " -> " + ipv4_to_string(f.h.dst) + "  " +
              port_pair(f.h.protocol, r.packet) + "   checksums " + (valid ? color::GREEN + "valid" : color::RED + "BROKEN") + color::RESET);
    };

    // Two hosts pick the same source port: only the port rewrite keeps them apart.
    Bytes q1 = make_udp_packet(h1, 5000, dns, 53, to_bytes("query A example.com"));
    Bytes q2 = make_udp_packet(h2, 5000, dns, 53, to_bytes("query A example.org"));
    Bytes syn = make_tcp_packet(h3, 51000, web, 80, 1000, 0x02, {});
    Bytes ping = make_icmp_echo_packet(h1, web, 77, 1, to_bytes("ping"));

    double now = 0;
    NatResult r1 = nat.outbound(q1, now);
    show("H1 DNS query out", q1, r1, now);
    NatResult r2 = nat.outbound(q2, now);
    show("H2 DNS query out (same source port 5000)", q2, r2, now);
    NatResult r3 = nat.outbound(syn, now);
    show("H3 TCP SYN out", syn, r3, now);
    NatResult r4 = nat.outbound(ping, now);
    show("H1 ping out", ping, r4, now);

    heading("Replies come back to the outside address");
    Ipv4Packet o1;
    decode_ipv4(r1.packet, o1);
    ByteReader rr(o1.payload);
    uint16_t out_port1 = rr.u16();
    Bytes reply1 = make_udp_packet(dns, 53, cfg.outside_ip, out_port1, to_bytes("A 93.184.216.34"));
    show("DNS reply in", reply1, nat.inbound(reply1, 1), 1);
    Ipv4Packet o4;
    decode_ipv4(r4.packet, o4);
    ByteReader ir(o4.payload);
    ir.skip(4);
    uint16_t out_id = ir.u16();
    Bytes echo_reply = make_icmp_echo_packet(web, cfg.outside_ip, out_id, 1, to_bytes("ping"), true);
    show("echo reply in", echo_reply, nat.inbound(echo_reply, 1), 1);

    heading("Unsolicited inbound traffic has no mapping");
    Bytes probe = make_tcp_packet(ipv4(198, 51, 100, 9), 4444, cfg.outside_ip, 22, 5, 0x02, {});
    show("port scan to :22", probe, nat.inbound(probe, 2), 2);

    heading("Translation table");
    Table t({"proto", "inside", "outside port", "out pkts", "in pkts", "idle timeout"});
    for (const NatEntry& e : nat.entries())
        t.row({protocol_name(e.proto), ipv4_to_string(e.in_ip) + ":" + std::to_string(e.in_port), std::to_string(e.out_port),
               std::to_string(e.packets_out), std::to_string(e.packets_in),
               fmt(e.proto == PROTO_TCP ? cfg.tcp_timeout : e.proto == PROTO_UDP ? cfg.udp_timeout : cfg.icmp_timeout, 0) + " s"});
    t.print();

    heading("Idle mappings expire");
    for (double at : {15.0, 40.0, 400.0}) {
        size_t removed = nat.expire(at);
        sayln("  t=" + fmt(at, 0) + "s: removed " + std::to_string(removed) + ", " + std::to_string(nat.size()) + " left");
    }

    heading("RFC 1624 incremental checksum update");
    uint16_t hc = 0x5a7e, m = 0x1234, m2 = 0xabcd;
    char buf[120];
    std::snprintf(buf, sizeof(buf), "HC' = ~(~HC + ~m + m')  with HC=0x%04x m=0x%04x m'=0x%04x  ->  0x%04x", hc, m, m2,
                  checksum_adjust16(hc, m, m2));
    sayln(std::string("  ") + buf);
    if (pcap.ok()) kv("pcap", pcap.path() + " (" + std::to_string(pcap.count()) + " packets: before/after pairs)");
    return 0;
}

} // namespace netproto::network
