// ============================================================================
// demo_ipv6.cpp - "netproto ipv6": address text, EUI-64, header + extension chain
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/network/demos.hpp"
#include "netproto/network/ipv6.hpp"

namespace netproto::network {

int demo_ipv6(const Args& a) {
    heading("Address text (RFC 4291, RFC 5952)");
    std::vector<std::string> samples{"2001:0db8:0000:0000:0000:ff00:0042:8329", "2001:db8:0:0:1:0:0:1", "0:0:0:0:0:0:0:1",
                                     "fe80:0000:0000:0000:0202:b3ff:fe1e:8329", "ff02::1", "::ffff:192.0.2.128", "2001:DB8::"};
    if (a.has("addr")) samples = {a.get_string("addr")};
    for (const std::string& s : samples) {
        Ipv6Addr addr;
        if (!parse_ipv6(s, addr)) {
            sayln("  " + color::RED + s + "  is not a valid IPv6 address" + color::RESET);
            continue;
        }
        sayln("  " + s);
        sayln("      compressed  " + color::BOLD + ipv6_to_string(addr) + color::RESET);
        sayln("      expanded    " + ipv6_expanded(addr));
        sayln("      kind        " + ipv6_kind(addr));
    }

    heading("EUI-64 and SLAAC (RFC 4862)");
    MacAddr mac{0x00, 0x1b, 0x63, 0x84, 0x45, 0xe6};
    if (a.has("mac") && !parse_mac(a.get_string("mac"), mac)) {
        sayln(color::RED + "bad --mac, using 00:1b:63:84:45:e6" + color::RESET);
        mac = MacAddr{0x00, 0x1b, 0x63, 0x84, 0x45, 0xe6};
    }
    Ipv6Addr prefix;
    parse_ipv6("2001:db8:1:2::", prefix);
    auto iid = eui64_from_mac(mac);
    kv("MAC", mac_to_string(mac));
    kv("flip U/L bit", "byte0 0x" + to_hex(&mac[0], 1) + " -> 0x" + to_hex(&iid[0], 1));
    kv("insert ff:fe", "interface id " + to_hex(iid.data(), 8));
    kv("link-local", ipv6_to_string(link_local_from_mac(mac)));
    kv("global (SLAAC)", ipv6_to_string(address_from_prefix(prefix, mac)));
    kv("solicited-node", ipv6_to_string(solicited_node(address_from_prefix(prefix, mac))));

    heading("Header and extension header chain (RFC 8200)");
    Ipv6Packet p;
    parse_ipv6("2001:db8:1:2::10", p.h.src);
    parse_ipv6("2001:db8:9::20", p.h.dst);
    p.h.traffic_class = 0x28;
    p.h.flow_label = 0x12345;
    p.h.hop_limit = 63;
    p.ext.push_back(make_options_header(NH_HOP_BY_HOP, router_alert_option()));
    p.ext.push_back(make_fragment_header(0, true, 0xdeadbeef));
    p.upper_proto = NH_UDP;
    ByteWriter udp;
    std::string msg = "hello over IPv6";
    udp.u16(5353).u16(5353).u16(uint16_t(8 + msg.size())).u16(0).str(msg);
    udp.patch_u16(6, ipv6_pseudo_checksum(p.h.src, p.h.dst, NH_UDP, udp.data()));
    p.payload = udp.data();
    Bytes wire = encode_ipv6(p);
    sayln(hex_dump(wire));

    Ipv6Packet q;
    std::string err;
    if (!decode_ipv6(wire, q, &err)) {
        sayln(color::RED + "decode failed: " + err + color::RESET);
        return 1;
    }
    kv("chain", describe_chain(q));
    kv("src -> dst", ipv6_to_string(q.h.src) + " -> " + ipv6_to_string(q.h.dst));
    char b[64];
    std::snprintf(b, sizeof(b), "tc=0x%02x flow=0x%05x hop limit=%d payload length=%d", q.h.traffic_class, q.h.flow_label, q.h.hop_limit, q.h.payload_length);
    kv("fields", b);
    for (const ExtHeader& e : q.ext) kv("  " + next_header_name(e.type), std::to_string(2 + e.body.size()) + " bytes: " + to_hex(e.body));
    kv("UDP checksum", ipv6_pseudo_checksum(q.h.src, q.h.dst, NH_UDP, q.payload) == 0 ? color::GREEN + "valid (IPv6 pseudo-header)" + color::RESET : color::RED + "bad" + color::RESET);

    PcapWriter pcap(a.get_string("pcap", "captures/ipv6.pcap"), LinkType::RAW_IP);
    if (pcap.ok()) {
        pcap.write(wire, 0.0);
        kv("pcap", pcap.path() + " (1 packet, RAW_IP)");
    }
    return 0;
}

} // namespace netproto::network
