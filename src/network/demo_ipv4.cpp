// ============================================================================
// demo_ipv4.cpp - "netproto ipv4": header, checksum, fragmentation, reassembly
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/network/demos.hpp"
#include "netproto/network/ipv4.hpp"

#include <algorithm>

namespace netproto::network {

int demo_ipv4(const Args& a) {
    int size = a.get_int("size", 4000);
    int mtu = a.get_int("mtu", 1500);
    Rng rng(uint64_t(a.get_int("seed", 1)));
    std::string pcap_path = a.get_string("pcap", "captures/ipv4.pcap");
    if (size < 0 || size > 65515) {
        sayln(color::RED + "--size must be between 0 and 65515" + color::RESET);
        return 1;
    }

    Ipv4Packet p;
    p.h.src = ipv4(192, 168, 1, 10);
    p.h.dst = ipv4(10, 20, 30, 40);
    p.h.protocol = PROTO_UDP;
    p.h.id = 0x1c46;
    p.h.dont_fragment = a.flag("df");
    p.payload.resize(size_t(size));
    for (size_t i = 0; i < p.payload.size(); ++i) p.payload[i] = uint8_t(i * 7 + 3);

    heading("IPv4 header (RFC 791)");
    Bytes wire = encode_ipv4(p);
    sayln(hex_dump(Bytes(wire.begin(), wire.begin() + 20)));
    Ipv4Packet back;
    std::string err;
    bool ok = decode_ipv4(wire, back, &err);
    kv("decode", ok ? color::GREEN + "ok, header checksum verifies" + color::RESET : color::RED + err + color::RESET);
    kv("fields", describe_ipv4(back.h));
    char ck[16];
    std::snprintf(ck, sizeof(ck), "0x%04x", back.h.checksum);
    kv("header checksum", ck);
    Bytes damaged = wire;
    damaged[8] ^= 0x01;     // flip one TTL bit
    bool bad = decode_ipv4(damaged, back, &err);
    kv("after 1 flipped bit", bad ? "accepted (!)" : color::YELLOW + "rejected: " + err + color::RESET);

    heading("Fragmentation: " + std::to_string(size) + " byte payload, MTU " + std::to_string(mtu));
    std::vector<Ipv4Packet> frags;
    if (!fragment_ipv4(p, size_t(mtu), frags, &err)) {
        sayln(color::YELLOW + "cannot fragment: " + err + color::RESET);
        sayln("  A real router would drop it and send ICMP 'fragmentation needed' (type 3 code 4).");
        return 0;
    }
    Table t({"frag", "offset(8B units)", "byte offset", "MF", "data", "total len"});
    for (size_t i = 0; i < frags.size(); ++i) {
        const Ipv4Packet& f = frags[i];
        t.row({std::to_string(i), std::to_string(f.h.frag_offset), std::to_string(f.h.frag_offset * 8), f.h.more_fragments ? "1" : "0",
               std::to_string(f.payload.size()), std::to_string(f.h.header_length() + f.payload.size())});
    }
    t.print();

    std::vector<Bytes> wires;
    for (const Ipv4Packet& f : frags) wires.push_back(encode_ipv4(f));
    PcapWriter pcap(pcap_path, LinkType::RAW_IP);
    for (size_t i = 0; i < wires.size(); ++i) pcap.write(wires[i], 0.001 * double(i));

    heading("Reassembly with the fragments arriving shuffled");
    std::vector<size_t> order(wires.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::shuffle(order.begin(), order.end(), rng.engine());
    Reassembler re;
    std::optional<Ipv4Packet> whole;
    for (size_t idx : order) {
        Ipv4Packet f;
        decode_ipv4(wires[idx], f);
        whole = re.add(f);
        sayln("  arrives fragment " + std::to_string(idx) + " (offset " + std::to_string(f.h.frag_offset * 8) + ")  -> " +
              (whole ? color::GREEN + "datagram complete" + color::RESET : "waiting, " + std::to_string(re.pending()) + " incomplete"));
    }
    bool same = whole && whole->payload == p.payload;
    kv("payload identical", same ? color::GREEN + "yes (" + std::to_string(whole->payload.size()) + " bytes)" + color::RESET
                                 : color::RED + "NO" + color::RESET);
    if (pcap.ok()) kv("pcap", pcap_path + " (" + std::to_string(pcap.count()) + " packets, RAW_IP)");
    return same ? 0 : 1;
}

} // namespace netproto::network
