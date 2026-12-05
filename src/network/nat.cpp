// ============================================================================
// nat.cpp - NAPT table and in-place header rewriting with RFC 1624 checksums
// ============================================================================

#include "netproto/network/nat.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/network/icmp.hpp"
#include "netproto/network/ipv4.hpp"

namespace netproto::network {

// ---------------------------------------------------------------------------
// RFC 1624 incremental checksum update
// ---------------------------------------------------------------------------
uint16_t checksum_adjust16(uint16_t hc, uint16_t m, uint16_t m2) {
    uint32_t s = uint32_t(uint16_t(~hc)) + uint32_t(uint16_t(~m)) + m2;
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    return uint16_t(~s);
}

uint16_t checksum_adjust32(uint16_t hc, uint32_t old_v, uint32_t new_v) {
    hc = checksum_adjust16(hc, uint16_t(old_v >> 16), uint16_t(new_v >> 16));
    return checksum_adjust16(hc, uint16_t(old_v), uint16_t(new_v));
}

// ---------------------------------------------------------------------------
// Packet builders
// ---------------------------------------------------------------------------
static Bytes wrap_ip(Ipv4Addr src, Ipv4Addr dst, uint8_t proto, const Bytes& payload, uint16_t id) {
    Ipv4Packet p;
    p.h.src = src;
    p.h.dst = dst;
    p.h.protocol = proto;
    p.h.id = id;
    p.payload = payload;
    return encode_ipv4(p);
}

Bytes make_udp_packet(Ipv4Addr src, uint16_t sport, Ipv4Addr dst, uint16_t dport, const Bytes& data, uint16_t ip_id) {
    ByteWriter w;
    w.u16(sport).u16(dport).u16(uint16_t(8 + data.size())).u16(0).bytes(data);
    uint16_t ck = pseudo_header_checksum(src, dst, PROTO_UDP, w.data());
    w.patch_u16(6, ck == 0 ? 0xffff : ck);    // 0 means "no checksum" in UDP
    return wrap_ip(src, dst, PROTO_UDP, w.data(), ip_id);
}

Bytes make_tcp_packet(Ipv4Addr src, uint16_t sport, Ipv4Addr dst, uint16_t dport, uint32_t seq, uint8_t flags,
                      const Bytes& data, uint16_t ip_id) {
    ByteWriter w;
    w.u16(sport).u16(dport).u32(seq).u32(0).u8(5 << 4).u8(flags).u16(65535).u16(0).u16(0).bytes(data);
    w.patch_u16(16, pseudo_header_checksum(src, dst, PROTO_TCP, w.data()));
    return wrap_ip(src, dst, PROTO_TCP, w.data(), ip_id);
}

Bytes make_icmp_echo_packet(Ipv4Addr src, Ipv4Addr dst, uint16_t id, uint16_t seq, const Bytes& data, bool reply) {
    IcmpMessage m = make_echo(!reply, id, seq, data);
    return wrap_ip(src, dst, PROTO_ICMP, encode_icmp(m), 1);
}

bool packet_checksums_ok(const Bytes& wire) {
    Ipv4Packet p;
    if (!decode_ipv4(wire, p)) return false;     // verifies the header checksum
    if (p.h.protocol == PROTO_TCP || p.h.protocol == PROTO_UDP) {
        if (p.h.protocol == PROTO_UDP && p.payload.size() >= 8 && p.payload[6] == 0 && p.payload[7] == 0) return true;
        return pseudo_header_checksum(p.h.src, p.h.dst, p.h.protocol, p.payload) == 0;
    }
    if (p.h.protocol == PROTO_ICMP) return internet_checksum(p.payload) == 0;
    return true;
}

// ---------------------------------------------------------------------------
// In-place rewriting
// ---------------------------------------------------------------------------
namespace {

struct Layout {
    size_t ip_hl = 0;
    size_t t_off = 0;        // start of the transport header
    size_t ck_off = 0;       // transport checksum field
    bool pseudo = false;     // checksum covers the IP addresses
    bool ports = false;      // TCP/UDP ports (else ICMP id)
    bool skip_ck = false;    // UDP checksum 0 = sender did not compute one; leave it alone
};

uint16_t get16(const Bytes& b, size_t o) { return uint16_t(b[o] << 8 | b[o + 1]); }
void put16(Bytes& b, size_t o, uint16_t v) { b[o] = uint8_t(v >> 8); b[o + 1] = uint8_t(v); }

bool layout_for(const Ipv4Packet& p, Layout& l, std::string& why) {
    l.ip_hl = p.h.header_length();
    l.t_off = l.ip_hl;
    if (p.h.frag_offset != 0 || p.h.more_fragments) {
        why = "fragment (ports are only in the first fragment)";
        return false;
    }
    switch (p.h.protocol) {
        case PROTO_TCP:
            if (p.payload.size() < 20) { why = "truncated TCP header"; return false; }
            l.ck_off = l.t_off + 16; l.pseudo = true; l.ports = true;
            return true;
        case PROTO_UDP:
            if (p.payload.size() < 8) { why = "truncated UDP header"; return false; }
            l.ck_off = l.t_off + 6; l.pseudo = true; l.ports = true;
            l.skip_ck = p.payload[6] == 0 && p.payload[7] == 0;
            return true;
        case PROTO_ICMP:
            if (p.payload.size() < 8 || (p.payload[0] != ICMP_ECHO_REQUEST && p.payload[0] != ICMP_ECHO_REPLY)) {
                why = "only ICMP echo is translated";
                return false;
            }
            l.ck_off = l.t_off + 2; l.pseudo = false; l.ports = false;
            return true;
        default:
            why = "protocol " + protocol_name(p.h.protocol) + " not supported by NAPT";
            return false;
    }
}

// Replaces one address in the IP header and patches both checksums.
void rewrite_address(Bytes& w, const Layout& l, size_t addr_off, uint32_t new_addr) {
    uint32_t old_addr = uint32_t(w[addr_off]) << 24 | uint32_t(w[addr_off + 1]) << 16 | uint32_t(w[addr_off + 2]) << 8 | w[addr_off + 3];
    for (int i = 0; i < 4; ++i) w[addr_off + size_t(i)] = uint8_t(new_addr >> (24 - 8 * i));
    put16(w, 10, checksum_adjust32(get16(w, 10), old_addr, new_addr));       // IP header checksum
    if (l.pseudo && !l.skip_ck) {                                            // TCP/UDP pseudo-header
        uint16_t ck = checksum_adjust32(get16(w, l.ck_off), old_addr, new_addr);
        put16(w, l.ck_off, ck);
    }
}

// Replaces the port (or ICMP id) word at `field_off` and patches the transport checksum.
void rewrite_port(Bytes& w, const Layout& l, size_t field_off, uint16_t new_port, bool is_udp) {
    uint16_t old_port = get16(w, field_off);
    put16(w, field_off, new_port);
    if (l.skip_ck) return;
    uint16_t ck = checksum_adjust16(get16(w, l.ck_off), old_port, new_port);
    if (is_udp && ck == 0) ck = 0xffff;
    put16(w, l.ck_off, ck);
}

} // namespace

// ---------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------
double Nat::timeout_for(uint8_t proto) const {
    if (proto == PROTO_TCP) return cfg_.tcp_timeout;
    if (proto == PROTO_ICMP) return cfg_.icmp_timeout;
    return cfg_.udp_timeout;
}

bool Nat::alloc_port(uint16_t& port, uint8_t proto) {
    for (uint32_t i = 0; i < cfg_.port_count; ++i) {
        uint16_t cand = uint16_t(cfg_.port_base + (next_port_offset_ + i) % cfg_.port_count);
        if (!by_outside_.count(OutKey{proto, cand})) {
            port = cand;
            next_port_offset_ = uint16_t((next_port_offset_ + i + 1) % cfg_.port_count);
            return true;
        }
    }
    return false;
}

NatResult Nat::outbound(const Bytes& wire, double now) {
    NatResult res;
    Ipv4Packet p;
    std::string err;
    if (!decode_ipv4(wire, p, &err)) { res.reason = "bad IP packet: " + err; return res; }
    Layout l;
    if (!layout_for(p, l, res.reason)) return res;

    size_t port_off = l.ports ? l.t_off : l.t_off + 4;      // source port / ICMP identifier
    uint16_t in_port = get16(wire, port_off);
    InKey key{p.h.protocol, p.h.src, in_port};
    auto it = by_inside_.find(key);
    if (it == by_inside_.end()) {
        uint16_t out_port;
        if (!alloc_port(out_port, p.h.protocol)) { res.reason = "outside port pool exhausted"; return res; }
        NatEntry e;
        e.proto = p.h.protocol;
        e.in_ip = p.h.src;
        e.in_port = in_port;
        e.out_port = out_port;
        e.created = now;
        it = by_inside_.emplace(key, e).first;
        by_outside_[OutKey{p.h.protocol, out_port}] = key;
    }
    NatEntry& e = it->second;
    e.last_used = now;
    ++e.packets_out;

    res.packet = wire;
    rewrite_address(res.packet, l, 12, cfg_.outside_ip);
    rewrite_port(res.packet, l, port_off, e.out_port, p.h.protocol == PROTO_UDP);
    res.ok = true;
    return res;
}

NatResult Nat::inbound(const Bytes& wire, double now) {
    NatResult res;
    Ipv4Packet p;
    std::string err;
    if (!decode_ipv4(wire, p, &err)) { res.reason = "bad IP packet: " + err; return res; }
    if (p.h.dst != cfg_.outside_ip) { res.reason = "not addressed to the outside address"; return res; }
    Layout l;
    if (!layout_for(p, l, res.reason)) return res;

    size_t port_off = l.ports ? l.t_off + 2 : l.t_off + 4;   // destination port / ICMP identifier
    uint16_t out_port = get16(wire, port_off);
    auto oit = by_outside_.find(OutKey{p.h.protocol, out_port});
    if (oit == by_outside_.end()) { res.reason = "no mapping for outside port " + std::to_string(out_port); return res; }
    NatEntry& e = by_inside_.at(oit->second);
    e.last_used = now;
    ++e.packets_in;

    res.packet = wire;
    rewrite_address(res.packet, l, 16, e.in_ip);
    rewrite_port(res.packet, l, port_off, e.in_port, p.h.protocol == PROTO_UDP);
    res.ok = true;
    return res;
}

size_t Nat::expire(double now) {
    size_t removed = 0;
    for (auto it = by_inside_.begin(); it != by_inside_.end();) {
        if (now - it->second.last_used > timeout_for(it->second.proto)) {
            by_outside_.erase(OutKey{it->second.proto, it->second.out_port});
            it = by_inside_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

std::vector<NatEntry> Nat::entries() const {
    std::vector<NatEntry> v;
    for (const auto& kv : by_inside_) v.push_back(kv.second);
    return v;
}

} // namespace netproto::network
