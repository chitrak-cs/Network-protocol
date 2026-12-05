// ============================================================================
// ipv4.cpp - IPv4 encode/decode, fragmentation, reassembly (RFC 791)
// ============================================================================

#include "netproto/network/ipv4.hpp"

#include "netproto/core/checksum.hpp"

#include <algorithm>

namespace netproto::network {

// ---------------------------------------------------------------------------
// Header encode / decode
// ---------------------------------------------------------------------------
Bytes encode_ipv4(const Ipv4Packet& p) {
    const Ipv4Header& h = p.h;
    size_t hl = h.header_length();
    ByteWriter w(hl + p.payload.size());
    w.u8(uint8_t(0x40 | (hl / 4)));          // version 4, IHL in 32-bit words
    w.u8(h.tos);
    w.u16(uint16_t(hl + p.payload.size()));
    w.u16(h.id);
    uint16_t flags_off = uint16_t((h.dont_fragment ? 0x4000 : 0) | (h.more_fragments ? 0x2000 : 0) | (h.frag_offset & 0x1fff));
    w.u16(flags_off);
    w.u8(h.ttl);
    w.u8(h.protocol);
    w.u16(0);                                // checksum placeholder
    w.u32(h.src);
    w.u32(h.dst);
    w.bytes(h.options);
    w.zeros(hl - 20 - h.options.size());     // pad options to a 4-byte boundary
    uint16_t ck = internet_checksum(w.data().data(), hl);
    w.patch_u16(10, ck);
    w.bytes(p.payload);
    return w.take();
}

bool decode_ipv4(const Bytes& wire, Ipv4Packet& out, std::string* err) {
    auto fail = [&](const char* why) {
        if (err) *err = why;
        return false;
    };
    if (wire.size() < 20) return fail("shorter than 20 bytes");
    ByteReader r(wire);
    uint8_t vi = r.u8();
    if ((vi >> 4) != 4) return fail("version is not 4");
    size_t hl = size_t(vi & 0x0f) * 4;
    if (hl < 20) return fail("IHL below 5");
    if (hl > wire.size()) return fail("header longer than packet");
    Ipv4Packet p;
    p.h.tos = r.u8();
    p.h.total_length = r.u16();
    if (p.h.total_length < hl || p.h.total_length > wire.size()) return fail("bad total length");
    p.h.id = r.u16();
    uint16_t fo = r.u16();
    p.h.dont_fragment = fo & 0x4000;
    p.h.more_fragments = fo & 0x2000;
    p.h.frag_offset = fo & 0x1fff;
    p.h.ttl = r.u8();
    p.h.protocol = r.u8();
    p.h.checksum = r.u16();
    p.h.src = r.u32();
    p.h.dst = r.u32();
    p.h.options = r.bytes(hl - 20);
    if (internet_checksum(wire.data(), hl) != 0) return fail("bad header checksum");
    p.payload = Bytes(wire.begin() + long(hl), wire.begin() + p.h.total_length);
    out = std::move(p);
    return true;
}

std::string protocol_name(uint8_t proto) {
    switch (proto) {
        case PROTO_ICMP: return "ICMP";
        case PROTO_IGMP: return "IGMP";
        case PROTO_TCP: return "TCP";
        case PROTO_UDP: return "UDP";
        default: return std::to_string(proto);
    }
}

std::string describe_ipv4(const Ipv4Header& h) {
    std::string s = ipv4_to_string(h.src) + " -> " + ipv4_to_string(h.dst) + " proto=" + protocol_name(h.protocol) +
                    " ttl=" + std::to_string(h.ttl) + " id=" + std::to_string(h.id) + " len=" + std::to_string(h.total_length) +
                    " off=" + std::to_string(h.frag_offset);
    if (h.dont_fragment) s += " DF";
    if (h.more_fragments) s += " MF";
    return s;
}

// ---------------------------------------------------------------------------
// Fragmentation
// ---------------------------------------------------------------------------
bool fragment_ipv4(const Ipv4Packet& p, size_t mtu, std::vector<Ipv4Packet>& out, std::string* err) {
    out.clear();
    size_t hl = p.h.header_length();
    if (hl + p.payload.size() <= mtu) {
        out.push_back(p);
        return true;
    }
    if (p.h.dont_fragment) {
        if (err) *err = "packet needs fragmentation but DF is set";
        return false;
    }
    if (mtu < hl + 8) {
        if (err) *err = "MTU too small to carry any data";
        return false;
    }
    size_t per_frag = (mtu - hl) / 8 * 8;     // data bytes per fragment, multiple of 8
    size_t pos = 0;
    while (pos < p.payload.size()) {
        size_t n = std::min(per_frag, p.payload.size() - pos);
        Ipv4Packet f;
        f.h = p.h;
        if (pos != 0) f.h.options.clear();
        f.h.frag_offset = uint16_t(p.h.frag_offset + pos / 8);
        bool last = pos + n == p.payload.size();
        f.h.more_fragments = last ? p.h.more_fragments : true;   // keep MF if p itself was a fragment
        f.payload.assign(p.payload.begin() + long(pos), p.payload.begin() + long(pos + n));
        out.push_back(std::move(f));
        pos += n;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Reassembly
// ---------------------------------------------------------------------------
std::optional<Ipv4Packet> Reassembler::add(const Ipv4Packet& frag) {
    if (frag.h.frag_offset == 0 && !frag.h.more_fragments) return frag;   // not a fragment

    Key k{frag.h.src, frag.h.dst, frag.h.protocol, frag.h.id};
    Entry& e = table_[k];
    uint32_t off = uint32_t(frag.h.frag_offset) * 8;
    e.parts[off] = frag.payload;
    if (frag.h.frag_offset == 0) {
        e.have_first = true;
        e.first = frag.h;
    }
    if (!frag.h.more_fragments) e.total = long(off + frag.payload.size());
    if (e.total < 0 || !e.have_first) return std::nullopt;

    // Complete when the pieces cover [0, total) without a hole.
    long covered = 0;
    for (const auto& [o, data] : e.parts) {
        if (long(o) > covered) return std::nullopt;
        covered = std::max(covered, long(o + data.size()));
    }
    if (covered < e.total) return std::nullopt;

    Ipv4Packet whole;
    whole.h = e.first;
    whole.h.more_fragments = false;
    whole.h.frag_offset = 0;
    whole.payload.assign(size_t(e.total), 0);
    for (const auto& [o, data] : e.parts) std::copy(data.begin(), data.end(), whole.payload.begin() + long(o));
    table_.erase(k);
    return whole;
}

} // namespace netproto::network
