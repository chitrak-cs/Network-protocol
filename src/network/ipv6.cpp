// ============================================================================
// ipv6.cpp - IPv6 packets, extension headers, RFC 5952 address text, EUI-64
// ============================================================================

#include "netproto/network/ipv6.hpp"

#include "netproto/core/checksum.hpp"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <algorithm>

namespace netproto::network {

// ---------------------------------------------------------------------------
// Address text
// ---------------------------------------------------------------------------
static bool parse_groups(const std::string& s, std::vector<uint16_t>& out) {
    out.clear();
    if (s.empty()) return true;
    size_t pos = 0;
    while (true) {
        size_t colon = s.find(':', pos);
        std::string tok = s.substr(pos, colon == std::string::npos ? std::string::npos : colon - pos);
        if (tok.empty()) return false;
        if (tok.find('.') != std::string::npos) {                    // embedded IPv4 must be last
            if (colon != std::string::npos) return false;
            Ipv4Addr v4;
            if (!parse_ipv4(tok, v4)) return false;
            out.push_back(uint16_t(v4 >> 16));
            out.push_back(uint16_t(v4));
            return true;
        }
        if (tok.size() > 4) return false;
        for (char c : tok)
            if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
        out.push_back(uint16_t(std::strtoul(tok.c_str(), nullptr, 16)));
        if (colon == std::string::npos) return true;
        pos = colon + 1;
    }
}

bool parse_ipv6(const std::string& s, Ipv6Addr& out) {
    size_t dc = s.find("::");
    std::vector<uint16_t> head, tail, all;
    if (dc != std::string::npos) {
        if (s.find("::", dc + 1) != std::string::npos) return false;     // only one "::"
        if (!parse_groups(s.substr(0, dc), head) || !parse_groups(s.substr(dc + 2), tail)) return false;
        if (head.size() + tail.size() > 7) return false;                 // "::" must stand for at least one group
        all = head;
        all.insert(all.end(), 8 - head.size() - tail.size(), 0);
        all.insert(all.end(), tail.begin(), tail.end());
    } else {
        if (!parse_groups(s, all) || all.size() != 8) return false;
    }
    for (size_t i = 0; i < 8; ++i) {
        out[2 * i] = uint8_t(all[i] >> 8);
        out[2 * i + 1] = uint8_t(all[i]);
    }
    return true;
}

static uint16_t group(const Ipv6Addr& a, size_t i) { return uint16_t(a[2 * i] << 8 | a[2 * i + 1]); }

std::string ipv6_to_string(const Ipv6Addr& a) {
    // Longest run of zero groups with length >= 2; first wins a tie (RFC 5952 4.2.3).
    int best_start = -1, best_len = 0;
    for (int i = 0; i < 8;) {
        if (group(a, size_t(i)) != 0) { ++i; continue; }
        int j = i;
        while (j < 8 && group(a, size_t(j)) == 0) ++j;
        if (j - i > best_len) { best_len = j - i; best_start = i; }
        i = j;
    }
    if (best_len < 2) best_start = -1;
    std::string s;
    char buf[8];
    for (int i = 0; i < 8; ++i) {
        if (i == best_start) {
            s += "::";
            i += best_len - 1;
            continue;
        }
        if (!s.empty() && s.back() != ':') s += ':';
        std::snprintf(buf, sizeof(buf), "%x", group(a, size_t(i)));
        s += buf;
    }
    return s;
}

std::string ipv6_expanded(const Ipv6Addr& a) {
    std::string s;
    char buf[8];
    for (size_t i = 0; i < 8; ++i) {
        std::snprintf(buf, sizeof(buf), "%04x", group(a, i));
        if (i) s += ':';
        s += buf;
    }
    return s;
}

std::string ipv6_kind(const Ipv6Addr& a) {
    bool zero_prefix = true;
    for (int i = 0; i < 15; ++i)
        if (a[size_t(i)]) zero_prefix = false;
    if (zero_prefix && a[15] == 0) return "unspecified (::)";
    if (zero_prefix && a[15] == 1) return "loopback (::1)";
    if (a[0] == 0xff) {
        static const char* scope[] = {"reserved", "interface-local", "link-local", "realm-local", "admin-local", "site-local",
                                      "unassigned", "unassigned", "organization-local", "unassigned", "unassigned",
                                      "unassigned", "unassigned", "unassigned", "global", "reserved"};
        return std::string("multicast, scope ") + scope[a[1] & 0x0f];
    }
    if (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) return "link-local unicast (fe80::/10)";
    if ((a[0] & 0xfe) == 0xfc) return "unique local (fc00::/7)";
    if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0x0d && a[3] == 0xb8) return "documentation (2001:db8::/32)";
    if ((a[0] & 0xe0) == 0x20) return "global unicast (2000::/3)";
    return "other";
}

// ---------------------------------------------------------------------------
// EUI-64 / SLAAC
// ---------------------------------------------------------------------------
std::array<uint8_t, 8> eui64_from_mac(const MacAddr& m) {
    return {uint8_t(m[0] ^ 0x02), m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]};
}

static Ipv6Addr with_iid(const Ipv6Addr& prefix, const MacAddr& mac) {
    Ipv6Addr a = prefix;
    auto iid = eui64_from_mac(mac);
    for (size_t i = 0; i < 8; ++i) a[8 + i] = iid[i];
    return a;
}

Ipv6Addr link_local_from_mac(const MacAddr& mac) {
    Ipv6Addr p{};
    p[0] = 0xfe;
    p[1] = 0x80;
    return with_iid(p, mac);
}

Ipv6Addr address_from_prefix(const Ipv6Addr& prefix, const MacAddr& mac) { return with_iid(prefix, mac); }

Ipv6Addr solicited_node(const Ipv6Addr& a) {
    Ipv6Addr s{};
    s[0] = 0xff;
    s[1] = 0x02;
    s[11] = 0x01;
    s[12] = 0xff;
    s[13] = a[13];
    s[14] = a[14];
    s[15] = a[15];
    return s;
}

// ---------------------------------------------------------------------------
// Extension headers
// ---------------------------------------------------------------------------
bool is_extension_header(uint8_t nh) { return nh == NH_HOP_BY_HOP || nh == NH_ROUTING || nh == NH_FRAGMENT || nh == NH_DEST_OPTIONS; }

std::string next_header_name(uint8_t nh) {
    switch (nh) {
        case NH_HOP_BY_HOP: return "Hop-by-Hop";
        case NH_ROUTING: return "Routing";
        case NH_FRAGMENT: return "Fragment";
        case NH_DEST_OPTIONS: return "Destination Options";
        case NH_NO_NEXT: return "No Next Header";
        case NH_ICMPV6: return "ICMPv6";
        case NH_TCP: return "TCP";
        case NH_UDP: return "UDP";
        default: return "proto " + std::to_string(nh);
    }
}

ExtHeader make_options_header(uint8_t type, const Bytes& options) {
    ExtHeader h;
    h.type = type;
    h.body = options;
    size_t total = 2 + h.body.size();
    size_t pad = (8 - total % 8) % 8;
    if (pad == 1) h.body.push_back(0);                       // Pad1
    else if (pad > 1) {                                      // PadN: type 1, length, zeros
        h.body.push_back(1);
        h.body.push_back(uint8_t(pad - 2));
        h.body.insert(h.body.end(), pad - 2, 0);
    }
    return h;
}

Bytes router_alert_option() { return Bytes{5, 2, 0, 0}; }

ExtHeader make_fragment_header(uint16_t offset_units, bool more, uint32_t id) {
    ExtHeader h;
    h.type = NH_FRAGMENT;
    ByteWriter w;
    w.u16(uint16_t((offset_units << 3) | (more ? 1 : 0))).u32(id);
    h.body = w.take();      // reserved byte is the length slot, written as 0 by encode
    return h;
}

ExtHeader make_routing_header(uint8_t routing_type, uint8_t segments_left, const Bytes& data) {
    ExtHeader h;
    h.type = NH_ROUTING;
    h.body = Bytes{routing_type, segments_left};
    h.body.insert(h.body.end(), data.begin(), data.end());
    while ((2 + h.body.size()) % 8) h.body.push_back(0);
    return h;
}

// ---------------------------------------------------------------------------
// Packet encode / decode
// ---------------------------------------------------------------------------
Bytes encode_ipv6(const Ipv6Packet& p) {
    size_t ext_len = 0;
    for (const ExtHeader& e : p.ext) ext_len += 2 + e.body.size();
    ByteWriter w(40 + ext_len + p.payload.size());
    uint8_t first_nh = p.ext.empty() ? p.upper_proto : p.ext[0].type;
    w.u32(uint32_t(6) << 28 | uint32_t(p.h.traffic_class) << 20 | (p.h.flow_label & 0xfffff));
    w.u16(uint16_t(ext_len + p.payload.size()));
    w.u8(first_nh).u8(p.h.hop_limit);
    w.bytes(p.h.src.data(), 16).bytes(p.h.dst.data(), 16);
    for (size_t i = 0; i < p.ext.size(); ++i) {
        const ExtHeader& e = p.ext[i];
        uint8_t next = i + 1 < p.ext.size() ? p.ext[i + 1].type : p.upper_proto;
        w.u8(next);
        if (e.type == NH_FRAGMENT) w.u8(0);                         // reserved
        else w.u8(uint8_t((2 + e.body.size()) / 8 - 1));            // length in 8-byte units, not counting the first 8
        w.bytes(e.body);
    }
    w.bytes(p.payload);
    return w.take();
}

bool decode_ipv6(const Bytes& wire, Ipv6Packet& out, std::string* err) {
    auto fail = [&](const char* why) {
        if (err) *err = why;
        return false;
    };
    if (wire.size() < 40) return fail("shorter than 40 bytes");
    ByteReader r(wire);
    uint32_t w0 = r.u32();
    if ((w0 >> 28) != 6) return fail("version is not 6");
    Ipv6Packet p;
    p.h.traffic_class = uint8_t(w0 >> 20);
    p.h.flow_label = w0 & 0xfffff;
    p.h.payload_length = r.u16();
    uint8_t nh = r.u8();
    p.h.next_header = nh;
    p.h.hop_limit = r.u8();
    Bytes s = r.bytes(16), d = r.bytes(16);
    std::copy(s.begin(), s.end(), p.h.src.begin());
    std::copy(d.begin(), d.end(), p.h.dst.begin());
    if (size_t(p.h.payload_length) + 40 > wire.size()) return fail("payload length longer than the packet");
    size_t end = 40 + p.h.payload_length;

    while (is_extension_header(nh)) {
        if (r.pos() + 8 > end) return fail("truncated extension header");
        uint8_t next = r.u8();
        uint8_t len = r.u8();
        size_t total = nh == NH_FRAGMENT ? 8 : (size_t(len) + 1) * 8;
        if (r.pos() - 2 + total > end) return fail("extension header runs past the payload");
        ExtHeader e;
        e.type = nh;
        e.body = r.bytes(total - 2);
        p.ext.push_back(std::move(e));
        nh = next;
        if (p.ext.size() > 16) return fail("extension header chain too long");
    }
    p.upper_proto = nh;
    p.payload = r.bytes(end - r.pos());
    out = std::move(p);
    return true;
}

std::string describe_chain(const Ipv6Packet& p) {
    std::string s = "IPv6";
    for (const ExtHeader& e : p.ext) s += " -> " + next_header_name(e.type);
    s += " -> " + next_header_name(p.upper_proto);
    return s;
}

uint16_t ipv6_pseudo_checksum(const Ipv6Addr& src, const Ipv6Addr& dst, uint8_t proto, const Bytes& seg) {
    ByteWriter w;
    w.bytes(src.data(), 16).bytes(dst.data(), 16).u32(uint32_t(seg.size())).zeros(3).u8(proto);
    uint32_t sum = checksum_add(0, w.data().data(), w.size());
    sum = checksum_add(sum, seg.data(), seg.size());
    return checksum_fold(sum);
}

} // namespace netproto::network
