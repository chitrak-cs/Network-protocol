// ============================================================================
// icmp.cpp - ICMP encode/decode and the simulated router chain (RFC 792)
// ============================================================================

#include "netproto/network/icmp.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/network/subnet.hpp"

#include <algorithm>

namespace netproto::network {

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------
Bytes encode_icmp(const IcmpMessage& m) {
    ByteWriter w;
    w.u8(m.type).u8(m.code).u16(0).u32(m.rest).bytes(m.data);
    w.patch_u16(2, internet_checksum(w.data()));
    return w.take();
}

bool decode_icmp(const Bytes& wire, IcmpMessage& out, std::string* err) {
    if (wire.size() < 8) {
        if (err) *err = "shorter than 8 bytes";
        return false;
    }
    if (internet_checksum(wire) != 0) {
        if (err) *err = "bad ICMP checksum";
        return false;
    }
    ByteReader r(wire);
    IcmpMessage m;
    m.type = r.u8();
    m.code = r.u8();
    m.checksum = r.u16();
    m.rest = r.u32();
    m.data = r.bytes(r.remaining());
    out = std::move(m);
    return true;
}

IcmpMessage make_echo(bool request, uint16_t id, uint16_t seq, const Bytes& data) {
    IcmpMessage m;
    m.type = request ? ICMP_ECHO_REQUEST : ICMP_ECHO_REPLY;
    m.rest = uint32_t(id) << 16 | seq;
    m.data = data;
    return m;
}

IcmpMessage make_icmp_error(uint8_t type, uint8_t code, const Bytes& offending) {
    IcmpMessage m;
    m.type = type;
    m.code = code;
    size_t ihl = offending.empty() ? 0 : size_t(offending[0] & 0x0f) * 4;
    size_t n = std::min(offending.size(), ihl + 8);     // IP header + 64 bits of data
    m.data.assign(offending.begin(), offending.begin() + long(n));
    return m;
}

std::string describe_icmp(const IcmpMessage& m) {
    switch (m.type) {
        case ICMP_ECHO_REQUEST: return "echo request id=" + std::to_string(m.id()) + " seq=" + std::to_string(m.seq());
        case ICMP_ECHO_REPLY: return "echo reply id=" + std::to_string(m.id()) + " seq=" + std::to_string(m.seq());
        case ICMP_TIME_EXCEEDED: return m.code == 0 ? "time exceeded (TTL expired in transit)" : "time exceeded (reassembly)";
        case ICMP_DEST_UNREACHABLE: {
            static const char* names[] = {"network unreachable", "host unreachable", "protocol unreachable", "port unreachable",
                                          "fragmentation needed and DF set"};
            return std::string("destination unreachable (") + (m.code < 5 ? names[m.code] : "other code") + ")";
        }
        default: return "type " + std::to_string(m.type) + " code " + std::to_string(m.code);
    }
}

// ---------------------------------------------------------------------------
// Router chain
// ---------------------------------------------------------------------------
RouterChain::RouterChain(Simulator& sim, Rng& rng, Ipv4Addr prober, std::vector<ChainNode> routers, ChainNode host)
    : sim_(sim), rng_(rng), prober_(prober), nodes_(std::move(routers)) {
    nodes_.push_back(std::move(host));
}

double RouterChain::jitter(double d) { return d * (1.0 + 0.2 * rng_.uniform()); }

void RouterChain::send(const Bytes& pkt, std::function<void(const Bytes&)> cb) {
    if (tap_) tap_(pkt, sim_.now());
    // Replies are tapped on delivery, so wrap the callback.
    auto wrapped = [this, cb](const Bytes& reply) {
        if (tap_) tap_(reply, sim_.now());
        cb(reply);
    };
    if (rng_.chance(loss_)) return;
    sim_.schedule(jitter(nodes_[0].delay_s), [this, pkt, wrapped] { arrive(0, pkt, wrapped); });
}

void RouterChain::reply_from(size_t i, Ipv4Addr from, const IcmpMessage& m, std::function<void(const Bytes&)> cb) {
    Ipv4Packet p;
    p.h.src = from;
    p.h.dst = prober_;
    p.h.protocol = PROTO_ICMP;
    p.h.ttl = uint8_t(64 - i);
    p.h.id = uint16_t(rng_.int_in(1, 65535));
    p.payload = encode_icmp(m);
    Bytes wire = encode_ipv4(p);
    double back = 0;
    for (size_t k = 0; k <= i; ++k) {
        if (rng_.chance(loss_)) return;
        back += jitter(nodes_[k].delay_s);
    }
    sim_.schedule(back, [wire, cb] { cb(wire); });
}

void RouterChain::arrive(size_t i, Bytes wire, std::function<void(const Bytes&)> cb) {
    Ipv4Packet p;
    if (!decode_ipv4(wire, p)) return;     // a router silently drops corrupt packets
    const ChainNode& me = nodes_[i];
    bool is_host = i + 1 == nodes_.size();
    const Ipv4Addr host_addr = nodes_.back().addr;

    // Addressed to this node (router interface or the destination host).
    if (p.h.dst == me.addr) {
        if (p.h.protocol == PROTO_ICMP) {
            IcmpMessage m;
            if (decode_icmp(p.payload, m) && m.type == ICMP_ECHO_REQUEST) {
                reply_from(i, me.addr, make_echo(false, m.id(), m.seq(), m.data), cb);
            }
        } else if (p.h.protocol == PROTO_UDP) {
            reply_from(i, me.addr, make_icmp_error(ICMP_DEST_UNREACHABLE, UNREACH_PORT, wire), cb);
        } else {
            reply_from(i, me.addr, make_icmp_error(ICMP_DEST_UNREACHABLE, UNREACH_PROTOCOL, wire), cb);
        }
        return;
    }
    if (is_host) return;    // not for us and hosts do not forward

    // Router: decrement TTL first, expire at 0 (RFC 1812: TTL <= 1 cannot be forwarded).
    if (p.h.ttl <= 1) {
        reply_from(i, me.addr, make_icmp_error(ICMP_TIME_EXCEEDED, 0, wire), cb);
        return;
    }
    // Routing decision: the only known network is the destination host's /24.
    Cidr subnet{host_addr, 24};
    if (!subnet.contains(p.h.dst)) {
        if (i == 0) reply_from(i, me.addr, make_icmp_error(ICMP_DEST_UNREACHABLE, UNREACH_NET, wire), cb);
        // later routers never see it: R1 has no route and answers
        return;
    }
    if (i + 2 == nodes_.size() && p.h.dst != host_addr) {
        // Last router owns the subnet but ARP would find nobody.
        reply_from(i, me.addr, make_icmp_error(ICMP_DEST_UNREACHABLE, UNREACH_HOST, wire), cb);
        return;
    }
    p.h.ttl = uint8_t(p.h.ttl - 1);
    Bytes fwd = encode_ipv4(p);     // header checksum recomputed after the TTL change
    if (rng_.chance(loss_)) return;
    sim_.schedule(jitter(nodes_[i + 1].delay_s), [this, i, fwd, cb] { arrive(i + 1, fwd, cb); });
}

} // namespace netproto::network
