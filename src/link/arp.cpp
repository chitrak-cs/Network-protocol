// ============================================================================
// arp.cpp - ARP / RARP packets, a simulated LAN and a host with an ARP cache
// ============================================================================

#include "netproto/link/arp.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/link/ethernet.hpp"

#include <algorithm>

namespace netproto::link {

// ---- packet ------------------------------------------------------------------

Bytes arp_encode(const ArpPacket& p) {
    ByteWriter w(28);
    w.u16(p.htype).u16(p.ptype).u8(p.hlen).u8(p.plen).u16(p.oper);
    w.bytes(p.sha.data(), 6).u32(p.spa).bytes(p.tha.data(), 6).u32(p.tpa);
    return w.take();
}

std::optional<ArpPacket> arp_decode(const Bytes& b) {
    if (b.size() < 28) return std::nullopt;
    ByteReader r(b);
    ArpPacket p;
    p.htype = r.u16();
    p.ptype = r.u16();
    p.hlen = r.u8();
    p.plen = r.u8();
    p.oper = r.u16();
    if (p.hlen != 6 || p.plen != 4) return std::nullopt;   // only Ethernet + IPv4 here
    Bytes sha = r.bytes(6);
    p.spa = r.u32();
    Bytes tha = r.bytes(6);
    p.tpa = r.u32();
    std::copy(sha.begin(), sha.end(), p.sha.begin());
    std::copy(tha.begin(), tha.end(), p.tha.begin());
    return r.ok() ? std::optional<ArpPacket>(p) : std::nullopt;
}

bool arp_is_gratuitous(const ArpPacket& p) { return p.oper == ARP_REQUEST && p.spa == p.tpa; }

std::string arp_describe(const ArpPacket& p) {
    switch (p.oper) {
    case ARP_REQUEST:
        if (arp_is_gratuitous(p)) return "Gratuitous ARP: " + ipv4_to_string(p.spa) + " is at " + mac_to_string(p.sha);
        return "Who has " + ipv4_to_string(p.tpa) + "? Tell " + ipv4_to_string(p.spa);
    case ARP_REPLY: return ipv4_to_string(p.spa) + " is at " + mac_to_string(p.sha);
    case RARP_REQUEST: return "RARP: who is " + mac_to_string(p.tha) + "? Tell " + mac_to_string(p.sha);
    case RARP_REPLY: return "RARP: " + mac_to_string(p.tha) + " is " + ipv4_to_string(p.tpa);
    default: return "ARP op " + std::to_string(p.oper);
    }
}

Bytes make_demo_ping(Ipv4Addr src, Ipv4Addr dst, uint16_t seq) {
    ByteWriter icmp;
    icmp.u8(8).u8(0).u16(0).u16(0x1234).u16(seq).str("netproto");
    Bytes ic = icmp.take();
    uint16_t ics = internet_checksum(ic);
    ic[2] = uint8_t(ics >> 8);
    ic[3] = uint8_t(ics);
    ByteWriter ip;
    ip.u8(0x45).u8(0).u16(uint16_t(20 + ic.size())).u16(seq).u16(0).u8(64).u8(1).u16(0).u32(src).u32(dst);
    Bytes h = ip.take();
    uint16_t hs = internet_checksum(h);
    h[10] = uint8_t(hs >> 8);
    h[11] = uint8_t(hs);
    h.insert(h.end(), ic.begin(), ic.end());
    return h;
}

// ---- LAN ---------------------------------------------------------------------

int Lan::attach(Receiver rx) {
    rx_.push_back(std::move(rx));
    return int(rx_.size()) - 1;
}

void Lan::send(int port, const Bytes& frame) {
    ++frames_;
    if (pcap_) pcap_->write(frame, sim_.now());
    for (size_t i = 0; i < rx_.size(); ++i) {
        if (int(i) == port) continue;
        sim_.schedule(delay_, [this, i, frame] { rx_[i](frame); });
    }
}

// ---- host --------------------------------------------------------------------

ArpHost::ArpHost(Simulator& sim, Lan& lan, std::string name, const MacAddr& mac, Ipv4Addr ip)
    : sim_(sim), lan_(lan), port_(0), name_(std::move(name)), mac_(mac), ip_(ip) {
    port_ = lan_.attach([this](const Bytes& f) { receive(f); });
}

void ArpHost::transmit(const MacAddr& dst, uint16_t type, const Bytes& payload) {
    auto f = eth2_encode(dst, mac_, type, payload, false);
    if (f) lan_.send(port_, *f);
}

std::optional<MacAddr> ArpHost::lookup(Ipv4Addr ip) {
    auto it = cache_.find(ip);
    if (it == cache_.end()) return std::nullopt;
    if (it->second.expires <= sim_.now()) {
        sim_.trace(name_, "ARP cache entry for " + ipv4_to_string(ip) + " expired");
        cache_.erase(it);
        return std::nullopt;
    }
    return it->second.mac;
}

std::vector<ArpCacheEntry> ArpHost::cache() const {
    std::vector<ArpCacheEntry> v;
    for (const auto& [ip, e] : cache_)
        if (e.expires > sim_.now()) v.push_back({ip, e.mac, e.expires - sim_.now()});
    return v;
}

void ArpHost::learn(Ipv4Addr ip, const MacAddr& mac) {
    auto it = cache_.find(ip);
    if (it != cache_.end() && it->second.mac != mac)
        sim_.trace(name_, "cache update: " + ipv4_to_string(ip) + " moved from " + mac_to_string(it->second.mac) +
                              " to " + mac_to_string(mac));
    else if (it == cache_.end())
        sim_.trace(name_, "cache add: " + ipv4_to_string(ip) + " -> " + mac_to_string(mac));
    cache_[ip] = Entry{mac, sim_.now() + cache_ttl_};
}

void ArpHost::send_ip(Ipv4Addr dst, const Bytes& ip_packet) {
    if (auto mac = lookup(dst)) {
        transmit(*mac, ETHERTYPE_IPV4, ip_packet);
        return;
    }
    Pending& p = pending_[dst];
    if (p.packets.size() < 8) p.packets.push_back(ip_packet);
    if (p.tries == 0) send_request(dst);
}

void ArpHost::send_request(Ipv4Addr target) {
    Pending& p = pending_[target];
    ++p.tries;
    ArpPacket a;
    a.oper = ARP_REQUEST;
    a.sha = mac_;
    a.spa = ip_;
    a.tha = MacAddr{};
    a.tpa = target;
    sim_.trace(name_, "ARP request (try " + std::to_string(p.tries) + "): " + arp_describe(a));
    ++requests_sent;
    transmit(MAC_BROADCAST, ETHERTYPE_ARP, arp_encode(a));
    p.timer = sim_.schedule(retry_interval_, [this, target] {
        auto it = pending_.find(target);
        if (it == pending_.end()) return;
        if (it->second.tries < max_tries_) {
            send_request(target);
        } else {
            sim_.trace(name_, "no ARP reply for " + ipv4_to_string(target) + ": host unreachable, dropping " +
                                  std::to_string(it->second.packets.size()) + " queued packet(s)");
            ip_dropped += int(it->second.packets.size());
            pending_.erase(it);
        }
    });
}

void ArpHost::flush(Ipv4Addr ip) {
    auto it = pending_.find(ip);
    if (it == pending_.end()) return;
    sim_.cancel(it->second.timer);
    std::vector<Bytes> q = std::move(it->second.packets);
    pending_.erase(it);
    for (const Bytes& pkt : q) send_ip(ip, pkt);
}

void ArpHost::announce() {
    ArpPacket a;
    a.oper = ARP_REQUEST;
    a.sha = mac_;
    a.spa = ip_;
    a.tpa = ip_;
    sim_.trace(name_, arp_describe(a));
    transmit(MAC_BROADCAST, ETHERTYPE_ARP, arp_encode(a));
}

void ArpHost::rarp_request() {
    ArpPacket a;
    a.oper = RARP_REQUEST;
    a.sha = mac_;
    a.tha = mac_;
    sim_.trace(name_, arp_describe(a));
    transmit(MAC_BROADCAST, ETHERTYPE_RARP, arp_encode(a));
}

void ArpHost::receive(const Bytes& frame) {
    auto f = eth_decode(frame, false);
    if (!f) return;
    if (f->dst != mac_ && f->dst != MAC_BROADCAST) return;   // NIC filter
    if (f->is_8023) return;
    if (f->type_or_len == ETHERTYPE_ARP || f->type_or_len == ETHERTYPE_RARP) {
        auto p = arp_decode(f->payload);
        if (!p) return;
        if (f->type_or_len == ETHERTYPE_ARP) handle_arp(*p);
        else handle_rarp(*p);
    } else if (f->type_or_len == ETHERTYPE_IPV4) {
        ++ip_received;
        sim_.trace(name_, "IPv4 packet from " + mac_to_string(f->src) + " (" + std::to_string(f->payload.size()) + " bytes)");
        if (on_ip_) on_ip_(f->payload);
    }
}

void ArpHost::handle_arp(const ArpPacket& p) {
    if (p.spa == ip_ && p.sha != mac_) {
        sim_.trace(name_, "WARNING: " + mac_to_string(p.sha) + " claims my address " + ipv4_to_string(ip_));
        return;
    }
    bool for_me = p.tpa == ip_;
    bool known = cache_.count(p.spa) > 0;
    // RFC 826: refresh an existing entry whatever the packet says; create one only when the
    // packet is addressed to us (a broadcast for somebody else is not worth caching).
    if (known || for_me) learn(p.spa, p.sha);
    if (p.oper == ARP_REQUEST && for_me && !arp_is_gratuitous(p)) {
        ArpPacket r;
        r.oper = ARP_REPLY;
        r.sha = mac_;
        r.spa = ip_;
        r.tha = p.sha;
        r.tpa = p.spa;
        sim_.trace(name_, "ARP reply: " + arp_describe(r));
        ++replies_sent;
        transmit(p.sha, ETHERTYPE_ARP, arp_encode(r));
    }
    if (known || for_me) flush(p.spa);
}

void ArpHost::handle_rarp(const ArpPacket& p) {
    if (p.oper == RARP_REQUEST && !rarp_table_.empty()) {
        auto it = rarp_table_.find(p.tha);
        if (it == rarp_table_.end()) {
            sim_.trace(name_, "RARP: no entry for " + mac_to_string(p.tha));
            return;
        }
        ArpPacket r;
        r.oper = RARP_REPLY;
        r.sha = mac_;
        r.spa = ip_;
        r.tha = p.tha;
        r.tpa = it->second;
        sim_.trace(name_, arp_describe(r));
        ++replies_sent;
        transmit(p.sha, ETHERTYPE_RARP, arp_encode(r));
    } else if (p.oper == RARP_REPLY && p.tha == mac_) {
        ip_ = p.tpa;
        sim_.trace(name_, "RARP reply received: my IP address is " + ipv4_to_string(ip_));
    }
}

} // namespace netproto::link
