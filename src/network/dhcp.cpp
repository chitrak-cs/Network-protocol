// ============================================================================
// dhcp.cpp - DHCP/BOOTP wire format, lease pool and client state machine
//                                                    (RFC 951, 2131, 2132)
// ============================================================================

#include "netproto/network/dhcp.hpp"

#include <algorithm>
#include <cstdio>

namespace netproto::network {

std::string dhcp_type_name(DhcpType t) {
    switch (t) {
        case DhcpType::DISCOVER: return "DHCPDISCOVER";
        case DhcpType::OFFER: return "DHCPOFFER";
        case DhcpType::REQUEST: return "DHCPREQUEST";
        case DhcpType::DECLINE: return "DHCPDECLINE";
        case DhcpType::ACK: return "DHCPACK";
        case DhcpType::NAK: return "DHCPNAK";
        case DhcpType::RELEASE: return "DHCPRELEASE";
        case DhcpType::INFORM: return "DHCPINFORM";
    }
    return "?";
}

std::string dhcp_state_name(DhcpState s) {
    static const char* n[] = {"INIT", "SELECTING", "REQUESTING", "BOUND", "RENEWING", "REBINDING"};
    return n[int(s)];
}

// ---------------------------------------------------------------------------
// Message accessors
// ---------------------------------------------------------------------------
const DhcpOption* DhcpMessage::find(uint8_t code) const {
    for (const DhcpOption& o : options)
        if (o.code == code) return &o;
    return nullptr;
}

std::optional<DhcpType> DhcpMessage::type() const {
    const DhcpOption* o = find(OPT_MSG_TYPE);
    if (!o || o->data.size() != 1 || o->data[0] < 1 || o->data[0] > 8) return std::nullopt;
    return DhcpType(o->data[0]);
}

std::optional<Ipv4Addr> DhcpMessage::opt_ip(uint8_t code) const {
    const DhcpOption* o = find(code);
    if (!o || o->data.size() < 4) return std::nullopt;
    return Ipv4Addr(o->data[0]) << 24 | Ipv4Addr(o->data[1]) << 16 | Ipv4Addr(o->data[2]) << 8 | o->data[3];
}

std::optional<uint32_t> DhcpMessage::opt_u32(uint8_t code) const { return opt_ip(code); }

void DhcpMessage::set(uint8_t code, const Bytes& data) {
    for (DhcpOption& o : options)
        if (o.code == code) {
            o.data = data;
            return;
        }
    options.push_back({code, data});
}
void DhcpMessage::set_type(DhcpType t) { set(OPT_MSG_TYPE, Bytes{uint8_t(t)}); }
void DhcpMessage::set_u32(uint8_t code, uint32_t v) {
    set(code, Bytes{uint8_t(v >> 24), uint8_t(v >> 16), uint8_t(v >> 8), uint8_t(v)});
}
void DhcpMessage::set_ip(uint8_t code, Ipv4Addr a) { set_u32(code, a); }

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------
static void put_padded(ByteWriter& w, const std::string& s, size_t n) {
    for (size_t i = 0; i < n; ++i) w.u8(i < s.size() ? uint8_t(s[i]) : 0);
}

Bytes encode_dhcp(const DhcpMessage& m) {
    ByteWriter w(300);
    w.u8(m.op).u8(m.htype).u8(m.hlen).u8(m.hops);
    w.u32(m.xid).u16(m.secs).u16(m.flags);
    w.u32(m.ciaddr).u32(m.yiaddr).u32(m.siaddr).u32(m.giaddr);
    w.bytes(m.chaddr.data(), 6).zeros(10);          // chaddr is 16 bytes
    put_padded(w, m.sname, 64);
    put_padded(w, m.file, 128);
    if (m.has_cookie) {
        w.u32(DHCP_MAGIC_COOKIE);
        for (const DhcpOption& o : m.options) w.u8(o.code).u8(uint8_t(o.data.size())).bytes(o.data);
        w.u8(OPT_END);
    }
    if (w.size() < 300) w.zeros(300 - w.size());
    return w.take();
}

bool decode_dhcp(const Bytes& wire, DhcpMessage& out, std::string* err) {
    auto fail = [&](const char* why) {
        if (err) *err = why;
        return false;
    };
    if (wire.size() < 236) return fail("shorter than the 236-byte BOOTP header");
    ByteReader r(wire);
    DhcpMessage m;
    m.op = r.u8();
    m.htype = r.u8();
    m.hlen = r.u8();
    m.hops = r.u8();
    m.xid = r.u32();
    m.secs = r.u16();
    m.flags = r.u16();
    m.ciaddr = r.u32();
    m.yiaddr = r.u32();
    m.siaddr = r.u32();
    m.giaddr = r.u32();
    Bytes ch = r.bytes(16);
    std::copy(ch.begin(), ch.begin() + 6, m.chaddr.begin());
    Bytes sn = r.bytes(64), fl = r.bytes(128);
    m.sname = std::string(sn.begin(), std::find(sn.begin(), sn.end(), 0));
    m.file = std::string(fl.begin(), std::find(fl.begin(), fl.end(), 0));
    if (m.op != BOOTREQUEST && m.op != BOOTREPLY) return fail("op is neither BOOTREQUEST nor BOOTREPLY");
    if (r.remaining() >= 4 && r.u32() == DHCP_MAGIC_COOKIE) {
        m.has_cookie = true;
        while (r.remaining() > 0) {
            uint8_t code = r.u8();
            if (code == 0) continue;               // pad
            if (code == OPT_END) break;
            uint8_t len = r.u8();
            Bytes data = r.bytes(len);
            if (!r.ok()) return fail("option runs past the end of the packet");
            m.options.push_back({code, data});
        }
    } else {
        m.has_cookie = false;                      // plain BOOTP
    }
    out = std::move(m);
    return true;
}

std::string describe_dhcp(const DhcpMessage& m) {
    std::string s = m.type() ? dhcp_type_name(*m.type()) : (m.op == BOOTREQUEST ? "BOOTREQUEST" : "BOOTREPLY");
    char xid[24];
    std::snprintf(xid, sizeof(xid), " xid=0x%08x", m.xid);
    s += xid;
    if (m.ciaddr) s += " ciaddr=" + ipv4_to_string(m.ciaddr);
    if (m.yiaddr) s += " yiaddr=" + ipv4_to_string(m.yiaddr);
    if (auto sid = m.opt_ip(OPT_SERVER_ID)) s += " server=" + ipv4_to_string(*sid);
    if (auto rq = m.opt_ip(OPT_REQUESTED_IP)) s += " requested=" + ipv4_to_string(*rq);
    if (auto l = m.opt_u32(OPT_LEASE_TIME)) s += " lease=" + std::to_string(*l) + "s";
    return s;
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------
bool DhcpServer::is_free(Ipv4Addr ip, const MacAddr& mac, double now) const {
    if (ip < cfg_.pool_first || ip > cfg_.pool_last) return false;
    auto d = declined_.find(ip);
    if (d != declined_.end() && d->second > now) return false;
    auto it = leases_.find(ip);
    return it == leases_.end() || it->second.expires <= now || it->second.mac == mac;
}

std::optional<Ipv4Addr> DhcpServer::pick(const DhcpMessage& m, double now) const {
    for (const auto& kv : leases_)                                  // a returning client keeps its address
        if (kv.second.mac == m.chaddr && kv.second.expires > now && is_free(kv.first, m.chaddr, now)) return kv.first;
    if (auto rq = m.opt_ip(OPT_REQUESTED_IP))                       // honour the requested address when possible
        if (is_free(*rq, m.chaddr, now)) return *rq;
    for (Ipv4Addr ip = cfg_.pool_first; ip <= cfg_.pool_last; ++ip)
        if (is_free(ip, m.chaddr, now)) return ip;
    return std::nullopt;
}

DhcpMessage DhcpServer::reply_base(const DhcpMessage& req, DhcpType t) const {
    DhcpMessage r;
    r.op = BOOTREPLY;
    r.htype = req.htype;
    r.hlen = req.hlen;
    r.xid = req.xid;
    r.flags = req.flags;
    r.giaddr = req.giaddr;
    r.chaddr = req.chaddr;
    r.siaddr = cfg_.server_ip;
    r.set_type(t);
    r.set_ip(OPT_SERVER_ID, cfg_.server_ip);
    return r;
}

void DhcpServer::fill_options(DhcpMessage& r, uint32_t lease) const {
    r.set_ip(OPT_SUBNET_MASK, cfg_.mask);
    if (cfg_.router) r.set_ip(OPT_ROUTER, cfg_.router);
    if (cfg_.dns) r.set_ip(OPT_DNS, cfg_.dns);
    if (lease) {
        r.set_u32(OPT_LEASE_TIME, lease);
        r.set_u32(OPT_T1, lease / 2);
        r.set_u32(OPT_T2, uint32_t(uint64_t(lease) * 7 / 8));
    }
}

std::optional<DhcpMessage> DhcpServer::handle(const DhcpMessage& m, double now) {
    if (m.op != BOOTREQUEST) return std::nullopt;

    if (!m.type()) {                                  // plain BOOTP (RFC 951): one request, one reply
        auto ip = pick(m, now);
        if (!ip) return std::nullopt;
        leases_[*ip] = Lease{m.chaddr, *ip, now + cfg_.lease_seconds, true};
        DhcpMessage r = reply_base(m, DhcpType::ACK);
        r.options.clear();
        r.has_cookie = false;
        r.yiaddr = *ip;
        return r;
    }

    switch (*m.type()) {
        case DhcpType::DISCOVER: {
            auto ip = pick(m, now);
            if (!ip) return std::nullopt;            // pool empty: stay silent, another server may answer
            leases_[*ip] = Lease{m.chaddr, *ip, now + cfg_.offer_hold_seconds, false};
            DhcpMessage r = reply_base(m, DhcpType::OFFER);
            r.yiaddr = *ip;
            fill_options(r, cfg_.lease_seconds);
            return r;
        }
        case DhcpType::REQUEST: {
            auto sid = m.opt_ip(OPT_SERVER_ID);
            if (sid && *sid != cfg_.server_ip) {      // client chose another server: drop our offer
                for (auto it = leases_.begin(); it != leases_.end();)
                    it = (it->second.mac == m.chaddr && !it->second.bound) ? leases_.erase(it) : std::next(it);
                return std::nullopt;
            }
            Ipv4Addr want = 0;
            if (auto rq = m.opt_ip(OPT_REQUESTED_IP)) want = *rq;
            else want = m.ciaddr;                     // renewing / rebinding
            if (want && is_free(want, m.chaddr, now)) {
                leases_[want] = Lease{m.chaddr, want, now + cfg_.lease_seconds, true};
                DhcpMessage r = reply_base(m, DhcpType::ACK);
                r.yiaddr = want;
                fill_options(r, cfg_.lease_seconds);
                return r;
            }
            DhcpMessage r = reply_base(m, DhcpType::NAK);
            r.set(OPT_MESSAGE, to_bytes("requested address not available"));
            return r;
        }
        case DhcpType::RELEASE: {
            auto it = leases_.find(m.ciaddr);
            if (it != leases_.end() && it->second.mac == m.chaddr) leases_.erase(it);
            return std::nullopt;
        }
        case DhcpType::DECLINE: {
            if (auto rq = m.opt_ip(OPT_REQUESTED_IP)) {
                leases_.erase(*rq);
                declined_[*rq] = now + 300;           // someone else is using it: quarantine
            }
            return std::nullopt;
        }
        case DhcpType::INFORM: {                      // client has an address, wants options only
            DhcpMessage r = reply_base(m, DhcpType::ACK);
            fill_options(r, 0);
            return r;
        }
        default: return std::nullopt;
    }
}

size_t DhcpServer::free_addresses(double now) const {
    size_t n = 0;
    for (Ipv4Addr ip = cfg_.pool_first; ip <= cfg_.pool_last; ++ip) {
        auto it = leases_.find(ip);
        bool taken = it != leases_.end() && it->second.expires > now;
        auto d = declined_.find(ip);
        if (d != declined_.end() && d->second > now) taken = true;
        if (!taken) ++n;
    }
    return n;
}

std::vector<Lease> DhcpServer::leases(double now) const {
    std::vector<Lease> v;
    for (const auto& kv : leases_)
        if (kv.second.expires > now) v.push_back(kv.second);
    return v;
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------
DhcpClient::DhcpClient(MacAddr mac, uint32_t xid_seed) : mac_(mac), xid_(xid_seed) {}

DhcpMessage DhcpClient::base(DhcpType t) const {
    DhcpMessage m;
    m.op = BOOTREQUEST;
    m.xid = xid_;
    m.chaddr = mac_;
    m.set_type(t);
    return m;
}

DhcpMessage DhcpClient::start(double now) {
    ++xid_;
    started_ = now;
    state_ = DhcpState::SELECTING;
    ip_ = server_ = 0;
    DhcpMessage m = base(DhcpType::DISCOVER);
    m.flags = 0x8000;      // we cannot receive unicast before we have an address
    m.set(OPT_PARAM_REQUEST, Bytes{OPT_SUBNET_MASK, OPT_ROUTER, OPT_DNS, OPT_LEASE_TIME, OPT_T1, OPT_T2});
    return m;
}

std::optional<DhcpMessage> DhcpClient::on_message(const DhcpMessage& m, double now) {
    if (m.op != BOOTREPLY || m.xid != xid_ || m.chaddr != mac_ || !m.type()) return std::nullopt;
    DhcpType t = *m.type();
    if (state_ == DhcpState::SELECTING && t == DhcpType::OFFER) {
        server_ = m.opt_ip(OPT_SERVER_ID).value_or(m.siaddr);
        DhcpMessage r = base(DhcpType::REQUEST);
        r.flags = 0x8000;
        r.set_ip(OPT_REQUESTED_IP, m.yiaddr);
        r.set_ip(OPT_SERVER_ID, server_);
        ip_ = m.yiaddr;         // tentative, confirmed by the ACK
        state_ = DhcpState::REQUESTING;
        return r;
    }
    bool awaiting_ack = state_ == DhcpState::REQUESTING || state_ == DhcpState::RENEWING || state_ == DhcpState::REBINDING;
    if (awaiting_ack && t == DhcpType::ACK) {
        ip_ = m.yiaddr;
        server_ = m.opt_ip(OPT_SERVER_ID).value_or(server_);
        lease_ = m.opt_u32(OPT_LEASE_TIME).value_or(3600);
        uint32_t t1 = m.opt_u32(OPT_T1).value_or(lease_ / 2);
        uint32_t t2 = m.opt_u32(OPT_T2).value_or(uint32_t(uint64_t(lease_) * 7 / 8));
        t1_at_ = now + t1;
        t2_at_ = now + t2;
        expire_at_ = now + lease_;
        state_ = DhcpState::BOUND;
        return std::nullopt;
    }
    if (awaiting_ack && t == DhcpType::NAK) {
        state_ = DhcpState::INIT;
        ip_ = server_ = 0;
    }
    return std::nullopt;
}

std::optional<DhcpMessage> DhcpClient::on_timer(double now) {
    if (state_ == DhcpState::BOUND && now >= t1_at_) {          // renew with the server that gave the lease (unicast)
        ++xid_;
        state_ = DhcpState::RENEWING;
        DhcpMessage r = base(DhcpType::REQUEST);
        r.ciaddr = ip_;
        return r;
    }
    if (state_ == DhcpState::RENEWING && now >= t2_at_) {       // server silent: ask anyone (broadcast)
        ++xid_;
        state_ = DhcpState::REBINDING;
        DhcpMessage r = base(DhcpType::REQUEST);
        r.ciaddr = ip_;
        return r;
    }
    if ((state_ == DhcpState::REBINDING || state_ == DhcpState::RENEWING) && now >= expire_at_) {
        state_ = DhcpState::INIT;                               // lease gone: stop using the address
        ip_ = server_ = 0;
    }
    return std::nullopt;
}

std::optional<DhcpMessage> DhcpClient::release() {
    if (state_ != DhcpState::BOUND && state_ != DhcpState::RENEWING && state_ != DhcpState::REBINDING) return std::nullopt;
    ++xid_;
    DhcpMessage r = base(DhcpType::RELEASE);
    r.ciaddr = ip_;
    r.set_ip(OPT_SERVER_ID, server_);
    state_ = DhcpState::INIT;
    ip_ = server_ = 0;
    return r;
}

} // namespace netproto::network
