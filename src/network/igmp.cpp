// ============================================================================
// igmp.cpp - IGMPv2 messages and the LAN simulation (RFC 2236)
// ============================================================================

#include "netproto/network/igmp.hpp"

#include "netproto/core/checksum.hpp"

namespace netproto::network {

Bytes encode_igmp(const IgmpMessage& m) {
    ByteWriter w;
    w.u8(m.type).u8(m.max_resp).u16(0).u32(m.group);
    w.patch_u16(2, internet_checksum(w.data()));
    return w.take();
}

bool decode_igmp(const Bytes& wire, IgmpMessage& out, std::string* err) {
    if (wire.size() < 8) {
        if (err) *err = "shorter than 8 bytes";
        return false;
    }
    if (internet_checksum(wire.data(), 8) != 0) {
        if (err) *err = "bad IGMP checksum";
        return false;
    }
    ByteReader r(wire);
    out.type = r.u8();
    out.max_resp = r.u8();
    out.checksum = r.u16();
    out.group = r.u32();
    return true;
}

std::string describe_igmp(const IgmpMessage& m) {
    switch (m.type) {
        case IGMP_QUERY:
            return m.group == 0 ? "general query (max resp " + std::to_string(m.max_resp / 10.0).substr(0, 4) + " s)"
                                : "group-specific query for " + ipv4_to_string(m.group);
        case IGMP_V2_REPORT: return "v2 membership report " + ipv4_to_string(m.group);
        case IGMP_V1_REPORT: return "v1 membership report " + ipv4_to_string(m.group);
        case IGMP_LEAVE: return "leave group " + ipv4_to_string(m.group);
        default: return "type " + std::to_string(m.type);
    }
}

Bytes wrap_igmp(Ipv4Addr src, Ipv4Addr dst, const IgmpMessage& m) {
    Ipv4Packet p;
    p.h.src = src;
    p.h.dst = dst;
    p.h.ttl = 1;                      // never leaves the segment
    p.h.protocol = PROTO_IGMP;
    p.h.tos = 0xc0;                   // internetwork control
    p.h.options = {0x94, 0x04, 0x00, 0x00};   // Router Alert (RFC 2113)
    p.payload = encode_igmp(m);
    return encode_ipv4(p);
}

bool is_multicast(Ipv4Addr a) { return (a >> 28) == 0xe; }

MacAddr multicast_mac(Ipv4Addr g) {
    return MacAddr{0x01, 0x00, 0x5e, uint8_t((g >> 16) & 0x7f), uint8_t(g >> 8), uint8_t(g)};
}

// ---------------------------------------------------------------------------
// LAN simulation
// ---------------------------------------------------------------------------
static constexpr double WIRE_DELAY = 0.0005;

IgmpLan::IgmpLan(Simulator& sim, Rng& rng, int hosts, IgmpParams params)
    : sim_(sim), rng_(rng), params_(params), hosts_(size_t(hosts)) {}

void IgmpLan::transmit(int from, Ipv4Addr src, Ipv4Addr dst, const IgmpMessage& m) {
    Bytes wire = wrap_igmp(src, dst, m);
    if (tap_) tap_(wire, sim_.now());
    sim_.schedule(WIRE_DELAY, [this, from, wire] { deliver(from, wire); });
}

void IgmpLan::deliver(int from, const Bytes& wire) {
    Ipv4Packet p;
    IgmpMessage m;
    if (!decode_ipv4(wire, p) || !decode_igmp(p.payload, m)) return;
    if (from >= 0) router_receive(p, m);                       // the router hears every host
    for (int h = 0; h < int(hosts_.size()); ++h)
        if (h != from) host_receive(h, p, m);                  // hosts hear everyone else (v2 suppression needs it)
}

void IgmpLan::start() { general_query(); }

void IgmpLan::general_query() {
    for (auto it = groups_.begin(); it != groups_.end();) {      // memberships nobody refreshed
        if (it->second < sim_.now()) {
            note("router", "membership of " + ipv4_to_string(it->first) + " timed out, removed");
            it = groups_.erase(it);
        } else {
            ++it;
        }
    }
    IgmpMessage q;
    q.type = IGMP_QUERY;
    q.max_resp = uint8_t(params_.max_resp * 10);
    note("router", "sends " + describe_igmp(q) + " to 224.0.0.1");
    transmit(-1, router_addr(), ALL_HOSTS, q);
    sim_.schedule(params_.query_interval, [this] { general_query(); });
}

void IgmpLan::group_query(Ipv4Addr group, int remaining) {
    if (remaining == 0) return;
    IgmpMessage q;
    q.type = IGMP_QUERY;
    q.max_resp = uint8_t(params_.last_member_interval * 10);
    q.group = group;
    note("router", "sends " + describe_igmp(q));
    transmit(-1, router_addr(), group, q);
    sim_.schedule(params_.last_member_interval, [this, group, remaining] { group_query(group, remaining - 1); });
}

void IgmpLan::host_join(int h, Ipv4Addr group) {
    HostGroup& g = hosts_[size_t(h)].groups[group];
    g.last_reporter = true;
    note("host" + std::to_string(h + 1), "joins " + ipv4_to_string(group));
    // RFC 2236 sends the unsolicited report a second time after a short interval.
    send_report(h, group);
    sim_.schedule(1.0, [this, h, group] {
        if (hosts_[size_t(h)].groups.count(group)) send_report(h, group);
    });
}

void IgmpLan::send_report(int h, Ipv4Addr group) {
    IgmpMessage r;
    r.type = IGMP_V2_REPORT;
    r.group = group;
    HostGroup& g = hosts_[size_t(h)].groups[group];
    g.last_reporter = true;
    g.timer_pending = false;
    ++reports_sent_;
    note("host" + std::to_string(h + 1), "sends " + describe_igmp(r));
    transmit(h, host_addr(h), group, r);
}

void IgmpLan::host_leave(int h, Ipv4Addr group) {
    auto it = hosts_[size_t(h)].groups.find(group);
    if (it == hosts_[size_t(h)].groups.end()) return;
    if (it->second.timer_pending) sim_.cancel(it->second.timer);
    bool was_last = it->second.last_reporter;
    hosts_[size_t(h)].groups.erase(it);
    if (was_last) {
        IgmpMessage l;
        l.type = IGMP_LEAVE;
        l.group = group;
        ++leaves_sent_;
        note("host" + std::to_string(h + 1), "leaves " + ipv4_to_string(group) + ", was last reporter: sends " + describe_igmp(l));
        transmit(h, host_addr(h), ALL_ROUTERS, l);
    } else {
        note("host" + std::to_string(h + 1), "leaves " + ipv4_to_string(group) + " silently (someone else reported last)");
    }
}

void IgmpLan::schedule_report(int h, Ipv4Addr group, double max_delay) {
    HostGroup& g = hosts_[size_t(h)].groups[group];
    double delay = rng_.uniform() * max_delay;
    if (g.timer_pending) {
        // RFC 2236: keep the earlier of the running timer and the new random delay (simplified: keep running one).
        return;
    }
    g.timer_pending = true;
    g.timer = sim_.schedule(delay, [this, h, group] {
        auto it = hosts_[size_t(h)].groups.find(group);
        if (it != hosts_[size_t(h)].groups.end() && it->second.timer_pending) send_report(h, group);
    });
}

void IgmpLan::host_receive(int h, const Ipv4Packet& p, const IgmpMessage& m) {
    (void)p;
    Host& host = hosts_[size_t(h)];
    if (m.type == IGMP_QUERY) {
        double max_delay = m.max_resp / 10.0;
        if (m.group == 0) {
            for (auto& kv : host.groups) schedule_report(h, kv.first, max_delay);
        } else if (host.groups.count(m.group)) {
            schedule_report(h, m.group, max_delay);
        }
    } else if (m.type == IGMP_V2_REPORT || m.type == IGMP_V1_REPORT) {
        auto it = host.groups.find(m.group);
        if (it == host.groups.end()) return;
        it->second.last_reporter = false;          // somebody else reported after us
        if (it->second.timer_pending) {            // suppression
            sim_.cancel(it->second.timer);
            it->second.timer_pending = false;
            ++suppressed_;
            note("host" + std::to_string(h + 1), "heard a report for " + ipv4_to_string(m.group) + ", suppresses its own");
        }
    }
}

void IgmpLan::router_receive(const Ipv4Packet& p, const IgmpMessage& m) {
    (void)p;
    if (m.type == IGMP_V2_REPORT || m.type == IGMP_V1_REPORT) {
        bool fresh = !groups_.count(m.group);
        groups_[m.group] = sim_.now() + params_.membership_timeout();
        last_report_[m.group] = sim_.now();
        if (fresh) note("router", "new member of " + ipv4_to_string(m.group) + ", forwarding enabled for it");
    } else if (m.type == IGMP_LEAVE) {
        if (!groups_.count(m.group)) return;
        double t_leave = sim_.now();
        note("router", "got leave for " + ipv4_to_string(m.group) + ", asking who is left");
        group_query(m.group, params_.robustness);
        Ipv4Addr g = m.group;
        sim_.schedule(params_.robustness * params_.last_member_interval + 0.1, [this, g, t_leave] {
            if (last_report_[g] > t_leave) {
                note("router", "someone still wants " + ipv4_to_string(g) + ", keeps it");
            } else if (groups_.erase(g)) {
                note("router", "no answer, removes " + ipv4_to_string(g));
            }
        });
    }
}

} // namespace netproto::network
