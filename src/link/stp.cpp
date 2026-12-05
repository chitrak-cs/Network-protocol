// ============================================================================
// stp.cpp - IEEE 802.1D Spanning Tree: BPDU codec and the bridge state machines
// ============================================================================

#include "netproto/link/stp.hpp"

#include "netproto/core/console.hpp"
#include "netproto/link/ethernet.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace netproto::link {

// ---- identifiers and BPDU codec ------------------------------------------------

uint64_t BridgeId::value() const {
    uint64_t v = uint64_t(priority) << 48;
    for (int i = 0; i < 6; ++i) v |= uint64_t(mac[size_t(i)]) << (8 * (5 - i));
    return v;
}

std::string BridgeId::str() const {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "%04x.", priority);
    return buf + mac_to_string(mac);
}

namespace {
void put_bridge_id(ByteWriter& w, const BridgeId& id) { w.u16(id.priority).bytes(id.mac.data(), 6); }
BridgeId get_bridge_id(ByteReader& r) {
    BridgeId id;
    id.priority = r.u16();
    Bytes m = r.bytes(6);
    if (m.size() == 6) std::copy(m.begin(), m.end(), id.mac.begin());
    return id;
}
uint16_t to_256ths(double s) { return uint16_t(std::lround(s * 256.0)); }
BridgeId id_from_value(uint64_t v) {
    BridgeId id;
    id.priority = uint16_t(v >> 48);
    for (int i = 0; i < 6; ++i) id.mac[size_t(i)] = uint8_t(v >> (8 * (5 - i)));
    return id;
}
} // namespace

Bytes bpdu_encode(const Bpdu& b) {
    ByteWriter w(35);
    w.u16(0x0000).u8(0x00);                 // protocol identifier 0 (STP), version 0
    if (b.tcn) return w.u8(0x80).take();    // TCN BPDU: 4 bytes
    w.u8(0x00).u8(b.flags);
    put_bridge_id(w, b.root);
    w.u32(b.root_cost);
    put_bridge_id(w, b.bridge);
    w.u16(b.port_id).u16(to_256ths(b.message_age)).u16(to_256ths(b.max_age)).u16(to_256ths(b.hello_time)).u16(to_256ths(b.forward_delay));
    return w.take();
}

std::optional<Bpdu> bpdu_decode(const Bytes& p) {
    if (p.size() < 4) return std::nullopt;
    ByteReader r(p);
    if (r.u16() != 0 || r.u8() != 0) return std::nullopt;
    uint8_t type = r.u8();
    Bpdu b;
    if (type == 0x80) {
        b.tcn = true;
        return b;
    }
    if (type != 0x00 || p.size() < 35) return std::nullopt;
    b.flags = r.u8();
    b.root = get_bridge_id(r);
    b.root_cost = r.u32();
    b.bridge = get_bridge_id(r);
    b.port_id = r.u16();
    b.message_age = r.u16() / 256.0;
    b.max_age = r.u16() / 256.0;
    b.hello_time = r.u16() / 256.0;
    b.forward_delay = r.u16() / 256.0;
    if (!r.ok()) return std::nullopt;
    return b;
}

Bytes bpdu_frame(const MacAddr& src, const Bpdu& b) {
    auto f = eth8023_encode(STP_MULTICAST, src, 0x42, 0x42, 0x03, bpdu_encode(b), false);
    return f ? *f : Bytes{};
}

const char* stp_role_name(StpRole r) {
    switch (r) {
    case StpRole::DISABLED: return "disabled";
    case StpRole::ROOT: return "root";
    case StpRole::DESIGNATED: return "designated";
    case StpRole::ALTERNATE: return "alternate";
    }
    return "?";
}

const char* stp_state_name(StpState s) {
    switch (s) {
    case StpState::DISABLED: return "disabled";
    case StpState::BLOCKING: return "blocking";
    case StpState::LISTENING: return "listening";
    case StpState::LEARNING: return "learning";
    case StpState::FORWARDING: return "forwarding";
    }
    return "?";
}

// ---- topology ----------------------------------------------------------------------

int StpNetwork::add_bridge(uint16_t priority, const MacAddr& mac) {
    Bridge b;
    b.id.priority = priority;
    b.id.mac = mac;
    b.root = b.id.value();
    bridges_.push_back(std::move(b));
    return int(bridges_.size()) - 1;
}

int StpNetwork::add_link(int a, int b, uint32_t cost) {
    Link l{a, int(bridges_.at(size_t(a)).ports.size()), b, int(bridges_.at(size_t(b)).ports.size()), cost, true};
    int idx = int(links_.size());
    for (int end = 0; end < 2; ++end) {
        Bridge& br = bridges_[size_t(end == 0 ? a : b)];
        Port p;
        p.link = idx;
        p.id = uint16_t(0x8000 | (br.ports.size() + 1));   // priority 128, port number
        p.cost = cost;
        br.ports.push_back(p);
    }
    links_.push_back(l);
    return idx;
}

std::string StpNetwork::link_name(int link) const {
    const Link& l = links_.at(size_t(link));
    return "B" + std::to_string(l.a) + "-B" + std::to_string(l.b);
}

void StpNetwork::start() {
    if (started_) return;
    started_ = true;
    for (size_t b = 0; b < bridges_.size(); ++b) {
        recompute(int(b));
        sim_.schedule(0.001 * double(b), [this, b] { hello(int(b)); });
    }
}

// Priority vector this bridge would advertise on port p if it were the designated bridge.
StpNetwork::Pri StpNetwork::designated_pri(int b, int p) const {
    const Bridge& br = bridges_[size_t(b)];
    return Pri{br.root, br.root_cost, br.id.value(), br.ports[size_t(p)].id};
}

BridgeId StpNetwork::believed_root(int b) const { return id_from_value(bridges_.at(size_t(b)).root); }

// ---- role election ------------------------------------------------------------------

void StpNetwork::recompute(int bi) {
    Bridge& br = bridges_[size_t(bi)];
    uint64_t self = br.id.value();

    // Root election: the best path is the lowest (root, cost via this port, sender, sender port, our port).
    int best = -1;
    Pri best_pri;
    uint16_t best_local = 0;
    for (size_t p = 0; p < br.ports.size(); ++p) {
        const Port& pt = br.ports[p];
        if (!pt.up || !pt.has_info || pt.info.bridge == self) continue;
        Pri cand{pt.info.root, pt.info.cost + pt.cost, pt.info.bridge, pt.info.port};
        if (best < 0 || cand < best_pri || (!(best_pri < cand) && pt.id < best_local)) {
            best = int(p);
            best_pri = cand;
            best_local = pt.id;
        }
    }
    if (best >= 0 && best_pri.root < self) {
        br.root = best_pri.root;
        br.root_cost = best_pri.cost;
        br.root_port = best;
    } else {
        br.root = self;
        br.root_cost = 0;
        br.root_port = -1;
    }

    // Port roles.
    for (size_t p = 0; p < br.ports.size(); ++p) {
        Port& pt = br.ports[p];
        StpRole role;
        if (!pt.up) role = StpRole::DISABLED;
        else if (int(p) == br.root_port) role = StpRole::ROOT;
        else if (!pt.has_info || designated_pri(bi, int(p)) < pt.info) role = StpRole::DESIGNATED;
        else role = StpRole::ALTERNATE;
        set_role(bi, int(p), role);
    }
}

void StpNetwork::set_role(int bi, int pi, StpRole role) {
    Port& pt = bridges_[size_t(bi)].ports[size_t(pi)];
    if (pt.role == role) return;
    StpRole old = pt.role;
    pt.role = role;
    if (started_)
        sim_.trace("B" + std::to_string(bi), "port " + std::to_string(pi + 1) + " (" + link_name(pt.link) + ") " +
                                                 stp_role_name(old) + " -> " + stp_role_name(role));
    auto stop_timer = [&] {
        if (pt.has_timer) sim_.cancel(pt.timer);
        pt.has_timer = false;
    };
    switch (role) {
    case StpRole::DISABLED:
        stop_timer();
        pt.state = StpState::DISABLED;
        break;
    case StpRole::ALTERNATE:
        stop_timer();
        pt.state = StpState::BLOCKING;
        break;
    case StpRole::ROOT:
    case StpRole::DESIGNATED:
        // Never forward at once: walk Listening -> Learning -> Forwarding so that a loop that
        // exists only while the tree is still converging has time to be cut. A port that is
        // already on its way (root <-> designated) keeps its timer.
        if (pt.state == StpState::BLOCKING || pt.state == StpState::DISABLED)
            advance_state(bi, pi, StpState::LISTENING);
        break;
    }
}

void StpNetwork::advance_state(int bi, int pi, StpState next) {
    Port& pt = bridges_[size_t(bi)].ports[size_t(pi)];
    pt.state = next;
    pt.has_timer = false;
    if (started_)
        sim_.trace("B" + std::to_string(bi), "port " + std::to_string(pi + 1) + " is now " + stp_state_name(next));
    if (next == StpState::LISTENING || next == StpState::LEARNING) {
        StpState after = next == StpState::LISTENING ? StpState::LEARNING : StpState::FORWARDING;
        pt.has_timer = true;
        pt.timer = sim_.schedule(cfg_.forward_delay, [this, bi, pi, after] { advance_state(bi, pi, after); });
    }
}

// ---- BPDU transmission and reception --------------------------------------------------

void StpNetwork::hello(int bi) {
    Bridge& br = bridges_[size_t(bi)];
    if (br.root == br.id.value())   // only the root originates BPDUs; the others relay them
        for (size_t p = 0; p < br.ports.size(); ++p)
            if (br.ports[p].up && br.ports[p].role == StpRole::DESIGNATED) send_config(bi, int(p), 0.0);
    sim_.schedule(cfg_.hello_time, [this, bi] { hello(bi); });
}

void StpNetwork::send_config(int bi, int pi, double message_age) {
    const Bridge& br = bridges_[size_t(bi)];
    Bpdu b;
    b.root = id_from_value(br.root);
    b.root_cost = br.root_cost;
    b.bridge = br.id;
    b.port_id = br.ports[size_t(pi)].id;
    b.message_age = message_age;
    b.max_age = cfg_.max_age;
    b.hello_time = cfg_.hello_time;
    b.forward_delay = cfg_.forward_delay;
    send_bpdu(bi, pi, b);
}

void StpNetwork::send_bpdu(int bi, int pi, const Bpdu& bpdu) {
    const Port& pt = bridges_[size_t(bi)].ports[size_t(pi)];
    if (!pt.up || !links_[size_t(pt.link)].up) return;
    MacAddr src = bridges_[size_t(bi)].id.mac;
    src[5] = uint8_t(src[5] + pi + 1);   // per-port source address
    Bytes frame = bpdu_frame(src, bpdu);
    ++bpdus_sent_;
    if (pcap_) pcap_->write(frame, sim_.now());
    if (verbose_)
        sim_.trace("B" + std::to_string(bi), "tx BPDU on port " + std::to_string(pi + 1) + ": root " +
                                                 bpdu.root.str() + " cost " + std::to_string(bpdu.root_cost) + " age " +
                                                 fmt(bpdu.message_age, 0));
    const Link& l = links_[size_t(pt.link)];
    int peer = l.a == bi ? l.b : l.a;
    int peer_port = l.a == bi ? l.pb : l.pa;
    int link = pt.link;
    sim_.schedule(cfg_.link_delay, [this, peer, peer_port, frame, link] {
        if (links_[size_t(link)].up) receive(peer, peer_port, frame);
    });
}

void StpNetwork::receive(int bi, int pi, const Bytes& frame) {
    auto eth = eth_decode(frame, false);
    if (!eth || !eth->is_8023 || eth->dsap != 0x42 || eth->ssap != 0x42) return;
    auto bpdu = bpdu_decode(eth->payload);
    if (!bpdu || bpdu->tcn) return;
    Bridge& br = bridges_[size_t(bi)];
    Port& pt = br.ports[size_t(pi)];
    if (!pt.up) return;

    Pri rcv{bpdu->root.value(), bpdu->root_cost, bpdu->bridge.value(), bpdu->port_id};
    bool same_sender = pt.has_info && pt.info.bridge == rcv.bridge && pt.info.port == rcv.port;
    if (!pt.has_info || rcv < pt.info || same_sender) {
        pt.has_info = true;
        pt.info = rcv;
        pt.info_msg_age = bpdu->message_age;
        uint64_t seq = ++pt.info_seq;
        double life = std::max(1.0, cfg_.max_age - bpdu->message_age);
        // If the neighbour stops refreshing this information it must not live for ever.
        sim_.schedule(life, [this, bi, pi, seq] {
            Port& q = bridges_[size_t(bi)].ports[size_t(pi)];
            if (q.info_seq != seq || !q.has_info) return;
            q.has_info = false;
            sim_.trace("B" + std::to_string(bi), "port " + std::to_string(pi + 1) + ": BPDU info aged out (max age)");
            recompute(bi);
        });
        recompute(bi);
        if (br.root_port == pi) {   // news from the root direction: pass it on, one hop older
            for (size_t q = 0; q < br.ports.size(); ++q)
                if (br.ports[q].up && br.ports[q].role == StpRole::DESIGNATED)
                    send_config(bi, int(q), bpdu->message_age + 1.0);
            return;
        }
    }
    // The neighbour's information is worse than what we would offer on a link where we are
    // designated: answer at once so it learns the better root without waiting for a hello.
    if (pt.role == StpRole::DESIGNATED && designated_pri(bi, pi) < rcv) send_config(bi, pi, 0.0);
}

// ---- links and queries -------------------------------------------------------------------

void StpNetwork::set_link_up(int link, bool up) {
    Link& l = links_.at(size_t(link));
    if (l.up == up) return;
    l.up = up;
    sim_.trace("link", link_name(link) + (up ? " restored" : " FAILED"));
    for (auto [b, p] : {std::pair<int, int>{l.a, l.pa}, std::pair<int, int>{l.b, l.pb}}) {
        Port& pt = bridges_[size_t(b)].ports[size_t(p)];
        pt.up = up;
        pt.has_info = false;
        ++pt.info_seq;
    }
    recompute(l.a);
    recompute(l.b);
}

std::vector<StpNetwork::PortInfo> StpNetwork::ports(int b) const {
    std::vector<PortInfo> v;
    for (const Port& p : bridges_.at(size_t(b)).ports) {
        const Link& l = links_[size_t(p.link)];
        v.push_back({p.link, l.a == b ? l.b : l.a, p.role, p.state, p.cost, p.id});
    }
    return v;
}

int StpNetwork::root_bridge() const {
    if (bridges_.empty()) return -1;
    uint64_t r = bridges_[0].root;
    for (const Bridge& b : bridges_)
        if (b.root != r) return -1;
    for (size_t i = 0; i < bridges_.size(); ++i)
        if (bridges_[i].id.value() == r) return int(i);
    return -1;
}

std::vector<int> StpNetwork::blocked_links() const {
    std::vector<int> v;
    for (size_t i = 0; i < links_.size(); ++i) {
        const Link& l = links_[i];
        if (!l.up) continue;
        bool blocked = bridges_[size_t(l.a)].ports[size_t(l.pa)].role == StpRole::ALTERNATE ||
                       bridges_[size_t(l.b)].ports[size_t(l.pb)].role == StpRole::ALTERNATE;
        if (blocked) v.push_back(int(i));
    }
    return v;
}

std::vector<int> StpNetwork::forwarding_links() const {
    std::vector<int> v;
    for (size_t i = 0; i < links_.size(); ++i) {
        const Link& l = links_[i];
        if (!l.up) continue;
        if (bridges_[size_t(l.a)].ports[size_t(l.pa)].state == StpState::FORWARDING &&
            bridges_[size_t(l.b)].ports[size_t(l.pb)].state == StpState::FORWARDING)
            v.push_back(int(i));
    }
    return v;
}

} // namespace netproto::link
