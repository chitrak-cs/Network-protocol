// ============================================================================
// bridge.cpp - learning bridge: MAC table, flooding, filtering, ageing
// ============================================================================

#include "netproto/link/bridge.hpp"

namespace netproto::link {

namespace {
bool is_group(const MacAddr& m) { return (m[0] & 1) != 0; }   // broadcast and multicast
}

const char* LearningBridge::kind_name(Kind k) {
    switch (k) {
    case Kind::DROP: return "drop";
    case Kind::FLOOD: return "flood";
    case Kind::FORWARD: return "forward";
    case Kind::FILTER: return "filter";
    }
    return "?";
}

void LearningBridge::set_port_state(int port, BridgePortState s) {
    state_.at(size_t(port)) = s;
    if (s == BridgePortState::BLOCKING) flush_port(port);
}

void LearningBridge::flush_port(int port) {
    for (auto it = table_.begin(); it != table_.end();) {
        if (it->second.port == port) it = table_.erase(it);
        else ++it;
    }
}

void LearningBridge::age(double now) {
    for (auto it = table_.begin(); it != table_.end();) {
        if (now - it->second.last_seen >= ageing_) {
            ++aged_out;
            it = table_.erase(it);
        } else {
            ++it;
        }
    }
}

LearningBridge::Decision LearningBridge::process(int in_port, const MacAddr& dst, const MacAddr& src, double now) {
    Decision d;
    BridgePortState in_state = state_.at(size_t(in_port));
    if (in_state == BridgePortState::BLOCKING) {
        ++dropped;
        return d;                                   // DROP
    }
    age(now);
    if (!is_group(src)) {
        auto it = table_.find(src);
        if (it == table_.end()) ++learned;
        else if (it->second.port != in_port) ++moved;   // the station was moved to another port
        table_[src] = Slot{in_port, now};
    }
    if (in_state == BridgePortState::LEARNING) {
        ++dropped;
        return d;                                   // learned, but not forwarded yet
    }
    auto hit = is_group(dst) ? table_.end() : table_.find(dst);
    if (hit == table_.end()) {
        d.kind = Kind::FLOOD;
        for (int p = 0; p < ports_; ++p)
            if (p != in_port && state_[size_t(p)] == BridgePortState::FORWARDING) d.out_ports.push_back(p);
        ++flooded;
    } else if (hit->second.port == in_port) {
        d.kind = Kind::FILTER;
        ++filtered;
    } else {
        d.kind = Kind::FORWARD;
        if (state_[size_t(hit->second.port)] == BridgePortState::FORWARDING) d.out_ports.push_back(hit->second.port);
        ++forwarded;
    }
    return d;
}

std::vector<LearningBridge::Entry> LearningBridge::table(double now) const {
    std::vector<Entry> v;
    for (const auto& [mac, s] : table_)
        if (now - s.last_seen < ageing_) v.push_back({mac, s.port, now - s.last_seen});
    return v;
}

} // namespace netproto::link
