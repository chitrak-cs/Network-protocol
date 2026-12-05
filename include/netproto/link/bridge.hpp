#pragma once
// ============================================================================
// bridge.hpp - transparent learning bridge / switch (IEEE 802.1D section 7)
//
// For every frame that arrives on a port the bridge
//   1. learns:    "source MAC S is reachable through this port" (and notes the time)
//   2. decides:   look up the destination MAC
//        unknown unicast, broadcast, multicast -> FLOOD  (every other forwarding port)
//        known on another port                 -> FORWARD (that port only)
//        known on the arrival port             -> FILTER  (already delivered on that segment)
//   3. ages:      an entry that has not been refreshed for `ageing` seconds is forgotten
//                 (default 300 s), so a host that moved or went away is relearned
// Port states (Blocking / Learning / Forwarding) come from the Spanning Tree Protocol:
// a blocking port neither learns nor forwards, a learning port learns but does not forward.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <map>
#include <vector>

namespace netproto::link {

enum class BridgePortState { BLOCKING, LEARNING, FORWARDING };

class LearningBridge {
public:
    enum class Kind { DROP, FLOOD, FORWARD, FILTER };
    struct Decision {
        Kind kind = Kind::DROP;
        std::vector<int> out_ports;
    };
    struct Entry {
        MacAddr mac;
        int port;
        double age;   // seconds since last seen
    };

    explicit LearningBridge(int ports, double ageing_time = 300.0) : ports_(ports), ageing_(ageing_time),
        state_(size_t(ports), BridgePortState::FORWARDING) {}

    Decision process(int in_port, const MacAddr& dst, const MacAddr& src, double now);
    void set_port_state(int port, BridgePortState s);
    BridgePortState port_state(int port) const { return state_.at(size_t(port)); }
    // Drops entries older than the ageing time.
    void age(double now);
    // Live entries sorted by MAC address.
    std::vector<Entry> table(double now) const;
    void flush_port(int port);           // forget everything learned on a port (topology change)
    void clear() { table_.clear(); }

    int ports() const { return ports_; }
    double ageing_time() const { return ageing_; }
    static const char* kind_name(Kind k);

    // counters
    long learned = 0, moved = 0, flooded = 0, forwarded = 0, filtered = 0, dropped = 0, aged_out = 0;

private:
    struct Slot { int port; double last_seen; };
    int ports_;
    double ageing_;
    std::vector<BridgePortState> state_;
    std::map<MacAddr, Slot> table_;
};

} // namespace netproto::link
