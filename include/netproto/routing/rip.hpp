#pragma once
// ============================================================================
// rip.hpp - RIP version 2 (RFC 2453): message format and router behaviour
//
//  0                   1                   2                   3
//  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
// +---------------+---------------+-------------------------------+
// |  command (1)  |  version (2)  |        must be zero           |
// +---------------+---------------+-------------------------------+
// |  address family (2 = IP)      |        route tag              |   \  1..25
// |                       IP address                              |    \ entries
// |                       subnet mask                             |    / of 20
// |                       next hop                                |   /  bytes
// |                       metric (1..16)                          |  /
// +---------------------------------------------------------------+
//
// Metric = hop count, 16 = infinity. A router advertises every route every
// "update" seconds (30 in the RFC). A route not refreshed for "timeout" seconds
// (180) gets metric 16 and a garbage-collection timer ("gc", 120); when that
// ends the route is deleted. Split horizon with poisoned reverse is used.
// RIP rides on UDP port 520; the real mode here uses ephemeral ports on 127.0.0.1.
// ============================================================================

#include "netproto/core/args.hpp"
#include "netproto/core/bytes.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/routing/topology.hpp"

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace netproto::routing {

constexpr int RIP_INFINITY = 16;
constexpr size_t RIP_MAX_ENTRIES = 25;
constexpr uint8_t RIP_REQUEST = 1, RIP_RESPONSE = 2;
constexpr uint16_t RIP_AF_INET = 2;

struct RipEntry {
    uint16_t afi = RIP_AF_INET;
    uint16_t tag = 0;
    Ipv4Addr addr = 0;
    Ipv4Addr mask = 0;
    Ipv4Addr next_hop = 0;      // 0 = "route through the sender"
    uint32_t metric = 1;
    bool operator==(const RipEntry& o) const {
        return afi == o.afi && tag == o.tag && addr == o.addr && mask == o.mask && next_hop == o.next_hop && metric == o.metric;
    }
};

struct RipMessage {
    uint8_t command = RIP_RESPONSE;
    uint8_t version = 2;
    std::vector<RipEntry> entries;

    Bytes encode() const;
    // Fails (false + err) on a short/odd length, bad command/version, more than 25 entries
    // or a metric outside 1..16 in a response.
    static bool decode(const Bytes& wire, RipMessage& out, std::string& err);
    // A request for the whole table: one entry, AFI 0, metric 16.
    static RipMessage whole_table_request();
    bool is_whole_table_request() const;
};

inline bool rip_is_infinity(uint32_t metric) { return metric >= RIP_INFINITY; }

struct RipTimers {
    double update = 30, timeout = 180, gc = 120;
    static RipTimers scaled(double divisor) { return {30 / divisor, 180 / divisor, 120 / divisor}; }
};

struct RipRoute {
    Ipv4Addr prefix = 0, mask = 0;
    int metric = 1;
    int via = -1;              // neighbour id; -1 for a directly connected network
    Ipv4Addr next_hop = 0;
    double last_heard = 0;
    bool gc = false;           // metric 16, waiting to be deleted
    double gc_start = 0;
    bool changed = false;      // goes into the next triggered update
};

// The protocol state of one router. Time is passed in, so the same class runs
// under the simulator and in real threads.
class RipNode {
public:
    using Log = std::function<void(const std::string&)>;
    RipNode(int id, std::string name, Ipv4Addr own_net, Ipv4Addr mask, RipTimers timers, Log log = nullptr)
        : id_(id), name_(std::move(name)), timers_(timers), log_(std::move(log)) {
        RipRoute r;
        r.prefix = own_net;
        r.mask = mask;
        r.metric = 1;
        routes_[key(own_net, mask)] = r;
    }

    // The response to send to `neighbor` (split horizon with poisoned reverse),
    // cut into messages of at most 25 entries. changed_only = triggered update.
    std::vector<RipMessage> make_response(int neighbor, bool changed_only) const;
    // Processes a response from `from`; returns true if the table changed.
    bool on_response(int from, Ipv4Addr from_addr, const RipMessage& msg, double now);
    // Runs the timeout and garbage-collection timers; returns true if anything changed.
    bool tick(double now);
    void clear_changed();
    bool has_changed() const;

    int id() const { return id_; }
    const std::string& name() const { return name_; }
    const std::map<uint64_t, RipRoute>& routes() const { return routes_; }
    const RipRoute* find(Ipv4Addr prefix, Ipv4Addr mask) const;
    const RipTimers& timers() const { return timers_; }
    std::string table_string(const Topology& topo) const;

private:
    static uint64_t key(Ipv4Addr p, Ipv4Addr m) { return (uint64_t(p) << 32) | m; }
    void log(const std::string& s) const { if (log_) log_(s); }
    int id_;
    std::string name_;
    RipTimers timers_;
    Log log_;
    std::map<uint64_t, RipRoute> routes_;
};

// Addresses used by the demos: router i owns 10.(i+1).0.0/24 and has address 192.168.0.(i+1).
Ipv4Addr rip_network_of(int router);
Ipv4Addr rip_address_of(int router);
constexpr Ipv4Addr RIP_MASK24 = 0xffffff00u;

// Routers on the simulator, exchanging encoded RIP datagrams.
class RipSim {
public:
    RipSim(const Topology& topo, RipTimers timers, uint64_t seed, int log_router = -1);   // -1 = log all routers, -2 = none
    void start();
    void kill_router(int r);                    // stops sending, ignores input
    void run(double until) { sim_.run(until); }
    double now() const { return sim_.now(); }
    Simulator& sim() { return sim_; }
    const RipNode& node(int r) const { return *nodes_[size_t(r)]; }
    uint64_t datagrams() const { return datagrams_; }

private:
    void send_update(int r, bool triggered);
    void deliver(int to, int from, const Bytes& wire);
    void after_change(int r);

    Topology topo_;
    RipTimers timers_;
    Simulator sim_;
    Rng rng_;
    int log_router_;
    std::vector<std::unique_ptr<RipNode>> nodes_;
    std::vector<bool> dead_, trig_pending_;
    uint64_t datagrams_ = 0;
};

int rip_demo(const Args& args);

} // namespace netproto::routing
