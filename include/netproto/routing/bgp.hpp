#pragma once
// ============================================================================
// bgp.hpp - a toy BGP-4 (RFC 4271): path-vector routing between autonomous systems
//
// A BGP speaker does not advertise a distance but the whole AS_PATH, the list
// of ASes the route has crossed. That gives:
//   * loop prevention: a route whose AS_PATH already contains my AS is rejected
//     (RFC 4271 9.1.2), which is why path vector has no count-to-infinity;
//   * policy: before any comparison, an import policy sets LOCAL_PREF per
//     neighbour (higher wins), so business relationships beat path length.
//
// Decision process (a subset of RFC 4271 9.1.2.2), in order:
//   1. highest LOCAL_PREF   2. shortest AS_PATH   3. lowest neighbour AS number
// Everything else (MED, origin, iBGP, timers, TCP sessions) is left out.
// ============================================================================

#include "netproto/core/args.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/routing/topology.hpp"

#include <map>
#include <string>
#include <vector>

namespace netproto::routing {

struct BgpRoute {
    std::string prefix;
    std::vector<int> as_path;     // nearest AS first; empty for a locally originated route
    int local_pref = 100;
    int from_as = -1;             // neighbour it was learned from, -1 = originated here
};

struct BgpUpdate {
    std::string prefix;
    std::vector<int> as_path;     // as sent: the sender's AS is already prepended
    bool withdraw = false;
};

std::string as_path_string(const std::vector<int>& p);

class BgpSpeaker {
public:
    explicit BgpSpeaker(int asn) : asn_(asn) {}
    int asn() const { return asn_; }

    void set_import_pref(int peer_as, int pref) { import_pref_[peer_as] = pref; }
    void originate(const std::string& prefix);
    void stop_originating(const std::string& prefix);

    // Processes an UPDATE from a neighbour. Returns false when the route was
    // rejected because the AS_PATH contains our own AS (loop); `why` gets the reason.
    bool receive(int from_as, const BgpUpdate& u, std::string* why = nullptr);
    // Re-runs the decision process; returns true if the best route changed.
    bool decide(const std::string& prefix);

    const BgpRoute* best(const std::string& prefix) const;
    std::vector<BgpRoute> candidates(const std::string& prefix) const;
    // True if a is preferred over b; `reason` names the deciding step.
    static bool better(const BgpRoute& a, const BgpRoute& b, std::string* reason = nullptr);
    // What to tell `peer` about prefix now (withdraw when no route); false if nothing changed since last time.
    bool export_to(int peer_as, const std::string& prefix, BgpUpdate& out);

    int loops_rejected() const { return loops_; }

private:
    int asn_;
    std::map<int, int> import_pref_;
    std::map<std::string, std::map<int, BgpRoute>> rib_in_;   // prefix -> neighbour -> route
    std::map<std::string, BgpRoute> loc_rib_;
    std::map<std::string, bool> originated_;
    std::map<int, std::map<std::string, std::string>> rib_out_;   // what each neighbour was last told
    int loops_ = 0;
};

class BgpNetwork {
public:
    // Node i of the topology is AS asn(i): "AS100" gives 100, anything else 64512+i.
    explicit BgpNetwork(const Topology& topo);
    static int asn_of(const std::string& name, int index);

    void set_pref(int node, int peer_node, int pref);
    void originate(int node, const std::string& prefix);
    void withdraw(int node, const std::string& prefix);
    void run() { sim_.run(); }

    const BgpSpeaker& speaker(int node) const { return sp_[size_t(node)]; }
    int asn(int node) const { return asns_[size_t(node)]; }
    uint64_t updates() const { return updates_; }
    const std::vector<std::string>& rejections() const { return rejections_; }
    const Topology& topology() const { return topo_; }

private:
    void advertise(int node, const std::string& prefix);
    void deliver(int to, int from, const BgpUpdate& u);

    Topology topo_;
    Simulator sim_;
    std::vector<int> asns_;
    std::vector<BgpSpeaker> sp_;
    uint64_t updates_ = 0;
    std::vector<std::string> rejections_;
};

int bgp_demo(const Args& args);

} // namespace netproto::routing
