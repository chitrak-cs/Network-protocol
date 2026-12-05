#pragma once
// ============================================================================
// dv.hpp - distance-vector routing (Bellman-Ford), the idea behind RIP
//
// Each router keeps cost + next hop per destination and periodically tells its
// neighbours its whole vector. On receiving a vector from neighbour n over a
// link of cost c:  cost(d) = min(cost(d), c + n.cost(d)); a route whose next
// hop is n is always updated (even if worse), because n is the authority on it.
// That rule is what makes bad news travel slowly: count-to-infinity.
//
//   split horizon   : do not advertise a route back to the neighbour it came from
//   poison reverse  : advertise it back, but with cost infinity
//
// "Infinity" is 16, as in RIP (RFC 2453).
// ============================================================================

#include "netproto/core/args.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/routing/topology.hpp"

#include <vector>

namespace netproto::routing {

constexpr int DV_INF = 16;

enum class DvMode { Plain, SplitHorizon, PoisonReverse };

struct DvRoute {
    int cost = DV_INF;
    int next = -1;      // neighbour id, -1 when unreachable (or the router itself)
};

class DvNetwork {
public:
    DvNetwork(const Topology& topo, DvMode mode);

    // One round: every router, in id order, sends its vector to each neighbour,
    // which processes it at once (this staggering gives the textbook count-to-infinity
    // sequence). Returns true if any table changed.
    bool round();
    // Runs rounds until one changes nothing or max_rounds is reached; returns the
    // number of rounds that changed something.
    int converge(int max_rounds = 100);
    // The link goes down: both end routers invalidate routes that used it.
    void break_link(int a, int b);

    const DvRoute& route(int router, int dest) const { return table_[size_t(router)][size_t(dest)]; }
    // Largest finite cost router ever held for dest (to measure count-to-infinity).
    int max_finite_cost(int router, int dest) const { return max_seen_[size_t(router)][size_t(dest)]; }
    int rounds() const { return rounds_; }
    const Topology& topology() const { return topo_; }
    DvMode mode() const { return mode_; }

    std::string table_string() const;   // rows = routers, cells = "cost/next"

private:
    void send_vector(int from, int to);
    bool process(int router, int from, const std::vector<int>& vec);
    void note(int router, int dest);

    Topology topo_;
    DvMode mode_;
    Simulator sim_;
    std::vector<std::vector<DvRoute>> table_;
    std::vector<std::vector<int>> max_seen_;
    int rounds_ = 0;
    bool changed_ = false;
};

int dv_demo(const Args& args);

} // namespace netproto::routing
