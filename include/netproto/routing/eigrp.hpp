#pragma once
// ============================================================================
// eigrp.hpp - DUAL, the Diffusing Update Algorithm behind EIGRP (RFC 7868;
// Garcia-Luna-Aceves 1993). Per destination, router R keeps for every neighbour N
//
//     RD(N)  reported distance : N's own distance to the destination
//     total  = cost(R,N) + RD(N): R's distance through N
//     FD     feasible distance : the lowest distance R has had since it last was Passive
//
//   successor           the neighbour with the least total (its total = the route's distance)
//   feasibility cond.   a neighbour is a FEASIBLE SUCCESSOR if RD(N) < FD
//                       (it is strictly closer to the destination than I ever was,
//                       so its path cannot run through me: loop-free)
//
// When the successor is lost R switches at once to a feasible successor and stays
// Passive: no messages. With none left it goes Active: it sends QUERYs to all
// neighbours and waits for every REPLY before choosing again (a diffusing computation).
// Metrics here are plain link costs; real EIGRP uses bandwidth + delay.
// ============================================================================

#include "netproto/core/args.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/routing/topology.hpp"

#include <map>
#include <set>
#include <vector>

namespace netproto::routing {

constexpr int EIGRP_INF = 1 << 20;

struct EigrpNeighborView {
    int neighbor = -1;
    int link_cost = 0;
    int reported = EIGRP_INF;     // RD
    int total = EIGRP_INF;        // link_cost + RD
    bool successor = false;
    bool feasible = false;        // RD < FD (successors satisfy it too)
};

// Steady-state view of `router` for destination `dest`, computed from shortest
// paths (each neighbour reports its own shortest distance). fd_out = FD of router.
std::vector<EigrpNeighborView> eigrp_analyze(const Topology& topo, int dest, int router, int* fd_out = nullptr);

class EigrpNetwork {
public:
    EigrpNetwork(const Topology& topo, int dest, bool verbose = false);

    void start();                             // the destination announces itself
    void run() { sim_.run(); }
    void fail_link(int a, int b);
    void set_verbose(bool v) { verbose_ = v; }

    int dist(int r) const { return n_[size_t(r)].dist; }
    int fd(int r) const { return n_[size_t(r)].fd; }
    int successor(int r) const { return n_[size_t(r)].succ; }
    bool active(int r) const { return n_[size_t(r)].active; }
    std::vector<EigrpNeighborView> table(int r) const;
    uint64_t queries() const { return queries_; }
    uint64_t replies() const { return replies_; }
    uint64_t updates() const { return updates_; }
    uint64_t local_computations() const { return local_; }
    uint64_t active_episodes() const { return episodes_; }
    const Topology& topology() const { return topo_; }

private:
    struct Node {
        std::map<int, int> rd;        // neighbour -> reported distance
        std::map<int, int> cost;      // neighbour -> link cost (alive links only)
        int dist = EIGRP_INF, fd = EIGRP_INF, succ = -1;
        bool active = false;
        std::set<int> awaiting;
        std::vector<int> deferred;    // queries from the old successor, answered when Passive again
    };
    enum class Kind { Update, Query, Reply };
    void send(int from, int to, Kind k, int value);
    void deliver(int to, int from, Kind k, int value);
    void compute(int r);
    void finish_active(int r);
    void broadcast(int r, Kind k, int value);
    void log(int r, const std::string& s) const;

    Topology topo_;
    int dest_;
    bool verbose_;
    Simulator sim_;
    std::vector<Node> n_;
    uint64_t queries_ = 0, replies_ = 0, updates_ = 0, local_ = 0, episodes_ = 0;
};

int eigrp_demo(const Args& args);

} // namespace netproto::routing
