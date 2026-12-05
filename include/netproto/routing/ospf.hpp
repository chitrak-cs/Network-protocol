#pragma once
// ============================================================================
// ospf.hpp - OSPF-lite, a single-area model of OSPFv2 (RFC 2328)
//
// What is kept from the real protocol:
//   * Hello packets every HelloInterval (10 s) listing the neighbours heard;
//     a neighbour silent for RouterDeadInterval (40 s) is declared Down.
//   * The neighbour state machine  Down -> Init -> 2-Way -> Full.
//     Init   : I heard a Hello from you, but it does not list me yet.
//     2-Way  : your Hello lists me: bidirectional communication.
//     Full   : databases synchronised (the real ExStart / Exchange / Loading
//              steps are folded into one "send my whole LSDB" message).
//   * Router-LSAs with sequence numbers, reliable flooding, the LSDB.
//   * SPF (Dijkstra) over the LSDB after every change, with the two-way check.
// Left out: DR/BDR election (all links are point-to-point), areas, LSA aging,
// acknowledgements, checksums.
// ============================================================================

#include "netproto/core/args.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/routing/ls.hpp"
#include "netproto/routing/topology.hpp"

#include <map>
#include <vector>

namespace netproto::routing {

enum class NbrState { Down, Init, TwoWay, Full };
const char* nbr_state_name(NbrState s);

struct OspfNeighbor {
    NbrState state = NbrState::Down;
    double last_hello = 0;
};

struct OspfRouter {
    std::map<int, OspfNeighbor> nbr;
    Lsdb db;
    uint32_t seq = 0;
    bool booted = false;
    bool spf_pending = false;
    int spf_runs = 0;
    SpfResult routes;
};

class OspfNetwork {
public:
    OspfNetwork(const Topology& topo, double hello = 10, double dead = 40, int log_router = -1);   // -1 = log all routers, -2 = none

    void start(double boot_gap = 1.3);        // router i boots at i * boot_gap
    void run(double until) { sim_.run(until); }
    void fail_link(int a, int b);             // the wire goes silent (no notification)

    const OspfRouter& router(int r) const { return rs_[size_t(r)]; }
    const Topology& topology() const { return topo_; }
    bool all_adjacencies_full() const;        // every physical link is Full at both ends
    double now() const { return sim_.now(); }

private:
    struct Hello { int from; std::vector<int> seen; };
    bool link_up(int a, int b) const;
    void send_hello(int r);
    void on_hello(int r, const Hello& h);
    void send_lsus(int r, int to, const std::vector<Lsa>& lsas);
    void on_lsu(int r, int from, const std::vector<Lsa>& lsas);
    void set_state(int r, int n, NbrState s);
    void originate(int r);
    void schedule_spf(int r);
    void check_dead(int r);
    void log(int r, const std::string& text) const;

    Topology topo_;
    double hello_, dead_;
    int log_router_;
    Simulator sim_;
    std::vector<OspfRouter> rs_;
    std::vector<std::pair<int, int>> down_links_;
};

int ospf_demo(const Args& args);

} // namespace netproto::routing
