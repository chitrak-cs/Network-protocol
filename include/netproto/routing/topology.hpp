#pragma once
// ============================================================================
// topology.hpp - small weighted graphs shared by every routing demo, plus
// Dijkstra's shortest-path algorithm (used by ls, ospf, eigrp, multicast and
// as the reference answer for the distance-vector tests).
//
// A topology file has one link per line: "A B cost" ('#' starts a comment).
// ============================================================================

#include "netproto/core/args.hpp"

#include <string>
#include <vector>

namespace netproto::routing {

constexpr int SPF_INF = 1 << 28;   // "unreachable" for Dijkstra distances

struct Edge {
    int a, b, cost;
};

class Topology {
public:
    int add_node(const std::string& name);              // idempotent, returns the id
    int id(const std::string& name) const;              // -1 when unknown
    bool add_link(const std::string& a, const std::string& b, int cost);
    bool remove_link(int a, int b);
    bool link_cost(int a, int b, int& cost) const;      // false when there is no such link
    bool has_link(int a, int b) const { int c; return link_cost(a, b, c); }

    int size() const { return int(names_.size()); }
    const std::string& name(int i) const { return names_.at(size_t(i)); }
    const std::vector<std::string>& names() const { return names_; }
    const std::vector<Edge>& edges() const { return edges_; }
    // Neighbours of node i as (neighbour id, link cost), in insertion order.
    std::vector<std::pair<int, int>> neighbors(int i) const;

    // The classic 6-node textbook graph (Kurose & Ross: u v w x y z = A B C D E F).
    static Topology textbook();
    // A - B - C with unit costs: the smallest graph that shows count-to-infinity.
    static Topology line3();
    // File of "A B cost" lines. On failure returns false and fills err.
    static bool load(const std::string& path, Topology& out, std::string& err);

private:
    std::vector<std::string> names_;
    std::vector<Edge> edges_;
};

// --topology default | line | FILE  (default: the textbook graph).
bool topology_from_args(const Args& args, Topology& out, std::string& err);
// "A-B" -> node ids, only when both exist and are linked.
bool parse_link(const Topology& t, const std::string& spec, int& a, int& b);

// ---- Dijkstra ---------------------------------------------------------------
struct SpfResult {
    std::vector<int> dist;        // SPF_INF when unreachable
    std::vector<int> prev;        // predecessor on the shortest path, -1 for the source
    std::vector<int> first_hop;   // neighbour of the source to use, -1 for the source / unreachable
};
// Ties are broken towards the lower node id, so results are deterministic.
SpfResult dijkstra(const Topology& t, int src);

// One iteration of Dijkstra: the node just settled and the table after it.
struct SpfStep {
    int chosen;
    std::vector<int> settled;     // N' after this step
    std::vector<int> dist;
    std::vector<int> prev;
};
std::vector<SpfStep> dijkstra_steps(const Topology& t, int src);
// The textbook table: step | N' | D(v),p(v) for each node.
std::string spf_steps_table(const Topology& t, int src, const std::vector<SpfStep>& steps);

// "A-B" style helper used in messages.
std::string link_name(const Topology& t, int a, int b);

} // namespace netproto::routing
