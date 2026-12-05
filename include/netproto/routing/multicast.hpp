#pragma once
// ============================================================================
// multicast.hpp - multicast routing trees: DVMRP-style flood-and-prune
// (RFC 1075) versus a shared tree (CBT RFC 2201 / PIM-SM RFC 7761)
//
// Source-based tree (DVMRP, PIM-DM):
//   1. The first packet is flooded. Reverse Path Forwarding: a router accepts a
//      packet only if it arrived on the interface it would use to reach the
//      SOURCE (its RPF interface); copies arriving anywhere else are dropped,
//      which kills loops and duplicates without any per-packet state.
//   2. Routers with no members below them send PRUNE messages upstream, until
//      only the shortest-path tree to the members remains.
// Shared tree (CBT, PIM-SM): members JOIN towards a Rendezvous Point (RP); one
// tree for all sources. A source sends to the RP, which sends down the tree.
// Less state and no flood, but paths through the RP can be longer.
// ============================================================================

#include "netproto/core/args.hpp"
#include "netproto/routing/topology.hpp"

#include <map>
#include <set>
#include <vector>

namespace netproto::routing {

struct McastResult {
    int transmissions = 0;          // packet copies sent over links
    int rpf_drops = 0;              // copies dropped by the RPF check
    int control_messages = 0;       // prunes (flood-and-prune) or joins (shared tree)
    std::set<int> delivered;        // members that got the packet
    std::vector<std::pair<int, int>> tree_edges;   // links used by the steady-state tree (u -> v)
    std::set<int> state_routers;    // routers holding multicast state for the group
    std::map<int, int> delay;       // member -> path cost source -> member
    double avg_delay() const;
};

// First packet: flood with the RPF check (every interface except the incoming one).
McastResult flood_rpf(const Topology& t, int src, const std::set<int>& members);
// Later packets: after pruning, only the shortest-path tree to the members is used.
McastResult pruned_tree(const Topology& t, int src, const std::set<int>& members);
// One shared tree rooted at the RP: source -> RP (unicast), RP -> members.
McastResult shared_tree(const Topology& t, int rp, int src, const std::set<int>& members);
// The router minimising total distance to the members (ties: lowest id).
int choose_rp(const Topology& t, const std::set<int>& members);

int multicast_demo(const Args& args);

} // namespace netproto::routing
