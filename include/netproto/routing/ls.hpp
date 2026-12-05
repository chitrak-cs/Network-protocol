#pragma once
// ============================================================================
// ls.hpp - link-state routing: LSAs, the link-state database, flooding
//
// Every router describes its own links in a Link State Advertisement (LSA) with
// a sequence number and floods it to all neighbours. A receiver installs an LSA
// only if its sequence number is newer than the stored one, and then forwards it
// on every interface except the one it came from; old or duplicate copies are
// dropped, which ends the flood. Each router then runs Dijkstra on its own copy
// of the database (the same one, once flooding has finished) - see OSPF, RFC 2328.
// ============================================================================

#include "netproto/core/args.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/routing/topology.hpp"

#include <map>
#include <utility>
#include <vector>

namespace netproto::routing {

struct Lsa {
    int origin = -1;
    uint32_t seq = 0;
    std::vector<std::pair<int, int>> links;   // (neighbour, cost)
};

class Lsdb {
public:
    // True when the LSA is new or newer than the stored copy (so it must be flooded on).
    bool install(const Lsa& lsa);
    const Lsa* find(int origin) const;
    size_t size() const { return db_.size(); }
    const std::map<int, Lsa>& all() const { return db_; }
    bool operator==(const Lsdb& o) const;

private:
    std::map<int, Lsa> db_;
};

// Rebuilds a graph from a database; a link counts only when both ends list it
// (the OSPF "two-way connectivity check"). Node names/ids follow `names`.
Topology graph_from_lsdb(const Lsdb& db, const std::vector<std::string>& names);

class LsNetwork {
public:
    explicit LsNetwork(const Topology& topo);

    // Every router originates an LSA (seq 1) and the flood runs to completion.
    void start();
    // The link fails: both ends re-originate with seq+1 and flood.
    void break_link(int a, int b);

    const Lsdb& db(int router) const { return dbs_[size_t(router)]; }
    const Topology& topology() const { return topo_; }
    uint64_t messages() const { return messages_; }      // LSA copies sent
    uint64_t duplicates() const { return dups_; }        // copies dropped as old/duplicate
    // Routing table of a router: Dijkstra on its own LSDB.
    SpfResult spf(int router) const;
    bool databases_identical() const;
    Simulator& sim() { return sim_; }

private:
    void originate(int router);
    void flood(int router, const Lsa& lsa, int except);
    void receive(int router, int from, const Lsa& lsa);

    Topology topo_;     // the real links (shrinks when a link breaks)
    Simulator sim_;
    std::vector<Lsdb> dbs_;
    std::vector<uint32_t> seq_;
    uint64_t messages_ = 0, dups_ = 0;
    bool verbose_ = false;
public:
    void set_verbose(bool v) { verbose_ = v; }
};

int ls_demo(const Args& args);

} // namespace netproto::routing
