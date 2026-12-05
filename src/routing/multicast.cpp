// ============================================================================
// multicast.cpp - RPF flooding, pruning, shared tree, and the "multicast" demo
// ============================================================================

#include "netproto/routing/multicast.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>
#include <deque>
#include <sstream>

namespace netproto::routing {

double McastResult::avg_delay() const {
    if (delay.empty()) return 0;
    double s = 0;
    for (const auto& [m, d] : delay) {
        (void)m;
        s += d;
    }
    return s / double(delay.size());
}

McastResult flood_rpf(const Topology& t, int src, const std::set<int>& members) {
    McastResult res;
    SpfResult spf = dijkstra(t, src);
    // RPF interface of node v = its neighbour on the shortest path back to the source.
    std::deque<std::pair<int, int>> q;   // (from, to) copies in flight
    for (auto [nb, c] : t.neighbors(src)) {
        (void)c;
        q.push_back({src, nb});
        ++res.transmissions;
    }
    res.state_routers.insert(src);
    while (!q.empty()) {
        auto [from, v] = q.front();
        q.pop_front();
        if (spf.prev[size_t(v)] != from) {   // not the RPF interface: drop
            ++res.rpf_drops;
            continue;
        }
        res.state_routers.insert(v);
        if (members.count(v)) {
            res.delivered.insert(v);
            res.delay[v] = spf.dist[size_t(v)];
        }
        for (auto [nb, c] : t.neighbors(v)) {
            (void)c;
            if (nb == from) continue;
            q.push_back({v, nb});
            ++res.transmissions;
        }
    }
    // Prunes: every router whose subtree holds no member prunes itself, plus one prune for each
    // non-RPF copy (the router that dropped it tells the sender to stop).
    std::vector<bool> needed(size_t(t.size()), false);
    for (int m : members) {
        for (int x = m; x != -1 && !needed[size_t(x)]; x = spf.prev[size_t(x)]) needed[size_t(x)] = true;
    }
    int pruners = 0;
    for (int v = 0; v < t.size(); ++v)
        if (v != src && spf.dist[size_t(v)] < SPF_INF && !needed[size_t(v)]) ++pruners;
    res.control_messages = pruners + res.rpf_drops;
    return res;
}

McastResult pruned_tree(const Topology& t, int src, const std::set<int>& members) {
    McastResult res;
    SpfResult spf = dijkstra(t, src);
    std::set<std::pair<int, int>> edges;
    res.state_routers.insert(src);
    for (int m : members) {
        if (spf.dist[size_t(m)] >= SPF_INF) continue;
        res.delivered.insert(m);
        res.delay[m] = spf.dist[size_t(m)];
        for (int x = m; spf.prev[size_t(x)] != -1; x = spf.prev[size_t(x)]) {
            edges.insert({spf.prev[size_t(x)], x});
            res.state_routers.insert(x);
        }
    }
    res.tree_edges.assign(edges.begin(), edges.end());
    res.transmissions = int(edges.size());
    return res;
}

int choose_rp(const Topology& t, const std::set<int>& members) {
    int best = 0;
    long best_sum = -1;
    for (int c = 0; c < t.size(); ++c) {
        SpfResult s = dijkstra(t, c);
        long sum = 0;
        for (int m : members) sum += s.dist[size_t(m)];
        if (best_sum < 0 || sum < best_sum) {
            best_sum = sum;
            best = c;
        }
    }
    return best;
}

McastResult shared_tree(const Topology& t, int rp, int src, const std::set<int>& members) {
    McastResult res;
    SpfResult from_rp = dijkstra(t, rp);
    SpfResult from_src = dijkstra(t, src);
    std::set<std::pair<int, int>> down;
    res.state_routers.insert(rp);
    for (int m : members) {
        if (from_rp.dist[size_t(m)] >= SPF_INF) continue;
        res.delivered.insert(m);
        for (int x = m; from_rp.prev[size_t(x)] != -1; x = from_rp.prev[size_t(x)]) {
            down.insert({from_rp.prev[size_t(x)], x});
            res.state_routers.insert(x);
            ++res.control_messages;   // one JOIN hop per router on the way to the RP (counted per member path)
        }
        res.delay[m] = from_src.dist[size_t(rp)] + from_rp.dist[size_t(m)];
    }
    // Source -> RP: encapsulated unicast, one copy per hop.
    int up_hops = 0;
    for (int x = rp; from_src.prev[size_t(x)] != -1; x = from_src.prev[size_t(x)]) {
        ++up_hops;
        res.tree_edges.push_back({from_src.prev[size_t(x)], x});
    }
    res.tree_edges.insert(res.tree_edges.end(), down.begin(), down.end());
    res.transmissions = up_hops + int(down.size());
    return res;
}

// ---- demo ---------------------------------------------------------------------------------

static std::string set_str(const Topology& t, const std::set<int>& s) {
    std::string r;
    for (int x : s) r += (r.empty() ? "" : ",") + t.name(x);
    return r.empty() ? "-" : r;
}

static std::string edges_str(const Topology& t, const std::vector<std::pair<int, int>>& e) {
    std::string r;
    for (auto [a, b] : e) r += t.name(a) + "->" + t.name(b) + " ";
    return r;
}

int multicast_demo(const Args& args) {
    Topology topo;
    std::string err;
    if (!topology_from_args(args, topo, err)) {
        sayln(color::RED + err + color::RESET);
        return 1;
    }
    int src = topo.id(args.get_string("source", topo.name(0)));
    std::set<int> members;
    std::string list = args.get_string("members", topo.size() >= 6 ? "B,F" : topo.name(topo.size() - 1));
    std::stringstream ss(list);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        int id = topo.id(tok);
        if (id < 0 || id == src) {
            sayln(color::RED + "bad member '" + tok + "'" + color::RESET);
            return 1;
        }
        members.insert(id);
    }
    if (src < 0 || members.empty()) {
        sayln(color::RED + "bad --source / --members" + color::RESET);
        return 1;
    }
    int rp = args.has("rp") ? topo.id(args.get_string("rp")) : choose_rp(topo, members);
    if (rp < 0) {
        sayln(color::RED + "unknown --rp" + color::RESET);
        return 1;
    }

    heading("Multicast group: source " + topo.name(src) + ", members {" + set_str(topo, members) + "}, RP " + topo.name(rp));

    McastResult fl = flood_rpf(topo, src, members);
    McastResult pr = pruned_tree(topo, src, members);
    McastResult sh = shared_tree(topo, rp, src, members);

    sayln("\n1. First packet, flooded with the RPF check (accept only from the neighbour towards the source):");
    kv("copies sent", std::to_string(fl.transmissions));
    kv("dropped by RPF check", std::to_string(fl.rpf_drops) + " (copies that arrived on a non-RPF link)");
    kv("members reached", set_str(topo, fl.delivered));
    sayln("2. Prune: routers with no member below them prune themselves; " + std::to_string(fl.control_messages) + " prune messages in total.");
    sayln("   Steady-state source tree: " + edges_str(topo, pr.tree_edges));
    sayln("3. Shared tree through the RP: " + edges_str(topo, sh.tree_edges));

    heading("Comparison");
    Table tab({"scheme", "first packet", "later packets", "control msgs", "routers with state", "avg delay to members"});
    tab.row({"flood + RPF (DVMRP)", std::to_string(fl.transmissions), "", std::to_string(fl.control_messages), std::to_string(topo.size()) + " (prune state too)", fmt(fl.avg_delay(), 2)});
    tab.row({"pruned source tree", "", std::to_string(pr.transmissions), "", std::to_string(pr.state_routers.size()) + " per source", fmt(pr.avg_delay(), 2)});
    tab.row({"shared tree (PIM-SM/CBT)", std::to_string(sh.transmissions), std::to_string(sh.transmissions), std::to_string(sh.control_messages) + " joins",
             std::to_string(sh.state_routers.size()) + " for all sources", fmt(sh.avg_delay(), 2)});
    tab.print();
    sayln("The flood costs " + std::to_string(fl.transmissions) + " copies once, then the source tree costs " + std::to_string(pr.transmissions) +
          " per packet; the shared tree costs " + std::to_string(sh.transmissions) + " per packet but its delay is " + fmt(sh.avg_delay(), 2) + " vs " +
          fmt(pr.avg_delay(), 2) + ".");
    return 0;
}

} // namespace netproto::routing
