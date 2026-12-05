// ============================================================================
// dv.cpp - distance-vector routing on the core Simulator, and the "dv" demo
// ============================================================================

#include "netproto/routing/dv.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>

namespace netproto::routing {

DvNetwork::DvNetwork(const Topology& topo, DvMode mode) : topo_(topo), mode_(mode) {
    int n = topo_.size();
    table_.assign(size_t(n), std::vector<DvRoute>(size_t(n)));
    max_seen_.assign(size_t(n), std::vector<int>(size_t(n), 0));
    for (int r = 0; r < n; ++r) {
        table_[size_t(r)][size_t(r)] = {0, -1};
        for (auto [nb, c] : topo_.neighbors(r)) table_[size_t(r)][size_t(nb)] = {c, nb};
        for (int d = 0; d < n; ++d) note(r, d);
    }
}

void DvNetwork::note(int router, int dest) {
    int c = table_[size_t(router)][size_t(dest)].cost;
    if (c < DV_INF) max_seen_[size_t(router)][size_t(dest)] = std::max(max_seen_[size_t(router)][size_t(dest)], c);
}

// What `from` tells `to`. -1 means "left out" (split horizon).
void DvNetwork::send_vector(int from, int to) {
    std::vector<int> vec(size_t(topo_.size()));
    for (int d = 0; d < topo_.size(); ++d) {
        const DvRoute& r = table_[size_t(from)][size_t(d)];
        int c = r.cost;
        if (r.next == to && mode_ == DvMode::SplitHorizon) c = -1;
        else if (r.next == to && mode_ == DvMode::PoisonReverse) c = DV_INF;
        vec[size_t(d)] = c;
    }
    sim_.schedule(0.05, [this, to, from, vec] {
        if (process(to, from, vec)) changed_ = true;
    });
}

bool DvNetwork::process(int router, int from, const std::vector<int>& vec) {
    int link;
    if (!topo_.link_cost(router, from, link)) return false;   // link is down
    bool changed = false;
    for (int d = 0; d < topo_.size(); ++d) {
        if (d == router || vec[size_t(d)] < 0) continue;
        int nc = std::min(DV_INF, link + vec[size_t(d)]);
        DvRoute& cur = table_[size_t(router)][size_t(d)];
        if (cur.next == from) {
            if (nc != cur.cost) {
                cur.cost = nc;
                if (nc >= DV_INF) cur.next = -1;
                changed = true;
            }
        } else if (nc < cur.cost) {
            cur = {nc, from};
            changed = true;
        }
        note(router, d);
    }
    return changed;
}

bool DvNetwork::round() {
    changed_ = false;
    ++rounds_;
    double t0 = sim_.now();
    for (int r = 0; r < topo_.size(); ++r) {
        sim_.schedule_at(t0 + 0.1 * (r + 1), [this, r] {
            for (auto [nb, c] : topo_.neighbors(r)) {
                (void)c;
                send_vector(r, nb);
            }
        });
    }
    sim_.run(t0 + 0.1 * (topo_.size() + 1));
    return changed_;
}

int DvNetwork::converge(int max_rounds) {
    int changing = 0;
    for (int i = 0; i < max_rounds; ++i) {
        if (!round()) break;
        ++changing;
    }
    return changing;
}

void DvNetwork::break_link(int a, int b) {
    topo_.remove_link(a, b);
    for (auto [x, y] : {std::pair<int, int>{a, b}, {b, a}})
        for (int d = 0; d < topo_.size(); ++d) {
            DvRoute& r = table_[size_t(x)][size_t(d)];
            if (r.next == y) r = {DV_INF, -1};
        }
}

std::string DvNetwork::table_string() const {
    std::vector<std::string> hdr{"router"};
    for (int d = 0; d < topo_.size(); ++d) hdr.push_back("to " + topo_.name(d));
    Table t(hdr);
    for (int r = 0; r < topo_.size(); ++r) {
        std::vector<std::string> row{topo_.name(r)};
        for (int d = 0; d < topo_.size(); ++d) {
            const DvRoute& e = table_[size_t(r)][size_t(d)];
            if (d == r) row.push_back("-");
            else if (e.cost >= DV_INF) row.push_back("inf");
            else row.push_back(std::to_string(e.cost) + " via " + topo_.name(e.next));
        }
        t.row(row);
    }
    return t.str();
}

// ---- demo ---------------------------------------------------------------------

int dv_demo(const Args& args) {
    Topology topo;
    std::string err;
    if (!topology_from_args(args, topo, err)) {
        sayln(color::RED + err + color::RESET);
        return 1;
    }
    DvMode mode = args.flag("poison-reverse") ? DvMode::PoisonReverse
                  : args.flag("split-horizon") ? DvMode::SplitHorizon
                                               : DvMode::Plain;
    const char* mode_name = mode == DvMode::PoisonReverse ? "poison reverse" : mode == DvMode::SplitHorizon ? "split horizon" : "plain";
    int max_rounds = args.get_int("rounds", 40);

    heading("Distance vector routing (Bellman-Ford), mode: " + std::string(mode_name));
    sayln("Routers: " + std::to_string(topo.size()) + ", links: " + std::to_string(topo.edges().size()) + ", infinity = " + std::to_string(DV_INF));

    DvNetwork net(topo, mode);
    sayln("\nInitial tables (each router knows only its neighbours):");
    sayln(net.table_string());
    int n = 0;
    while (n < max_rounds) {
        bool ch = net.round();
        if (!ch) break;
        ++n;
        sayln("After round " + std::to_string(net.rounds()) + ":");
        sayln(net.table_string());
    }
    sayln(color::GREEN + "Converged after " + std::to_string(n) + " rounds with changes." + color::RESET);

    bool same = true;
    for (int r = 0; r < topo.size(); ++r) {
        SpfResult spf = dijkstra(topo, r);
        for (int d = 0; d < topo.size(); ++d) {
            int dv = net.route(r, d).cost;
            int want = std::min(spf.dist[size_t(d)], DV_INF);
            if (dv != want) same = false;
        }
    }
    sayln(std::string("Costs agree with Dijkstra on every pair: ") + (same ? "yes" : "NO (some cost exceeds 15)"));

    if (args.has("break")) {
        int a, b;
        if (!parse_link(topo, args.get_string("break"), a, b)) {
            sayln(color::RED + "--break expects an existing link such as A-B" + color::RESET);
            return 1;
        }
        heading("Link " + link_name(topo, a, b) + " fails");
        net.break_link(a, b);
        sayln(net.table_string());
        int r = 0;
        while (r < max_rounds) {
            bool ch = net.round();
            if (!ch) break;
            ++r;
            sayln("After round " + std::to_string(r) + ":");
            sayln(net.table_string());
        }
        if (r > 3)
            sayln(color::YELLOW + "Count-to-infinity: took " + std::to_string(r) + " rounds; costs for unreachable destinations climbed up to " +
                  std::to_string(DV_INF) + "." + color::RESET);
        else
            sayln(color::GREEN + "Bad news travelled fast: settled in " + std::to_string(r) + " rounds with changes." + color::RESET);
        if (mode == DvMode::Plain)
            sayln("Try again with --split-horizon or --poison-reverse.");
    } else {
        sayln("Add --break A-B to fail a link (try --topology line --break B-C).");
    }
    return 0;
}

} // namespace netproto::routing
