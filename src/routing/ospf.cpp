// ============================================================================
// ospf.cpp - OSPF-lite neighbour state machine, LSDB flooding, SPF; "ospf" demo
// ============================================================================

#include "netproto/routing/ospf.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>

namespace netproto::routing {

const char* nbr_state_name(NbrState s) {
    switch (s) {
    case NbrState::Down: return "Down";
    case NbrState::Init: return "Init";
    case NbrState::TwoWay: return "2-Way";
    case NbrState::Full: return "Full";
    }
    return "?";
}

OspfNetwork::OspfNetwork(const Topology& topo, double hello, double dead, int log_router)
    : topo_(topo), hello_(hello), dead_(dead), log_router_(log_router) {
    rs_.resize(size_t(topo.size()));
    for (int r = 0; r < topo.size(); ++r)
        for (auto [nb, c] : topo.neighbors(r)) {
            (void)c;
            rs_[size_t(r)].nbr[nb] = {};
        }
}

void OspfNetwork::log(int r, const std::string& text) const {
    if (log_router_ == -2 || (log_router_ >= 0 && log_router_ != r)) return;
    sayln(color::DIM + "[t=" + fmt(sim_.now(), 1) + "s] " + color::RESET + color::BOLD + topo_.name(r) + color::RESET + ": " + text);
}

bool OspfNetwork::link_up(int a, int b) const {
    for (auto [x, y] : down_links_)
        if ((x == a && y == b) || (x == b && y == a)) return false;
    return true;
}

void OspfNetwork::start(double boot_gap) {
    for (int r = 0; r < topo_.size(); ++r) {
        sim_.schedule(boot_gap * r, [this, r] {
            rs_[size_t(r)].booted = true;
            log(r, "boots, sends Hello every " + fmt(hello_, 0) + " s (dead interval " + fmt(dead_, 0) + " s)");
            originate(r);
            struct Loop {
                OspfNetwork* n;
                int r;
                void operator()() const {
                    n->send_hello(r);
                    n->sim_.schedule(n->hello_, *this);
                }
            };
            Loop{this, r}();
            struct Watch {   // the dead timer is checked every second
                OspfNetwork* n;
                int r;
                void operator()() const {
                    n->check_dead(r);
                    n->sim_.schedule(1.0, *this);
                }
            };
            sim_.schedule(1.0, Watch{this, r});
        });
    }
}

void OspfNetwork::fail_link(int a, int b) {
    down_links_.push_back({a, b});
    sayln(color::BOLD_RED + "[t=" + fmt(sim_.now(), 1) + "s] link " + link_name(topo_, a, b) + " goes silent" + color::RESET);
}

void OspfNetwork::send_hello(int r) {
    Hello h{r, {}};
    for (const auto& [n, st] : rs_[size_t(r)].nbr)
        if (st.state != NbrState::Down) h.seen.push_back(n);
    for (auto& [n, st] : rs_[size_t(r)].nbr) {
        (void)st;
        if (!link_up(r, n)) continue;
        sim_.schedule(0.01, [this, to = n, h] {
            if (rs_[size_t(to)].booted) on_hello(to, h);
        });
    }
}

void OspfNetwork::set_state(int r, int n, NbrState s) {
    OspfNeighbor& nb = rs_[size_t(r)].nbr[n];
    if (nb.state == s) return;
    log(r, "neighbour " + topo_.name(n) + ": " + nbr_state_name(nb.state) + " -> " + nbr_state_name(s));
    bool was_full = nb.state == NbrState::Full;
    nb.state = s;
    if (s == NbrState::Full) {
        // Database exchange, folded: send everything we know; the neighbour installs what is newer.
        std::vector<Lsa> all;
        for (const auto& [o, l] : rs_[size_t(r)].db.all()) {
            (void)o;
            all.push_back(l);
        }
        send_lsus(r, n, all);
        originate(r);
    } else if (was_full) {
        originate(r);
    }
}

void OspfNetwork::on_hello(int r, const Hello& h) {
    OspfNeighbor& nb = rs_[size_t(r)].nbr[h.from];
    nb.last_hello = sim_.now();
    bool lists_me = std::find(h.seen.begin(), h.seen.end(), r) != h.seen.end();
    if (nb.state == NbrState::Down) set_state(r, h.from, NbrState::Init);
    if (lists_me) {
        if (nb.state == NbrState::Init) set_state(r, h.from, NbrState::TwoWay);
        if (nb.state == NbrState::TwoWay) set_state(r, h.from, NbrState::Full);   // point-to-point: always form an adjacency
    } else if (nb.state != NbrState::Init) {
        set_state(r, h.from, NbrState::Init);   // 1-Way received: the neighbour forgot us
    }
}

void OspfNetwork::check_dead(int r) {
    for (auto& [n, nb] : rs_[size_t(r)].nbr)
        if (nb.state != NbrState::Down && sim_.now() - nb.last_hello > dead_) {
            log(r, "no Hello from " + topo_.name(n) + " for " + fmt(sim_.now() - nb.last_hello, 0) + " s: dead interval expired");
            set_state(r, n, NbrState::Down);
        }
}

void OspfNetwork::originate(int r) {
    Lsa lsa;
    lsa.origin = r;
    lsa.seq = ++rs_[size_t(r)].seq;
    for (const auto& [n, nb] : rs_[size_t(r)].nbr)
        if (nb.state == NbrState::Full) {
            int c = 0;
            topo_.link_cost(r, n, c);
            lsa.links.push_back({n, c});
        }
    rs_[size_t(r)].db.install(lsa);
    log(r, "originates Router-LSA seq " + std::to_string(lsa.seq) + " with " + std::to_string(lsa.links.size()) + " link(s)");
    for (const auto& [n, nb] : rs_[size_t(r)].nbr)
        if (nb.state == NbrState::Full) send_lsus(r, n, {lsa});
    schedule_spf(r);
}

void OspfNetwork::send_lsus(int r, int to, const std::vector<Lsa>& lsas) {
    if (!link_up(r, to)) return;
    sim_.schedule(0.01, [this, to, r, lsas] { on_lsu(to, r, lsas); });
}

void OspfNetwork::on_lsu(int r, int from, const std::vector<Lsa>& lsas) {
    std::vector<Lsa> fresh;
    for (const Lsa& l : lsas) {
        if (l.origin == r) continue;   // our own LSA coming back (we are the authority on it)
        if (rs_[size_t(r)].db.install(l)) {
            fresh.push_back(l);
        }
    }
    if (fresh.empty()) return;
    for (const auto& [n, nb] : rs_[size_t(r)].nbr)
        if (n != from && nb.state == NbrState::Full) send_lsus(r, n, fresh);
    schedule_spf(r);
}

void OspfNetwork::schedule_spf(int r) {
    OspfRouter& R = rs_[size_t(r)];
    if (R.spf_pending) return;
    R.spf_pending = true;
    sim_.schedule(0.5, [this, r] {   // SPF delay: batch several LSAs into one run
        OspfRouter& rr = rs_[size_t(r)];
        rr.spf_pending = false;
        rr.routes = dijkstra(graph_from_lsdb(rr.db, topo_.names()), r);
        ++rr.spf_runs;
        int reach = 0;
        for (int d = 0; d < topo_.size(); ++d)
            if (d != r && rr.routes.dist[size_t(d)] < SPF_INF) ++reach;
        log(r, "SPF run #" + std::to_string(rr.spf_runs) + ": " + std::to_string(reach) + " destinations reachable, LSDB has " + std::to_string(rr.db.size()) + " LSAs");
    });
}

bool OspfNetwork::all_adjacencies_full() const {
    for (const Edge& e : topo_.edges()) {
        if (!link_up(e.a, e.b)) continue;
        if (rs_[size_t(e.a)].nbr.at(e.b).state != NbrState::Full || rs_[size_t(e.b)].nbr.at(e.a).state != NbrState::Full) return false;
    }
    return true;
}

// ---- demo ---------------------------------------------------------------------------

int ospf_demo(const Args& args) {
    Topology topo;
    std::string err;
    if (!topology_from_args(args, topo, err)) {
        sayln(color::RED + err + color::RESET);
        return 1;
    }
    int obs = topo.id(args.get_string("router", topo.name(0)));
    if (obs < 0) obs = 0;
    heading("OSPF-lite, single area: log of router " + topo.name(obs));
    OspfNetwork net(topo, 10, 40, obs);
    net.start();
    net.run(40);
    sayln("");
    kv("all adjacencies Full", net.all_adjacencies_full() ? "yes" : "no");

    heading("Neighbour table of " + topo.name(obs));
    Table nt({"neighbour", "state"});
    for (const auto& [n, nb] : net.router(obs).nbr) nt.row({topo.name(n), nbr_state_name(nb.state)});
    nt.print();

    auto print_tables = [&] {
        heading("LSDB of " + topo.name(obs) + " (Router-LSAs)");
        Table lt({"origin", "seq", "links (neighbour:cost)"});
        for (const auto& [o, l] : net.router(obs).db.all()) {
            std::string ls;
            for (auto [n, c] : l.links) ls += topo.name(n) + ":" + std::to_string(c) + " ";
            lt.row({topo.name(o), std::to_string(l.seq), ls});
        }
        lt.print();
        heading("Routing table of " + topo.name(obs) + " (SPF result)");
        Table rt({"destination", "cost", "next hop"});
        const SpfResult& s = net.router(obs).routes;
        for (int d = 0; d < topo.size(); ++d) {
            if (d == obs) continue;
            if (s.dist.empty() || s.dist[size_t(d)] >= SPF_INF) rt.row({topo.name(d), "inf", "-"});
            else rt.row({topo.name(d), std::to_string(s.dist[size_t(d)]), topo.name(s.first_hop[size_t(d)])});
        }
        rt.print();
    };
    print_tables();

    if (args.has("fail-link")) {
        int a, b;
        if (!parse_link(topo, args.get_string("fail-link"), a, b)) {
            sayln(color::RED + "--fail-link expects an existing link such as A-D" + color::RESET);
            return 1;
        }
        net.fail_link(a, b);
        net.run(net.now() + 60);
        print_tables();
    } else {
        sayln("\nAdd --fail-link A-D to cut a link: the dead interval fires and the LSDB, SPF follow.");
    }
    return 0;
}

} // namespace netproto::routing
