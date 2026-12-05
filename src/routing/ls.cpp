// ============================================================================
// ls.cpp - LSA flooding with sequence numbers, Dijkstra step table, "ls" demo
// ============================================================================

#include "netproto/routing/ls.hpp"

#include "netproto/core/console.hpp"

namespace netproto::routing {

bool Lsdb::install(const Lsa& lsa) {
    auto it = db_.find(lsa.origin);
    if (it != db_.end() && it->second.seq >= lsa.seq) return false;
    db_[lsa.origin] = lsa;
    return true;
}

const Lsa* Lsdb::find(int origin) const {
    auto it = db_.find(origin);
    return it == db_.end() ? nullptr : &it->second;
}

bool Lsdb::operator==(const Lsdb& o) const {
    if (db_.size() != o.db_.size()) return false;
    for (const auto& [k, v] : db_) {
        const Lsa* x = o.find(k);
        if (!x || x->seq != v.seq || x->links != v.links) return false;
    }
    return true;
}

Topology graph_from_lsdb(const Lsdb& db, const std::vector<std::string>& names) {
    Topology t;
    for (const std::string& n : names) t.add_node(n);
    for (const auto& [origin, lsa] : db.all())
        for (auto [nb, cost] : lsa.links) {
            const Lsa* other = db.find(nb);
            if (!other || origin > nb) continue;
            bool back = false;
            for (auto [x, c] : other->links) {
                (void)c;
                if (x == origin) back = true;
            }
            if (back) t.add_link(names[size_t(origin)], names[size_t(nb)], cost);
        }
    return t;
}

LsNetwork::LsNetwork(const Topology& topo) : topo_(topo) {
    dbs_.resize(size_t(topo.size()));
    seq_.assign(size_t(topo.size()), 0);
}

void LsNetwork::originate(int r) {
    Lsa lsa;
    lsa.origin = r;
    lsa.seq = ++seq_[size_t(r)];
    lsa.links = topo_.neighbors(r);
    dbs_[size_t(r)].install(lsa);
    if (verbose_)
        sayln("  " + topo_.name(r) + " originates LSA seq " + std::to_string(lsa.seq));
    flood(r, lsa, -1);
}

void LsNetwork::flood(int r, const Lsa& lsa, int except) {
    for (auto [nb, c] : topo_.neighbors(r)) {
        (void)c;
        if (nb == except) continue;
        ++messages_;
        sim_.schedule(0.01, [this, to = nb, r, lsa] { receive(to, r, lsa); });
    }
}

void LsNetwork::receive(int r, int from, const Lsa& lsa) {
    if (!dbs_[size_t(r)].install(lsa)) {
        ++dups_;
        return;
    }
    flood(r, lsa, from);
}

void LsNetwork::start() {
    for (int r = 0; r < topo_.size(); ++r) originate(r);
    sim_.run();
}

void LsNetwork::break_link(int a, int b) {
    topo_.remove_link(a, b);
    originate(a);
    originate(b);
    sim_.run();
}

SpfResult LsNetwork::spf(int router) const {
    return dijkstra(graph_from_lsdb(dbs_[size_t(router)], topo_.names()), router);
}

bool LsNetwork::databases_identical() const {
    for (size_t i = 1; i < dbs_.size(); ++i)
        if (!(dbs_[i] == dbs_[0])) return false;
    return true;
}

// ---- demo ---------------------------------------------------------------------

static void print_tables(const LsNetwork& net, const Topology& names_from) {
    Table t({"router", "destination", "cost", "next hop"});
    for (int r = 0; r < names_from.size(); ++r) {
        SpfResult s = net.spf(r);
        for (int d = 0; d < names_from.size(); ++d) {
            if (d == r) continue;
            if (s.dist[size_t(d)] >= SPF_INF) t.row({names_from.name(r), names_from.name(d), "inf", "-"});
            else t.row({names_from.name(r), names_from.name(d), std::to_string(s.dist[size_t(d)]), names_from.name(s.first_hop[size_t(d)])});
        }
    }
    t.print();
}

int ls_demo(const Args& args) {
    Topology topo;
    std::string err;
    if (!topology_from_args(args, topo, err)) {
        sayln(color::RED + err + color::RESET);
        return 1;
    }
    heading("Link-state routing: LSA flooding + Dijkstra");
    LsNetwork net(topo);
    net.set_verbose(true);
    sayln("Phase 1: every router originates an LSA (sequence number 1) and floods it.");
    net.start();
    kv("LSA copies sent", std::to_string(net.messages()));
    kv("dropped as duplicate", std::to_string(net.duplicates()) + " (old or equal sequence number)");
    kv("LSDB entries per router", std::to_string(net.db(0).size()) + " of " + std::to_string(topo.size()));
    kv("all databases identical", net.databases_identical() ? "yes" : "no");

    int src = 0;
    if (args.has("source")) {
        src = topo.id(args.get_string("source"));
        if (src < 0) {
            sayln(color::RED + "unknown --source router" + color::RESET);
            return 1;
        }
    }
    heading("Dijkstra at router " + topo.name(src) + " (step by step; * = settled, p = predecessor)");
    sayln(spf_steps_table(topo, src, dijkstra_steps(graph_from_lsdb(net.db(src), topo.names()), src)));

    heading("Routing tables computed from each router's own LSDB");
    print_tables(net, topo);

    if (args.has("break")) {
        int a, b;
        if (!parse_link(topo, args.get_string("break"), a, b)) {
            sayln(color::RED + "--break expects an existing link such as A-B" + color::RESET);
            return 1;
        }
        heading("Link " + link_name(topo, a, b) + " fails: both ends re-originate with a higher sequence number");
        uint64_t before = net.messages();
        net.break_link(a, b);
        kv("LSA copies sent", std::to_string(net.messages() - before));
        kv("all databases identical", net.databases_identical() ? "yes" : "no");
        sayln("New Dijkstra at router " + topo.name(src) + ":");
        sayln(spf_steps_table(topo, src, dijkstra_steps(graph_from_lsdb(net.db(src), topo.names()), src)));
    } else {
        sayln("Add --break A-B to fail a link, --source X to pick the Dijkstra router.");
    }
    return 0;
}

} // namespace netproto::routing
