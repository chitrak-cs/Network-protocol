// ============================================================================
// eigrp.cpp - DUAL for one destination on the simulator, and the "eigrp" demo
// ============================================================================

#include "netproto/routing/eigrp.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>

namespace netproto::routing {

static int cap(int v) { return v >= EIGRP_INF ? EIGRP_INF : v; }
static std::string dstr(int v) { return v >= EIGRP_INF ? "inf" : std::to_string(v); }

std::vector<EigrpNeighborView> eigrp_analyze(const Topology& topo, int dest, int router, int* fd_out) {
    SpfResult from_dest = dijkstra(topo, dest);   // undirected: distance to dest == distance from dest
    std::vector<EigrpNeighborView> v;
    int fd = EIGRP_INF;
    for (auto [n, c] : topo.neighbors(router)) {
        EigrpNeighborView e;
        e.neighbor = n;
        e.link_cost = c;
        e.reported = from_dest.dist[size_t(n)] >= SPF_INF ? EIGRP_INF : from_dest.dist[size_t(n)];
        e.total = cap(c + e.reported);
        fd = std::min(fd, e.total);
        v.push_back(e);
    }
    if (router == dest) fd = 0;
    for (EigrpNeighborView& e : v) {
        e.successor = e.total == fd && fd < EIGRP_INF;
        e.feasible = e.reported < fd;
    }
    if (fd_out) *fd_out = fd;
    return v;
}

EigrpNetwork::EigrpNetwork(const Topology& topo, int dest, bool verbose) : topo_(topo), dest_(dest), verbose_(verbose) {
    n_.resize(size_t(topo.size()));
    for (int r = 0; r < topo.size(); ++r)
        for (auto [nb, c] : topo.neighbors(r)) {
            n_[size_t(r)].cost[nb] = c;
            n_[size_t(r)].rd[nb] = EIGRP_INF;
        }
}

void EigrpNetwork::log(int r, const std::string& s) const {
    if (verbose_) sayln(color::DIM + "[t=" + fmt(sim_.now(), 2) + "] " + color::RESET + color::BOLD + topo_.name(r) + color::RESET + ": " + s);
}

void EigrpNetwork::start() {
    Node& d = n_[size_t(dest_)];
    d.dist = 0;
    d.fd = 0;
    broadcast(dest_, Kind::Update, 0);
    sim_.run();
}

void EigrpNetwork::send(int from, int to, Kind k, int value) {
    if (k == Kind::Query) ++queries_;
    else if (k == Kind::Reply) ++replies_;
    else ++updates_;
    sim_.schedule(0.01, [this, to, from, k, value] {
        if (n_[size_t(to)].cost.count(from)) deliver(to, from, k, value);   // dropped if the link died meanwhile
    });
}

void EigrpNetwork::broadcast(int r, Kind k, int value) {
    for (const auto& [nb, c] : n_[size_t(r)].cost) {
        (void)c;
        send(r, nb, k, value);
    }
}

void EigrpNetwork::deliver(int r, int from, Kind k, int value) {
    Node& me = n_[size_t(r)];
    me.rd[from] = value;
    if (k == Kind::Reply) {
        me.awaiting.erase(from);
        if (me.active && me.awaiting.empty()) finish_active(r);
        return;
    }
    int old_succ = me.succ;
    bool was_active = me.active;
    compute(r);
    if (k != Kind::Query) return;
    if (was_active) send(r, from, Kind::Reply, EIGRP_INF);              // already Active: "no route through me"
    else if (me.active && from == old_succ) me.deferred.push_back(from);  // answer once Passive again
    else if (me.active) send(r, from, Kind::Reply, EIGRP_INF);
    else send(r, from, Kind::Reply, me.dist);
}

// Passive-state reaction to any change in the neighbour table.
void EigrpNetwork::compute(int r) {
    Node& me = n_[size_t(r)];
    if (r == dest_ || me.active) return;
    int dmin = EIGRP_INF;
    for (const auto& [nb, c] : me.cost) dmin = std::min(dmin, cap(c + me.rd[nb]));
    int best = -1;
    for (const auto& [nb, c] : me.cost)
        if (cap(c + me.rd[nb]) == dmin && dmin < EIGRP_INF && me.rd[nb] < me.fd) {
            best = nb;
            break;
        }
    if (dmin >= EIGRP_INF && me.dist >= EIGRP_INF) {   // still no route, nothing to do
        me.succ = -1;
        return;
    }
    if (best >= 0) {   // feasibility condition holds for a neighbour giving the minimum distance
        bool changed = dmin != me.dist || best != me.succ;
        if (changed) {
            std::string how;
            if (me.succ >= 0 && best != me.succ)
                how = " (feasible successor " + topo_.name(best) + ": RD " + std::to_string(me.rd[best]) + " < FD " + std::to_string(me.fd) +
                      ", local computation, stays Passive)";
            log(r, "Passive: successor " + topo_.name(best) + ", distance " + dstr(dmin) + how);
            if (me.succ >= 0 && best != me.succ) ++local_;
        }
        me.fd = std::min(me.fd, dmin);
        me.succ = best;
        if (dmin != me.dist) {
            me.dist = dmin;
            broadcast(r, Kind::Update, dmin);
        }
        return;
    }
    // No neighbour satisfies the feasibility condition: diffusing computation.
    ++episodes_;
    me.active = true;
    me.awaiting.clear();
    for (const auto& [nb, c] : me.cost) {
        (void)c;
        me.awaiting.insert(nb);
    }
    int cand = -1;
    for (const auto& [nb, c] : me.cost)
        if (cap(c + me.rd[nb]) == dmin) {
            cand = nb;
            break;
        }
    std::string why = cand >= 0 ? "best path via " + topo_.name(cand) + " (total " + dstr(dmin) + ") has RD " + dstr(me.rd[cand]) + " >= FD " + dstr(me.fd)
                                : std::string("no route left");
    log(r, "ACTIVE: " + why + ", fails the feasibility condition; sends QUERY to " + std::to_string(me.awaiting.size()) + " neighbour(s)");
    me.dist = EIGRP_INF;       // the old route is not usable while we search
    me.succ = -1;
    if (me.awaiting.empty()) {
        finish_active(r);
        return;
    }
    broadcast(r, Kind::Query, EIGRP_INF);
}

void EigrpNetwork::finish_active(int r) {
    Node& me = n_[size_t(r)];
    me.active = false;
    int dmin = EIGRP_INF, best = -1;
    for (const auto& [nb, c] : me.cost) {
        int t = cap(c + me.rd[nb]);
        if (t < dmin) {
            dmin = t;
            best = nb;
        }
    }
    me.dist = dmin;
    me.fd = dmin;     // FD is reset when the router becomes Passive again
    me.succ = best;
    log(r, "all replies in, back to Passive: " + (best >= 0 ? "successor " + topo_.name(best) + ", distance " + dstr(dmin) : std::string("destination unreachable")));
    broadcast(r, Kind::Update, dmin);
    for (int q : me.deferred) send(r, q, Kind::Reply, dmin);
    me.deferred.clear();
}

void EigrpNetwork::fail_link(int a, int b) {
    topo_.remove_link(a, b);
    if (verbose_) sayln(color::BOLD_RED + "link " + link_name(topo_, a, b) + " fails" + color::RESET);
    for (auto [x, y] : {std::pair<int, int>{a, b}, {b, a}}) {
        Node& me = n_[size_t(x)];
        me.cost.erase(y);
        me.rd.erase(y);
        bool had = me.awaiting.erase(y) > 0;
        me.deferred.erase(std::remove(me.deferred.begin(), me.deferred.end(), y), me.deferred.end());
        if (me.active) {
            if (had && me.awaiting.empty()) finish_active(x);
        } else {
            compute(x);
        }
    }
    sim_.run();
}

std::vector<EigrpNeighborView> EigrpNetwork::table(int r) const {
    const Node& me = n_[size_t(r)];
    std::vector<EigrpNeighborView> v;
    for (const auto& [nb, c] : me.cost) {
        EigrpNeighborView e;
        e.neighbor = nb;
        e.link_cost = c;
        e.reported = me.rd.at(nb);
        e.total = cap(c + e.reported);
        e.successor = nb == me.succ;
        e.feasible = e.reported < me.fd;
        v.push_back(e);
    }
    return v;
}

// ---- demo ---------------------------------------------------------------------------------

static void print_analysis(const Topology& topo, int dest, const std::function<std::vector<EigrpNeighborView>(int, int*)>& get) {
    Table t({"router", "FD", "via", "link", "RD", "total", "role"});
    for (int r = 0; r < topo.size(); ++r) {
        if (r == dest) continue;
        int fd = 0;
        auto v = get(r, &fd);
        bool first = true;
        for (const EigrpNeighborView& e : v) {
            std::string role = e.successor ? "SUCCESSOR" : e.feasible ? "feasible successor (RD < FD)" : "not feasible (RD >= FD)";
            t.row({first ? topo.name(r) : "", first ? dstr(fd) : "", topo.name(e.neighbor), std::to_string(e.link_cost), dstr(e.reported),
                   dstr(e.total), role});
            first = false;
        }
    }
    t.print();
}

static int scenario(const Topology& topo, int dest, int a, int b) {
    heading("Link " + link_name(topo, a, b) + " fails (destination " + topo.name(dest) + ")");
    EigrpNetwork shown(topo, dest, false);
    shown.start();
    uint64_t q0 = shown.queries(), r0 = shown.replies();
    uint64_t l0 = shown.local_computations(), e0 = shown.active_episodes();
    shown.set_verbose(true);
    shown.fail_link(a, b);
    kv("local computations", std::to_string(shown.local_computations() - l0) + " (new successor chosen without querying anyone)");
    kv("active episodes", std::to_string(shown.active_episodes() - e0) + " (diffusing computations)");
    kv("QUERY / REPLY sent", std::to_string(shown.queries() - q0) + " / " + std::to_string(shown.replies() - r0));
    Topology after = topo;
    after.remove_link(a, b);
    bool ok = true;
    SpfResult s = dijkstra(after, dest);
    for (int r = 0; r < topo.size(); ++r)
        if (r != dest && shown.dist(r) != (s.dist[size_t(r)] >= SPF_INF ? EIGRP_INF : s.dist[size_t(r)])) ok = false;
    kv("result equals Dijkstra", ok ? "yes" : "NO");
    return ok ? 0 : 1;
}

int eigrp_demo(const Args& args) {
    Topology topo;
    std::string err;
    if (!topology_from_args(args, topo, err)) {
        sayln(color::RED + err + color::RESET);
        return 1;
    }
    int dest = topo.id(args.get_string("dest", topo.name(topo.size() - 1)));
    if (dest < 0) {
        sayln(color::RED + "unknown --dest" + color::RESET);
        return 1;
    }
    heading("DUAL feasibility condition for destination " + topo.name(dest));
    sayln("FD = best distance; RD = distance reported by the neighbour; a neighbour is a feasible successor when RD < FD.");
    print_analysis(topo, dest, [&](int r, int* fd) { return eigrp_analyze(topo, dest, r, fd); });
    int rc = 0;
    std::vector<std::pair<int, int>> fails;
    if (args.has("fail")) {
        int a, b;
        if (!parse_link(topo, args.get_string("fail"), a, b)) {
            sayln(color::RED + "--fail expects an existing link such as A-D" + color::RESET);
            return 1;
        }
        fails.push_back({a, b});
    } else {
        int a, b;
        if (parse_link(topo, "B-D", a, b)) fails.push_back({a, b});
        if (parse_link(topo, "D-E", a, b)) fails.push_back({a, b});
    }
    for (auto [a, b] : fails) rc |= scenario(topo, dest, a, b);
    if (!args.has("fail")) sayln("\nTry --fail X-Y with any link, --dest R for another destination.");
    return rc;
}

} // namespace netproto::routing
