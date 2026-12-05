// ============================================================================
// topology.cpp - graph container, topology files and Dijkstra
// ============================================================================

#include "netproto/routing/topology.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>

namespace netproto::routing {

int Topology::add_node(const std::string& name) {
    int i = id(name);
    if (i >= 0) return i;
    names_.push_back(name);
    return int(names_.size()) - 1;
}

int Topology::id(const std::string& name) const {
    for (size_t i = 0; i < names_.size(); ++i)
        if (names_[i] == name) return int(i);
    return -1;
}

bool Topology::add_link(const std::string& a, const std::string& b, int cost) {
    if (a == b || cost <= 0) return false;
    int x = add_node(a), y = add_node(b);
    int c;
    if (link_cost(x, y, c)) return false;
    edges_.push_back({x, y, cost});
    return true;
}

bool Topology::remove_link(int a, int b) {
    for (size_t i = 0; i < edges_.size(); ++i) {
        const Edge& e = edges_[i];
        if ((e.a == a && e.b == b) || (e.a == b && e.b == a)) {
            edges_.erase(edges_.begin() + long(i));
            return true;
        }
    }
    return false;
}

bool Topology::link_cost(int a, int b, int& cost) const {
    for (const Edge& e : edges_)
        if ((e.a == a && e.b == b) || (e.a == b && e.b == a)) {
            cost = e.cost;
            return true;
        }
    return false;
}

std::vector<std::pair<int, int>> Topology::neighbors(int i) const {
    std::vector<std::pair<int, int>> out;
    for (const Edge& e : edges_) {
        if (e.a == i) out.push_back({e.b, e.cost});
        else if (e.b == i) out.push_back({e.a, e.cost});
    }
    return out;
}

Topology Topology::textbook() {
    Topology t;
    for (const char* n : {"A", "B", "C", "D", "E", "F"}) t.add_node(n);
    t.add_link("A", "B", 2);
    t.add_link("A", "D", 1);
    t.add_link("A", "C", 5);
    t.add_link("B", "D", 2);
    t.add_link("B", "C", 3);
    t.add_link("D", "C", 3);
    t.add_link("D", "E", 1);
    t.add_link("C", "E", 1);
    t.add_link("C", "F", 5);
    t.add_link("E", "F", 2);
    return t;
}

Topology Topology::line3() {
    Topology t;
    t.add_link("A", "B", 1);
    t.add_link("B", "C", 1);
    return t;
}

bool Topology::load(const std::string& path, Topology& out, std::string& err) {
    std::ifstream f(path);
    if (!f) {
        err = "cannot open topology file '" + path + "'";
        return false;
    }
    Topology t;
    std::string line;
    int lineno = 0;
    while (std::getline(f, line)) {
        ++lineno;
        size_t hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        std::istringstream in(line);
        std::string a, b;
        if (!(in >> a)) continue;
        int cost = 1;
        if (!(in >> b)) {
            err = path + ":" + std::to_string(lineno) + ": expected 'A B cost'";
            return false;
        }
        if (!(in >> cost)) cost = 1;
        if (!t.add_link(a, b, cost)) {
            err = path + ":" + std::to_string(lineno) + ": bad or duplicate link '" + a + " " + b + "'";
            return false;
        }
    }
    if (t.size() < 2) {
        err = "topology file has no links";
        return false;
    }
    out = t;
    return true;
}

bool topology_from_args(const Args& args, Topology& out, std::string& err) {
    std::string spec = args.get_string("topology", "default");
    if (spec == "default") out = Topology::textbook();
    else if (spec == "line") out = Topology::line3();
    else return Topology::load(spec, out, err);
    return true;
}

bool parse_link(const Topology& t, const std::string& spec, int& a, int& b) {
    size_t dash = spec.find('-');
    if (dash == std::string::npos) return false;
    a = t.id(spec.substr(0, dash));
    b = t.id(spec.substr(dash + 1));
    return a >= 0 && b >= 0 && t.has_link(a, b);
}

std::string link_name(const Topology& t, int a, int b) { return t.name(a) + "-" + t.name(b); }

// ---- Dijkstra ---------------------------------------------------------------

std::vector<SpfStep> dijkstra_steps(const Topology& t, int src) {
    int n = t.size();
    std::vector<int> dist(size_t(n), SPF_INF), prev(size_t(n), -1);
    std::vector<bool> done(size_t(n), false);
    std::vector<SpfStep> steps;
    std::vector<int> settled;
    dist[size_t(src)] = 0;
    for (int iter = 0; iter < n; ++iter) {
        int u = -1;
        for (int v = 0; v < n; ++v)
            if (!done[size_t(v)] && dist[size_t(v)] < SPF_INF && (u < 0 || dist[size_t(v)] < dist[size_t(u)])) u = v;
        if (u < 0) break;
        done[size_t(u)] = true;
        settled.push_back(u);
        for (auto [v, c] : t.neighbors(u))
            if (!done[size_t(v)] && dist[size_t(u)] + c < dist[size_t(v)]) {
                dist[size_t(v)] = dist[size_t(u)] + c;
                prev[size_t(v)] = u;
            }
        steps.push_back({u, settled, dist, prev});
    }
    return steps;
}

SpfResult dijkstra(const Topology& t, int src) {
    SpfResult r;
    r.dist.assign(size_t(t.size()), SPF_INF);
    r.prev.assign(size_t(t.size()), -1);
    r.first_hop.assign(size_t(t.size()), -1);
    auto steps = dijkstra_steps(t, src);
    if (steps.empty()) return r;
    r.dist = steps.back().dist;
    r.prev = steps.back().prev;
    for (int v = 0; v < t.size(); ++v) {
        if (v == src || r.dist[size_t(v)] >= SPF_INF) continue;
        int x = v;
        while (r.prev[size_t(x)] != src) x = r.prev[size_t(x)];
        r.first_hop[size_t(v)] = x;
    }
    return r;
}

std::string spf_steps_table(const Topology& t, int src, const std::vector<SpfStep>& steps) {
    std::vector<std::string> hdr{"step", "N'"};
    for (int v = 0; v < t.size(); ++v)
        if (v != src) hdr.push_back("D(" + t.name(v) + "),p(" + t.name(v) + ")");
    Table tab(hdr);
    int k = 0;
    for (const SpfStep& s : steps) {
        std::string np;
        for (int v : s.settled) np += t.name(v);
        std::vector<std::string> row{std::to_string(k++), np};
        for (int v = 0; v < t.size(); ++v) {
            if (v == src) continue;
            bool settled = std::find(s.settled.begin(), s.settled.end(), v) != s.settled.end();
            if (s.dist[size_t(v)] >= SPF_INF) row.push_back("inf");
            else if (settled) row.push_back(std::to_string(s.dist[size_t(v)]) + "*");
            else row.push_back(std::to_string(s.dist[size_t(v)]) + "," + t.name(s.prev[size_t(v)]));
        }
        tab.row(row);
    }
    return tab.str();
}

} // namespace netproto::routing
