// ============================================================================
// switching.cpp - topology, virtual-circuit tables and datagram forwarding
// ============================================================================

#include "netproto/network/switching.hpp"

#include <algorithm>
#include <limits>
#include <set>

namespace netproto::network {

// ---------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------
void Topology::add_link(const std::string& a, const std::string& b, double delay_ms) {
    links_.push_back(Link{a, b, delay_ms, true});
}

bool Topology::set_link_state(const std::string& a, const std::string& b, bool up) {
    for (Link& l : links_)
        if ((l.a == a && l.b == b) || (l.a == b && l.b == a)) {
            l.up = up;
            return true;
        }
    return false;
}

const Link* Topology::find_link(const std::string& a, const std::string& b) const {
    for (const Link& l : links_)
        if ((l.a == a && l.b == b) || (l.a == b && l.b == a)) return &l;
    return nullptr;
}

std::vector<std::string> Topology::nodes() const {
    std::set<std::string> s;
    for (const Link& l : links_) {
        s.insert(l.a);
        s.insert(l.b);
    }
    return {s.begin(), s.end()};
}

std::vector<std::string> Topology::shortest_path(const std::string& src, const std::string& dst) const {
    std::map<std::string, double> dist;
    std::map<std::string, std::string> prev;
    std::set<std::string> done;
    for (const std::string& n : nodes()) dist[n] = std::numeric_limits<double>::infinity();
    if (!dist.count(src) || !dist.count(dst)) return {};
    dist[src] = 0;
    while (true) {
        std::string u;
        double best = std::numeric_limits<double>::infinity();
        for (const auto& kv : dist)                 // std::map order makes ties deterministic
            if (!done.count(kv.first) && kv.second < best) { best = kv.second; u = kv.first; }
        if (u.empty()) break;
        done.insert(u);
        if (u == dst) break;
        for (const Link& l : links_) {
            if (!l.up || (l.a != u && l.b != u)) continue;
            const std::string& v = l.a == u ? l.b : l.a;
            if (dist[u] + l.delay_ms < dist[v]) { dist[v] = dist[u] + l.delay_ms; prev[v] = u; }
        }
    }
    if (dist[dst] == std::numeric_limits<double>::infinity()) return {};
    std::vector<std::string> path{dst};
    while (path.back() != src) path.push_back(prev[path.back()]);
    std::reverse(path.begin(), path.end());
    return path;
}

double Topology::path_delay(const std::vector<std::string>& path) const {
    double d = 0;
    for (size_t i = 0; i + 1 < path.size(); ++i)
        if (const Link* l = find_link(path[i], path[i + 1])) d += l->delay_ms;
    return d;
}

// ---------------------------------------------------------------------------
// Virtual circuits
// ---------------------------------------------------------------------------
int VirtualCircuitNet::alloc_vci(const std::string& a, const std::string& b) {
    std::string key = a + ">" + b;
    auto it = next_vci_.find(key);
    if (it == next_vci_.end()) {
        // Each link numbers its circuits on its own; start at a link-specific base so
        // the rewriting from hop to hop is visible in the tables.
        int base = 5 + int((a.size() * 7 + b.back() * 3 + a.back()) % 20);
        it = next_vci_.emplace(key, base).first;
    }
    return it->second++;
}

bool VirtualCircuitNet::setup(const std::string& src, const std::string& dst, Circuit& out, double* setup_ms, std::string* err) {
    std::vector<std::string> path = topo_.shortest_path(src, dst);
    if (path.size() < 2) {
        if (err) *err = "no path from " + src + " to " + dst;
        return false;
    }
    Circuit c;
    c.id = next_id_++;
    c.src = src;
    c.dst = dst;
    c.path = path;
    for (size_t i = 0; i + 1 < path.size(); ++i) c.vcis.push_back(alloc_vci(path[i], path[i + 1]));
    c.open = true;
    circuits_[c.id] = c;
    out = c;
    if (setup_ms) *setup_ms = 2 * topo_.path_delay(path);       // SETUP forward + CONNECT back
    return true;
}

PacketTrace VirtualCircuitNet::send(int id, int seq) {
    PacketTrace t;
    t.seq = seq;
    t.header_bytes = 2;                                         // just the VCI
    auto it = circuits_.find(id);
    if (it == circuits_.end() || !it->second.open) {
        t.note = "no such open circuit";
        return t;
    }
    const Circuit& c = it->second;
    t.path.push_back(c.path[0]);
    for (size_t i = 0; i + 1 < c.path.size(); ++i) {
        const Link* l = topo_.find_link(c.path[i], c.path[i + 1]);
        if (!l || !l->up) {
            t.note = "circuit broken at link " + c.path[i] + "-" + c.path[i + 1] + ": dropped (a new SETUP is needed)";
            return t;
        }
        t.latency_ms += l->delay_ms;
        t.path.push_back(c.path[i + 1]);
        t.vcis.push_back(c.vcis[i]);
    }
    t.delivered = true;
    return t;
}

void VirtualCircuitNet::teardown(int id) { circuits_.erase(id); }

const Circuit* VirtualCircuitNet::circuit(int id) const {
    auto it = circuits_.find(id);
    return it == circuits_.end() ? nullptr : &it->second;
}

std::vector<VcEntry> VirtualCircuitNet::table(const std::string& node) const {
    std::vector<VcEntry> v;
    for (const auto& kv : circuits_) {
        const Circuit& c = kv.second;
        for (size_t i = 1; i + 1 < c.path.size(); ++i)
            if (c.path[i] == node) v.push_back(VcEntry{c.path[i - 1], c.vcis[i - 1], c.path[i + 1], c.vcis[i], c.id});
    }
    return v;
}

// ---------------------------------------------------------------------------
// Datagrams
// ---------------------------------------------------------------------------
PacketTrace DatagramNet::send(const std::string& src, const std::string& dst, int seq) {
    PacketTrace t;
    t.seq = seq;
    t.header_bytes = 4;                                         // full destination address in every packet
    t.path = topo_.shortest_path(src, dst);                     // each switch's table is the converged shortest path
    if (t.path.empty()) {
        t.note = "no route: dropped";
        return t;
    }
    t.latency_ms = topo_.path_delay(t.path);
    t.delivered = true;
    return t;
}

} // namespace netproto::network
