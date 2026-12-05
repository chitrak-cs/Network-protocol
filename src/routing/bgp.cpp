// ============================================================================
// bgp.cpp - toy BGP speaker, decision process, AS-level simulation, "bgp" demo
// ============================================================================

#include "netproto/routing/bgp.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>

namespace netproto::routing {

std::string as_path_string(const std::vector<int>& p) {
    if (p.empty()) return "(local)";
    std::string s;
    for (size_t i = 0; i < p.size(); ++i) s += (i ? " " : "") + std::to_string(p[i]);
    return s;
}

void BgpSpeaker::originate(const std::string& prefix) {
    originated_[prefix] = true;
    decide(prefix);
}

void BgpSpeaker::stop_originating(const std::string& prefix) {
    originated_[prefix] = false;
    decide(prefix);
}

bool BgpSpeaker::receive(int from_as, const BgpUpdate& u, std::string* why) {
    if (u.withdraw) {
        rib_in_[u.prefix].erase(from_as);
        return true;
    }
    // RFC 4271 9.1.2: a route that already passed through our AS would loop back to us.
    if (std::find(u.as_path.begin(), u.as_path.end(), asn_) != u.as_path.end()) {
        ++loops_;
        if (why) *why = "AS_PATH [" + as_path_string(u.as_path) + "] contains my own AS " + std::to_string(asn_) + ": loop, rejected";
        rib_in_[u.prefix].erase(from_as);   // an implicit withdraw of what that neighbour told us before
        return false;
    }
    BgpRoute r;
    r.prefix = u.prefix;
    r.as_path = u.as_path;
    r.from_as = from_as;
    auto it = import_pref_.find(from_as);
    r.local_pref = it == import_pref_.end() ? 100 : it->second;
    rib_in_[u.prefix][from_as] = r;
    return true;
}

bool BgpSpeaker::better(const BgpRoute& a, const BgpRoute& b, std::string* reason) {
    if (a.local_pref != b.local_pref) {
        if (reason) *reason = "higher LOCAL_PREF";
        return a.local_pref > b.local_pref;
    }
    if (a.as_path.size() != b.as_path.size()) {
        if (reason) *reason = "shorter AS_PATH";
        return a.as_path.size() < b.as_path.size();
    }
    if (reason) *reason = "lower neighbour AS";
    return a.from_as < b.from_as;
}

bool BgpSpeaker::decide(const std::string& prefix) {
    BgpRoute best;
    bool have = false;
    if (originated_[prefix]) {
        best.prefix = prefix;
        best.local_pref = 1000;   // locally originated routes always win
        have = true;
    } else {
        for (const auto& [peer, r] : rib_in_[prefix]) {
            (void)peer;
            if (!have || better(r, best)) {
                best = r;
                have = true;
            }
        }
    }
    auto it = loc_rib_.find(prefix);
    bool had = it != loc_rib_.end();
    bool changed = (had != have) || (have && had && (it->second.as_path != best.as_path || it->second.from_as != best.from_as));
    if (have) loc_rib_[prefix] = best;
    else loc_rib_.erase(prefix);
    return changed;
}

const BgpRoute* BgpSpeaker::best(const std::string& prefix) const {
    auto it = loc_rib_.find(prefix);
    return it == loc_rib_.end() ? nullptr : &it->second;
}

std::vector<BgpRoute> BgpSpeaker::candidates(const std::string& prefix) const {
    std::vector<BgpRoute> out;
    auto it = rib_in_.find(prefix);
    if (it != rib_in_.end())
        for (const auto& [p, r] : it->second) {
            (void)p;
            out.push_back(r);
        }
    return out;
}

bool BgpSpeaker::export_to(int peer_as, const std::string& prefix, BgpUpdate& out) {
    const BgpRoute* b = best(prefix);
    std::string& last = rib_out_[peer_as][prefix];
    out.prefix = prefix;
    if (!b || b->from_as == peer_as) {   // nothing to say, or it came from that very neighbour
        if (last.empty()) return false;
        last.clear();
        out.withdraw = true;
        return true;
    }
    out.withdraw = false;
    out.as_path.clear();
    out.as_path.push_back(asn_);
    out.as_path.insert(out.as_path.end(), b->as_path.begin(), b->as_path.end());
    std::string sig = as_path_string(out.as_path);
    if (sig == last) return false;
    last = sig;
    return true;
}

// ---- AS-level network ---------------------------------------------------------------

int BgpNetwork::asn_of(const std::string& name, int index) {
    if (name.size() > 2 && name[0] == 'A' && name[1] == 'S') {
        try {
            return std::stoi(name.substr(2));
        } catch (...) {
        }
    }
    return 64512 + index;
}

BgpNetwork::BgpNetwork(const Topology& topo) : topo_(topo) {
    for (int i = 0; i < topo.size(); ++i) {
        asns_.push_back(asn_of(topo.name(i), i));
        sp_.emplace_back(asns_.back());
    }
}

void BgpNetwork::set_pref(int node, int peer_node, int pref) { sp_[size_t(node)].set_import_pref(asns_[size_t(peer_node)], pref); }

void BgpNetwork::originate(int node, const std::string& prefix) {
    sp_[size_t(node)].originate(prefix);
    advertise(node, prefix);
}

void BgpNetwork::withdraw(int node, const std::string& prefix) {
    sp_[size_t(node)].stop_originating(prefix);
    advertise(node, prefix);
}

void BgpNetwork::advertise(int node, const std::string& prefix) {
    for (auto [nb, c] : topo_.neighbors(node)) {
        (void)c;
        BgpUpdate u;
        if (!sp_[size_t(node)].export_to(asns_[size_t(nb)], prefix, u)) continue;
        ++updates_;
        sim_.schedule(0.1, [this, to = nb, node, u] { deliver(to, node, u); });
    }
}

void BgpNetwork::deliver(int to, int from, const BgpUpdate& u) {
    std::string why;
    if (!sp_[size_t(to)].receive(asns_[size_t(from)], u, &why))
        rejections_.push_back("AS" + std::to_string(asns_[size_t(to)]) + " from AS" + std::to_string(asns_[size_t(from)]) + ": " + why);
    if (sp_[size_t(to)].decide(u.prefix)) advertise(to, u.prefix);
}

// ---- demo ---------------------------------------------------------------------------------

static Topology default_bgp_topology() {
    Topology t;
    t.add_link("AS100", "AS200", 1);
    t.add_link("AS100", "AS300", 1);
    t.add_link("AS200", "AS400", 1);
    t.add_link("AS300", "AS500", 1);
    t.add_link("AS400", "AS500", 1);
    t.add_link("AS500", "AS600", 1);
    t.add_link("AS200", "AS300", 1);
    return t;
}

static void show_rib(const BgpNetwork& net, int obs, const std::string& prefix) {
    const BgpSpeaker& s = net.speaker(obs);
    Table t({"learned from", "AS_PATH", "LOCAL_PREF", "best?"});
    const BgpRoute* b = s.best(prefix);
    for (const BgpRoute& r : s.candidates(prefix)) {
        bool is_best = b && b->from_as == r.from_as;
        std::string why;
        if (!is_best && b) BgpSpeaker::better(*b, r, &why);
        t.row({"AS" + std::to_string(r.from_as), as_path_string(r.as_path), std::to_string(r.local_pref),
               is_best ? "* best" : "lost: " + why});
    }
    t.print();
}

static int run_scenario(const Topology& topo, int obs, int origin, int prefer_node, const std::string& prefix, bool with_withdraw) {
    BgpNetwork net(topo);
    if (prefer_node >= 0) net.set_pref(obs, prefer_node, 200);
    net.originate(origin, prefix);
    net.run();
    sayln("AS" + std::to_string(net.asn(obs)) + " Adj-RIB-In for " + prefix + ":");
    show_rib(net, obs, prefix);
    const BgpRoute* b = net.speaker(obs).best(prefix);
    if (b) sayln(color::GREEN + "Best path: " + as_path_string(b->as_path) + " (next hop AS" + std::to_string(b->from_as) + ")" + color::RESET);
    kv("UPDATE messages", std::to_string(net.updates()));
    kv("loops rejected", std::to_string(net.rejections().size()));
    for (size_t i = 0; i < net.rejections().size() && i < 3; ++i) sayln("    " + net.rejections()[i]);
    if (with_withdraw) {
        net.withdraw(origin, prefix);
        net.run();
        sayln("After AS" + std::to_string(net.asn(origin)) + " withdraws the prefix: AS" + std::to_string(net.asn(obs)) +
              (net.speaker(obs).best(prefix) ? " still has a route (stale)" : " has no route") + "; total UPDATEs " + std::to_string(net.updates()));
    }
    return 0;
}

int bgp_demo(const Args& args) {
    Topology topo;
    std::string err;
    if (args.get_string("topology", "default") == "default" || args.get_string("topology") == "line") topo = default_bgp_topology();
    else if (!topology_from_args(args, topo, err)) {
        sayln(color::RED + err + color::RESET);
        return 1;
    }
    int obs = topo.id(args.get_string("observer", topo.name(0)));
    int origin = topo.id(args.get_string("origin", topo.name(topo.size() - 1)));
    if (obs < 0 || origin < 0 || obs == origin) {
        sayln(color::RED + "bad --observer / --origin" + color::RESET);
        return 1;
    }
    std::string prefix = "203.0.113.0/24";
    heading("Toy BGP: AS" + std::to_string(BgpNetwork::asn_of(topo.name(origin), origin)) + " originates " + prefix);
    sayln("Links (eBGP sessions): " + std::to_string(topo.edges().size()));

    heading("1. No policy: shortest AS_PATH wins");
    run_scenario(topo, obs, origin, -1, prefix, false);

    // The neighbour whose route is longest becomes the "customer" we prefer, so policy visibly overrides length.
    int prefer = -1;
    if (args.has("prefer")) prefer = topo.id(args.get_string("prefer"));
    else {
        BgpNetwork probe(topo);
        probe.originate(origin, prefix);
        probe.run();
        size_t longest = 0;
        for (const BgpRoute& r : probe.speaker(obs).candidates(prefix))
            if (r.as_path.size() >= longest) {
                longest = r.as_path.size();
                for (int i = 0; i < topo.size(); ++i)
                    if (probe.asn(i) == r.from_as) prefer = i;
            }
    }
    if (prefer < 0 || !topo.has_link(obs, prefer)) {
        sayln(color::RED + "--prefer must name a neighbour of the observer" + color::RESET);
        return 1;
    }
    heading("2. Policy: LOCAL_PREF 200 for routes from " + topo.name(prefer) + " (beats path length)");
    run_scenario(topo, obs, origin, prefer, prefix, args.flag("withdraw"));
    if (!args.flag("withdraw")) sayln("\nAdd --withdraw to see the origin withdraw the prefix.");
    return 0;
}

} // namespace netproto::routing
