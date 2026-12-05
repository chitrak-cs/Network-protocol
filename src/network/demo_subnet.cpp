// ============================================================================
// demo_subnet.cpp - "netproto subnet": CIDR calculator, VLSM, longest-prefix match
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/network/demos.hpp"
#include "netproto/network/subnet.hpp"

#include <cstdlib>
#include <sstream>

namespace netproto::network {

static void describe_block(const Cidr& c) {
    kv("network", c.str());
    kv("netmask", ipv4_to_string(c.mask()) + "  (wildcard " + ipv4_to_string(c.wildcard()) + ")");
    kv("broadcast", ipv4_to_string(c.broadcast()));
    kv("usable range", ipv4_to_string(c.first_host()) + " - " + ipv4_to_string(c.last_host()));
    kv("usable hosts", std::to_string(c.usable_hosts()));
    kv("class / kind", "class " + address_class(c.addr) + ", " + address_kind(c.addr));
}

static Route make_route(const char* cidr, Ipv4Addr next_hop, const char* iface, int metric) {
    Route r;
    parse_cidr(cidr, r.dest);
    r.next_hop = next_hop;
    r.iface = iface;
    r.metric = metric;
    return r;
}

int demo_subnet(const Args& a) {
    Cidr base;
    std::string net = a.get_string("network", "192.168.10.0/24");
    if (!parse_cidr(net, base)) {
        sayln(color::RED + "bad --network '" + net + "', expected something like 192.168.10.0/24" + color::RESET);
        return 1;
    }
    heading("CIDR block " + net);
    describe_block(base);

    int split = a.get_int("split", 0);
    if (split > 0) {
        heading("Equal split into " + std::to_string(split));
        std::vector<Cidr> parts;
        std::string err;
        if (!split_equal(base, split, parts, &err)) {
            sayln(color::RED + err + color::RESET);
            return 1;
        }
        Table t({"#", "subnet", "mask", "usable range", "broadcast"});
        for (size_t i = 0; i < parts.size(); ++i)
            t.row({std::to_string(i), parts[i].str(), ipv4_to_string(parts[i].mask()),
                   ipv4_to_string(parts[i].first_host()) + " - " + ipv4_to_string(parts[i].last_host()), ipv4_to_string(parts[i].broadcast())});
        t.print();
    }

    heading("VLSM allocation inside " + base.str());
    std::vector<VlsmRequest> req;
    std::stringstream ss(a.get_string("hosts", "60,30,12,2"));
    std::string tok;
    int n = 0;
    while (std::getline(ss, tok, ',')) {
        if (tok.empty()) continue;
        char* end = nullptr;
        long v = std::strtol(tok.c_str(), &end, 10);
        if (*end != '\0' || v < 0 || v > 1000000000) {
            sayln(color::RED + "bad host count '" + tok + "' in --hosts" + color::RESET);
            return 1;
        }
        req.push_back({"LAN" + std::to_string(++n), uint32_t(v)});
    }
    std::vector<VlsmAllocation> alloc;
    std::string err;
    if (!vlsm_allocate(base, req, alloc, &err)) {
        sayln(color::RED + "VLSM failed: " + err + color::RESET);
        return 1;
    }
    Table t({"subnet", "needed", "block", "mask", "usable range", "broadcast", "usable", "wasted"});
    uint64_t used = 0;
    for (const VlsmAllocation& v : alloc) {
        t.row({v.name, std::to_string(v.hosts_needed), v.block.str(), ipv4_to_string(v.block.mask()),
               ipv4_to_string(v.block.first_host()) + " - " + ipv4_to_string(v.block.last_host()), ipv4_to_string(v.block.broadcast()),
               std::to_string(v.usable), fmt(v.wasted_pct, 0) + "%"});
        used += v.block.size();
    }
    t.print();
    kv("addresses used", std::to_string(used) + " of " + std::to_string(base.size()) + " (" + fmt(100.0 * double(used) / double(base.size()), 1) + "%)");
    if (!alloc.empty()) {
        uint64_t left = base.size() - used;
        kv("left over", std::to_string(left) + " addresses, starting at " + ipv4_to_string(Ipv4Addr(uint64_t(base.network()) + used)));
    }

    heading("Longest-prefix match");
    ForwardingTable ft;
    ft.add(make_route("0.0.0.0/0", ipv4(10, 0, 0, 1), "eth0", 1));
    ft.add(make_route("10.0.0.0/8", ipv4(10, 0, 0, 2), "eth1", 1));
    ft.add(make_route("10.1.0.0/16", ipv4(10, 1, 0, 1), "eth2", 1));
    ft.add(make_route("10.1.2.0/24", ipv4(10, 1, 2, 1), "eth3", 1));
    ft.add(make_route("192.168.10.0/24", 0, "lan0", 0));
    Table rt({"destination", "next hop", "iface"});
    for (const Route& r : ft.routes()) rt.row({r.dest.str(), r.next_hop ? ipv4_to_string(r.next_hop) : "connected", r.iface});
    rt.print();

    std::vector<std::string> targets{"10.1.2.77", "10.1.9.9", "10.200.0.1", "192.168.10.5", "8.8.8.8"};
    std::string one = a.get_string("lookup", "");
    if (!one.empty()) targets = {one};
    sayln();
    for (const std::string& s : targets) {
        Ipv4Addr d;
        if (!parse_ipv4(s, d)) {
            sayln(color::RED + "  bad address " + s + color::RESET);
            continue;
        }
        const Route* r = ft.lookup(d);
        std::string matched;
        for (const Route* m : ft.matches(d)) matched += (matched.empty() ? "" : ", ") + m->dest.str();
        sayln("  " + s + "  ->  " + color::BOLD + (r ? r->dest.str() + " via " + r->iface : std::string("no route")) + color::RESET +
              color::DIM + "   (matches: " + matched + ")" + color::RESET);
    }
    return 0;
}

} // namespace netproto::network
