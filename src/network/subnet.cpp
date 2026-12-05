// ============================================================================
// subnet.cpp - CIDR maths, VLSM allocation, longest-prefix-match lookup
// ============================================================================

#include "netproto/network/subnet.hpp"

#include <algorithm>
#include <cstdlib>

namespace netproto::network {

bool parse_cidr(const std::string& s, Cidr& out) {
    size_t slash = s.find('/');
    if (slash == std::string::npos) return false;
    Ipv4Addr a;
    if (!parse_ipv4(s.substr(0, slash), a)) return false;
    std::string p = s.substr(slash + 1);
    if (p.empty() || p.size() > 2) return false;
    for (char c : p)
        if (c < '0' || c > '9') return false;
    int prefix = std::atoi(p.c_str());
    if (prefix > 32) return false;
    out.addr = a;
    out.prefix = prefix;
    return true;
}

std::string address_class(Ipv4Addr a) {
    if ((a >> 31) == 0) return "A";
    if ((a >> 30) == 0b10) return "B";
    if ((a >> 29) == 0b110) return "C";
    if ((a >> 28) == 0b1110) return "D";
    return "E";
}

std::string address_kind(Ipv4Addr a) {
    auto in = [&](const char* c) {
        Cidr b;
        parse_cidr(c, b);
        return b.contains(a);
    };
    if (in("127.0.0.0/8")) return "loopback";
    if (in("10.0.0.0/8") || in("172.16.0.0/12") || in("192.168.0.0/16")) return "private (RFC 1918)";
    if (in("169.254.0.0/16")) return "link-local (RFC 3927)";
    if (in("100.64.0.0/10")) return "shared address space (RFC 6598)";
    if (in("224.0.0.0/4")) return "multicast";
    if (in("240.0.0.0/4")) return "reserved";
    if (a == 0) return "unspecified";
    return "public";
}

int prefix_for_hosts(uint64_t hosts) {
    if (hosts == 0) return 32;
    for (int prefix = 30; prefix >= 0; --prefix)
        if ((uint64_t(1) << (32 - prefix)) - 2 >= hosts) return prefix;   // largest prefix = smallest block
    return 0;
}

bool split_equal(const Cidr& base, int count, std::vector<Cidr>& out, std::string* err) {
    out.clear();
    if (count < 1) {
        if (err) *err = "need at least one subnet";
        return false;
    }
    int bits = 0;
    while ((1 << bits) < count) ++bits;
    if (base.prefix + bits > 30) {
        if (err) *err = "not enough host bits for that many subnets";
        return false;
    }
    int np = base.prefix + bits;
    uint32_t step = uint32_t(uint64_t(1) << (32 - np));
    for (int i = 0; i < (1 << bits); ++i) out.push_back(Cidr{base.network() + uint32_t(i) * step, np});
    return true;
}

bool vlsm_allocate(const Cidr& base, std::vector<VlsmRequest> req, std::vector<VlsmAllocation>& out, std::string* err) {
    out.clear();
    // Largest first keeps every block aligned on its own size boundary.
    std::stable_sort(req.begin(), req.end(), [](const VlsmRequest& a, const VlsmRequest& b) { return a.hosts > b.hosts; });
    uint64_t next = base.network();
    uint64_t end = uint64_t(base.network()) + base.size();
    for (const VlsmRequest& r : req) {
        int p = prefix_for_hosts(r.hosts);
        if (p < base.prefix) {
            if (err) *err = "request '" + r.name + "' (" + std::to_string(r.hosts) + " hosts) is larger than the base network";
            return false;
        }
        uint64_t size = uint64_t(1) << (32 - p);
        if (next + size > end) {
            if (err) *err = "address space exhausted at '" + r.name + "' (" + std::to_string(r.hosts) + " hosts)";
            return false;
        }
        VlsmAllocation a;
        a.name = r.name;
        a.hosts_needed = r.hosts;
        a.block = Cidr{Ipv4Addr(next), p};
        a.usable = a.block.usable_hosts();
        a.wasted_pct = a.usable ? 100.0 * double(a.usable - r.hosts) / double(a.usable) : 0.0;
        out.push_back(a);
        next += size;
    }
    return true;
}

const Route* ForwardingTable::lookup(Ipv4Addr dst) const {
    const Route* best = nullptr;
    for (const Route& r : routes_) {
        if (!r.dest.contains(dst)) continue;
        if (!best || r.dest.prefix > best->dest.prefix || (r.dest.prefix == best->dest.prefix && r.metric < best->metric)) best = &r;
    }
    return best;
}

std::vector<const Route*> ForwardingTable::matches(Ipv4Addr dst) const {
    std::vector<const Route*> m;
    for (const Route& r : routes_)
        if (r.dest.contains(dst)) m.push_back(&r);
    std::sort(m.begin(), m.end(), [](const Route* a, const Route* b) { return a->dest.prefix > b->dest.prefix; });
    return m;
}

} // namespace netproto::network
