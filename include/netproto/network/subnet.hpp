#pragma once
// ============================================================================
// subnet.hpp - CIDR, subnetting, VLSM and longest-prefix match (RFC 4632, 1878)
//
// A CIDR block is an address plus a prefix length. Subnetting borrows host
// bits; VLSM gives each subnet the smallest block that fits its host count,
// allocating the biggest first so blocks stay aligned. A forwarding table picks
// the matching route with the longest prefix.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <string>
#include <vector>

namespace netproto::network {

struct Cidr {
    Ipv4Addr addr = 0;     // host-order
    int prefix = 0;        // 0..32

    Ipv4Addr mask() const { return prefix == 0 ? 0 : 0xffffffffu << (32 - prefix); }
    Ipv4Addr wildcard() const { return ~mask(); }
    Ipv4Addr network() const { return addr & mask(); }
    Ipv4Addr broadcast() const { return network() | wildcard(); }
    uint64_t size() const { return uint64_t(1) << (32 - prefix); }          // all addresses
    uint64_t usable_hosts() const { return prefix >= 31 ? (prefix == 31 ? 2 : 1) : size() - 2; }
    Ipv4Addr first_host() const { return prefix >= 31 ? network() : network() + 1; }
    Ipv4Addr last_host() const { return prefix >= 31 ? broadcast() : broadcast() - 1; }
    bool contains(Ipv4Addr a) const { return (a & mask()) == network(); }
    std::string str() const { return ipv4_to_string(network()) + "/" + std::to_string(prefix); }
};

// "192.168.10.0/24" -> Cidr. Host bits in the address are allowed (they are kept in addr).
bool parse_cidr(const std::string& s, Cidr& out);

// Class name of an address under the old classful scheme ("A", "B", "C", "D", "E").
std::string address_class(Ipv4Addr a);
// "private (RFC 1918)", "loopback", "link-local", "multicast", "public", ...
std::string address_kind(Ipv4Addr a);

// Smallest prefix length whose block has at least `hosts` usable addresses (0 hosts -> /32).
int prefix_for_hosts(uint64_t hosts);

// Equal-size subnets: splits `base` into `count` blocks (count is rounded up to a power of two).
bool split_equal(const Cidr& base, int count, std::vector<Cidr>& out, std::string* err = nullptr);

struct VlsmRequest {
    std::string name;
    uint32_t hosts = 0;
};
struct VlsmAllocation {
    std::string name;
    uint32_t hosts_needed = 0;
    Cidr block;
    uint64_t usable = 0;
    double wasted_pct = 0;   // unused usable addresses
};

// Biggest request first, each block aligned to its own size, packed from the
// start of `base`. Returns allocations in the order of allocation (largest first).
bool vlsm_allocate(const Cidr& base, std::vector<VlsmRequest> req, std::vector<VlsmAllocation>& out, std::string* err = nullptr);

// ---------------------------------------------------------------------------
// Forwarding table with longest-prefix match
// ---------------------------------------------------------------------------
struct Route {
    Cidr dest;
    Ipv4Addr next_hop = 0;      // 0 = directly connected
    std::string iface;
    int metric = 0;
};

class ForwardingTable {
public:
    void add(const Route& r) { routes_.push_back(r); }
    // The matching route with the longest prefix; ties go to the lower metric.
    const Route* lookup(Ipv4Addr dst) const;
    // Every route that matches, for explaining why one won.
    std::vector<const Route*> matches(Ipv4Addr dst) const;
    const std::vector<Route>& routes() const { return routes_; }

private:
    std::vector<Route> routes_;
};

} // namespace netproto::network
