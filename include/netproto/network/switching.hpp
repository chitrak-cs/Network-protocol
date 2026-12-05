#pragma once
// ============================================================================
// switching.hpp - virtual-circuit vs datagram packet switching (simulation)
//
// Datagram network (the Internet's IP): every packet carries the destination
// address, each switch looks it up independently, no state per connection,
// packets may take different paths, and a failed link is routed around.
//
// Virtual-circuit network (X.25, Frame Relay, ATM, MPLS-like): a SETUP walks the
// path and every switch installs a table entry
//     (in port, in VCI) -> (out port, out VCI)
// Data packets carry only a short VCI that is rewritten hop by hop (labels are
// local to a link). Per-packet work is a cheap exact-match lookup and the path is
// fixed, but setup costs a round trip and a failed link kills the circuit until it
// is set up again.
// ============================================================================

#include <map>
#include <string>
#include <vector>

namespace netproto::network {

struct Link {
    std::string a, b;
    double delay_ms = 1;
    bool up = true;
};

class Topology {
public:
    void add_link(const std::string& a, const std::string& b, double delay_ms);
    bool set_link_state(const std::string& a, const std::string& b, bool up);
    // Lowest-delay path over links that are up. Empty when unreachable.
    std::vector<std::string> shortest_path(const std::string& src, const std::string& dst) const;
    double path_delay(const std::vector<std::string>& path) const;
    const Link* find_link(const std::string& a, const std::string& b) const;
    const std::vector<Link>& links() const { return links_; }
    std::vector<std::string> nodes() const;

private:
    std::vector<Link> links_;
};

struct PacketTrace {
    int seq = 0;
    bool delivered = false;
    std::vector<std::string> path;       // nodes visited (up to the failure when not delivered)
    std::vector<int> vcis;               // VCI on each link (virtual circuit only)
    double latency_ms = 0;
    int header_bytes = 0;                // per-packet addressing overhead
    std::string note;
};

struct VcEntry {
    std::string in_node;
    int in_vci = 0;
    std::string out_node;
    int out_vci = 0;
    int circuit = 0;
};

struct Circuit {
    int id = 0;
    std::string src, dst;
    std::vector<std::string> path;
    std::vector<int> vcis;               // vcis[i] is the VCI on link path[i]->path[i+1]
    bool open = false;
};

class VirtualCircuitNet {
public:
    explicit VirtualCircuitNet(Topology& topo) : topo_(topo) {}
    // SETUP walks the path, CONNECT returns: setup time is one round trip.
    bool setup(const std::string& src, const std::string& dst, Circuit& out, double* setup_ms, std::string* err = nullptr);
    PacketTrace send(int circuit_id, int seq);
    void teardown(int circuit_id);
    std::vector<VcEntry> table(const std::string& node) const;
    const Circuit* circuit(int id) const;

private:
    int alloc_vci(const std::string& a, const std::string& b);
    Topology& topo_;
    std::map<int, Circuit> circuits_;
    std::map<std::string, int> next_vci_;   // per directed link
    int next_id_ = 1;
};

class DatagramNet {
public:
    explicit DatagramNet(Topology& topo) : topo_(topo) {}
    PacketTrace send(const std::string& src, const std::string& dst, int seq);

private:
    Topology& topo_;
};

} // namespace netproto::network
