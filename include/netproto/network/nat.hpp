#pragma once
// ============================================================================
// nat.hpp - NAPT, network address and port translation (RFC 3022, RFC 1624)
//
// Many inside hosts share one outside address. The router keeps a table
//   (protocol, inside ip, inside port) <-> outside port
// Outbound packets get the outside address and a mapped port as their source;
// inbound packets are matched on the outside port and get the inside address
// and port back as destination. ICMP echo uses the identifier as the "port".
//
// Checksums are patched, not recomputed: when a 16-bit word m changes to m',
//   HC' = ~(~HC + ~m + m')                       (RFC 1624, equation 3)
// so the IP header checksum and the TCP/UDP checksum (which covers the
// pseudo-header addresses and the port) stay valid in O(1).
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <map>
#include <string>
#include <tuple>
#include <vector>

namespace netproto::network {

// Incremental checksum update (RFC 1624 eq. 3) for a 16-bit and a 32-bit field.
uint16_t checksum_adjust16(uint16_t checksum, uint16_t old_word, uint16_t new_word);
uint16_t checksum_adjust32(uint16_t checksum, uint32_t old_value, uint32_t new_value);

// Small packet builders so demos and tests can create traffic to translate.
Bytes make_udp_packet(Ipv4Addr src, uint16_t sport, Ipv4Addr dst, uint16_t dport, const Bytes& data, uint16_t ip_id = 1);
Bytes make_tcp_packet(Ipv4Addr src, uint16_t sport, Ipv4Addr dst, uint16_t dport, uint32_t seq, uint8_t flags,
                      const Bytes& data, uint16_t ip_id = 1);
Bytes make_icmp_echo_packet(Ipv4Addr src, Ipv4Addr dst, uint16_t id, uint16_t seq, const Bytes& data, bool reply = false);

// True when the IP header checksum and the transport checksum both verify.
bool packet_checksums_ok(const Bytes& ip_packet);

struct NatConfig {
    Ipv4Addr outside_ip = 0;
    uint16_t port_base = 40000;       // first outside port handed out
    uint16_t port_count = 1000;
    double udp_timeout = 30;          // seconds of idleness before a mapping is removed
    double tcp_timeout = 300;         // simplification: one flat TCP timeout
    double icmp_timeout = 10;
};

struct NatEntry {
    uint8_t proto = 0;
    Ipv4Addr in_ip = 0;
    uint16_t in_port = 0;
    uint16_t out_port = 0;
    double created = 0;
    double last_used = 0;
    uint64_t packets_out = 0;
    uint64_t packets_in = 0;
};

struct NatResult {
    bool ok = false;
    Bytes packet;          // the translated packet when ok
    std::string reason;    // why it was dropped when !ok
};

class Nat {
public:
    explicit Nat(NatConfig cfg) : cfg_(cfg) {}

    // Inside -> outside: rewrite source address and port, creating a mapping if needed.
    NatResult outbound(const Bytes& ip_packet, double now);
    // Outside -> inside: rewrite destination from the mapping; unknown ports are dropped.
    NatResult inbound(const Bytes& ip_packet, double now);
    // Removes idle mappings, returns how many.
    size_t expire(double now);

    std::vector<NatEntry> entries() const;
    size_t size() const { return by_inside_.size(); }
    const NatConfig& config() const { return cfg_; }

private:
    double timeout_for(uint8_t proto) const;
    bool alloc_port(uint16_t& port, uint8_t proto);

    using InKey = std::tuple<uint8_t, Ipv4Addr, uint16_t>;
    using OutKey = std::tuple<uint8_t, uint16_t>;
    NatConfig cfg_;
    std::map<InKey, NatEntry> by_inside_;
    std::map<OutKey, InKey> by_outside_;
    uint16_t next_port_offset_ = 0;
};

} // namespace netproto::network
