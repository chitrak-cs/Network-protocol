#pragma once
// ============================================================================
// icmp.hpp - ICMP messages, simulated ping/traceroute, real unprivileged ping
//                                                              (RFC 792)
//
// Message: type, code, checksum, 4 bytes whose meaning depends on the type
// (identifier+sequence for echo), then data. Error messages carry the IP header
// and first 8 bytes of the packet that caused them, so the sender can match the
// error to a connection.
//
// Simulation: a chain of routers with per-link delays. Each router decrements
// TTL; at 0 it answers Time Exceeded. That is exactly how traceroute finds the
// path: probes with TTL 1, 2, 3... each die one hop further.
// ============================================================================

#include "netproto/core/bytes.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/network/ipv4.hpp"

#include <functional>
#include <string>
#include <vector>

namespace netproto::network {

constexpr uint8_t ICMP_ECHO_REPLY = 0;
constexpr uint8_t ICMP_DEST_UNREACHABLE = 3;
constexpr uint8_t ICMP_ECHO_REQUEST = 8;
constexpr uint8_t ICMP_TIME_EXCEEDED = 11;

// Codes for type 3.
constexpr uint8_t UNREACH_NET = 0;
constexpr uint8_t UNREACH_HOST = 1;
constexpr uint8_t UNREACH_PROTOCOL = 2;
constexpr uint8_t UNREACH_PORT = 3;
constexpr uint8_t UNREACH_FRAG_NEEDED = 4;

struct IcmpMessage {
    uint8_t type = 0;
    uint8_t code = 0;
    uint16_t checksum = 0;     // filled by encode_icmp / read by decode_icmp
    uint32_t rest = 0;         // echo: (id << 16) | seq; frag-needed: next-hop MTU; else 0
    Bytes data;

    uint16_t id() const { return uint16_t(rest >> 16); }
    uint16_t seq() const { return uint16_t(rest); }
};

Bytes encode_icmp(const IcmpMessage& m);
bool decode_icmp(const Bytes& wire, IcmpMessage& out, std::string* err = nullptr);

IcmpMessage make_echo(bool request, uint16_t id, uint16_t seq, const Bytes& data);
// Error about `offending_ip_packet`: copies its IP header + 8 payload bytes.
IcmpMessage make_icmp_error(uint8_t type, uint8_t code, const Bytes& offending_ip_packet);

// "echo request id=1 seq=3", "destination unreachable (port unreachable)", ...
std::string describe_icmp(const IcmpMessage& m);

// ---------------------------------------------------------------------------
// Simulated router chain: prober -> R1 -> R2 -> ... -> destination host
// ---------------------------------------------------------------------------
struct ChainNode {
    std::string name;
    Ipv4Addr addr = 0;
    double delay_s = 0;        // one-way delay of the link from the previous node
};

class RouterChain {
public:
    // routers in order, then the destination host. `prober` is the source address of replies' target.
    RouterChain(Simulator& sim, Rng& rng, Ipv4Addr prober, std::vector<ChainNode> routers, ChainNode host);

    // Sends an IPv4 packet (already encoded) from the prober. When a reply (an
    // ICMP packet addressed to the prober) arrives, on_reply(wire) runs at that
    // simulated time. `loss` is the per-link drop probability.
    void send(const Bytes& ip_packet, std::function<void(const Bytes&)> on_reply);
    void set_loss(double p) { loss_ = p; }
    // Called with every packet crossing the first link, in either direction (for pcap).
    void set_tap(std::function<void(const Bytes&, double)> tap) { tap_ = std::move(tap); }
    Ipv4Addr prober() const { return prober_; }
    size_t hop_count() const { return nodes_.size(); }
    const ChainNode& node(size_t i) const { return nodes_[i]; }

private:
    void arrive(size_t i, Bytes pkt, std::function<void(const Bytes&)> cb);
    void reply_from(size_t i, const Ipv4Addr from, const IcmpMessage& m, std::function<void(const Bytes&)> cb);
    double jitter(double d);

    Simulator& sim_;
    Rng& rng_;
    Ipv4Addr prober_;
    std::vector<ChainNode> nodes_;    // routers..., host last
    double loss_ = 0;
    std::function<void(const Bytes&, double)> tap_;
};

// ---------------------------------------------------------------------------
// Real ping over an unprivileged ICMP datagram socket (needs
// net.ipv4.ping_group_range to include your group; never needs root).
// Returns 0 on success, non-zero with a message printed otherwise.
// ---------------------------------------------------------------------------
int real_ping(const std::string& host, int count, int timeout_ms);

} // namespace netproto::network
