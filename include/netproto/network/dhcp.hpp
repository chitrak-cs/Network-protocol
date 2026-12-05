#pragma once
// ============================================================================
// dhcp.hpp - DHCP / BOOTP messages, server lease pool, client state machine
//                                          (RFC 951, 2131, 2132)
//
// BOOTP fixed part (236 bytes): op, htype, hlen, hops, xid, secs, flags,
// ciaddr, yiaddr, siaddr, giaddr, chaddr[16], sname[64], file[128]. DHCP keeps it
// byte for byte and appends the magic cookie 99.130.83.99 and a list of
// code/length/value options ending in 255. A message without the cookie is plain
// BOOTP, and decode_dhcp still accepts it.
//
// DORA: Discover (broadcast) -> Offer -> Request -> Ack. The client then waits
// until T1 (50% of the lease) to renew with the same server, T2 (87.5%) to
// rebind with any server.
//
// Relay note: when the server is on another subnet, a relay agent on the
// client's router copies the broadcast into a unicast to the server and fills
// giaddr with its own address; the server picks the pool from giaddr and
// replies to it. This module only models the single-subnet case.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace netproto::network {

constexpr uint8_t BOOTREQUEST = 1;
constexpr uint8_t BOOTREPLY = 2;
constexpr uint32_t DHCP_MAGIC_COOKIE = 0x63825363;

// Option codes (RFC 2132).
constexpr uint8_t OPT_SUBNET_MASK = 1;
constexpr uint8_t OPT_ROUTER = 3;
constexpr uint8_t OPT_DNS = 6;
constexpr uint8_t OPT_HOSTNAME = 12;
constexpr uint8_t OPT_REQUESTED_IP = 50;
constexpr uint8_t OPT_LEASE_TIME = 51;
constexpr uint8_t OPT_MSG_TYPE = 53;
constexpr uint8_t OPT_SERVER_ID = 54;
constexpr uint8_t OPT_PARAM_REQUEST = 55;
constexpr uint8_t OPT_MESSAGE = 56;
constexpr uint8_t OPT_T1 = 58;
constexpr uint8_t OPT_T2 = 59;
constexpr uint8_t OPT_CLIENT_ID = 61;
constexpr uint8_t OPT_END = 255;

enum class DhcpType : uint8_t { DISCOVER = 1, OFFER = 2, REQUEST = 3, DECLINE = 4, ACK = 5, NAK = 6, RELEASE = 7, INFORM = 8 };
std::string dhcp_type_name(DhcpType t);

struct DhcpOption {
    uint8_t code = 0;
    Bytes data;
};

struct DhcpMessage {
    uint8_t op = BOOTREQUEST;
    uint8_t htype = 1;          // Ethernet
    uint8_t hlen = 6;
    uint8_t hops = 0;
    uint32_t xid = 0;
    uint16_t secs = 0;
    uint16_t flags = 0;         // bit 15: broadcast the reply
    Ipv4Addr ciaddr = 0, yiaddr = 0, siaddr = 0, giaddr = 0;
    MacAddr chaddr{};
    std::string sname, file;
    bool has_cookie = true;     // false = plain BOOTP
    std::vector<DhcpOption> options;

    const DhcpOption* find(uint8_t code) const;
    std::optional<DhcpType> type() const;
    std::optional<Ipv4Addr> opt_ip(uint8_t code) const;
    std::optional<uint32_t> opt_u32(uint8_t code) const;
    void set_type(DhcpType t);
    void set_ip(uint8_t code, Ipv4Addr a);
    void set_u32(uint8_t code, uint32_t v);
    void set(uint8_t code, const Bytes& data);
};

// Pads to 300 bytes like real clients (some relays drop shorter BOOTP packets).
Bytes encode_dhcp(const DhcpMessage& m);
bool decode_dhcp(const Bytes& wire, DhcpMessage& out, std::string* err = nullptr);
std::string describe_dhcp(const DhcpMessage& m);

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------
struct DhcpServerConfig {
    Ipv4Addr server_ip = 0;
    Ipv4Addr pool_first = 0, pool_last = 0;
    Ipv4Addr mask = 0;
    Ipv4Addr router = 0;
    Ipv4Addr dns = 0;
    uint32_t lease_seconds = 3600;
    uint32_t offer_hold_seconds = 10;    // how long an unanswered OFFER keeps its address reserved
};

struct Lease {
    MacAddr mac{};
    Ipv4Addr ip = 0;
    double expires = 0;
    bool bound = false;     // false = only offered
};

class DhcpServer {
public:
    explicit DhcpServer(DhcpServerConfig cfg) : cfg_(cfg) {}
    // Handles one client message; returns the reply (OFFER/ACK/NAK) or nothing.
    std::optional<DhcpMessage> handle(const DhcpMessage& m, double now);

    size_t pool_size() const { return size_t(cfg_.pool_last - cfg_.pool_first + 1); }
    size_t free_addresses(double now) const;
    std::vector<Lease> leases(double now) const;
    const DhcpServerConfig& config() const { return cfg_; }

private:
    bool is_free(Ipv4Addr ip, const MacAddr& mac, double now) const;
    std::optional<Ipv4Addr> pick(const DhcpMessage& m, double now) const;
    void fill_options(DhcpMessage& r, uint32_t lease) const;
    DhcpMessage reply_base(const DhcpMessage& req, DhcpType t) const;

    DhcpServerConfig cfg_;
    std::map<Ipv4Addr, Lease> leases_;    // by address
    std::map<Ipv4Addr, double> declined_; // addresses a client reported in use, quarantined until
};

// ---------------------------------------------------------------------------
// Client state machine (RFC 2131 figure 5)
// ---------------------------------------------------------------------------
enum class DhcpState { INIT, SELECTING, REQUESTING, BOUND, RENEWING, REBINDING };
std::string dhcp_state_name(DhcpState s);

class DhcpClient {
public:
    DhcpClient(MacAddr mac, uint32_t xid_seed);

    DhcpMessage start(double now);                                     // INIT -> SELECTING, returns DISCOVER
    std::optional<DhcpMessage> on_message(const DhcpMessage& m, double now);
    std::optional<DhcpMessage> on_timer(double now);                   // drives T1 / T2 / expiry
    std::optional<DhcpMessage> release();                              // BOUND -> INIT, returns RELEASE

    DhcpState state() const { return state_; }
    Ipv4Addr ip() const { return ip_; }
    Ipv4Addr server() const { return server_; }
    uint32_t lease_seconds() const { return lease_; }
    double t1_at() const { return t1_at_; }
    double t2_at() const { return t2_at_; }
    double expires_at() const { return expire_at_; }
    const MacAddr& mac() const { return mac_; }

private:
    DhcpMessage base(DhcpType t) const;
    MacAddr mac_;
    uint32_t xid_;
    DhcpState state_ = DhcpState::INIT;
    Ipv4Addr ip_ = 0, server_ = 0;
    uint32_t lease_ = 0;
    double t1_at_ = 0, t2_at_ = 0, expire_at_ = 0, started_ = 0;
};

} // namespace netproto::network
