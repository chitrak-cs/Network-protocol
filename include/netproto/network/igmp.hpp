#pragma once
// ============================================================================
// igmp.hpp - IGMPv2 on a simulated LAN (RFC 2236)
//
// An 8-byte message: type, max response time (tenths of a second), checksum,
// group address. Messages ride in IPv4 with TTL 1 and the Router Alert option.
//
//   0x11 Membership Query    general (group 0, to 224.0.0.1) or group-specific
//   0x16 v2 Membership Report  sent to the group address itself
//   0x17 Leave Group         sent to 224.0.0.2 (all routers)
//
// The querier router asks every 125 s. A host answers each joined group after
// a random delay in [0, max response time]; if it hears another host report the
// same group first it stays quiet (report suppression), so a group costs one
// report per query no matter how many members. On a leave the router sends
// group-specific queries and drops the group if nobody answers.
// ============================================================================

#include "netproto/core/bytes.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/network/ipv4.hpp"

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace netproto::network {

constexpr uint8_t IGMP_QUERY = 0x11;
constexpr uint8_t IGMP_V1_REPORT = 0x12;
constexpr uint8_t IGMP_V2_REPORT = 0x16;
constexpr uint8_t IGMP_LEAVE = 0x17;

constexpr Ipv4Addr ALL_HOSTS = 0xe0000001;     // 224.0.0.1
constexpr Ipv4Addr ALL_ROUTERS = 0xe0000002;   // 224.0.0.2

struct IgmpMessage {
    uint8_t type = 0;
    uint8_t max_resp = 0;     // tenths of a second (queries only)
    uint16_t checksum = 0;
    Ipv4Addr group = 0;
};

Bytes encode_igmp(const IgmpMessage& m);
bool decode_igmp(const Bytes& wire, IgmpMessage& out, std::string* err = nullptr);
std::string describe_igmp(const IgmpMessage& m);

// IPv4 packet carrying the message: TTL 1, protocol 2, Router Alert option.
Bytes wrap_igmp(Ipv4Addr src, Ipv4Addr dst, const IgmpMessage& m);

bool is_multicast(Ipv4Addr a);
// Ethernet multicast MAC for an IPv4 group: 01:00:5e + low 23 bits.
MacAddr multicast_mac(Ipv4Addr group);

struct IgmpParams {
    double query_interval = 125;          // seconds
    double max_resp = 10;                 // seconds, general query
    double last_member_interval = 1;      // seconds
    int robustness = 2;
    double membership_timeout() const { return robustness * query_interval + max_resp; }
};

// One router (the querier) and N hosts on a shared segment.
class IgmpLan {
public:
    IgmpLan(Simulator& sim, Rng& rng, int hosts, IgmpParams params = {});

    // Frames seen on the wire, with timestamps (for pcap).
    void set_tap(std::function<void(const Bytes&, double)> tap) { tap_ = std::move(tap); }

    void start();                                  // router sends the first general query
    void host_join(int host, Ipv4Addr group);      // unsolicited report(s)
    void host_leave(int host, Ipv4Addr group);     // Leave if last reporter

    // Router's view: group -> expiry time.
    const std::map<Ipv4Addr, double>& router_groups() const { return groups_; }
    int reports_sent() const { return reports_sent_; }
    int reports_suppressed() const { return suppressed_; }
    int leaves_sent() const { return leaves_sent_; }
    Ipv4Addr host_addr(int host) const { return ipv4(192, 168, 1, uint8_t(10 + host)); }
    Ipv4Addr router_addr() const { return ipv4(192, 168, 1, 1); }

private:
    struct HostGroup {
        bool last_reporter = false;
        bool timer_pending = false;
        Simulator::EventId timer = 0;
    };
    struct Host {
        std::map<Ipv4Addr, HostGroup> groups;
    };

    void transmit(int from, Ipv4Addr src, Ipv4Addr dst, const IgmpMessage& m);   // from -1 = router
    void deliver(int from, const Bytes& wire);
    void host_receive(int h, const Ipv4Packet& p, const IgmpMessage& m);
    void router_receive(const Ipv4Packet& p, const IgmpMessage& m);
    void schedule_report(int h, Ipv4Addr group, double max_delay);
    void send_report(int h, Ipv4Addr group);
    void general_query();
    void group_query(Ipv4Addr group, int remaining);
    void note(const std::string& who, const std::string& text) { sim_.trace(who, text); }

    Simulator& sim_;
    Rng& rng_;
    IgmpParams params_;
    std::vector<Host> hosts_;
    std::map<Ipv4Addr, double> groups_;          // router: group -> expiry
    std::map<Ipv4Addr, double> last_report_;     // router: time of the latest report
    std::function<void(const Bytes&, double)> tap_;
    int reports_sent_ = 0, suppressed_ = 0, leaves_sent_ = 0;
};

} // namespace netproto::network
