#pragma once
// ============================================================================
// stp.hpp - Spanning Tree Protocol (IEEE 802.1D-1998) on point-to-point links
//
// Bridges in a looped LAN would forward broadcasts forever. STP removes the loops:
//   1. every bridge starts by claiming to be the root and sends Configuration BPDUs
//      to the group address 01:80:C2:00:00:00 (802.3 frame with LLC 42/42/03)
//   2. the bridge with the lowest Bridge ID (priority, then MAC) becomes the root
//   3. each other bridge picks its Root Port: the port with the lowest path cost to the
//      root (ties: lower sender bridge ID, then lower sender port ID)
//   4. on each link the end that offers the best path to the root is the Designated Port;
//      the other end is Alternate and BLOCKS data
//   5. ports move Blocking -> Listening -> Learning -> Forwarding, 15 s per step
//      (forward delay), so a transient loop cannot form while the tree settles
// A BPDU's priority vector is (root ID, root path cost, sender bridge ID, sender port ID);
// smaller is better. Topology-change notification (TCN) is not simulated.
// ============================================================================

#include "netproto/core/bytes.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/core/sim.hpp"

#include <optional>
#include <string>
#include <vector>

namespace netproto::link {

struct BridgeId {
    uint16_t priority = 0x8000;
    MacAddr mac{};
    uint64_t value() const;              // priority:mac as one comparable number
    std::string str() const;             // "8000.02:00:00:00:00:01"
    bool operator==(const BridgeId& o) const { return value() == o.value(); }
};

// Configuration BPDU (35 bytes) or Topology Change Notification BPDU (4 bytes).
struct Bpdu {
    bool tcn = false;
    uint8_t flags = 0;                   // bit0 topology change, bit7 TC acknowledgement
    BridgeId root;
    uint32_t root_cost = 0;
    BridgeId bridge;
    uint16_t port_id = 0;                // priority(4 bits) : number(12 bits) in 802.1D: 8 + 8 here
    double message_age = 0.0, max_age = 20.0, hello_time = 2.0, forward_delay = 15.0;   // seconds (wire: 1/256 s)
};

Bytes bpdu_encode(const Bpdu& b);
std::optional<Bpdu> bpdu_decode(const Bytes& payload);
// Complete Ethernet frame (802.3 + LLC 0x42 0x42 0x03), without FCS, ready for a pcap.
Bytes bpdu_frame(const MacAddr& src, const Bpdu& b);

enum class StpRole { DISABLED, ROOT, DESIGNATED, ALTERNATE };
enum class StpState { DISABLED, BLOCKING, LISTENING, LEARNING, FORWARDING };
const char* stp_role_name(StpRole r);
const char* stp_state_name(StpState s);

struct StpConfig {
    double hello_time = 2.0;
    double max_age = 20.0;
    double forward_delay = 15.0;
    double link_delay = 0.001;
};

class StpNetwork {
public:
    explicit StpNetwork(Simulator& sim, StpConfig cfg = {}) : sim_(sim), cfg_(cfg) {}

    int add_bridge(uint16_t priority, const MacAddr& mac);        // returns the bridge index
    int add_link(int a, int b, uint32_t cost = 19);               // returns the link index
    void start();                                                  // call once, then sim.run(...)
    void set_link_up(int link, bool up);
    void set_pcap(PcapWriter* w) { pcap_ = w; }
    void set_verbose(bool v) { verbose_ = v; }                    // trace every BPDU (needs sim trace on)

    struct PortInfo {
        int link;
        int peer;               // bridge at the other end
        StpRole role;
        StpState state;
        uint32_t cost;
        uint16_t port_id;
    };
    size_t bridge_count() const { return bridges_.size(); }
    size_t link_count() const { return links_.size(); }
    const BridgeId& bridge_id(int b) const { return bridges_.at(size_t(b)).id; }
    BridgeId believed_root(int b) const;
    uint32_t root_cost(int b) const { return bridges_.at(size_t(b)).root_cost; }
    int root_port(int b) const { return bridges_.at(size_t(b)).root_port; }   // port index or -1 for the root
    std::vector<PortInfo> ports(int b) const;
    int root_bridge() const;                    // index when every bridge agrees, else -1
    std::vector<int> blocked_links() const;     // links with an Alternate (blocking) end
    std::vector<int> forwarding_links() const;  // links with both ends Forwarding
    std::string link_name(int link) const;      // "B0-B1"
    long bpdus_sent() const { return bpdus_sent_; }

private:
    struct Pri {
        uint64_t root = 0;
        uint32_t cost = 0;
        uint64_t bridge = 0;
        uint16_t port = 0;
        bool operator<(const Pri& o) const {
            if (root != o.root) return root < o.root;
            if (cost != o.cost) return cost < o.cost;
            if (bridge != o.bridge) return bridge < o.bridge;
            return port < o.port;
        }
    };
    struct Port {
        int link = -1;
        uint16_t id = 0;
        uint32_t cost = 19;
        bool up = true;
        bool has_info = false;
        Pri info;                       // best BPDU received here
        double info_msg_age = 0.0;
        uint64_t info_seq = 0;
        StpRole role = StpRole::DISABLED;
        StpState state = StpState::DISABLED;
        bool has_timer = false;
        Simulator::EventId timer = 0;
    };
    struct Bridge {
        BridgeId id;
        std::vector<Port> ports;
        uint64_t root = 0;
        uint32_t root_cost = 0;
        int root_port = -1;
    };
    struct Link {
        int a, pa, b, pb;               // bridge, port index at each end
        uint32_t cost;
        bool up = true;
    };

    void recompute(int b);
    void set_role(int b, int p, StpRole role);
    void advance_state(int b, int p, StpState next);
    void hello(int b);
    void send_config(int b, int p, double message_age);
    void send_bpdu(int b, int p, const Bpdu& bpdu);
    void receive(int b, int p, const Bytes& frame);
    Pri designated_pri(int b, int p) const;

    Simulator& sim_;
    StpConfig cfg_;
    PcapWriter* pcap_ = nullptr;
    bool verbose_ = false;
    bool started_ = false;
    long bpdus_sent_ = 0;
    std::vector<Bridge> bridges_;
    std::vector<Link> links_;
};

} // namespace netproto::link
