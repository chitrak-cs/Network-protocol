#pragma once
// ============================================================================
// arp.hpp - ARP (RFC 826) and RARP (RFC 903) on a simulated shared LAN
//
// ARP maps an IPv4 address to the MAC address that must go in the Ethernet header:
//   1. the sender broadcasts "who has 10.0.0.2? tell 10.0.0.1"
//   2. the owner answers by unicast with its MAC address
//   3. both sides cache the mapping for a while (entries age out)
// A gratuitous ARP is a request whose sender and target IP are the same: it announces an
// address (or a changed MAC) and refreshes the neighbours' caches.
// RARP does the opposite for diskless hosts: "my MAC is X, what is my IP?", answered by
// a server that holds a MAC -> IP table (superseded by BOOTP/DHCP).
// ============================================================================

#include "netproto/core/bytes.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/core/sim.hpp"

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace netproto::link {

enum ArpOp : uint16_t { ARP_REQUEST = 1, ARP_REPLY = 2, RARP_REQUEST = 3, RARP_REPLY = 4 };

struct ArpPacket {
    uint16_t htype = 1;          // 1 = Ethernet
    uint16_t ptype = 0x0800;     // IPv4
    uint8_t hlen = 6, plen = 4;
    uint16_t oper = ARP_REQUEST;
    MacAddr sha{}, tha{};        // sender / target hardware address
    Ipv4Addr spa = 0, tpa = 0;   // sender / target protocol address
};

Bytes arp_encode(const ArpPacket& p);                         // 28 bytes
std::optional<ArpPacket> arp_decode(const Bytes& payload);
bool arp_is_gratuitous(const ArpPacket& p);                   // request with spa == tpa
std::string arp_describe(const ArpPacket& p);                 // "Who has 10.0.0.2? Tell 10.0.0.1"

// A small valid IPv4 + ICMP echo request, used as demo traffic that needs ARP.
Bytes make_demo_ping(Ipv4Addr src, Ipv4Addr dst, uint16_t seq);

// ---- shared medium ------------------------------------------------------------
// A hub-like segment: every frame reaches every other port after `delay` seconds.
class Lan {
public:
    using Receiver = std::function<void(const Bytes& frame)>;
    explicit Lan(Simulator& sim, double delay = 0.0005) : sim_(sim), delay_(delay) {}

    int attach(Receiver rx);
    void send(int port, const Bytes& frame);           // frames carry no FCS (as in a pcap)
    void set_pcap(PcapWriter* w) { pcap_ = w; }
    size_t frames() const { return frames_; }

private:
    Simulator& sim_;
    double delay_;
    std::vector<Receiver> rx_;
    PcapWriter* pcap_ = nullptr;
    size_t frames_ = 0;
};

// ---- a host with an ARP cache ---------------------------------------------------------
struct ArpCacheEntry {
    Ipv4Addr ip;
    MacAddr mac;
    double remaining;   // seconds until the entry ages out
};

class ArpHost {
public:
    ArpHost(Simulator& sim, Lan& lan, std::string name, const MacAddr& mac, Ipv4Addr ip);

    // Sends an IPv4 packet to `dst` on this LAN: resolves the MAC with ARP first if needed.
    void send_ip(Ipv4Addr dst, const Bytes& ip_packet);
    // Gratuitous ARP: broadcast "I am ip, my MAC is mac".
    void announce();
    // Changes the NIC (new MAC) without telling anyone, as when a card is swapped.
    void set_mac(const MacAddr& mac) { mac_ = mac; }
    // RARP client: ask for the IP address that belongs to our MAC.
    void rarp_request();
    // RARP server: MAC -> IP table. A host with a non-empty table answers RARP requests.
    void add_rarp_entry(const MacAddr& mac, Ipv4Addr ip) { rarp_table_[mac] = ip; }

    std::vector<ArpCacheEntry> cache() const;
    void set_cache_ttl(double s) { cache_ttl_ = s; }
    void set_retry(double interval, int max_tries) { retry_interval_ = interval; max_tries_ = max_tries; }
    void on_ip(std::function<void(const Bytes&)> f) { on_ip_ = std::move(f); }

    const std::string& name() const { return name_; }
    const MacAddr& mac() const { return mac_; }
    Ipv4Addr ip() const { return ip_; }

    // statistics
    int requests_sent = 0, replies_sent = 0, ip_received = 0, ip_dropped = 0;

private:
    struct Entry { MacAddr mac; double expires; };
    struct Pending { std::vector<Bytes> packets; int tries = 0; Simulator::EventId timer = 0; };

    void receive(const Bytes& frame);
    void handle_arp(const ArpPacket& p);
    void handle_rarp(const ArpPacket& p);
    void transmit(const MacAddr& dst, uint16_t type, const Bytes& payload);
    void send_request(Ipv4Addr target);
    void learn(Ipv4Addr ip, const MacAddr& mac);
    void flush(Ipv4Addr ip);
    std::optional<MacAddr> lookup(Ipv4Addr ip);

    Simulator& sim_;
    Lan& lan_;
    int port_;
    std::string name_;
    MacAddr mac_;
    Ipv4Addr ip_;
    double cache_ttl_ = 30.0, retry_interval_ = 1.0;
    int max_tries_ = 3;
    std::map<Ipv4Addr, Entry> cache_;
    std::map<Ipv4Addr, Pending> pending_;
    std::map<MacAddr, Ipv4Addr> rarp_table_;
    std::function<void(const Bytes&)> on_ip_;
};

} // namespace netproto::link
