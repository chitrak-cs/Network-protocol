#pragma once
// ============================================================================
// ipv4.hpp - IPv4 header, checksum, fragmentation and reassembly (RFC 791)
//
// The header is 20 bytes plus up to 40 bytes of options. Fields are written
// with ByteWriter (network order); the header checksum (RFC 1071) covers the
// header only. Fragmentation splits the payload into pieces whose length is a
// multiple of 8 (the offset field counts 8-byte units) and sets MF on all but
// the last. Reassembly keys on (src, dst, protocol, identification) and
// accepts the pieces in any order.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <map>
#include <optional>
#include <string>
#include <vector>

namespace netproto::network {

constexpr uint8_t PROTO_ICMP = 1;
constexpr uint8_t PROTO_IGMP = 2;
constexpr uint8_t PROTO_TCP = 6;
constexpr uint8_t PROTO_UDP = 17;

struct Ipv4Header {
    uint8_t tos = 0;
    uint16_t total_length = 0;      // filled by encode_ipv4
    uint16_t id = 0;
    bool dont_fragment = false;     // DF
    bool more_fragments = false;    // MF
    uint16_t frag_offset = 0;       // in 8-byte units
    uint8_t ttl = 64;
    uint8_t protocol = 0;
    uint16_t checksum = 0;          // filled by encode_ipv4, read by decode_ipv4
    Ipv4Addr src = 0;
    Ipv4Addr dst = 0;
    Bytes options;                  // padded with zeros to a multiple of 4 on encode

    size_t header_length() const { return 20 + (options.size() + 3) / 4 * 4; }
};

struct Ipv4Packet {
    Ipv4Header h;
    Bytes payload;
};

// Serialises the packet. total_length, IHL and the header checksum are computed.
Bytes encode_ipv4(const Ipv4Packet& p);

// Parses and validates (version, IHL, length, header checksum). On failure
// returns false and puts the reason in *err.
bool decode_ipv4(const Bytes& wire, Ipv4Packet& out, std::string* err = nullptr);

// Protocol number as text ("ICMP", "TCP", "UDP", "IGMP" or the number).
std::string protocol_name(uint8_t proto);

// One line summary: "10.0.0.1 -> 10.0.0.2 proto=UDP ttl=64 id=7 len=1500 off=185 MF".
std::string describe_ipv4(const Ipv4Header& h);

// Splits p so that every fragment fits in `mtu` bytes. Returns false (and sets
// *err) when DF is set and the packet is too big, or the MTU is too small.
// A packet that already fits is returned unchanged. Options are kept on the
// first fragment only (simplification: real IP copies options with the copy bit).
bool fragment_ipv4(const Ipv4Packet& p, size_t mtu, std::vector<Ipv4Packet>& out, std::string* err = nullptr);

// Collects fragments until a datagram is complete.
class Reassembler {
public:
    // Returns the whole datagram when `frag` completes one (or is not a fragment).
    std::optional<Ipv4Packet> add(const Ipv4Packet& frag);
    size_t pending() const { return table_.size(); }   // datagrams still incomplete

private:
    struct Key {
        Ipv4Addr src, dst;
        uint8_t proto;
        uint16_t id;
        bool operator<(const Key& o) const {
            if (src != o.src) return src < o.src;
            if (dst != o.dst) return dst < o.dst;
            if (proto != o.proto) return proto < o.proto;
            return id < o.id;
        }
    };
    struct Entry {
        std::map<uint32_t, Bytes> parts;   // byte offset -> data
        long total = -1;                   // known once the MF=0 fragment arrives
        bool have_first = false;
        Ipv4Header first;
    };
    std::map<Key, Entry> table_;
};

} // namespace netproto::network
