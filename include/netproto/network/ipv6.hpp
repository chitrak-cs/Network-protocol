#pragma once
// ============================================================================
// ipv6.hpp - IPv6 header, extension header chain, address text, EUI-64
//                                         (RFC 8200, 4291, 5952, 4862)
//
// Fixed 40-byte header: version(4) traffic class(8) flow label(20), payload
// length, next header, hop limit, source, destination. Optional features live in
// extension headers chained by the Next Header field:
//     IPv6 header (NH=0) -> Hop-by-Hop (NH=43) -> Routing (NH=44) -> Fragment (NH=17) -> UDP ...
// Every extension header starts with (next header, length) except Fragment,
// which is always 8 bytes. Length counts 8-byte units after the first 8 bytes.
//
// Text form (RFC 5952): lower-case hex, no leading zeros in a group, the longest
// run of two or more zero groups becomes "::" (the first one if tied).
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <array>
#include <string>
#include <vector>

namespace netproto::network {

using Ipv6Addr = std::array<uint8_t, 16>;

bool parse_ipv6(const std::string& s, Ipv6Addr& out);      // accepts "::", embedded IPv4, any case
std::string ipv6_to_string(const Ipv6Addr& a);             // RFC 5952 compressed form
std::string ipv6_expanded(const Ipv6Addr& a);              // 8 groups of 4 hex digits
// "global unicast", "link-local", "unique local", "loopback", "multicast (scope ...)" ...
std::string ipv6_kind(const Ipv6Addr& a);

// Modified EUI-64 interface id from a MAC: flip the universal/local bit, insert ff:fe.
std::array<uint8_t, 8> eui64_from_mac(const MacAddr& mac);
Ipv6Addr link_local_from_mac(const MacAddr& mac);                          // fe80::/64 + EUI-64
Ipv6Addr address_from_prefix(const Ipv6Addr& prefix64, const MacAddr& mac); // SLAAC address
// Solicited-node multicast address ff02::1:ffXX:XXXX used by neighbour discovery.
Ipv6Addr solicited_node(const Ipv6Addr& a);

constexpr uint8_t NH_HOP_BY_HOP = 0;
constexpr uint8_t NH_ROUTING = 43;
constexpr uint8_t NH_FRAGMENT = 44;
constexpr uint8_t NH_DEST_OPTIONS = 60;
constexpr uint8_t NH_NO_NEXT = 59;
constexpr uint8_t NH_ICMPV6 = 58;
constexpr uint8_t NH_TCP = 6;
constexpr uint8_t NH_UDP = 17;

bool is_extension_header(uint8_t nh);
std::string next_header_name(uint8_t nh);

struct Ipv6Header {
    uint8_t traffic_class = 0;
    uint32_t flow_label = 0;         // 20 bits
    uint16_t payload_length = 0;     // filled by encode_ipv6 (includes extension headers)
    uint8_t next_header = 0;         // filled by encode_ipv6 from the chain
    uint8_t hop_limit = 64;
    Ipv6Addr src{}, dst{};
};

// One extension header. `body` is everything after its first two bytes, so
// its wire size is 2 + body.size(), which must be a multiple of 8.
struct ExtHeader {
    uint8_t type = 0;                // NH_HOP_BY_HOP, NH_ROUTING, NH_FRAGMENT, NH_DEST_OPTIONS
    Bytes body;
};

// Hop-by-Hop / Destination Options header from raw TLV options, padded with Pad1/PadN.
ExtHeader make_options_header(uint8_t type, const Bytes& options);
// Router Alert option TLV (type 5, len 2, value 0), as used by MLD.
Bytes router_alert_option();
// Fragment header: offset in 8-byte units, M flag, identification.
ExtHeader make_fragment_header(uint16_t offset_units, bool more, uint32_t id);
// Routing header type 2-style: segments_left plus addresses is out of scope, raw body.
ExtHeader make_routing_header(uint8_t routing_type, uint8_t segments_left, const Bytes& data);

struct Ipv6Packet {
    Ipv6Header h;
    std::vector<ExtHeader> ext;
    uint8_t upper_proto = NH_NO_NEXT;   // protocol after the chain
    Bytes payload;
};

Bytes encode_ipv6(const Ipv6Packet& p);
bool decode_ipv6(const Bytes& wire, Ipv6Packet& out, std::string* err = nullptr);

// "Hop-by-Hop -> Fragment -> UDP"
std::string describe_chain(const Ipv6Packet& p);

// UDP/ICMPv6 checksum over the IPv6 pseudo-header (RFC 8200 section 8.1).
uint16_t ipv6_pseudo_checksum(const Ipv6Addr& src, const Ipv6Addr& dst, uint8_t proto, const Bytes& segment);

} // namespace netproto::network
