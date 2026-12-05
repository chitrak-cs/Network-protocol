#pragma once
// ============================================================================
// checksum.hpp - the Internet checksum (RFC 1071)
//
// 16-bit one's complement of the one's complement sum. Used by IPv4, ICMP,
// IGMP, UDP and TCP. A receiver that sums a packet including its checksum
// field gets 0 when nothing was damaged.
// ============================================================================

#include "netproto/core/bytes.hpp"

namespace netproto {

// Running 32-bit sum, so pseudo-header and segment can be added in parts.
uint32_t checksum_add(uint32_t sum, const uint8_t* p, size_t n);
uint16_t checksum_fold(uint32_t sum);   // fold carries, return one's complement

inline uint16_t internet_checksum(const uint8_t* p, size_t n) { return checksum_fold(checksum_add(0, p, n)); }
inline uint16_t internet_checksum(const Bytes& b) { return internet_checksum(b.data(), b.size()); }

// UDP/TCP checksum over the IPv4 pseudo-header (src, dst, 0, proto, length)
// followed by the segment. The segment's checksum field must be zero when
// computing, or left as-is when verifying (the result is then 0).
uint16_t pseudo_header_checksum(Ipv4Addr src, Ipv4Addr dst, uint8_t proto, const uint8_t* seg, size_t n);
inline uint16_t pseudo_header_checksum(Ipv4Addr src, Ipv4Addr dst, uint8_t proto, const Bytes& seg) {
    return pseudo_header_checksum(src, dst, proto, seg.data(), seg.size());
}

// CRC-32 (IEEE 802.3, reflected, poly 0xEDB88820) used by the Ethernet FCS.
uint32_t crc32_ieee(const uint8_t* p, size_t n);
inline uint32_t crc32_ieee(const Bytes& b) { return crc32_ieee(b.data(), b.size()); }

} // namespace netproto
