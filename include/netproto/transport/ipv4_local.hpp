#pragma once
// ============================================================================
// ipv4_local.hpp - a minimal IPv4 header (RFC 791) for the transport module
//
// TCP, UDP and SCTP segments travel inside IP packets. The transport module
// must not depend on the network module, so this is a small local copy that
// only builds a 20-byte header (no options, no fragmentation). It is used to
// wrap simulated segments so that captures/*.pcap (LinkType RAW_IP) decode in
// Wireshark as IP -> TCP / UDP / SCTP.
// ============================================================================

#include "netproto/core/bytes.hpp"
#include "netproto/core/checksum.hpp"

namespace netproto::transport {

constexpr uint8_t PROTO_TCP = 6;
constexpr uint8_t PROTO_UDP = 17;
constexpr uint8_t PROTO_SCTP = 132;

// Version 4, IHL 5, DF set, TTL 64, header checksum filled in.
inline Bytes wrap_ipv4(Ipv4Addr src, Ipv4Addr dst, uint8_t proto, const Bytes& payload, uint16_t id) {
    ByteWriter w(20 + payload.size());
    w.u8(0x45).u8(0).u16(uint16_t(20 + payload.size())).u16(id).u16(0x4000);
    w.u8(64).u8(proto).u16(0).u32(src).u32(dst);
    w.patch_u16(10, internet_checksum(w.data().data(), 20));
    w.bytes(payload);
    return w.take();
}

} // namespace netproto::transport
