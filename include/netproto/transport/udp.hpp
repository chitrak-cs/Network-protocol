#pragma once
// ============================================================================
// udp.hpp - User Datagram Protocol (RFC 768) and a real localhost echo
//
//   0      7 8     15 16    23 24    31
//  +--------+--------+--------+--------+
//  |   source port   | destination port|
//  +--------+--------+--------+--------+
//  |     length      |    checksum     |
//  +--------+--------+--------+--------+
//  |             data ...
//
// The checksum covers a pseudo-header (src IP, dst IP, 0, proto 17, UDP length),
// the UDP header and the data, so a datagram delivered to the wrong host or
// port is detected. A computed checksum of 0 is sent as 0xFFFF because 0 means
// "no checksum" in IPv4.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <string>
#include <vector>

namespace netproto::transport {

struct UdpDatagram {
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint16_t length = 0;     // header + data, as read from the wire
    uint16_t checksum = 0;
    Bytes payload;
};

Bytes encode_udp(Ipv4Addr src, Ipv4Addr dst, uint16_t src_port, uint16_t dst_port, const Bytes& payload);
// Fails (returns false, fills *err) on a short buffer, a bad length or a bad checksum.
bool decode_udp(const Bytes& wire, Ipv4Addr src, Ipv4Addr dst, UdpDatagram& out, std::string* err = nullptr);

// ---- real sockets (127.0.0.1 only) ------------------------------------------
struct UdpEchoReport {
    uint16_t port = 0;                    // ephemeral port the server bound
    std::vector<std::string> sent;        // what the client sent
    std::vector<std::string> echoed;      // what the client got back ("" on timeout)
    int timeouts = 0;
    bool ok = false;
    std::string error;
};

// Server and client run in two threads of this process. Every recvfrom has a
// timeout. port 0 = let the kernel choose.
UdpEchoReport run_udp_echo(const std::vector<std::string>& messages, int timeout_ms = 1000, uint16_t port = 0);

} // namespace netproto::transport
