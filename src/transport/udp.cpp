// ============================================================================
// udp.cpp - UDP header codec (RFC 768) and the real UDP echo over 127.0.0.1
// ============================================================================

#include "netproto/transport/udp.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/transport/ipv4_local.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

namespace netproto::transport {

// ---------------------------------------------------------------------------
// Codec
// ---------------------------------------------------------------------------
Bytes encode_udp(Ipv4Addr src, Ipv4Addr dst, uint16_t src_port, uint16_t dst_port, const Bytes& payload) {
    ByteWriter w(8 + payload.size());
    w.u16(src_port).u16(dst_port).u16(uint16_t(8 + payload.size())).u16(0).bytes(payload);
    uint16_t c = pseudo_header_checksum(src, dst, PROTO_UDP, w.data());
    if (c == 0) c = 0xFFFF;   // 0 would mean "no checksum"
    w.patch_u16(6, c);
    return w.take();
}

bool decode_udp(const Bytes& wire, Ipv4Addr src, Ipv4Addr dst, UdpDatagram& out, std::string* err) {
    auto fail = [&](const char* why) {
        if (err) *err = why;
        return false;
    };
    if (wire.size() < 8) return fail("shorter than the 8-byte UDP header");
    ByteReader r(wire);
    out.src_port = r.u16();
    out.dst_port = r.u16();
    out.length = r.u16();
    out.checksum = r.u16();
    if (out.length < 8 || out.length > wire.size()) return fail("length field does not match the datagram");
    // Anything beyond `length` is IP padding and is not covered by the checksum.
    if (out.checksum != 0 && pseudo_header_checksum(src, dst, PROTO_UDP, wire.data(), out.length) != 0)
        return fail("checksum mismatch");
    out.payload = r.bytes(out.length - 8);
    return true;
}

// ---------------------------------------------------------------------------
// Real echo: a server thread and a client thread in this process
// ---------------------------------------------------------------------------
namespace {

void set_timeout(int fd, int ms) {
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

} // namespace

UdpEchoReport run_udp_echo(const std::vector<std::string>& messages, int timeout_ms, uint16_t port) {
    UdpEchoReport rep;
    rep.sent = messages;

    int srv = socket(AF_INET, SOCK_DGRAM, 0);
    if (srv < 0) {
        rep.error = std::string("socket: ") + std::strerror(errno);
        return rep;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    socklen_t alen = sizeof(addr);
    if (bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
        getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) < 0) {
        rep.error = std::string("bind: ") + std::strerror(errno);
        close(srv);
        return rep;
    }
    rep.port = ntohs(addr.sin_port);
    set_timeout(srv, 100);

    std::atomic<bool> stop{false};
    std::thread server([&] {
        char buf[2048];
        while (!stop) {
            sockaddr_in from{};
            socklen_t flen = sizeof(from);
            ssize_t n = recvfrom(srv, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &flen);
            if (n < 0) continue;   // timeout: look at `stop` again
            sendto(srv, buf, size_t(n), 0, reinterpret_cast<sockaddr*>(&from), flen);
        }
    });

    int cli = socket(AF_INET, SOCK_DGRAM, 0);
    if (cli < 0) {
        rep.error = std::string("socket: ") + std::strerror(errno);
    } else {
        set_timeout(cli, timeout_ms);
        for (const std::string& m : messages) {
            sendto(cli, m.data(), m.size(), 0, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
            char buf[2048];
            ssize_t n = recvfrom(cli, buf, sizeof(buf), 0, nullptr, nullptr);
            if (n < 0) {
                ++rep.timeouts;
                rep.echoed.push_back("");
            } else {
                rep.echoed.push_back(std::string(buf, size_t(n)));
            }
        }
        close(cli);
    }
    stop = true;
    server.join();
    close(srv);

    rep.ok = rep.error.empty() && rep.timeouts == 0 && rep.echoed == rep.sent;
    return rep;
}

} // namespace netproto::transport
