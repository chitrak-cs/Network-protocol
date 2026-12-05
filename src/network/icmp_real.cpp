// ============================================================================
// icmp_real.cpp - real ping through an unprivileged ICMP datagram socket
//
// Linux allows socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP) without root when the
// caller's group is inside net.ipv4.ping_group_range. The kernel owns the IP
// header and rewrites the echo identifier, so we only build the ICMP part.
// ============================================================================

#include "netproto/network/icmp.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace netproto::network {

namespace {
std::string ping_group_range() {
    std::ifstream f("/proc/sys/net/ipv4/ping_group_range");
    std::string a, b;
    if (f >> a >> b) return a + " " + b;
    return "unknown";
}
} // namespace

int real_ping(const std::string& host, int count, int timeout_ms) {
    addrinfo hints{};
    hints.ai_family = AF_INET;
    addrinfo* res = nullptr;
    int gai = getaddrinfo(host.c_str(), nullptr, &hints, &res);
    if (gai != 0 || !res) {
        sayln(color::RED + "cannot resolve '" + host + "': " + gai_strerror(gai) + color::RESET);
        return 1;
    }
    sockaddr_in dst = *reinterpret_cast<sockaddr_in*>(res->ai_addr);
    freeaddrinfo(res);

    int fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (fd < 0) {
        int e = errno;
        sayln(color::RED + std::string("cannot open an ICMP datagram socket: ") + std::strerror(e) + color::RESET);
        if (e == EACCES || e == EPERM) {
            sayln("  The kernel only allows unprivileged ping for groups inside net.ipv4.ping_group_range.");
            sayln("  Current range: " + ping_group_range() + "   (your gid is " + std::to_string(getgid()) + ")");
            sayln("  To allow it for everyone (needs root, one time):");
            sayln("      sudo sysctl -w net.ipv4.ping_group_range=\"0 2147483647\"");
            sayln("  The simulated ping and traceroute (no --real) work without any of this.");
        }
        return 2;
    }

    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &dst.sin_addr, ip, sizeof(ip));
    sayln("PING " + host + " (" + ip + ") over an unprivileged ICMP socket, " + std::to_string(count) + " probes");

    int received = 0;
    double min_ms = 1e9, max_ms = 0, sum_ms = 0;
    for (int seq = 1; seq <= count; ++seq) {
        Bytes pkt = encode_icmp(make_echo(true, 0, uint16_t(seq), to_bytes("netproto real ping")));
        auto t0 = std::chrono::steady_clock::now();
        if (::sendto(fd, pkt.data(), pkt.size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) < 0) {
            sayln(color::RED + std::string("sendto failed: ") + std::strerror(errno) + color::RESET);
            continue;
        }
        bool got = false;
        while (!got) {
            auto left = timeout_ms - int(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
            if (left <= 0) break;
            pollfd pfd{fd, POLLIN, 0};
            if (::poll(&pfd, 1, left) <= 0) break;
            uint8_t buf[1500];
            sockaddr_in from{};
            socklen_t fl = sizeof(from);
            ssize_t n = ::recvfrom(fd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&from), &fl);
            if (n < 0) break;
            IcmpMessage m;
            if (!decode_icmp(Bytes(buf, buf + n), m)) continue;
            double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
            if (m.type == ICMP_ECHO_REPLY && m.seq() == seq) {
                char fip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &from.sin_addr, fip, sizeof(fip));
                char line[160];
                std::snprintf(line, sizeof(line), "  %zd bytes from %s: icmp_seq=%d time=%.3f ms", n, fip, seq, ms);
                sayln(line);
                ++received;
                min_ms = std::min(min_ms, ms);
                max_ms = std::max(max_ms, ms);
                sum_ms += ms;
                got = true;
            } else if (m.type == ICMP_DEST_UNREACHABLE || m.type == ICMP_TIME_EXCEEDED) {
                sayln("  icmp_seq=" + std::to_string(seq) + ": " + describe_icmp(m));
                got = true;
            }
        }
        if (!got) sayln("  icmp_seq=" + std::to_string(seq) + ": timeout");
        if (seq < count) usleep(200 * 1000);
    }
    ::close(fd);
    char stats[200];
    std::snprintf(stats, sizeof(stats), "%d sent, %d received, %d%% loss", count, received, count ? (count - received) * 100 / count : 0);
    sayln(stats);
    if (received) {
        std::snprintf(stats, sizeof(stats), "rtt min/avg/max = %.3f/%.3f/%.3f ms", min_ms, sum_ms / received, max_ms);
        sayln(stats);
    }
    return received > 0 ? 0 : 3;
}

} // namespace netproto::network
