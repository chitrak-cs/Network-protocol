// ============================================================================
// demo_udp.cpp - "netproto udp": the datagram format, then a real echo
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/transport/demos.hpp"
#include "netproto/transport/ipv4_local.hpp"
#include "netproto/transport/udp.hpp"
#include <algorithm>

namespace netproto::transport {

int run_udp_demo(const Args& a) {
    int count = std::max(1, a.get_int("count", 3));
    std::string first = a.get_string("msg", "hello udp");
    int timeout = a.get_int("timeout-ms", 1000);
    uint16_t port = uint16_t(a.get_int("port", 0));
    std::string pcap_path = a.get_string("pcap", "captures/udp.pcap");

    const Ipv4Addr lo = ipv4(127, 0, 0, 1);
    heading("UDP datagram (RFC 768)");
    Bytes wire = encode_udp(lo, lo, 40000, 7007, to_bytes(first));
    sayln("  " + std::to_string(wire.size()) + " bytes on the wire: 8-byte header + " + std::to_string(first.size()) +
          " bytes of data");
    say(hex_dump(wire));
    UdpDatagram d;
    std::string err;
    bool ok = decode_udp(wire, lo, lo, d, &err);
    kv("src port / dst port", std::to_string(d.src_port) + " / " + std::to_string(d.dst_port));
    kv("length", std::to_string(d.length));
    char cs[16];
    std::snprintf(cs, sizeof(cs), "0x%04x", d.checksum);
    kv("checksum", std::string(cs) + "  (pseudo-header + header + data)");
    kv("receiver verifies", ok ? color::GREEN + "ok" + color::RESET : "FAILED: " + err);
    Bytes bad = wire;
    bad.back() ^= 0x01;
    UdpDatagram d2;
    decode_udp(bad, lo, lo, d2, &err);
    kv("one flipped bit", color::YELLOW + "rejected: " + err + color::RESET);
    UdpDatagram d3;
    decode_udp(wire, ipv4(10, 9, 9, 9), lo, d3, &err);
    kv("wrong source IP", color::YELLOW + "rejected: " + err + color::RESET);

    heading("Real UDP echo on 127.0.0.1");
    std::vector<std::string> msgs;
    for (int i = 0; i < count; ++i) msgs.push_back(i == 0 ? first : "datagram number " + std::to_string(i + 1));
    UdpEchoReport rep = run_udp_echo(msgs, timeout, port);
    if (!rep.error.empty()) {
        sayln(color::RED + "  error: " + rep.error + color::RESET);
        return 1;
    }
    sayln("  server bound 127.0.0.1:" + std::to_string(rep.port) + " (recvfrom/sendto, no connection)");

    PcapWriter pcap(pcap_path, LinkType::RAW_IP);
    uint16_t id = 1;
    double t = 0;
    for (size_t i = 0; i < rep.sent.size(); ++i) {
        sayln("  client -> server  \"" + rep.sent[i] + "\"");
        if (rep.echoed[i].empty() && !rep.sent[i].empty()) {
            sayln(color::RED + "  (timeout, no reply)" + color::RESET);
            continue;
        }
        sayln("  server -> client  \"" + rep.echoed[i] + "\"");
        if (pcap.ok()) {
            pcap.write(wrap_ipv4(lo, lo, PROTO_UDP, encode_udp(lo, lo, 40000, rep.port, to_bytes(rep.sent[i])), id++), t);
            pcap.write(wrap_ipv4(lo, lo, PROTO_UDP, encode_udp(lo, lo, rep.port, 40000, to_bytes(rep.echoed[i])), id++), t + 0.0001);
        }
        t += 0.001;
    }
    kv("result", rep.ok ? color::GREEN + "all " + std::to_string(count) + " datagrams echoed" + color::RESET
                        : color::RED + std::to_string(rep.timeouts) + " timeouts" + color::RESET);
    if (pcap.ok()) kv("pcap", pcap.path() + " (" + std::to_string(pcap.count()) + " packets, re-encoded with our codec)");
    return rep.ok ? 0 : 1;
}

} // namespace netproto::transport
