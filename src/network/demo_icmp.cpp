// ============================================================================
// demo_icmp.cpp - "netproto icmp": simulated ping and traceroute, real ping
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/network/demos.hpp"
#include "netproto/network/icmp.hpp"
#include "netproto/network/nat.hpp"

#include <memory>
#include <algorithm>

namespace netproto::network {

namespace {

const Ipv4Addr PROBER = 0x0a000002;    // 10.0.0.2

struct Lab {
    Simulator sim;
    Rng rng;
    std::unique_ptr<RouterChain> chain;
    std::unique_ptr<PcapWriter> pcap;

    Lab(uint64_t seed, int routers, double loss, const std::string& pcap_path) : rng(seed) {
        std::vector<ChainNode> r;
        const double delays[] = {0.002, 0.005, 0.012, 0.008, 0.015, 0.004};
        for (int i = 0; i < routers; ++i)
            r.push_back({"R" + std::to_string(i + 1), ipv4(10, 0, uint8_t(i + 1), 1), delays[i % 6]});
        ChainNode host{"server", ipv4(10, 0, uint8_t(routers + 1), 10), 0.003};
        chain = std::make_unique<RouterChain>(sim, rng, PROBER, r, host);
        chain->set_loss(loss);
        pcap = std::make_unique<PcapWriter>(pcap_path, LinkType::RAW_IP);
        chain->set_tap([this](const Bytes& b, double t) { if (pcap->ok()) pcap->write(b, t); });
    }

    Ipv4Addr dest() const { return chain->node(chain->hop_count() - 1).addr; }

    // Sends one probe and runs the simulation until its reply (if any) arrives.
    bool probe(const Bytes& pkt, Bytes& reply, double& rtt) {
        bool got = false;
        double t0 = sim.now();
        chain->send(pkt, [&](const Bytes& r) {
            if (!got) { reply = r; rtt = (sim.now() - t0) * 1000.0; got = true; }
        });
        sim.run();
        return got;
    }
};

Bytes udp_probe(Ipv4Addr dst, uint16_t dport, uint8_t ttl, uint16_t id) {
    Bytes pkt = make_udp_packet(PROBER, 40000, dst, dport, Bytes(12, 0x42), id);
    Ipv4Packet p;
    decode_ipv4(pkt, p);
    p.h.ttl = ttl;
    return encode_ipv4(p);
}

Bytes echo_probe(Ipv4Addr dst, uint16_t seq, uint8_t ttl) {
    Bytes pkt = make_icmp_echo_packet(PROBER, dst, 0x1234, seq, Bytes(32, 0x61));
    Ipv4Packet p;
    decode_ipv4(pkt, p);
    p.h.ttl = ttl;
    return encode_ipv4(p);
}

bool parse_reply(const Bytes& wire, Ipv4Packet& ip, IcmpMessage& m) {
    return decode_ipv4(wire, ip) && ip.h.protocol == PROTO_ICMP && decode_icmp(ip.payload, m);
}

void do_ping(Lab& lab, Ipv4Addr dst, int count) {
    heading("Simulated ping to " + ipv4_to_string(dst));
    int received = 0;
    double sum = 0, mn = 1e9, mx = 0;
    for (int seq = 1; seq <= count; ++seq) {
        Bytes reply;
        double rtt = 0;
        if (!lab.probe(echo_probe(dst, uint16_t(seq), 64), reply, rtt)) {
            sayln("  seq=" + std::to_string(seq) + " timeout");
            continue;
        }
        Ipv4Packet ip;
        IcmpMessage m;
        if (!parse_reply(reply, ip, m)) continue;
        char line[160];
        if (m.type == ICMP_ECHO_REPLY) {
            std::snprintf(line, sizeof(line), "  %zu bytes from %s: icmp_seq=%d ttl=%d time=%.2f ms", m.data.size() + 8,
                          ipv4_to_string(ip.h.src).c_str(), seq, ip.h.ttl, rtt);
            ++received;
            sum += rtt;
            mn = std::min(mn, rtt);
            mx = std::max(mx, rtt);
        } else {
            std::snprintf(line, sizeof(line), "  from %s: %s", ipv4_to_string(ip.h.src).c_str(), describe_icmp(m).c_str());
        }
        sayln(line);
    }
    char s[160];
    std::snprintf(s, sizeof(s), "  %d sent, %d received, %d%% loss", count, received, (count - received) * 100 / count);
    sayln(s);
    if (received) {
        std::snprintf(s, sizeof(s), "  rtt min/avg/max = %.2f/%.2f/%.2f ms", mn, sum / received, mx);
        sayln(s);
    }
}

void do_traceroute(Lab& lab, Ipv4Addr dst, int max_hops) {
    heading("Simulated traceroute to " + ipv4_to_string(dst) + " (UDP probes, TTL 1, 2, 3 ...)");
    for (int ttl = 1; ttl <= max_hops; ++ttl) {
        std::string line = "  " + std::string(ttl < 10 ? " " : "") + std::to_string(ttl) + "  ";
        std::string who;
        bool done = false;
        for (int k = 0; k < 3; ++k) {
            Bytes reply;
            double rtt = 0;
            if (!lab.probe(udp_probe(dst, uint16_t(33434 + ttl * 3 + k), uint8_t(ttl), uint16_t(100 + ttl * 3 + k)), reply, rtt)) {
                line += "*  ";
                continue;
            }
            Ipv4Packet ip;
            IcmpMessage m;
            if (!parse_reply(reply, ip, m)) continue;
            std::string from = ipv4_to_string(ip.h.src);
            if (from != who) {
                line += from + "  ";
                who = from;
            }
            char t[24];
            std::snprintf(t, sizeof(t), "%.2f ms  ", rtt);
            line += t;
            if (m.type == ICMP_DEST_UNREACHABLE) {
                done = true;
                if (m.code != UNREACH_PORT) line += "(" + describe_icmp(m) + ") ";
            }
        }
        sayln(line);
        if (done) {
            sayln("  " + color::DIM + "destination answered ICMP port unreachable: the probe got all the way there." + color::RESET);
            return;
        }
    }
    sayln("  " + color::YELLOW + "gave up after " + std::to_string(max_hops) + " hops" + color::RESET);
}

void do_messages(Lab& lab) {
    heading("ICMP error messages");
    Ipv4Addr base = lab.dest();
    struct Case { const char* what; Ipv4Addr dst; uint8_t ttl; bool udp; };
    Case cases[] = {
        {"TTL=2 toward the server (dies at R2)", base, 2, false},
        {"address in the server's subnet that nobody owns", (base & 0xffffff00) | 99, 64, true},
        {"address no router knows (no route)", ipv4(172, 16, 5, 5), 64, true},
        {"UDP to the server's closed port", base, 64, true},
    };
    for (const Case& c : cases) {
        Bytes reply;
        double rtt = 0;
        Bytes probe = c.udp ? udp_probe(c.dst, 9999, c.ttl, 7) : echo_probe(c.dst, 1, c.ttl);
        if (!lab.probe(probe, reply, rtt)) {
            sayln("  " + std::string(c.what) + ": no reply");
            continue;
        }
        Ipv4Packet ip;
        IcmpMessage m;
        if (!parse_reply(reply, ip, m)) continue;
        sayln("  " + std::string(c.what));
        sayln("      -> from " + ipv4_to_string(ip.h.src) + ": " + color::BOLD + describe_icmp(m) + color::RESET);
        if (m.type == ICMP_DEST_UNREACHABLE || m.type == ICMP_TIME_EXCEEDED) {
            ByteReader r(m.data);
            r.skip(12);
            Ipv4Addr qs = r.u32(), qd = r.u32();
            sayln("         quotes the original packet header: " + ipv4_to_string(qs) + " -> " + ipv4_to_string(qd) + " + 8 bytes of payload");
        }
    }
}

} // namespace

int demo_icmp(const Args& a) {
    if (a.has("real")) {
        std::string host = a.get_string("real", "127.0.0.1");
        if (host.empty() || host == "true") host = "127.0.0.1";
        heading("Real ping (unprivileged ICMP datagram socket)");
        return real_ping(host, std::max(1, a.get_int("count", 3)), 1500);
    }
    int routers = std::min(6, std::max(1, a.get_int("hops", 4)));
    double loss = a.get_double("loss", 0.0);
    Lab lab(uint64_t(a.get_int("seed", 1)), routers, loss, a.get_string("pcap", "captures/icmp.pcap"));
    std::string mode = a.get_string("mode", "all");

    Ipv4Addr dst = lab.dest();
    if (a.has("dst")) {
        if (!parse_ipv4(a.get_string("dst"), dst)) {
            sayln(color::RED + "bad --dst address" + color::RESET);
            return 1;
        }
    }
    sayln("Path: prober 10.0.0.2");
    for (size_t i = 0; i < lab.chain->hop_count(); ++i)
        sayln("      -> " + lab.chain->node(i).name + " " + ipv4_to_string(lab.chain->node(i).addr) + "  (link delay " +
              fmt(lab.chain->node(i).delay_s * 1000, 0) + " ms)");
    if (mode == "all" || mode == "ping") do_ping(lab, dst, std::max(1, a.get_int("count", 4)));
    if (mode == "all" || mode == "traceroute") do_traceroute(lab, dst, 12);
    if (mode == "all") do_messages(lab);
    if (lab.pcap->ok()) kv("pcap", lab.pcap->path() + " (" + std::to_string(lab.pcap->count()) + " packets)");
    return 0;
}

} // namespace netproto::network
