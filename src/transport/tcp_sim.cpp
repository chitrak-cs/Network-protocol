// ============================================================================
// tcp_sim.cpp - two TCP endpoints joined by a simulated link
//
// The link is one direction of a point-to-point line: a drop-tail queue in front
// of a transmitter of `bw` bits/s, then `delay` seconds of propagation. A packet
// is dropped when the queue is full (congestion) or at random with probability
// `loss`. Every segment is encoded to bytes, wrapped in an IPv4 header and written
// to the pcap at the moment the sender puts it on the wire (like a capture on
// the sender's interface: lost segments are visible, and so are retransmissions).
// The receiver parses the bytes again, so the checksum really protects the data.
// ============================================================================

#include "netproto/transport/tcp.hpp"

#include "netproto/core/pcap.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/transport/ipv4_local.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <memory>

namespace netproto::transport {

namespace {

enum class Fate { DELIVERED, RANDOM_LOSS, QUEUE_DROP, HOOK_DROP };

class SimLink {
public:
    SimLink(Simulator& sim, Rng& rng, double bw_bps, double delay_s, double loss, double queue_bytes)
        : sim_(sim), rng_(rng), bw_(bw_bps), delay_(delay_s), loss_(loss), queue_bytes_(queue_bytes) {}

    Fate transmit(size_t bytes, bool hook_drop, std::function<void()> deliver) {
        ++stats.sent;
        stats.bytes += bytes;
        double now = sim_.now();
        double backlog_bytes = std::max(0.0, busy_until_ - now) * bw_ / 8.0;
        if (backlog_bytes + double(bytes) > queue_bytes_) {   // drop-tail
            ++stats.queue_dropped;
            return Fate::QUEUE_DROP;
        }
        busy_until_ = std::max(now, busy_until_) + double(bytes) * 8.0 / bw_;   // serialization
        if (hook_drop) {
            ++stats.hook_dropped;
            return Fate::HOOK_DROP;
        }
        if (loss_ > 0 && rng_.chance(loss_)) {
            ++stats.random_lost;
            return Fate::RANDOM_LOSS;
        }
        sim_.schedule_at(busy_until_ + delay_, std::move(deliver));
        return Fate::DELIVERED;
    }

    LinkStats stats;

private:
    Simulator& sim_;
    Rng& rng_;
    double bw_, delay_, loss_, queue_bytes_;
    double busy_until_ = 0;
};

Bytes make_pattern(size_t n) {
    Bytes b(n);
    for (size_t i = 0; i < n; ++i) b[i] = uint8_t((i * 131 + (i >> 8) * 17 + 7) & 0xFF);
    return b;
}

const char* fate_text(Fate f) {
    switch (f) {
        case Fate::DELIVERED: return "";
        case Fate::RANDOM_LOSS: return "   X lost on the wire";
        case Fate::QUEUE_DROP: return "   X dropped, queue full";
        case Fate::HOOK_DROP: return "   X dropped (test hook)";
    }
    return "";
}

} // namespace

TcpSimResult run_tcp_sim(const TcpSimConfig& cfg) {
    Simulator sim;
    Rng rng(cfg.seed);
    const Ipv4Addr client_ip = ipv4(10, 0, 0, 1), server_ip = ipv4(10, 0, 0, 2);
    const uint16_t client_port = 49152, server_port = 5001;

    auto emit_event = [&](const std::string& kind, const std::string& line) {
        if (cfg.on_event) cfg.on_event(kind, sim.now(), line);
    };
    auto logger = [&](const std::string& who, const std::string& text) {
        emit_event(text.rfind("state ", 0) == 0 ? "state" : "event", who + ": " + text);
    };

    TcpEndpoint client(sim, "client", client_ip, client_port, cfg.client, uint32_t(rng.engine()()));
    TcpEndpoint server(sim, "server", server_ip, server_port, cfg.server, uint32_t(rng.engine()()));
    client.set_log(logger);
    server.set_log(logger);

    const double bw = cfg.bw_mbps * 1e6;
    const double qbytes = double(cfg.queue_pkts) * 1500.0;
    SimLink fwd(sim, rng, bw, cfg.delay_ms / 1000.0, cfg.loss, qbytes);
    SimLink rev(sim, rng, bw, cfg.delay_ms / 1000.0, cfg.loss, qbytes);

    std::unique_ptr<PcapWriter> pcap;
    if (!cfg.pcap_path.empty()) pcap = std::make_unique<PcapWriter>(cfg.pcap_path, LinkType::RAW_IP);
    uint16_t ip_id = 1;

    auto xmit = [&](TcpEndpoint& from, TcpEndpoint& to, SimLink& link, bool from_client, const TcpSegment& seg) {
        Bytes wire = encode_tcp(seg, from.addr(), to.addr());
        Bytes ip = wrap_ipv4(from.addr(), to.addr(), PROTO_TCP, wire, ip_id++);
        if (pcap && pcap->ok()) pcap->write(ip, sim.now());
        bool hook = cfg.drop_hook && cfg.drop_hook(seg, from_client);
        Fate fate = link.transmit(ip.size(), hook, [&from, &to, wire] {
            TcpSegment parsed;
            if (decode_tcp(wire, from.addr(), to.addr(), parsed)) to.receive(parsed);
        });
        if (cfg.trace)
            emit_event("seg", from.name() + " -> " + to.name() + "  " + from.describe(seg) + fate_text(fate));
    };
    client.set_output([&](const TcpSegment& s) { xmit(client, server, fwd, true, s); });
    server.set_output([&](const TcpSegment& s) { xmit(server, client, rev, false, s); });

    Bytes data = make_pattern(cfg.bytes);
    server.listen();
    client.connect(server_ip, server_port);
    if (cfg.bytes) client.send(data);
    client.close();
    if (cfg.both_close) server.close();

    sim.run(cfg.max_time);

    TcpSimResult r;
    r.bytes = cfg.bytes;
    r.data_ok = server.received() == data;
    r.t_established = client.established_at();
    r.t_data_done = server.last_data_at() < 0 ? r.t_established : server.last_data_at();
    r.t_end = sim.now();
    double dt = r.t_data_done - r.t_established;
    r.goodput_mbps = (cfg.bytes > 0 && dt > 0) ? double(cfg.bytes) * 8.0 / dt / 1e6 : 0.0;
    r.client_state = client.state();
    r.server_state = server.state();
    r.client = client.stats();
    r.server = server.stats();
    r.final_cwnd = client.cwnd();
    r.final_ssthresh = client.ssthresh();
    r.mss = client.mss();
    r.srtt = client.rto().srtt();
    r.rto = client.rto().rto();
    r.fwd = fwd.stats;
    r.rev = rev.stats;
    r.cwnd = client.cwnd_samples();
    if (pcap) {
        r.pcap_path = pcap->path();
        r.pcap_packets = pcap->count();
    }

    if (!cfg.csv_path.empty()) {
        std::filesystem::path p(cfg.csv_path);
        if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path());
        if (std::FILE* f = std::fopen(cfg.csv_path.c_str(), "w")) {
            std::fprintf(f, "time_s,cwnd_bytes,cwnd_segments,ssthresh_bytes,flight_bytes,event\n");
            for (const CwndSample& s : r.cwnd)
                std::fprintf(f, "%.6f,%u,%.2f,%u,%u,%s\n", s.t, s.cwnd, double(s.cwnd) / double(r.mss ? r.mss : 1460),
                             s.ssthresh, s.flight, s.event.c_str());
            std::fclose(f);
            r.csv_path = cfg.csv_path;
        }
    }
    return r;
}

} // namespace netproto::transport
