// ============================================================================
// demo_tcp.cpp - "netproto tcp": a TCP transfer over a simulated link
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/transport/demos.hpp"
#include "netproto/transport/tcp.hpp"

#include <algorithm>

namespace netproto::transport {

namespace {

// A small text plot of cwnd (in segments) against time.
void plot_cwnd(const std::vector<CwndSample>& s, double t0, double t1, uint32_t mss) {
    if (s.size() < 2 || t1 <= t0) return;
    const int W = 64, H = 10;
    std::vector<double> col(W, -1);
    double peak = 1;
    for (const CwndSample& p : s) {
        if (p.t < t0 || p.t > t1) continue;
        int c = std::min(W - 1, int((p.t - t0) / (t1 - t0) * W));
        double segs = double(p.cwnd) / mss;
        col[size_t(c)] = std::max(col[size_t(c)], segs);
        peak = std::max(peak, segs);
    }
    double last = 0;
    for (double& c : col) {
        if (c < 0) c = last;
        last = c;
    }
    sayln("  cwnd in segments (peak " + fmt(peak, 1) + "), time " + fmt(t0, 2) + " .. " + fmt(t1, 2) + " s");
    for (int row = H; row >= 1; --row) {
        std::string line = row == H ? "  " + std::string(4 - std::min<size_t>(3, std::to_string(int(peak)).size()), ' ') + std::to_string(int(peak)) + " |"
                                    : "       |";
        for (int c = 0; c < W; ++c) line += col[size_t(c)] / peak * H >= row - 0.5 ? '#' : ' ';
        sayln(line);
    }
    sayln("       +" + std::string(W, '-'));
}

} // namespace

int run_tcp_demo(const Args& a) {
    TcpSimConfig cfg;
    cfg.bytes = size_t(std::max(0, a.get_int("bytes", 300000)));
    cfg.loss = a.get_double("loss", 0.02);
    cfg.delay_ms = a.get_double("delay-ms", 20.0);
    cfg.bw_mbps = std::max(0.001, a.get_double("bw-mbps", 10.0));
    cfg.queue_pkts = std::max(1, a.get_int("queue", 40));
    cfg.seed = uint64_t(a.get_int("seed", 1));
    cfg.trace = a.flag("trace");
    cfg.both_close = a.flag("simultaneous-close");
    cfg.pcap_path = a.get_string("pcap", "captures/tcp.pcap");
    cfg.csv_path = a.get_string("csv", "captures/tcp_cwnd.csv");
    uint32_t iw = uint32_t(std::max(1, a.get_int("iw", 1)));
    uint32_t rcv = uint32_t(std::max(1, a.get_int("rcv-buf", 65535)));
    int ws = a.has("wscale") ? a.get_int("wscale", 0) : -1;
    uint16_t mss = uint16_t(std::min(1460, std::max(64, a.get_int("mss", 1460))));
    for (TcpConfig* c : {&cfg.client, &cfg.server}) {
        c->initial_cwnd_segments = iw;
        c->rcv_buf = rcv;
        c->wscale = ws;
        c->mss = mss;
    }

    heading("TCP over a simulated link");
    kv("transfer", std::to_string(cfg.bytes) + " bytes client -> server");
    kv("link", fmt(cfg.bw_mbps, 1) + " Mbit/s, " + fmt(cfg.delay_ms, 1) + " ms one way, loss " + fmt(cfg.loss * 100, 1) +
                   "%, queue " + std::to_string(cfg.queue_pkts) + " packets");
    kv("window", "receiver " + std::to_string(rcv) + " bytes, initial cwnd " + std::to_string(iw) + " segment(s), MSS " +
                     std::to_string(mss) + (ws >= 0 ? ", window scale " + std::to_string(ws) : ""));

    heading(cfg.trace ? "Segment trace" : "Timeline (use --trace for every segment)");
    int events_shown = 0, events_hidden = 0;
    cfg.on_event = [&](const std::string& kind, double t, const std::string& line) {
        if (kind == "event" && !cfg.trace && ++events_shown > 14) {
            ++events_hidden;
            return;
        }
        std::string stamp = color::DIM + "[" + fmt(t, 6) + "] " + color::RESET;
        if (kind == "state") sayln(stamp + color::BOLD_CYAN + line + color::RESET);
        else if (kind == "event") sayln(stamp + color::YELLOW + line + color::RESET);
        else sayln(stamp + line);
    };

    TcpSimResult r = run_tcp_sim(cfg);
    if (events_hidden) sayln("  ... " + std::to_string(events_hidden) + " more loss-recovery events not shown");

    heading("Summary");
    kv("data intact", r.data_ok ? color::GREEN + "yes, byte-exact" + color::RESET : color::RED + "NO" + color::RESET);
    kv("final states", std::string("client ") + to_string(r.client_state) + ", server " + to_string(r.server_state));
    kv("transfer time", fmt(r.t_data_done - r.t_established, 3) + " s (after the handshake), whole run " + fmt(r.t_end, 2) + " s");
    kv("goodput", fmt(r.goodput_mbps, 2) + " Mbit/s of " + fmt(cfg.bw_mbps, 1));
    kv("segments sent", std::to_string(r.client.segments_sent) + " by client, " + std::to_string(r.server.segments_sent) + " by server");
    kv("retransmissions", std::to_string(r.client.retransmits) + " (" + std::to_string(r.client.fast_retransmits) +
                               " fast retransmits, " + std::to_string(r.client.timeouts) + " timeouts)");
    kv("link drops", "forward " + std::to_string(r.fwd.random_lost + r.fwd.queue_dropped) + " of " + std::to_string(r.fwd.sent) +
                         ", reverse " + std::to_string(r.rev.random_lost + r.rev.queue_dropped) + " of " + std::to_string(r.rev.sent));
    kv("final cwnd", std::to_string(r.final_cwnd) + " bytes (" + fmt(double(r.final_cwnd) / r.mss, 1) + " segments), ssthresh " +
                         (r.final_ssthresh > 0x10000000 ? std::string("infinite") : std::to_string(r.final_ssthresh)));
    kv("peak cwnd", std::to_string(r.client.max_cwnd) + " bytes");
    kv("srtt / rto", fmt(r.srtt * 1000, 1) + " ms / " + fmt(r.rto * 1000, 0) + " ms");

    heading("Congestion window");
    plot_cwnd(r.cwnd, r.t_established, r.t_data_done, r.mss);
    if (!r.csv_path.empty()) kv("cwnd csv", r.csv_path + " (" + std::to_string(r.cwnd.size()) + " samples)");
    if (!r.pcap_path.empty()) kv("pcap", r.pcap_path + " (" + std::to_string(r.pcap_packets) + " packets, open in Wireshark)");
    return r.data_ok ? 0 : 1;
}

} // namespace netproto::transport
