// ============================================================================
// demos.cpp - the "netproto <demo>" commands of the mac module
// ============================================================================

#include "netproto/mac/demos.hpp"

#include "netproto/core/bytes.hpp"
#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/mac/aloha.hpp"
#include "netproto/mac/bluetooth.hpp"
#include "netproto/mac/channelization.hpp"
#include "netproto/mac/csma.hpp"
#include "netproto/mac/csmaca.hpp"
#include "netproto/mac/csmacd.hpp"
#include "netproto/mac/token.hpp"
#include "netproto/mac/wifi.hpp"

#include <algorithm>
#include <cmath>
#include <random>

namespace netproto::mac {

namespace {

std::string num(double v, int d = 3) { return std::isnan(v) ? "-" : fmt(v, d); }
std::string pct(double v) { return fmt(v * 100, 1) + "%"; }
uint64_t seed_of(const Args& a) { return uint64_t(std::max(0, a.get_int("seed", 1))); }

} // namespace

// ----------------------------------------------------------------------------
// aloha
// ----------------------------------------------------------------------------
int demo_aloha(const Args& a) {
    double duration = a.get_int("duration", 20000);
    double gmax = a.get_double("gmax", 3.0);
    uint64_t seed = seed_of(a);
    heading("ALOHA: throughput S vs offered load G");
    kv("frame time", "1 (unit of time)");
    kv("duration", fmt(duration, 0) + " frame times per run");
    kv("pure ALOHA", "S = G e^-2G, vulnerable period 2 frames, max 0.184 at G = 0.5");
    kv("slotted ALOHA", "S = G e^-G, vulnerable period 1 frame, max 0.368 at G = 1");
    sayln();
    Table t({"G", "pure sim", "pure G e^-2G", "slotted sim", "slotted G e^-G"});
    double best_p = 0, best_s = 0, gp = 0, gs = 0;
    for (double g : {0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0}) {
        if (g > gmax + 1e-9) break;
        AlohaResult p = run_aloha({false, g, duration, seed});
        AlohaResult s = run_aloha({true, g, duration, seed});
        if (p.S > best_p) { best_p = p.S; gp = g; }
        if (s.S > best_s) { best_s = s.S; gs = g; }
        t.row({num(g, 2), num(p.S), num(aloha_theory(false, g)), num(s.S), num(aloha_theory(true, g))});
    }
    t.print();
    sayln();
    kv("best pure", num(best_p) + " at G = " + num(gp, 2));
    kv("best slotted", num(best_s) + " at G = " + num(gs, 2));
    sayln("Past the peak, more offered load means more collisions and LESS throughput.");
    return 0;
}

// ----------------------------------------------------------------------------
// csma
// ----------------------------------------------------------------------------
int demo_csma(const Args& a) {
    CsmaConfig c;
    c.stations = std::max(2, a.get_int("stations", 20));
    c.a = a.get_double("a", 0.01);
    c.p = a.get_double("p", 0.1);
    c.duration = a.get_int("duration", 3000);
    c.seed = seed_of(a);
    heading("CSMA: 1-persistent, non-persistent, p-persistent");
    kv("stations", std::to_string(c.stations));
    kv("a = tprop / tframe", num(c.a, 3));
    kv("p (p-persistent)", num(c.p, 2));
    kv("theory", "Kleinrock-Tobagi, evaluated at the measured G of each run");
    sayln();
    Table t({"load", "1-pers S", "theory", "non-pers S", "theory", "p-pers S"});
    for (double load : {0.1, 0.25, 0.5, 0.75, 1.0, 1.5, 2.0, 4.0}) {
        c.load = load;
        c.mode = CsmaMode::ONE_PERSISTENT;
        CsmaResult r1 = run_csma(c);
        c.mode = CsmaMode::NON_PERSISTENT;
        CsmaResult r2 = run_csma(c);
        c.mode = CsmaMode::P_PERSISTENT;
        CsmaResult r3 = run_csma(c);
        t.row({num(load, 2), num(r1.S), num(csma_theory(CsmaMode::ONE_PERSISTENT, r1.G, c.a)), num(r2.S),
               num(csma_theory(CsmaMode::NON_PERSISTENT, r2.G, c.a)), num(r3.S)});
    }
    t.print();
    sayln();
    sayln("Carrier sensing keeps the channel far busier than ALOHA (max 0.37). 1-persistent");
    sayln("collapses at high load because every waiting station sends the instant the channel frees;");
    sayln("non-persistent stays high by backing off randomly, at the cost of idle time and delay.");
    return 0;
}

// ----------------------------------------------------------------------------
// csmacd
// ----------------------------------------------------------------------------
int demo_csmacd(const Args& a) {
    CsmacdConfig c;
    c.stations = std::max(1, a.get_int("stations", 5));
    c.frame_bytes = std::max(64, a.get_int("frame", 512));
    c.tau_us = a.get_double("tau", 25.6);
    c.load = a.get_double("load", 0);
    c.duration_s = a.get_double("duration", 0.5);
    c.seed = seed_of(a);
    c.trace = a.flag("trace");
    heading("CSMA/CD (IEEE 802.3) with binary exponential backoff");
    double frame_us = c.frame_bytes * 8 / (c.bit_rate / 1e6);
    kv("stations", std::to_string(c.stations) + (c.load > 0 ? "  (Poisson load " + pct(c.load) + ")" : "  (always have a frame)"));
    kv("bit rate", "10 Mb/s");
    kv("frame", std::to_string(c.frame_bytes) + " bytes = " + num(frame_us, 1) + " us");
    kv("slot time", "51.2 us (512 bit times), tau = " + num(c.tau_us, 1) + " us");
    sayln();
    CsmacdStats s = run_csmacd(c);
    kv("frames delivered", std::to_string(s.successes));
    kv("collision events", std::to_string(s.collision_events) + "  (" + std::to_string(s.aborts) + " aborted transmissions)");
    kv("frames dropped", std::to_string(s.dropped) + "  (16 failed attempts)");
    kv("attempts / frame", num(s.mean_attempts, 2));
    kv("mean delay", num(s.mean_delay_ms, 3) + " ms");
    kv("utilization", pct(s.utilization));
    if (c.load <= 0)
        kv("theory (approx.)", pct(csmacd_theory_efficiency(c.stations, frame_us, c.tau_us)) + "   T / (T + 2 tau / A), worst case: every pair of stations tau apart");
    sayln();
    sayln(color::BOLD + "Backoff after the n-th collision: r in [0, 2^min(n,10) - 1] slots" + color::RESET);
    Table b({"collision n", "choices", "r range", "max wait (us)"});
    for (int n : {1, 2, 3, 4, 5, 8, 10, 11, 15}) {
        int k = csmacd_backoff_range(n);
        b.row({std::to_string(n), std::to_string(k), "0.." + std::to_string(k - 1), num((k - 1) * 51.2, 1)});
    }
    b.print();
    sayln();
    sayln(color::BOLD + "Attempts needed by delivered frames" + color::RESET);
    Table h({"attempt", "frames"});
    for (size_t k = 1; k < s.attempts_hist.size(); ++k)
        if (s.attempts_hist[k]) h.row({std::to_string(k), std::to_string(s.attempts_hist[k])});
    h.print();
    sayln();
    sayln(color::BOLD + "Frames per station (fairness)" + color::RESET);
    Table f({"station", "frames"});
    for (size_t i = 0; i < s.per_station.size(); ++i) f.row({"S" + std::to_string(i), std::to_string(s.per_station[i])});
    f.print();
    if (!c.trace) {
        sayln();
        sayln(color::BOLD + "Saturated utilization vs number of stations" + color::RESET);
        Table u({"stations", "simulated", "theory", "attempts/frame"});
        for (int n : {2, 5, 10, 20, 50}) {
            CsmacdConfig cc = c;
            cc.stations = n;
            cc.load = 0;
            cc.duration_s = 0.2;
            CsmacdStats r = run_csmacd(cc);
            u.row({std::to_string(n), pct(r.utilization), pct(csmacd_theory_efficiency(n, frame_us, c.tau_us)), num(r.mean_attempts, 2)});
        }
        u.print();
    }
    return 0;
}

// ----------------------------------------------------------------------------
// csmaca
// ----------------------------------------------------------------------------
namespace {

void ca_row(Table& t, const std::string& name, const CsmacaStats& s) {
    t.row({name, std::to_string(s.delivered), std::to_string(s.data_lost), std::to_string(s.rts_lost),
           std::to_string(s.dropped), num(s.throughput_mbps, 2), pct(s.airtime_wasted)});
}

} // namespace

int demo_csmaca(const Args& a) {
    CsmacaConfig c;
    c.senders = std::max(1, a.get_int("senders", 4));
    c.payload = a.get_int("payload", 1000);
    c.duration_s = a.get_double("duration", 2.0);
    c.seed = seed_of(a);
    c.trace = a.flag("trace");
    heading("CSMA/CA - IEEE 802.11 DCF");
    kv("slot / SIFS / DIFS", std::to_string(CA_SLOT_US) + " / " + std::to_string(CA_SIFS_US) + " / " + std::to_string(CA_DIFS_US) + " us (802.11b)");
    kv("contention window", "CWmin 31 .. CWmax 1023, doubles after each failure, 7 retries");
    kv("DATA frame", std::to_string(c.payload) + " B payload = " + std::to_string(ca_frame_time_us(c.payload + 28, 11)) + " us at 11 Mb/s");
    kv("RTS / CTS / ACK", std::to_string(ca_frame_time_us(20, 1)) + " / " + std::to_string(ca_frame_time_us(14, 1)) + " / " +
                              std::to_string(ca_frame_time_us(14, 1)) + " us at 1 Mb/s");
    sayln();
    if (a.flag("rts") || a.flag("hidden")) {
        c.rts_cts = a.flag("rts");
        c.topology = a.flag("hidden") ? CaTopology::HIDDEN : CaTopology::FULLY_CONNECTED;
        kv("scenario", std::string(a.flag("hidden") ? "hidden terminals" : "fully connected") + ", RTS/CTS " + (c.rts_cts ? "on" : "off"));
        CsmacaStats s = run_csmaca(c);
        kv("frames delivered", std::to_string(s.delivered));
        kv("DATA frames lost", std::to_string(s.data_lost));
        kv("RTS frames lost", std::to_string(s.rts_lost));
        kv("ACK / CTS timeouts", std::to_string(s.ack_timeouts) + " / " + std::to_string(s.cts_timeouts));
        kv("dropped (7 retries)", std::to_string(s.dropped));
        kv("throughput", num(s.throughput_mbps, 2) + " Mb/s");
        kv("airtime wasted", pct(s.airtime_wasted));
        return 0;
    }
    sayln(color::BOLD + "Fully connected: " + std::to_string(c.senders) + " saturated senders, one receiver" + color::RESET);
    Table t1({"scenario", "delivered", "DATA lost", "RTS lost", "dropped", "Mb/s", "wasted"});
    c.topology = CaTopology::FULLY_CONNECTED;
    c.rts_cts = false;
    ca_row(t1, "basic access", run_csmaca(c));
    c.rts_cts = true;
    ca_row(t1, "RTS/CTS", run_csmaca(c));
    t1.print();
    sayln();
    int hs = std::max(2, c.senders);
    sayln(color::BOLD + "Hidden terminals: " + std::to_string(hs) + " senders in two groups that cannot hear each other" + color::RESET);
    Table t2({"scenario", "delivered", "DATA lost", "RTS lost", "dropped", "Mb/s", "wasted"});
    c.topology = CaTopology::HIDDEN;
    c.senders = hs;
    c.rts_cts = false;
    ca_row(t2, "basic access", run_csmaca(c));
    c.rts_cts = true;
    ca_row(t2, "RTS/CTS", run_csmaca(c));
    t2.print();
    sayln();
    sayln("Without RTS/CTS a hidden sender cannot hear the other group, so long DATA frames collide at the");
    sayln("receiver. With RTS/CTS only the short RTS can collide, and the receiver's CTS sets the NAV of");
    sayln("every station in range, which silences the hidden ones for the whole exchange.");
    return 0;
}

// ----------------------------------------------------------------------------
// token
// ----------------------------------------------------------------------------
int demo_token(const Args& a) {
    TokenConfig c;
    c.stations = std::max(2, a.get_int("stations", 8));
    c.hop = a.get_double("hop", 0.05);
    c.frames_per_turn = a.get_int("frames", 0);
    c.hot_factor = a.get_double("hot", 1.0);
    c.duration = a.get_int("duration", 20000);
    c.seed = seed_of(a);
    c.trace = false;
    double detail_load = a.get_double("load", 0.7);
    heading("Controlled access: token ring and polling");
    kv("stations", std::to_string(c.stations));
    kv("hop time", num(c.hop, 3) + " frame times (token pass, or one poll / reply)");
    kv("service", c.frames_per_turn == 0 ? "exhaustive (until the queue is empty)" : std::to_string(c.frames_per_turn) + " frame(s) per turn");
    kv("theory", "M/G/1 with vacations (exhaustive, equal load); polling bound uses 2 hops per station");
    sayln();
    Table t({"load", "ring S", "ring delay", "ring theory", "poll S", "poll delay", "poll bound"});
    for (double load : {0.1, 0.3, 0.5, 0.7, 0.8, 0.9}) {
        c.load = load;
        c.scheme = TokenScheme::RING;
        TokenStats r = run_token(c);
        double th = c.frames_per_turn == 0 && c.hot_factor == 1.0 ? token_theory_delay(c) : std::nan("");
        c.scheme = TokenScheme::POLLING;
        TokenStats p = run_token(c);
        double thp = c.frames_per_turn == 0 && c.hot_factor == 1.0 ? token_theory_delay(c) : std::nan("");
        t.row({num(load, 2), num(r.throughput), num(r.mean_delay, 2), num(th, 2), num(p.throughput), num(p.mean_delay, 2), num(thp, 2)});
    }
    t.print();
    sayln();
    sayln(color::BOLD + "Per-station delay at load " + num(detail_load, 2) + "  (frame times)" + color::RESET);
    c.load = detail_load;
    c.scheme = TokenScheme::RING;
    TokenStats r = run_token(c);
    c.scheme = TokenScheme::POLLING;
    TokenStats p = run_token(c);
    Table d({"station", "ring frames", "ring delay", "poll frames", "poll delay"});
    for (int i = 0; i < c.stations; ++i)
        d.row({"S" + std::to_string(i), std::to_string(r.station_frames[size_t(i)]), num(r.station_delay[size_t(i)], 2),
               std::to_string(p.station_frames[size_t(i)]), num(p.station_delay[size_t(i)], 2)});
    d.print();
    kv("max delay", "ring " + num(r.max_delay, 1) + ", polling " + num(p.max_delay, 1));
    kv("mean cycle", "ring " + num(r.mean_cycle, 2) + ", polling " + num(p.mean_cycle, 2) + " frame times");
    sayln("No collisions at all and every station gets its turn; polling pays an extra message per station.");
    return 0;
}

// ----------------------------------------------------------------------------
// channelization
// ----------------------------------------------------------------------------
namespace {

std::string chips_str(const Chips& c) {
    std::string s;
    for (int x : c) s += x > 0 ? "+" : "-";
    return s;
}

std::string vec_str(const std::vector<double>& v) {
    std::string s;
    for (size_t i = 0; i < v.size(); ++i) s += (i ? " " : "") + fmt(v[i], 0);
    return s;
}

} // namespace

int demo_channelization(const Args& a) {
    int n = a.get_int("stations", 4);
    int order = 1;
    while (order < n) order *= 2;
    n = std::max(2, std::min(order, 64));
    int nbits = std::max(1, a.get_int("bits", 8));
    double noise = a.get_double("noise", 0);
    int silent = a.get_int("silent", -1);
    Rng rng(seed_of(a));

    heading("Channelization: FDMA, TDMA, CDMA");
    sayln(color::BOLD + "FDMA: 1 MHz split among " + std::to_string(n) + " stations, 10 kHz guard bands" + color::RESET);
    Table f({"station", "from (kHz)", "to (kHz)", "width (kHz)"});
    for (const FdmaChannel& ch : fdma_plan(1e6, n, 10e3))
        f.row({"S" + std::to_string(ch.station), num(ch.f_lo_hz / 1e3, 1), num(ch.f_hi_hz / 1e3, 1), num((ch.f_hi_hz - ch.f_lo_hz) / 1e3, 1)});
    f.print();
    sayln();
    sayln(color::BOLD + "TDMA: 2 frames of " + std::to_string(n) + " slots, 1 ms slot + 50 us guard" + color::RESET);
    Table tt({"frame", "station", "start (ms)", "end (ms)"});
    for (const TdmaSlot& s : tdma_schedule(n, 1e-3, 50e-6, 2))
        tt.row({std::to_string(s.frame), "S" + std::to_string(s.station), num(s.start_s * 1e3, 2), num(s.end_s * 1e3, 2)});
    tt.print();
    sayln();

    sayln(color::BOLD + "CDMA with Walsh codes (order " + std::to_string(n) + ")" + color::RESET);
    std::vector<Chips> codes = walsh_matrix(n);
    std::vector<std::vector<int>> bits(static_cast<size_t>(n)), syms(static_cast<size_t>(n));
    std::vector<std::vector<double>> signals;
    for (int s = 0; s < n; ++s) {
        for (int b = 0; b < nbits; ++b) bits[size_t(s)].push_back(rng.int_in(0, 1));
        syms[size_t(s)] = bits_to_symbols(bits[size_t(s)]);
        if (s == silent) std::fill(syms[size_t(s)].begin(), syms[size_t(s)].end(), 0);   // silence is 0, not -1
        signals.push_back(cdma_spread(syms[size_t(s)], codes[size_t(s)]));
    }
    for (int s = 0; s < n; ++s) {
        std::string bs;
        for (int b : bits[size_t(s)]) bs += char('0' + b);
        kv("S" + std::to_string(s) + " code", chips_str(codes[size_t(s)]) + (s == silent ? "   (silent)" : "   bits " + bs));
    }
    std::vector<double> sum = cdma_sum(signals);
    if (noise > 0) {
        std::normal_distribution<double> nd(0.0, noise);
        for (double& x : sum) x += nd(rng.engine());
    }
    sayln();
    kv("channel (first 16 chips)", vec_str(std::vector<double>(sum.begin(), sum.begin() + std::min<size_t>(16, sum.size()))));
    sayln();
    int errors = 0;
    Table d({"station", "sent", "decoded", "match"});
    for (int s = 0; s < n; ++s) {
        std::vector<int> dec = cdma_decide(cdma_correlate(sum, codes[size_t(s)]));
        std::string sent, got;
        bool ok = true;
        for (size_t i = 0; i < dec.size(); ++i) {
            int want = syms[size_t(s)][i];
            sent += want == 0 ? '_' : (want > 0 ? '1' : '0');
            got += dec[i] == 0 ? '_' : (dec[i] > 0 ? '1' : '0');
            if (dec[i] != want) { ok = false; ++errors; }
        }
        d.row({"S" + std::to_string(s), sent, got, ok ? "yes" : "NO"});
    }
    d.print();
    kv("symbol errors", std::to_string(errors) + " of " + std::to_string(n * nbits));
    if (noise <= 0) {
        sayln();
        sayln(color::BOLD + "Error rate vs channel noise (Gaussian sigma on the summed signal, 2000 bits per station)" + color::RESET);
        Table e({"sigma", "symbol error rate"});
        for (double sg : {0.0, 0.5, 1.0, 2.0, 3.0}) {
            std::normal_distribution<double> nd(0.0, sg > 0 ? sg : 1.0);   // sigma must be > 0; unused when sg == 0
            int bad = 0, total = 0;
            std::vector<int> big;
            for (int i = 0; i < 2000; ++i) big.push_back(rng.int_in(0, 1));
            std::vector<std::vector<double>> sig;
            for (int s = 0; s < n; ++s) sig.push_back(cdma_spread(bits_to_symbols(big), codes[size_t(s)]));
            std::vector<double> sm = cdma_sum(sig);
            for (double& x : sm) x += sg > 0 ? nd(rng.engine()) : 0.0;
            std::vector<int> dec = cdma_decide(cdma_correlate(sm, codes[0]));
            std::vector<int> want = bits_to_symbols(big);
            for (size_t i = 0; i < dec.size(); ++i, ++total) if (dec[i] != want[i]) ++bad;
            e.row({num(sg, 1), pct(double(bad) / total)});
        }
        e.print();
    }
    return errors == 0 || noise > 0 ? 0 : 1;
}

// ----------------------------------------------------------------------------
// wifi
// ----------------------------------------------------------------------------
int demo_wifi(const Args& a) {
    std::string path = a.get_string("pcap", "captures/wifi.pcap");
    heading("IEEE 802.11 frames: join a BSS, then talk through the AP");
    MacAddr ap = make_mac(0xA0), sta = make_mac(0x11), peer = make_mac(0x22), ap2 = make_mac(0xA1);
    std::string ssid = "netproto-lab";
    kv("AP (BSSID)", mac_to_string(ap));
    kv("STA", mac_to_string(sta));
    kv("peer STA", mac_to_string(peer));
    kv("SSID", ssid);
    sayln();

    PcapWriter pcap(path, LinkType::IEEE802_11);
    std::vector<Bytes> sent;
    double t = 0.0;
    uint16_t seq = 0;
    auto send = [&](const WifiFrame& f, double dt) {
        t += dt;
        Bytes raw = wifi_encode(f);
        pcap.write(raw, t);
        WifiFrame back;
        bool fcs = false;
        bool ok = wifi_decode(raw, back, fcs);
        say(color::DIM + "[" + fmt(t * 1e3, 3) + " ms] " + color::RESET + std::to_string(raw.size()) + "B  " + wifi_summary(back) +
            (ok && fcs ? "" : color::BOLD_RED + "  DECODE FAILED" + color::RESET) + "\n");
        sent.push_back(raw);
    };

    sayln(color::BOLD + "1. Discovery, authentication, association (management frames)" + color::RESET);
    send(wifi_make_beacon(ap, ssid, 6, 1000000, seq++), 0.0);
    send(wifi_make_probe_req(sta, ssid, seq++), 0.0021);
    send(wifi_make_ack(sta), 0.00001);
    send(wifi_make_probe_resp(sta, ap, ssid, 6, seq++), 0.0003);
    send(wifi_make_ack(ap), 0.00001);
    send(wifi_make_auth(ap, sta, ap, 1, 0, seq++), 0.001);
    send(wifi_make_ack(ap), 0.00001);
    send(wifi_make_auth(sta, ap, ap, 2, 0, seq++), 0.0003);
    send(wifi_make_ack(sta), 0.00001);
    send(wifi_make_assoc_req(sta, ap, ssid, seq++), 0.001);
    send(wifi_make_ack(ap), 0.00001);
    send(wifi_make_assoc_resp(sta, ap, 0, 1, seq++), 0.0004);
    send(wifi_make_ack(sta), 0.00001);

    sayln();
    sayln(color::BOLD + "2. Data from STA to peer through the AP (the two ToDS/FromDS cases)" + color::RESET);
    Bytes payload = to_bytes("hello over 802.11");
    send(wifi_make_rts(ap, sta, 1200), 0.002);
    send(wifi_make_cts(sta, 1000), 0.00001);
    WifiFrame up = wifi_make_data(WifiDir::TO_AP, sta, peer, ap, payload, seq++);
    send(up, 0.00001);
    send(wifi_make_ack(sta), 0.00001);
    WifiFrame down = wifi_make_data(WifiDir::FROM_AP, sta, peer, ap, payload, seq++);
    send(down, 0.0005);
    send(wifi_make_ack(ap), 0.00001);

    sayln();
    sayln(color::BOLD + "3. Address field roles for the same data (SA = STA, DA = peer)" + color::RESET);
    Table at({"direction", "ToDS", "FromDS", "Addr1", "Addr2", "Addr3", "Addr4"});
    struct Row { WifiDir dir; WifiFrame f; };
    std::vector<Row> rows = {
        {WifiDir::IBSS, wifi_make_data(WifiDir::IBSS, sta, peer, ap, payload, 0)},
        {WifiDir::FROM_AP, down},
        {WifiDir::TO_AP, up},
        {WifiDir::WDS, wifi_make_data(WifiDir::WDS, sta, peer, ap, payload, 0, 0x88B5, ap2, ap)},
    };
    const char* names[] = {"ad hoc", "AP -> STA", "STA -> AP", "AP -> AP (WDS)"};
    auto role = [&](const WifiFrame& f, const MacAddr& m) {
        if (m == sta) return std::string("STA");
        if (m == peer) return std::string("peer");
        if (m == ap) return std::string(f.to_ds && f.from_ds ? "AP (TA)" : "AP/BSSID");
        if (m == ap2) return std::string("AP2 (RA)");
        return mac_to_string(m);
    };
    for (size_t i = 0; i < rows.size(); ++i) {
        const WifiFrame& f = rows[i].f;
        at.row({names[i], f.to_ds ? "1" : "0", f.from_ds ? "1" : "0", role(f, f.addr1), role(f, f.addr2), role(f, f.addr3),
                wifi_has_addr4(f) ? role(f, f.addr4) : "-"});
    }
    at.print();
    sayln("(Addr1 is always the receiver of this hop; the original source and final destination move between fields.)");
    sayln();
    sayln(color::BOLD + "Hex dump of the STA -> AP data frame" + color::RESET);
    say(hex_dump(wifi_encode(up)));
    sayln();
    int bad = 0;
    for (const Bytes& raw : sent) {
        WifiFrame f;
        bool fcs;
        if (!wifi_decode(raw, f, fcs) || !fcs) ++bad;
    }
    kv("frames written", std::to_string(pcap.count()) + " to " + pcap.path() + (pcap.ok() ? "" : "  (FAILED to open)"));
    kv("decode + FCS check", bad == 0 ? "all frames OK" : std::to_string(bad) + " bad");
    kv("Wireshark", "open the file; link type 105 (IEEE 802.11), frames include the FCS");
    return bad == 0 && pcap.ok() ? 0 : 1;
}

// ----------------------------------------------------------------------------
// bluetooth
// ----------------------------------------------------------------------------
int demo_bluetooth(const Args& a) {
    PiconetConfig c;
    c.slaves = std::min(7, std::max(1, a.get_int("slaves", 3)));
    BtPacket p;
    if (bt_packet_parse(a.get_string("down", "dh5"), p)) c.down = p;
    if (bt_packet_parse(a.get_string("up", "dh1"), p)) c.up = p;
    c.sdu_bytes = std::max(1, a.get_int("sdu", 600));
    c.packet_loss = a.get_double("loss", 0);
    c.wifi_interference = a.flag("wifi");
    c.duration_s = a.get_double("duration", 1.0);
    c.seed = seed_of(a);
    c.trace = a.flag("trace");

    heading("Bluetooth piconet");
    kv("master BD_ADDR (LAP)", to_hex(Bytes{uint8_t(c.master_addr >> 16), uint8_t(c.master_addr >> 8), uint8_t(c.master_addr)}));
    kv("active slaves", std::to_string(c.slaves) + " (AM_ADDR 1.." + std::to_string(c.slaves) + ", maximum 7)");
    kv("slot", "625 us = 1600 hops/s; master transmits in even slots, slaves in odd slots");
    kv("packets", std::string("down ") + bt_packet_name(c.down) + " (" + std::to_string(bt_packet_slots(c.down)) + " slots, " +
                      std::to_string(bt_packet_max_payload(c.down)) + " B), up " + bt_packet_name(c.up) + " (" +
                      std::to_string(bt_packet_slots(c.up)) + " slot, " + std::to_string(bt_packet_max_payload(c.up)) + " B)");
    sayln();
    std::string hops;
    for (uint32_t s = 0; s < 16; ++s) hops += (s ? " " : "") + std::to_string(bt_hop_channel(c.master_addr, s));
    kv("hop sequence (slots 0..15)", hops);
    kv("   as MHz", "2402 + channel, e.g. channel " + std::to_string(bt_hop_channel(c.master_addr, 0)) + " = " +
                        std::to_string(2402 + bt_hop_channel(c.master_addr, 0)) + " MHz");
    BtHeader h;
    h.am_addr = 2;
    h.type = bt_packet_type_code(c.down);
    h.arqn = true;
    uint8_t uap = 0x47;
    uint32_t bits = bt_header_encode(h, uap);
    BtHeader back;
    bool ok = bt_header_decode(bits, uap, back);
    kv("baseband header", "AM_ADDR 2, " + std::string(bt_packet_name(c.down)) + ", ARQN: 18 bits 0x" + to_hex(Bytes{uint8_t(bits >> 16), uint8_t(bits >> 8), uint8_t(bits)}) +
                              ", HEC 0x" + to_hex(Bytes{bt_hec(uap, uint16_t(bits & 0x3ff))}) + ", decode " + (ok ? "ok" : "FAILED"));
    kv("   with 1/3 FEC", std::to_string(bt_fec13(bits, 18).size()) + " bits on the air");
    Bytes frame = l2cap_encode(0x0040, to_bytes("hello"));
    kv("L2CAP basic frame", to_hex(frame) + "  (length 5, CID 0x0040, payload \"hello\")");
    sayln();

    PiconetStats s = run_piconet(c);
    if (c.trace) return 0;
    uint64_t sdu_total = 0;
    Table t({"slave", "SDUs down", "SDUs up"});
    for (int i = 0; i < c.slaves; ++i) {
        t.row({std::to_string(i + 1), std::to_string(s.sdus_down[size_t(i)]), std::to_string(s.sdus_up[size_t(i)])});
        sdu_total += s.sdus_down[size_t(i)] + s.sdus_up[size_t(i)];
    }
    t.print();
    sayln();
    kv("L2CAP SDU size", std::to_string(c.sdu_bytes) + " bytes (" + std::to_string((c.sdu_bytes + 4 + bt_packet_max_payload(c.down) - 1) / bt_packet_max_payload(c.down)) +
                             " fragments down, " + std::to_string((c.sdu_bytes + 4 + bt_packet_max_payload(c.up) - 1) / bt_packet_max_payload(c.up)) + " up)");
    kv("baseband packets", std::to_string(s.packets) + ", retransmissions " + std::to_string(s.retransmissions));
    kv("slots busy", pct(std::min(1.0, double(s.slots_used) / double(std::max<uint64_t>(1, s.slots_total)))));
    kv("goodput down / up", num(s.down_kbps, 1) + " / " + num(s.up_kbps, 1) + " kb/s (all slaves together)");
    kv("link rate (1 slave)", num(bt_theory_kbps(c.down, c.up), 1) + " kb/s down, " + num(bt_theory_kbps(c.up, c.down), 1) + " kb/s up");
    kv("SDUs delivered", std::to_string(sdu_total) + (s.reassembly_ok ? ", every one reassembled bit-exact" : ", REASSEMBLY MISMATCH"));
    uint64_t lo = ~0ull, hi = 0;
    for (uint64_t u : s.channel_use) { lo = std::min(lo, u); hi = std::max(hi, u); }
    kv("hop spread", "each of 79 channels used " + std::to_string(lo) + ".." + std::to_string(hi) + " times");
    return s.reassembly_ok ? 0 : 1;
}

} // namespace netproto::mac
