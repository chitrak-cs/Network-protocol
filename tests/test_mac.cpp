// ============================================================================
// test_mac.cpp - ALOHA, CSMA, CSMA/CD, CSMA/CA, token, channelization, 802.11, Bluetooth
// ============================================================================

#include "test.hpp"

#include "netproto/mac/aloha.hpp"
#include "netproto/mac/bluetooth.hpp"
#include "netproto/mac/channelization.hpp"
#include "netproto/mac/csma.hpp"
#include "netproto/mac/csmaca.hpp"
#include "netproto/mac/csmacd.hpp"
#include "netproto/mac/token.hpp"
#include "netproto/mac/wifi.hpp"

#include <algorithm>
#include <set>

using namespace netproto;
using namespace netproto::mac;

// ---- ALOHA ---------------------------------------------------------------------
TEST(slotted_aloha_matches_g_e_minus_g) {
    AlohaResult r = run_aloha({true, 1.0, 50000, 1});
    CHECK_NEAR(r.S, aloha_theory(true, 1.0), 0.02);
    CHECK_NEAR(r.S, 0.3679, 0.02);
}

TEST(pure_aloha_matches_g_e_minus_2g) {
    for (double g : {0.5, 1.0, 2.0}) {
        AlohaResult r = run_aloha({false, g, 50000, 2});
        CHECK_NEAR(r.S, aloha_theory(false, g), 0.02);
    }
    CHECK_NEAR(aloha_theory(false, 0.5), 0.1839, 1e-3);
}

TEST(aloha_slotted_beats_pure_and_is_deterministic) {
    CHECK(run_aloha({true, 1.0, 20000, 3}).S > run_aloha({false, 0.5, 20000, 3}).S);
    CHECK_EQ(run_aloha({true, 1.0, 5000, 7}).successes, run_aloha({true, 1.0, 5000, 7}).successes);
}

// ---- CSMA ----------------------------------------------------------------------
TEST(csma_beats_aloha_and_nonpersistent_holds_up) {
    CsmaConfig c;
    c.load = 1.0;
    c.duration = 3000;
    c.mode = CsmaMode::NON_PERSISTENT;
    CsmaResult np = run_csma(c);
    c.mode = CsmaMode::ONE_PERSISTENT;
    CsmaResult one = run_csma(c);
    CHECK(np.S > 0.6);
    CHECK(np.S > one.S);
    CHECK(one.S > 0.1);
}

TEST(csma_light_load_delivers_everything) {
    CsmaConfig c;
    c.load = 0.1;
    c.duration = 3000;
    CsmaResult r = run_csma(c);
    CHECK_NEAR(r.S, 0.1, 0.02);
    CHECK_NEAR(csma_theory(CsmaMode::NON_PERSISTENT, 0.1, 0.01), 0.1 / (0.1 * 1.02 + 0.999), 0.01);
}

// ---- CSMA/CD -------------------------------------------------------------------
TEST(csmacd_backoff_range_doubles_and_caps_at_10) {
    CHECK_EQ(csmacd_backoff_range(1), 2);
    CHECK_EQ(csmacd_backoff_range(2), 4);
    CHECK_EQ(csmacd_backoff_range(3), 8);
    CHECK_EQ(csmacd_backoff_range(9), 512);
    CHECK_EQ(csmacd_backoff_range(10), 1024);
    CHECK_EQ(csmacd_backoff_range(16), 1024);
    Rng rng(5);
    for (int n : {1, 3, 10, 14}) {
        int hi = 0;
        for (int i = 0; i < 5000; ++i) {
            int r = csmacd_backoff_slots(n, rng);
            CHECK(r >= 0 && r < csmacd_backoff_range(n));
            hi = std::max(hi, r);
        }
        CHECK(hi >= csmacd_backoff_range(n) / 2);   // the whole range is used
    }
}

TEST(csmacd_saturated_bus_delivers_and_collides) {
    CsmacdConfig c;
    c.stations = 8;
    c.duration_s = 0.2;
    CsmacdStats s = run_csmacd(c);
    CHECK(s.successes > 300);
    CHECK(s.collision_events > 0);
    CHECK(s.utilization > 0.5 && s.utilization <= 1.0);
    uint64_t sum = 0;
    for (uint64_t k : s.per_station) sum += k;
    CHECK_EQ(sum, s.successes);
}

TEST(csmacd_single_station_never_collides) {
    CsmacdConfig c;
    c.stations = 1;
    c.duration_s = 0.05;
    CsmacdStats s = run_csmacd(c);
    CHECK_EQ(s.aborts, uint64_t(0));
    CHECK(s.successes > 50);
}

// ---- CSMA/CA -------------------------------------------------------------------
TEST(csmaca_delivers_frames) {
    CsmacaConfig c;
    c.senders = 3;
    c.duration_s = 0.5;
    CsmacaStats s = run_csmaca(c);
    CHECK(s.delivered > 200);
    CHECK(s.throughput_mbps > 3.0);
    CHECK_EQ(ca_frame_time_us(14, 1.0), 192 + 112);
}

TEST(csmaca_rts_cts_cures_the_hidden_terminal) {
    CsmacaConfig c;
    c.topology = CaTopology::HIDDEN;
    c.senders = 4;
    c.duration_s = 1.0;
    c.rts_cts = false;
    CsmacaStats plain = run_csmaca(c);
    c.rts_cts = true;
    CsmacaStats rts = run_csmaca(c);
    CHECK(plain.data_lost > 10 * rts.data_lost);
    CHECK(rts.airtime_wasted < plain.airtime_wasted);
    CHECK(rts.delivered >= plain.delivered);
}

// ---- token passing -------------------------------------------------------------
TEST(token_ring_delay_matches_theory_and_is_fair) {
    TokenConfig c;
    c.load = 0.5;
    c.duration = 40000;
    TokenStats s = run_token(c);
    CHECK_NEAR(s.throughput, 0.5, 0.02);
    CHECK_NEAR(s.mean_delay, token_theory_delay(c), 0.15);
    double lo = 1e9, hi = 0;
    for (double d : s.station_delay) { lo = std::min(lo, d); hi = std::max(hi, d); }
    CHECK(hi - lo < 0.3);
}

TEST(polling_costs_more_than_token_ring) {
    TokenConfig c;
    c.load = 0.5;
    TokenStats ring = run_token(c);
    c.scheme = TokenScheme::POLLING;
    TokenStats poll = run_token(c);
    CHECK(poll.mean_delay > ring.mean_delay);
}

// ---- channelization ------------------------------------------------------------
TEST(walsh_codes_are_orthogonal) {
    auto w = walsh_matrix(8);
    CHECK_EQ(w.size(), size_t(8));
    for (size_t i = 0; i < 8; ++i)
        for (size_t j = 0; j < 8; ++j) {
            int dot = 0;
            for (size_t k = 0; k < 8; ++k) dot += w[i][k] * w[j][k];
            CHECK_EQ(dot, i == j ? 8 : 0);
        }
}

TEST(cdma_decode_recovers_bits_and_silence) {
    auto w = walsh_matrix(4);
    std::vector<std::vector<int>> bits = {{1, 0, 1, 1, 0}, {0, 0, 1, 0, 1}, {1, 1, 0, 0, 0}, {0, 1, 1, 1, 1}};
    std::vector<std::vector<double>> sig;
    for (size_t s = 0; s < 4; ++s) {
        auto sym = bits_to_symbols(bits[s]);
        if (s == 2) std::fill(sym.begin(), sym.end(), 0);   // station 2 silent
        sig.push_back(cdma_spread(sym, w[s]));
    }
    auto sum = cdma_sum(sig);
    for (size_t s = 0; s < 4; ++s) {
        auto dec = cdma_decide(cdma_correlate(sum, w[s]));
        if (s == 2) {
            for (int d : dec) CHECK_EQ(d, 0);
        } else {
            CHECK(symbols_to_bits(dec) == bits[s]);
        }
    }
}

TEST(fdma_and_tdma_plans_do_not_overlap) {
    auto f = fdma_plan(1e6, 4, 10e3);
    CHECK_EQ(f.size(), size_t(4));
    for (size_t i = 1; i < f.size(); ++i) CHECK_NEAR(f[i].f_lo_hz - f[i - 1].f_hi_hz, 10e3, 1e-6);
    CHECK_NEAR(f.back().f_hi_hz, 1e6, 1e-6);
    auto t = tdma_schedule(3, 1e-3, 1e-4, 2);
    CHECK_EQ(t.size(), size_t(6));
    for (size_t i = 1; i < t.size(); ++i) CHECK(t[i].start_s >= t[i - 1].end_s);
    CHECK_EQ(t[3].station, 0);
}

// ---- 802.11 ----------------------------------------------------------------------
TEST(wifi_data_frame_round_trip_with_fcs) {
    MacAddr sta = make_mac(1), peer = make_mac(2), ap = make_mac(3);
    WifiFrame f = wifi_make_data(WifiDir::TO_AP, sta, peer, ap, to_bytes("payload"), 0x123);
    f.retry = true;
    f.duration = 314;
    Bytes raw = wifi_encode(f);
    WifiFrame g;
    bool fcs = false;
    CHECK(wifi_decode(raw, g, fcs));
    CHECK(fcs);
    CHECK(g.type == WifiType::DATA);
    CHECK(g.to_ds && !g.from_ds && g.retry);
    CHECK_EQ(g.duration, uint16_t(314));
    CHECK_EQ(g.seq_num, uint16_t(0x123));
    CHECK(g.addr1 == ap && g.addr2 == sta && g.addr3 == peer);
    CHECK(g.body == f.body);
    raw[10] ^= 0x01;                       // flip one bit
    CHECK(wifi_decode(raw, g, fcs));
    CHECK(!fcs);
}

TEST(wifi_frame_control_bytes) {
    // Data frame to the AP: version 0, type 2, subtype 0 -> 0x08, flags ToDS -> 0x01.
    WifiFrame f = wifi_make_data(WifiDir::TO_AP, make_mac(1), make_mac(2), make_mac(3), {}, 0);
    Bytes raw = wifi_encode(f);
    CHECK_EQ(raw[0], uint8_t(0x08));
    CHECK_EQ(raw[1], uint8_t(0x01));
    Bytes beacon = wifi_encode(wifi_make_beacon(make_mac(3), "x", 1, 0, 0));
    Bytes ack = wifi_encode(wifi_make_ack(make_mac(1)));
    CHECK_EQ(beacon[0], uint8_t(0x80));
    CHECK_EQ(ack[0], uint8_t(0xd4));
    CHECK_EQ(ack.size(), size_t(14));   // FC, dur, RA, FCS
    CHECK_EQ(wifi_encode(wifi_make_rts(make_mac(1), make_mac(2), 5)).size(), size_t(20));
    CHECK_EQ(wifi_encode(wifi_make_cts(make_mac(1), 5)).size(), size_t(14));
}

TEST(wifi_to_ds_from_ds_address_mapping) {
    MacAddr sa = make_mac(0x11), da = make_mac(0x22), bss = make_mac(0xA0), ra = make_mac(0xA1);
    for (WifiDir dir : {WifiDir::IBSS, WifiDir::FROM_AP, WifiDir::TO_AP, WifiDir::WDS}) {
        WifiFrame f = wifi_make_data(dir, sa, da, bss, to_bytes("x"), 1, 0x88B5, ra, bss);
        Bytes raw = wifi_encode(f);
        WifiFrame g;
        bool fcs;
        CHECK(wifi_decode(raw, g, fcs) && fcs);
        CHECK(wifi_direction(g) == dir);
        CHECK(wifi_source(g) == sa);
        CHECK(wifi_dest(g) == da);
    }
    WifiFrame up = wifi_make_data(WifiDir::TO_AP, sa, da, bss, {}, 0);
    CHECK(up.addr1 == bss && up.addr2 == sa && up.addr3 == da);
    WifiFrame down = wifi_make_data(WifiDir::FROM_AP, sa, da, bss, {}, 0);
    CHECK(down.addr1 == da && down.addr2 == bss && down.addr3 == sa);
    WifiFrame wds = wifi_make_data(WifiDir::WDS, sa, da, bss, {}, 0, 0x88B5, ra, bss);
    CHECK(wds.addr1 == ra && wds.addr2 == bss && wds.addr3 == da && wds.addr4 == sa);
    CHECK(wifi_has_addr4(wds) && !wifi_has_addr4(up));
    CHECK(wifi_bssid(up) == bss && wifi_bssid(down) == bss);
    CHECK_EQ(wifi_encode(wds).size(), wifi_encode(up).size() + 6);
}

TEST(wifi_beacon_information_elements) {
    WifiFrame b = wifi_make_beacon(make_mac(0xA0), "netproto-lab", 6, 123456, 9);
    WifiFrame g;
    bool fcs;
    CHECK(wifi_decode(wifi_encode(b), g, fcs) && fcs);
    CHECK(g.type == WifiType::MGMT && g.subtype == wifi_subtype::BEACON);
    CHECK(g.addr1 == MAC_BROADCAST);
    WifiIes ies = wifi_parse_ies(g.body, 12);   // after timestamp, interval, capability
    CHECK(ies.size() >= 3);
    CHECK_EQ(to_string(ies[0].second), std::string("netproto-lab"));
    CHECK_EQ(ies[2].first, uint8_t(3));
    CHECK_EQ(ies[2].second[0], uint8_t(6));
    WifiFrame bad;
    CHECK(!wifi_decode(Bytes{1, 2, 3}, bad, fcs));
}

// ---- Bluetooth -------------------------------------------------------------------
TEST(bluetooth_hops_cover_79_channels_uniformly) {
    std::vector<int> count(BT_CHANNELS, 0);
    for (uint32_t s = 0; s < 79 * 400; ++s) {
        int ch = bt_hop_channel(0x9e8b33, s);
        CHECK(ch >= 0 && ch < BT_CHANNELS);
        ++count[size_t(ch)];
    }
    int lo = *std::min_element(count.begin(), count.end()), hi = *std::max_element(count.begin(), count.end());
    CHECK(lo > 400 * 0.7 && hi < 400 * 1.3);
    CHECK_EQ(bt_hop_channel(1, 5), bt_hop_channel(1, 5));
    CHECK_NEAR(1.0 / BT_SLOT_S, 1600.0, 1e-9);
}

TEST(bluetooth_header_hec_and_fec) {
    BtHeader h;
    h.am_addr = 5;
    h.type = bt_packet_type_code(BtPacket::DH3);
    h.arqn = true;
    h.seqn = true;
    uint32_t bits = bt_header_encode(h, 0x47);
    BtHeader g;
    CHECK(bt_header_decode(bits, 0x47, g));
    CHECK_EQ(g.am_addr, uint8_t(5));
    CHECK_EQ(g.type, uint8_t(11));
    CHECK(g.arqn && g.seqn);
    CHECK(!bt_header_decode(bits ^ 0x4, 0x47, g));        // corrupted header
    CHECK(!bt_header_decode(bits, 0x48, g));              // wrong UAP
    auto coded = bt_fec13(bits, 18);
    CHECK_EQ(coded.size(), size_t(54));
    coded[4] ^= 1;                                        // one flipped bit is out-voted
    uint32_t back = 0;
    CHECK(bt_fec13_decode(coded, back));
    CHECK_EQ(back, bits);
}

TEST(bluetooth_l2cap_frame_and_fragmentation) {
    Bytes payload(500);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = uint8_t(i * 7);
    Bytes frame = l2cap_encode(0x0040, payload);
    CHECK_EQ(frame[0], uint8_t(500 & 0xff));
    CHECK_EQ(frame[1], uint8_t(500 >> 8));
    CHECK_EQ(frame[2], uint8_t(0x40));
    uint16_t cid = 0;
    Bytes out;
    CHECK(l2cap_decode(frame, cid, out) && cid == 0x0040 && out == payload);
    auto frags = bt_fragment(frame, bt_packet_max_payload(BtPacket::DH1));
    CHECK_EQ(frags.size(), size_t((504 + 26) / 27));
    Bytes rx;
    for (size_t i = 0; i < frags.size(); ++i) {
        CHECK(!l2cap_complete(rx));
        rx.insert(rx.end(), frags[i].begin(), frags[i].end());
    }
    CHECK(l2cap_complete(rx) && rx == frame);
    CHECK_EQ(bt_packet_slots(BtPacket::DH5), 5);
}

TEST(bluetooth_piconet_throughput) {
    PiconetConfig c;
    c.slaves = 1;
    c.down = BtPacket::DH5;
    c.up = BtPacket::DH1;
    c.sdu_bytes = 3000;
    c.duration_s = 2.0;
    PiconetStats s = run_piconet(c);
    CHECK(s.reassembly_ok);
    CHECK(s.down_kbps > 0.9 * bt_theory_kbps(BtPacket::DH5, BtPacket::DH1) * 339.0 / 343.0 * 0.95);   // 723 kb/s minus L2CAP header
    CHECK(s.down_kbps < 725.0);
    c.slaves = 7;
    PiconetStats s7 = run_piconet(c);
    CHECK(s7.reassembly_ok);
    CHECK_EQ(s7.sdus_down.size(), size_t(7));
    CHECK(s7.down_kbps > 0.9 * s.down_kbps && s7.down_kbps < 1.1 * s.down_kbps);   // the slaves share one channel
    c.packet_loss = 0.2;
    PiconetStats lossy = run_piconet(c);
    CHECK(lossy.retransmissions > 0);
    CHECK(lossy.reassembly_ok);
    CHECK(lossy.down_kbps < s7.down_kbps);
}

TEST_MAIN()
