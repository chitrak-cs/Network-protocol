// ============================================================================
// test_link.cpp - error detection, framing, ARQ, Ethernet, ARP, bridge, STP
// ============================================================================

#include "test.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/link/arp.hpp"
#include "netproto/link/arq.hpp"
#include "netproto/link/bridge.hpp"
#include "netproto/link/errordetect.hpp"
#include "netproto/link/ethernet.hpp"
#include "netproto/link/framing.hpp"
#include "netproto/link/stp.hpp"
#include <algorithm>

using namespace netproto;
using namespace netproto::link;

// ---- error detection ------------------------------------------------------------

TEST(crc_check_values) {
    Bytes nine = to_bytes("123456789");
    CHECK_EQ(crc_compute(CRC8, nine), uint32_t(0xF4));
    CHECK_EQ(crc_compute(CRC16_CCITT_FALSE, nine), uint32_t(0x29B1));
    CHECK_EQ(crc_compute(CRC16_ARC, nine), uint32_t(0xBB3D));
    CHECK_EQ(crc_compute(CRC16_X25, nine), uint32_t(0x906E));
    CHECK_EQ(crc_compute(CRC32_IEEE, nine), uint32_t(0xCBF43926));
    CHECK_EQ(crc_compute(CRC32_IEEE, nine), crc32_ieee(nine));   // agrees with the table-free core version
    size_t n = 0;
    const CrcSpec* const* all = all_crcs(n);
    for (size_t i = 0; i < n; ++i) CHECK_EQ(crc_compute(*all[i], nine), all[i]->check);
}

TEST(internet_checksum_example) {
    CHECK_EQ(internet_checksum(Bytes{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}), uint16_t(0x220d));
}

TEST(parity_bits) {
    CHECK_EQ(parity_bit(Bytes{0x07}), true);          // three 1s -> even parity bit is 1
    CHECK_EQ(parity_bit(Bytes{0x03}), false);
    CHECK_EQ(parity_bit(Bytes{0x07}, true), false);   // odd parity is the opposite
}

TEST(parity_2d_corrects_single_bit) {
    Bytes data = to_bytes("parity2d");
    Parity2D p = parity_2d(data);
    for (size_t bit = 0; bit < data.size() * 8; ++bit) {
        Bytes d = data;
        d[bit / 8] ^= uint8_t(0x80u >> (bit % 8));
        CHECK(parity_2d_check(d, p) == Parity2DResult::CORRECTED);
        CHECK(d == data);
    }
    Bytes two = data;                    // a rectangle of four flips is invisible to 2-D parity
    two[0] ^= 0x03;
    two[1] ^= 0x03;
    CHECK(parity_2d_check(two, p) == Parity2DResult::OK);
    Bytes three = data;
    three[0] ^= 0x01;
    three[1] ^= 0x02;
    CHECK(parity_2d_check(three, p) == Parity2DResult::DETECTED);
}

TEST(hamming74_corrects_any_single_bit_error) {
    for (int nib = 0; nib < 16; ++nib) {
        uint8_t cw = hamming74_encode(uint8_t(nib));
        CHECK(cw < 128);
        Hamming74Result clean = hamming74_decode(cw);
        CHECK_EQ(clean.nibble, uint8_t(nib));
        CHECK_EQ(clean.error_pos, 0);
        for (int pos = 1; pos <= 7; ++pos) {
            Hamming74Result r = hamming74_decode(uint8_t(cw ^ (1u << (pos - 1))));
            CHECK_EQ(r.nibble, uint8_t(nib));
            CHECK_EQ(r.error_pos, pos);   // the syndrome names the damaged position
        }
    }
    Bytes msg = to_bytes("Hamming!");
    Bytes coded = hamming74_encode_bytes(msg);
    CHECK_EQ(coded.size(), msg.size() * 2);
    Rng rng(5);
    for (uint8_t& c : coded) c ^= uint8_t(1u << rng.int_in(0, 6));   // one error in every codeword
    int fixed = 0;
    CHECK(hamming74_decode_bytes(coded, &fixed) == msg);
    CHECK_EQ(fixed, int(coded.size()));
}

TEST(crc_detects_all_bursts_up_to_width) {
    Rng rng(9);
    for (int trial = 0; trial < 300; ++trial) {
        Bytes m(24);
        for (uint8_t& b : m) b = uint8_t(rng.int_in(0, 255));
        Bytes bad = m;
        int len = rng.int_in(1, 16);
        int start = rng.int_in(0, 24 * 8 - len);
        bad[size_t(start / 8)] ^= uint8_t(0x80u >> (start % 8));
        if (len > 1) bad[size_t((start + len - 1) / 8)] ^= uint8_t(0x80u >> ((start + len - 1) % 8));
        CHECK(crc_compute(CRC16_X25, m) != crc_compute(CRC16_X25, bad));
    }
}

// ---- framing --------------------------------------------------------------------

TEST(byte_stuffing_round_trip) {
    Bytes data{0x7E, 0x7D, 0x00, 0x7E, 0x7E, 0x7D, 0x7D, 0x1F, 0x20};
    Bytes s = byte_stuff(data);
    for (uint8_t b : s) (void)b;
    CHECK(std::count(s.begin(), s.end(), uint8_t(0x7E)) == 0);   // no flag survives inside the frame
    bool ok = false;
    CHECK(byte_unstuff(s, &ok) == data);
    CHECK(ok);
    Bytes framed = byte_frame(data);
    CHECK_EQ(framed.front(), uint8_t(0x7E));
    CHECK_EQ(framed.back(), uint8_t(0x7E));
    auto frames = byte_deframe(framed);
    CHECK_EQ(frames.size(), size_t(1));
    CHECK(frames[0] == data);
    // every byte value, with the ACCM escaping control characters as well
    Bytes all;
    for (int i = 0; i < 256; ++i) all.push_back(uint8_t(i));
    auto back = byte_deframe(byte_frame(all, 0xFFFFFFFFu));
    CHECK_EQ(back.size(), size_t(1));
    CHECK(back[0] == all);
    CHECK(byte_stuff(Bytes{0x01}, 0xFFFFFFFFu).size() == 2);
    CHECK(byte_stuff(Bytes{0x01}, 0).size() == 1);
}

TEST(byte_stuffing_random_round_trip) {
    Rng rng(3);
    for (int t = 0; t < 200; ++t) {
        Bytes d(size_t(rng.int_in(0, 60)));
        for (uint8_t& b : d) b = rng.chance(0.3) ? uint8_t(rng.chance(0.5) ? 0x7E : 0x7D) : uint8_t(rng.int_in(0, 255));
        if (d.empty()) continue;
        auto f = byte_deframe(byte_frame(d));
        CHECK_EQ(f.size(), size_t(1));
        if (f.size() == 1) CHECK(f[0] == d);
    }
}

TEST(bit_stuffing_round_trip) {
    Bits d = bytes_to_bits(Bytes{0x7E, 0xFF, 0x1F, 0xE0, 0x7E});
    Bits s = bit_stuff(d);
    // never six 1s in a row inside stuffed data
    int run = 0;
    for (uint8_t b : s) {
        run = b ? run + 1 : 0;
        CHECK(run < 6);
    }
    bool ok = false;
    CHECK(bit_unstuff(s, &ok) == d);
    CHECK(ok);
    auto frames = bit_deframe(bit_frame(d));
    CHECK_EQ(frames.size(), size_t(1));
    if (frames.size() == 1) CHECK(frames[0] == d);
    CHECK(bit_stuff(Bits{1, 1, 1, 1, 1}).size() == 6);   // five 1s get a 0 appended
    // back-to-back frames sharing a flag, and random payloads
    Rng rng(4);
    Bits stream;
    std::vector<Bits> sent;
    for (int i = 0; i < 20; ++i) {
        Bits p;
        int n = rng.int_in(1, 6) * 8;
        for (int k = 0; k < n; ++k) p.push_back(rng.chance(0.7) ? 1 : 0);
        sent.push_back(p);
        Bits f = bit_frame(p);
        stream.insert(stream.end(), f.begin(), f.end());
    }
    auto got = bit_deframe(stream);
    CHECK_EQ(got.size(), sent.size());
    for (size_t i = 0; i < std::min(got.size(), sent.size()); ++i) CHECK(got[i] == sent[i]);
}

TEST(hdlc_frames) {
    HdlcFrame i;
    i.kind = HdlcKind::I; i.address = 0x03; i.ns = 5; i.nr = 3; i.pf = true; i.info = to_bytes("data");
    Bytes b = hdlc_encode(i);
    CHECK_EQ(b[1], uint8_t(5 << 1 | 0x10 | 3 << 5));
    auto d = hdlc_decode(b);
    CHECK(d.has_value());
    CHECK(d->kind == HdlcKind::I && d->ns == 5 && d->nr == 3 && d->pf && d->fcs_ok && d->info == i.info);
    HdlcFrame s;
    s.kind = HdlcKind::S; s.s_type = HdlcSupervisory::REJ; s.nr = 6;
    auto ds = hdlc_decode(hdlc_encode(s));
    CHECK(ds && ds->kind == HdlcKind::S && ds->s_type == HdlcSupervisory::REJ && ds->nr == 6 && ds->fcs_ok);
    HdlcFrame u;
    u.kind = HdlcKind::U; u.u_code = U_SABM; u.pf = true;
    Bytes ub = hdlc_encode(u);
    CHECK_EQ(ub[1], uint8_t(0x3F));   // SABM with the P bit set
    auto du = hdlc_decode(ub);
    CHECK(du && du->kind == HdlcKind::U && du->u_code == U_SABM && du->pf);
    b[3] ^= 0x01;
    CHECK(!hdlc_decode(b)->fcs_ok);
}

TEST(ppp_frame_round_trip_and_fcs) {
    Bytes info{0x45, 0x7E, 0x7D, 0x00, 0x11};
    Bytes w = ppp_encode(PPP_IPV4, info);
    CHECK_EQ(w.front(), uint8_t(0x7E));
    CHECK_EQ(w.back(), uint8_t(0x7E));
    CHECK(std::count(w.begin() + 1, w.end() - 1, uint8_t(0x7E)) == 0);
    auto d = ppp_decode(w);
    CHECK(d.has_value());
    CHECK(d->fcs_ok && d->protocol == PPP_IPV4 && d->info == info);
    // known FCS: CRC-16/X-25 of the unstuffed header+info, appended low byte first
    Bytes body = ppp_body(PPP_LCP, Bytes{1, 1, 0, 4});
    uint32_t fcs = crc_compute(CRC16_X25, body.data(), body.size() - 2);
    CHECK_EQ(body[body.size() - 2], uint8_t(fcs));
    CHECK_EQ(body[body.size() - 1], uint8_t(fcs >> 8));
    Bytes bad = w;
    bad[6] ^= 0x08;
    auto db = ppp_decode(bad);
    CHECK(!db || !db->fcs_ok);
    CHECK_EQ(lcp_packet(1, 7, Bytes{1, 4, 5, 220}).size(), size_t(8));
}

// ---- ARQ ------------------------------------------------------------------------------

TEST(arq_delivers_everything_in_order_under_30_percent_loss) {
    for (ArqProtocol p : {ArqProtocol::STOP_AND_WAIT, ArqProtocol::GO_BACK_N, ArqProtocol::SELECTIVE_REPEAT}) {
        for (uint64_t seed = 1; seed <= 5; ++seed) {
            ArqConfig c;
            c.frames = 60;
            c.loss = 0.3;
            c.window = 5;
            c.seed = seed;
            ArqResult r = run_arq(p, c);
            CHECK(r.complete);
            CHECK(r.in_order);
            CHECK_EQ(r.delivered, 60);
            CHECK(r.retransmissions > 0);
        }
    }
}

TEST(arq_lossless_efficiency) {
    ArqConfig c;
    c.frames = 200;
    c.loss = 0.0;
    c.tx_time = 0.01;
    c.prop_delay = 0.05;   // a = 5, one frame per 1 + 2a = 11 frame times
    ArqResult sw = run_arq(ArqProtocol::STOP_AND_WAIT, c);
    CHECK_NEAR(sw.efficiency, 1.0 / 11.0, 0.005);
    CHECK_EQ(sw.retransmissions, 0);
    c.window = 11;
    ArqResult sr = run_arq(ArqProtocol::SELECTIVE_REPEAT, c);
    ArqResult gbn = run_arq(ArqProtocol::GO_BACK_N, c);
    CHECK(sr.efficiency > 0.9);
    CHECK(gbn.efficiency > 0.9);
    c.window = 2;
    CHECK_NEAR(run_arq(ArqProtocol::GO_BACK_N, c).efficiency, 2.0 / 11.0, 0.01);
}

TEST(arq_selective_repeat_resends_less_than_go_back_n) {
    long gbn = 0, sr = 0;
    for (uint64_t seed = 1; seed <= 8; ++seed) {
        ArqConfig c;
        c.frames = 100;
        c.loss = 0.2;
        c.window = 8;
        c.seed = seed;
        gbn += run_arq(ArqProtocol::GO_BACK_N, c).data_sent;
        sr += run_arq(ArqProtocol::SELECTIVE_REPEAT, c).data_sent;
    }
    CHECK(sr < gbn);
}

TEST(arq_is_deterministic) {
    ArqConfig c;
    c.loss = 0.25;
    c.seed = 77;
    ArqResult a = run_arq(ArqProtocol::GO_BACK_N, c), b = run_arq(ArqProtocol::GO_BACK_N, c);
    CHECK_EQ(a.data_sent, b.data_sent);
    CHECK_NEAR(a.finish_time, b.finish_time, 1e-12);
}

// ---- Ethernet ----------------------------------------------------------------------------

TEST(ethernet_fcs_padding_and_limits) {
    MacAddr a = make_mac(1), b = make_mac(2);
    auto f = eth2_encode(b, a, ETHERTYPE_IPV4, to_bytes("tiny"));
    CHECK(f.has_value());
    CHECK_EQ(f->size(), ETH_MIN_FRAME);                 // padded to 64 bytes with the FCS
    CHECK_EQ(crc32_ieee(*f), uint32_t(0x2144DF1C));     // CRC-32 residue of an intact frame
    auto d = eth_decode(*f);
    CHECK(d.has_value());
    CHECK(d->fcs_ok && !d->is_8023 && d->type_or_len == ETHERTYPE_IPV4);
    CHECK(d->dst == b && d->src == a);
    CHECK_EQ(d->payload.size(), size_t(46));            // Ethernet II cannot tell the padding from data
    Bytes bad = *f;
    bad[15] ^= 1;
    CHECK(!eth_decode(bad)->fcs_ok);
    CHECK(!eth2_encode(b, a, ETHERTYPE_IPV4, Bytes(1501)).has_value());
    auto big = eth2_encode(b, a, ETHERTYPE_IPV4, Bytes(1500));
    CHECK(big.has_value());
    CHECK_EQ(big->size(), ETH_MAX_FRAME);
    CHECK(!eth2_encode(b, a, 0x0100, Bytes(10)).has_value());   // not an EtherType
    CHECK(!eth_decode(Bytes(10)).has_value());
}

TEST(ethernet_8023_length_removes_padding) {
    MacAddr a = make_mac(1), b = make_mac(2);
    Bytes data = to_bytes("hello");
    auto f = eth8023_encode(b, a, 0x42, 0x42, 0x03, data);
    CHECK_EQ(f->size(), ETH_MIN_FRAME);
    auto d = eth_decode(*f);
    CHECK(d->is_8023 && d->fcs_ok);
    CHECK_EQ(d->type_or_len, uint16_t(8));              // 3 LLC bytes + 5 data
    CHECK(d->dsap == 0x42 && d->ssap == 0x42 && d->control == 0x03);
    CHECK(d->payload == data);
    CHECK_EQ(d->pad, size_t(38));
    auto nofcs = eth8023_encode(b, a, 0x42, 0x42, 0x03, data, false);
    CHECK_EQ(nofcs->size(), ETH_MIN_FRAME - 4);
    CHECK(eth_decode(*nofcs, false)->payload == data);
    CHECK_EQ(eth_wire_bytes(0), size_t(84));
    CHECK_NEAR(eth_efficiency(1500), 1500.0 / 1538.0, 1e-9);
}

// ---- ARP -------------------------------------------------------------------------------------

TEST(arp_packet_round_trip) {
    ArpPacket p;
    p.oper = ARP_REQUEST;
    p.sha = make_mac(1);
    p.spa = ipv4(10, 0, 0, 1);
    p.tpa = ipv4(10, 0, 0, 2);
    Bytes b = arp_encode(p);
    CHECK_EQ(b.size(), size_t(28));
    CHECK_EQ(b[7], uint8_t(1));   // opcode low byte
    auto d = arp_decode(b);
    CHECK(d.has_value());
    CHECK(d->oper == ARP_REQUEST && d->sha == p.sha && d->spa == p.spa && d->tpa == p.tpa);
    CHECK(!arp_is_gratuitous(p));
    p.tpa = p.spa;
    CHECK(arp_is_gratuitous(p));
    CHECK(!arp_decode(Bytes(10)).has_value());
}

TEST(arp_resolution_cache_and_aging) {
    Simulator sim;
    Lan lan(sim);
    ArpHost a(sim, lan, "A", make_mac(1), ipv4(10, 0, 0, 1)), b(sim, lan, "B", make_mac(2), ipv4(10, 0, 0, 2)),
        c(sim, lan, "C", make_mac(3), ipv4(10, 0, 0, 3));
    a.set_cache_ttl(10);
    int got = 0;
    b.on_ip([&](const Bytes&) { ++got; });
    a.send_ip(b.ip(), make_demo_ping(a.ip(), b.ip(), 1));
    sim.run(1.0);
    CHECK_EQ(got, 1);
    CHECK_EQ(a.requests_sent, 1);
    CHECK_EQ(b.replies_sent, 1);
    CHECK_EQ(a.cache().size(), size_t(1));
    CHECK(a.cache()[0].mac == b.mac());
    CHECK_EQ(b.cache().size(), size_t(1));    // B learned A from the request
    CHECK_EQ(c.cache().size(), size_t(0));    // C heard the broadcast but it was not for C
    CHECK_EQ(c.replies_sent, 0);
    a.send_ip(b.ip(), make_demo_ping(a.ip(), b.ip(), 2));
    sim.run(2.0);
    CHECK_EQ(got, 2);
    CHECK_EQ(a.requests_sent, 1);             // cache hit, no new request
    sim.schedule_at(20.0, [] {});             // run() only advances the clock to the next event
    sim.run(20.0);
    CHECK_EQ(a.cache().size(), size_t(0));    // aged out
    a.send_ip(b.ip(), make_demo_ping(a.ip(), b.ip(), 3));
    sim.run(21.0);
    CHECK_EQ(a.requests_sent, 2);
    CHECK_EQ(got, 3);
}

TEST(arp_unreachable_host_gives_up_after_three_requests) {
    Simulator sim;
    Lan lan(sim);
    ArpHost a(sim, lan, "A", make_mac(1), ipv4(10, 0, 0, 1));
    ArpHost b(sim, lan, "B", make_mac(2), ipv4(10, 0, 0, 2));
    a.send_ip(ipv4(10, 0, 0, 99), make_demo_ping(a.ip(), ipv4(10, 0, 0, 99), 1));
    sim.run(30.0);
    CHECK_EQ(a.requests_sent, 3);
    CHECK_EQ(a.ip_dropped, 1);
    CHECK_EQ(a.cache().size(), size_t(0));
}

TEST(gratuitous_arp_updates_existing_entries_only) {
    Simulator sim;
    Lan lan(sim);
    ArpHost a(sim, lan, "A", make_mac(1), ipv4(10, 0, 0, 1)), b(sim, lan, "B", make_mac(2), ipv4(10, 0, 0, 2)),
        c(sim, lan, "C", make_mac(3), ipv4(10, 0, 0, 3));
    a.send_ip(b.ip(), make_demo_ping(a.ip(), b.ip(), 1));
    sim.run(1.0);
    b.set_mac(make_mac(0x22));
    b.announce();
    sim.run(2.0);
    CHECK_EQ(a.cache().size(), size_t(1));
    CHECK(a.cache()[0].mac == make_mac(0x22));   // A refreshed its entry
    CHECK_EQ(c.cache().size(), size_t(0));       // C had none and does not create one
}

TEST(rarp_assigns_an_address) {
    Simulator sim;
    Lan lan(sim);
    ArpHost server(sim, lan, "srv", make_mac(1), ipv4(10, 0, 0, 1)), client(sim, lan, "cl", make_mac(9), 0);
    server.add_rarp_entry(make_mac(9), ipv4(10, 0, 0, 77));
    client.rarp_request();
    sim.run(1.0);
    CHECK_EQ(client.ip(), ipv4(10, 0, 0, 77));
    ArpPacket p;
    p.oper = RARP_REQUEST;
    CHECK(arp_describe(p).find("RARP") != std::string::npos);
}

// ---- learning bridge ---------------------------------------------------------------------------

TEST(bridge_learns_floods_forwards_filters_and_ages) {
    LearningBridge sw(4, 60.0);
    MacAddr a = make_mac(1), b = make_mac(2), c = make_mac(3);
    auto d1 = sw.process(0, b, a, 0.0);   // B unknown
    CHECK(d1.kind == LearningBridge::Kind::FLOOD);
    CHECK(d1.out_ports == std::vector<int>({1, 2, 3}));
    auto d2 = sw.process(1, a, b, 1.0);   // A is known on port 0
    CHECK(d2.kind == LearningBridge::Kind::FORWARD);
    CHECK(d2.out_ports == std::vector<int>({0}));
    auto d3 = sw.process(0, MAC_BROADCAST, a, 2.0);
    CHECK(d3.kind == LearningBridge::Kind::FLOOD);
    auto d4 = sw.process(0, c, make_mac(4), 3.0);   // host 4 also on port 0 (behind a hub)
    (void)d4;
    auto d5 = sw.process(0, make_mac(4), a, 4.0);   // same segment: filter
    CHECK(d5.kind == LearningBridge::Kind::FILTER);
    CHECK(d5.out_ports.empty());
    CHECK_EQ(sw.table(4.0).size(), size_t(3));
    // station move
    auto d6 = sw.process(2, a, b, 5.0);
    (void)d6;
    auto d7 = sw.process(3, b, a, 5.5);   // A now on port 3? it was relearned from this frame
    (void)d7;
    CHECK(sw.moved >= 1);
    // ageing: nothing refreshed for 60 s
    CHECK(sw.table(200.0).empty());
    auto d8 = sw.process(0, b, a, 200.0);
    CHECK(d8.kind == LearningBridge::Kind::FLOOD);
    CHECK(sw.aged_out >= 1);
}

TEST(bridge_port_states_block_and_learn) {
    LearningBridge sw(3);
    MacAddr a = make_mac(1), b = make_mac(2);
    sw.set_port_state(2, BridgePortState::BLOCKING);
    auto d = sw.process(0, b, a, 0.0);
    CHECK(d.out_ports == std::vector<int>({1}));            // blocked port 2 is not flooded to
    CHECK(sw.process(2, a, b, 1.0).kind == LearningBridge::Kind::DROP);
    sw.set_port_state(1, BridgePortState::LEARNING);
    CHECK(sw.process(1, a, b, 2.0).kind == LearningBridge::Kind::DROP);   // learning: no forwarding...
    CHECK_EQ(sw.table(2.0).size(), size_t(2));                              // ...but the source was learned
}

// ---- STP ----------------------------------------------------------------------------------------

TEST(bpdu_codec) {
    Bpdu b;
    b.root.priority = 0x8000;
    b.root.mac = make_mac(0x100);
    b.root_cost = 38;
    b.bridge.priority = 0x9000;
    b.bridge.mac = make_mac(0x103);
    b.port_id = 0x8002;
    b.message_age = 1.0;
    Bytes e = bpdu_encode(b);
    CHECK_EQ(e.size(), size_t(35));
    CHECK_EQ(e[0], uint8_t(0));
    CHECK_EQ(e[3], uint8_t(0));   // type: configuration
    auto d = bpdu_decode(e);
    CHECK(d.has_value());
    CHECK(d->root == b.root && d->bridge == b.bridge && d->root_cost == 38 && d->port_id == 0x8002);
    CHECK_NEAR(d->message_age, 1.0, 1e-9);
    CHECK_NEAR(d->forward_delay, 15.0, 1e-9);
    Bpdu t;
    t.tcn = true;
    CHECK_EQ(bpdu_encode(t).size(), size_t(4));
    CHECK(bpdu_decode(bpdu_encode(t))->tcn);
    Bytes f = bpdu_frame(make_mac(1), b);
    CHECK(std::equal(STP_MULTICAST.begin(), STP_MULTICAST.end(), f.begin()));
    auto eth = eth_decode(f, false);
    CHECK(eth && eth->is_8023 && eth->dsap == 0x42 && eth->ssap == 0x42 && eth->payload == e);
}

namespace {
StpNetwork build(Simulator& sim, int bridges, const std::vector<std::pair<int, int>>& links, int root = -1) {
    StpNetwork net(sim);
    for (int i = 0; i < bridges; ++i) net.add_bridge(i == root ? 0x1000 : 0x8000, make_mac(uint32_t(0x100 + i)));
    for (auto [a, b] : links) net.add_link(a, b, 19);
    return net;
}
}

TEST(stp_triangle_blocks_exactly_the_redundant_link) {
    Simulator sim;
    StpNetwork net = build(sim, 3, {{0, 1}, {1, 2}, {0, 2}});
    net.start();
    sim.run(60.0);
    CHECK_EQ(net.root_bridge(), 0);                       // lowest bridge ID wins
    std::vector<int> blocked = net.blocked_links();
    CHECK_EQ(blocked.size(), size_t(1));
    CHECK_EQ(blocked[0], 1);                  // the link between the two non-root bridges
    CHECK_EQ(net.forwarding_links().size(), size_t(2));
    CHECK_EQ(net.root_cost(1), 19u);
    CHECK_EQ(net.root_cost(2), 19u);
    CHECK_EQ(net.root_port(0), -1);
    // B1 has the lower ID of the two, so it is designated on link 1 and B2's end blocks
    for (const auto& p : net.ports(1)) CHECK(p.role != StpRole::ALTERNATE && p.state == StpState::FORWARDING);
    int alt = 0;
    for (const auto& p : net.ports(2))
        if (p.role == StpRole::ALTERNATE) {
            ++alt;
            CHECK(p.state == StpState::BLOCKING);
            CHECK_EQ(p.link, 1);
        }
    CHECK_EQ(alt, 1);
}

TEST(stp_ports_pass_through_listening_and_learning) {
    Simulator sim;
    StpNetwork net = build(sim, 3, {{0, 1}, {1, 2}, {0, 2}});
    net.start();
    sim.run(10.0);
    CHECK(net.ports(1)[0].state == StpState::LISTENING);
    sim.run(20.0);
    CHECK(net.ports(1)[0].state == StpState::LEARNING);
    sim.run(40.0);
    CHECK(net.ports(1)[0].state == StpState::FORWARDING);
    CHECK(net.forwarding_links().size() == 2);
}

TEST(stp_spanning_tree_has_n_minus_1_links_on_every_topology) {
    struct T { int n; std::vector<std::pair<int, int>> links; };
    std::vector<T> topos = {
        {4, {{0, 1}, {1, 2}, {2, 3}, {3, 0}}},
        {4, {{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}}},
        {6, {{0, 1}, {1, 2}, {3, 4}, {4, 5}, {0, 3}, {1, 4}, {2, 5}}},
    };
    for (const T& t : topos) {
        for (int root : {-1, t.n - 1}) {
            Simulator sim;
            StpNetwork net = build(sim, t.n, t.links, root);
            net.start();
            sim.run(80.0);
            CHECK_EQ(net.root_bridge(), root < 0 ? 0 : root);
            CHECK_EQ(int(net.forwarding_links().size()), t.n - 1);
            CHECK_EQ(net.blocked_links().size(), t.links.size() - size_t(t.n - 1));
        }
    }
}

TEST(stp_reconverges_after_link_failure) {
    Simulator sim;
    StpNetwork net = build(sim, 3, {{0, 1}, {1, 2}, {0, 2}});
    net.start();
    sim.run(60.0);
    net.set_link_up(0, false);    // the root loses B1
    sim.run(130.0);
    CHECK_EQ(net.root_bridge(), 0);
    CHECK(net.blocked_links().empty());            // the formerly blocked link now carries traffic
    CHECK_EQ(net.forwarding_links().size(), size_t(2));
    CHECK_EQ(net.root_cost(1), 38u);               // B1 now reaches the root through B2
    net.set_link_up(0, true);                      // repair: back to a single blocked link
    sim.run(220.0);
    CHECK_EQ(net.forwarding_links().size(), size_t(2));
    CHECK_EQ(net.blocked_links().size(), size_t(1));
}

TEST_MAIN()
