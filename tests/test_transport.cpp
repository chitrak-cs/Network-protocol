// ============================================================================
// test_transport.cpp - UDP, TCP, sockets, SCTP
// ============================================================================

#include "test.hpp"

#include "netproto/core/bytes.hpp"
#include "netproto/core/checksum.hpp"
#include "netproto/transport/sctp.hpp"
#include "netproto/transport/sockets.hpp"
#include "netproto/transport/tcp.hpp"
#include "netproto/transport/udp.hpp"

using namespace netproto;
using namespace netproto::transport;

namespace {
bool final_ok(TcpState s) { return s == TcpState::CLOSED || s == TcpState::TIME_WAIT; }

// First time (seconds) the sender's cwnd reached `bytes`, or -1.
double time_reaching(const std::vector<CwndSample>& v, uint32_t bytes) {
    for (const CwndSample& s : v)
        if (s.cwnd >= bytes) return s.t;
    return -1;
}
} // namespace

// ---- UDP -------------------------------------------------------------------
TEST(udp_checksum_verifies) {
    Ipv4Addr a = ipv4(10, 0, 0, 1), b = ipv4(10, 0, 0, 2);
    Bytes w = encode_udp(a, b, 1234, 53, to_bytes("hello"));
    CHECK_EQ(w.size(), size_t(13));
    CHECK_EQ(pseudo_header_checksum(a, b, 17, w), uint16_t(0));
    UdpDatagram d;
    CHECK(decode_udp(w, a, b, d));
    CHECK_EQ(d.src_port, uint16_t(1234));
    CHECK_EQ(d.dst_port, uint16_t(53));
    CHECK_EQ(to_string(d.payload), std::string("hello"));
    w[9] ^= 0x10;
    CHECK(!decode_udp(w, a, b, d));
    Bytes w2 = encode_udp(a, b, 1234, 53, to_bytes("hello"));
    CHECK(!decode_udp(w2, b, ipv4(10, 0, 0, 3), d));   // wrong destination address
}

// ---- TCP codec -----------------------------------------------------------------
TEST(tcp_segment_round_trip) {
    Ipv4Addr a = ipv4(10, 0, 0, 1), b = ipv4(10, 0, 0, 2);
    TcpSegment s;
    s.src_port = 40000;
    s.dst_port = 80;
    s.seq = 0xFFFFFF00u;
    s.ack = 12345;
    s.flags = tcpflag::SYN | tcpflag::ACK;
    s.window = 4096;
    s.has_mss = true;
    s.mss = 1400;
    s.has_wscale = true;
    s.wscale = 7;
    s.payload = to_bytes("data");
    Bytes w = encode_tcp(s, a, b);
    CHECK_EQ(w.size(), size_t(20 + 8 + 4));
    TcpSegment r;
    CHECK(decode_tcp(w, a, b, r));
    CHECK_EQ(r.seq, s.seq);
    CHECK_EQ(r.ack, s.ack);
    CHECK_EQ(r.flags, s.flags);
    CHECK_EQ(r.window, s.window);
    CHECK(r.has_mss && r.mss == 1400);
    CHECK(r.has_wscale && r.wscale == 7);
    CHECK(r.payload == s.payload);
    w.back() ^= 1;
    CHECK(!decode_tcp(w, a, b, r));
    CHECK(seq_lt(0xFFFFFF00u, 5u));   // wraparound
}

// ---- RFC 6298 ----------------------------------------------------------------------
TEST(rto_matches_rfc6298) {
    RtoEstimator e(0.0, 60.0, 1.0, 0.001);
    CHECK_NEAR(e.rto(), 1.0, 1e-9);
    e.sample(0.5);    // SRTT=0.5 RTTVAR=0.25 RTO=0.5+4*0.25
    CHECK_NEAR(e.srtt(), 0.5, 1e-9);
    CHECK_NEAR(e.rttvar(), 0.25, 1e-9);
    CHECK_NEAR(e.rto(), 1.5, 1e-9);
    e.sample(0.3);    // RTTVAR=0.75*0.25+0.25*0.2=0.2375  SRTT=0.875*0.5+0.125*0.3=0.475
    CHECK_NEAR(e.rttvar(), 0.2375, 1e-9);
    CHECK_NEAR(e.srtt(), 0.475, 1e-9);
    CHECK_NEAR(e.rto(), 1.425, 1e-9);
    e.backoff();
    CHECK_NEAR(e.rto(), 2.85, 1e-9);
    RtoEstimator m(1.0);   // lower bound of 1 s
    m.sample(0.01);
    CHECK_NEAR(m.rto(), 1.0, 1e-9);
}

// ---- TCP transfers -------------------------------------------------------------------
TEST(tcp_transfer_no_loss) {
    TcpSimConfig c;
    c.bytes = 100000;
    c.loss = 0;
    TcpSimResult r = run_tcp_sim(c);
    CHECK(r.data_ok);
    CHECK(final_ok(r.client_state));
    CHECK(final_ok(r.server_state));
    CHECK_EQ(r.client.retransmits, uint64_t(0));
    CHECK(r.goodput_mbps > 1.0);
}

TEST(tcp_transfer_with_10_percent_loss) {
    TcpSimConfig c;
    c.bytes = 100000;
    c.loss = 0.10;
    TcpSimResult r = run_tcp_sim(c);
    CHECK(r.data_ok);
    CHECK(final_ok(r.client_state));
    CHECK(final_ok(r.server_state));
    CHECK(r.client.retransmits > 0);
}

TEST(tcp_zero_bytes_and_window_scale) {
    TcpSimConfig c;
    c.bytes = 0;
    c.loss = 0;
    TcpSimResult r = run_tcp_sim(c);
    CHECK(r.data_ok);
    CHECK(final_ok(r.client_state) && final_ok(r.server_state));
    TcpSimConfig w;
    w.bytes = 150000;
    w.loss = 0;
    w.client.wscale = w.server.wscale = 4;
    w.client.rcv_buf = w.server.rcv_buf = 400000;
    CHECK(run_tcp_sim(w).data_ok);
}

TEST(tcp_simultaneous_close_goes_through_closing) {
    TcpSimConfig c;
    c.bytes = 0;
    c.loss = 0;
    c.both_close = true;
    bool closing = false;
    c.on_event = [&](const std::string& k, double, const std::string& line) {
        if (k == "state" && line.find("-> CLOSING") != std::string::npos) closing = true;
    };
    TcpSimResult r = run_tcp_sim(c);
    CHECK(closing);
    CHECK(final_ok(r.client_state) && final_ok(r.server_state));
}

TEST(tcp_slow_start_then_linear) {
    TcpSimConfig c;
    c.bytes = 400000;
    c.loss = 0;
    c.bw_mbps = 100;
    c.queue_pkts = 1000;
    c.client.initial_ssthresh = 16 * 1460;   // leave slow start at 16 segments
    TcpSimResult r = run_tcp_sim(c);
    CHECK(r.data_ok);
    const uint32_t m = 1460;
    double t2 = time_reaching(r.cwnd, 2 * m), t4 = time_reaching(r.cwnd, 4 * m), t8 = time_reaching(r.cwnd, 8 * m),
           t16 = time_reaching(r.cwnd, 16 * m);
    double rtt = 0.04;
    // Exponential: each doubling takes about one RTT.
    CHECK_NEAR(t4 - t2, rtt, 0.012);
    CHECK_NEAR(t8 - t4, rtt, 0.012);
    CHECK_NEAR(t16 - t8, rtt, 0.012);
    // Linear: from 16 to 20 segments takes about 4 more RTTs, not a fraction of one.
    double t20 = time_reaching(r.cwnd, 20 * m);
    CHECK(t20 > 0);
    CHECK(t20 - t16 > 3 * rtt);
    CHECK(t20 - t16 < 5.5 * rtt);
}

TEST(tcp_fast_retransmit_on_three_dup_acks) {
    TcpSimConfig c;
    c.bytes = 120000;
    c.loss = 0;
    int n = 0;
    c.drop_hook = [&](const TcpSegment& s, bool from_client) {
        return from_client && !s.payload.empty() && ++n == 12;   // lose exactly one data segment, once
    };
    TcpSimResult r = run_tcp_sim(c);
    CHECK(r.data_ok);
    CHECK_EQ(r.client.fast_retransmits, uint64_t(1));
    CHECK_EQ(r.client.timeouts, uint64_t(0));
    CHECK_EQ(r.client.dup_acks_at_fast_retransmit, uint64_t(3));
    // After fast retransmit ssthresh is half of the flight size, not 1 segment.
    bool saw = false;
    for (const CwndSample& s : r.cwnd)
        if (s.event == "fast-retransmit") {
            saw = true;
            CHECK(s.cwnd == s.ssthresh + 3 * 1460);
        }
    CHECK(saw);
}

// ---- sockets ---------------------------------------------------------------------------
TEST(real_udp_echo_on_localhost) {
    UdpEchoReport r = run_udp_echo({"one", "two", "three"}, 1000);
    CHECK(r.error.empty());
    CHECK(r.port != 0);
    CHECK(r.ok);
    CHECK_EQ(r.echoed.size(), size_t(3));
}

TEST(real_tcp_echo_on_localhost) {
    TcpEchoReport r = run_tcp_echo({"hello", "world, a bit longer message"}, 2000);
    CHECK(r.error.empty());
    CHECK(r.ok);
}

TEST(select_server_handles_several_clients) {
    SelectReport r = run_select_server(5, 3, 4000);
    CHECK(r.error.empty());
    CHECK(r.ok);
    CHECK_EQ(r.served, 5);
    CHECK(r.max_concurrent > 1);
}

// ---- SCTP ---------------------------------------------------------------------------------
TEST(crc32c_check_value) { CHECK_EQ(crc32c(to_bytes("123456789")), uint32_t(0xE3069283)); }

TEST(sctp_packet_round_trip) {
    SctpPacket p{5000, 5001, 0xDEADBEEF, {}};
    DataChunk d;
    d.tsn = 77;
    d.stream_id = 2;
    d.ssn = 5;
    d.data = to_bytes("abc");   // 3 bytes: forces padding
    p.chunks.push_back(make_data(d));
    SackChunk sk;
    sk.cum_tsn = 76;
    sk.a_rwnd = 1000;
    sk.gaps = {{2, 3}};
    sk.dup_tsns = {70};
    p.chunks.push_back(make_sack(sk));
    InitChunk in{1, 2, 3, 4, 5, to_bytes("cookie!")};
    p.chunks.push_back(make_init(in, true));
    Bytes w = encode_sctp(p);
    CHECK_EQ(w.size() % 4, size_t(0));
    SctpPacket q;
    CHECK(decode_sctp(w, q));
    CHECK_EQ(q.vtag, uint32_t(0xDEADBEEF));
    CHECK_EQ(q.chunks.size(), size_t(3));
    DataChunk d2;
    CHECK(parse_data(q.chunks[0], d2));
    CHECK(d2.tsn == 77 && d2.stream_id == 2 && d2.ssn == 5 && d2.data == d.data);
    SackChunk s2;
    CHECK(parse_sack(q.chunks[1], s2));
    CHECK(s2.cum_tsn == 76 && s2.gaps.size() == 1 && s2.gaps[0].second == 3 && s2.dup_tsns[0] == 70);
    InitChunk i2;
    CHECK(parse_init(q.chunks[2], i2));
    CHECK(i2.init_tag == 1 && i2.initial_tsn == 5 && i2.cookie == in.cookie);
    w[14] ^= 0x40;
    CHECK(!decode_sctp(w, q));
}

TEST(sctp_streams_do_not_block_each_other) {
    SctpSimConfig c;
    c.drop_messages = {0};   // first DATA (stream 0) is lost
    SctpSimResult r = run_sctp_sim(c);
    CHECK(r.handshake_ok);
    CHECK(r.shutdown_ok);
    CHECK(r.cookie_checked);
    CHECK(r.retransmissions >= 1);
    const SctpDelivery& lost = r.deliveries[0];
    const SctpDelivery& other = r.deliveries[1];   // stream 1
    const SctpDelivery& behind = r.deliveries[3];  // stream 0, ssn 1: waits for the lost one
    CHECK(lost.retransmitted);
    CHECK_NEAR(other.sctp_delivered, other.arrival, 1e-12);          // no head-of-line blocking
    CHECK(other.tcp_like_delivered > other.sctp_delivered + 0.01);   // a single stream would have waited
    CHECK(behind.sctp_delivered >= lost.sctp_delivered);             // order kept inside the stream
    CHECK(behind.sctp_delivered > behind.arrival);
}

TEST_MAIN()
