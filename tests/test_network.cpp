// ============================================================================
// test_network.cpp - IPv4, subnetting, NAT, ICMP, IGMP, DHCP, IPv6, switching
// ============================================================================

#include "test.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/network/dhcp.hpp"
#include "netproto/network/icmp.hpp"
#include "netproto/network/igmp.hpp"
#include "netproto/network/ipv4.hpp"
#include "netproto/network/ipv6.hpp"
#include "netproto/network/nat.hpp"
#include "netproto/network/subnet.hpp"
#include "netproto/network/switching.hpp"

#include <algorithm>

using namespace netproto;
using namespace netproto::network;

// ---------------------------------------------------------------- IPv4
static Ipv4Packet sample_packet(size_t payload) {
    Ipv4Packet p;
    p.h.src = ipv4(192, 168, 1, 10);
    p.h.dst = ipv4(10, 20, 30, 40);
    p.h.protocol = PROTO_UDP;
    p.h.id = 0x1c46;
    p.h.ttl = 33;
    p.payload.resize(payload);
    for (size_t i = 0; i < payload; ++i) p.payload[i] = uint8_t(i * 31 + 7);
    return p;
}

TEST(ipv4_round_trip_valid_checksum) {
    Ipv4Packet p = sample_packet(100);
    Bytes w = encode_ipv4(p);
    CHECK_EQ(w.size(), size_t(120));
    CHECK_EQ(internet_checksum(w.data(), 20), uint16_t(0));      // header sums to zero
    Ipv4Packet q;
    CHECK(decode_ipv4(w, q));
    CHECK_EQ(q.h.src, p.h.src);
    CHECK_EQ(q.h.dst, p.h.dst);
    CHECK_EQ(q.h.id, p.h.id);
    CHECK_EQ(q.h.ttl, uint8_t(33));
    CHECK_EQ(q.h.total_length, uint16_t(120));
    CHECK(q.payload == p.payload);
}

TEST(ipv4_rejects_corruption) {
    Bytes w = encode_ipv4(sample_packet(20));
    Bytes bad = w;
    bad[8] ^= 0x10;
    Ipv4Packet q;
    std::string err;
    CHECK(!decode_ipv4(bad, q, &err));
    CHECK(err.find("checksum") != std::string::npos);
    CHECK(!decode_ipv4(Bytes(w.begin(), w.begin() + 10), q));
}

TEST(ipv4_known_header_checksum) {
    // Classic worked example: 4500 0073 0000 4000 4011 .... c0a8 0001 c0a8 00c7 -> checksum b861.
    Ipv4Packet p;
    p.h.src = ipv4(192, 168, 0, 1);
    p.h.dst = ipv4(192, 168, 0, 199);
    p.h.protocol = PROTO_UDP;
    p.h.dont_fragment = true;
    p.h.ttl = 64;
    p.payload.assign(0x73 - 20, 0);
    Bytes w = encode_ipv4(p);
    CHECK_EQ(w[10], uint8_t(0xb8));
    CHECK_EQ(w[11], uint8_t(0x61));
}

TEST(ipv4_options_padded) {
    Ipv4Packet p = sample_packet(8);
    p.h.options = {0x94, 0x04, 0x00};           // 3 bytes -> padded to 4
    Bytes w = encode_ipv4(p);
    CHECK_EQ(w[0], uint8_t(0x46));
    Ipv4Packet q;
    CHECK(decode_ipv4(w, q));
    CHECK_EQ(q.h.options.size(), size_t(4));
    CHECK_EQ(q.payload.size(), size_t(8));
}

TEST(ipv4_fragment_4000_at_mtu_1500) {
    Ipv4Packet p = sample_packet(4000);
    std::vector<Ipv4Packet> f;
    CHECK(fragment_ipv4(p, 1500, f));
    CHECK_EQ(f.size(), size_t(3));
    CHECK_EQ(f[0].h.frag_offset, uint16_t(0));
    CHECK_EQ(f[1].h.frag_offset, uint16_t(185));
    CHECK_EQ(f[2].h.frag_offset, uint16_t(370));
    CHECK_EQ(f[0].payload.size(), size_t(1480));
    CHECK_EQ(f[2].payload.size(), size_t(1040));
    CHECK(f[0].h.more_fragments && f[1].h.more_fragments && !f[2].h.more_fragments);
    for (const auto& x : f) CHECK(encode_ipv4(x).size() <= 1500);
}

TEST(ipv4_reassembly_shuffled_is_exact) {
    Ipv4Packet p = sample_packet(4000);
    std::vector<Ipv4Packet> f;
    CHECK(fragment_ipv4(p, 1500, f));
    Rng rng(7);
    for (int round = 0; round < 6; ++round) {
        std::vector<Ipv4Packet> order = f;
        std::shuffle(order.begin(), order.end(), rng.engine());
        Reassembler r;
        std::optional<Ipv4Packet> whole;
        for (size_t i = 0; i < order.size(); ++i) {
            whole = r.add(order[i]);
            if (i + 1 < order.size()) CHECK(!whole);
        }
        CHECK(whole.has_value());
        if (whole) {
            CHECK(whole->payload == p.payload);
            CHECK(!whole->h.more_fragments);
            CHECK_EQ(whole->h.frag_offset, uint16_t(0));
        }
        CHECK_EQ(r.pending(), size_t(0));
    }
}

TEST(ipv4_df_blocks_fragmentation) {
    Ipv4Packet p = sample_packet(4000);
    p.h.dont_fragment = true;
    std::vector<Ipv4Packet> f;
    std::string err;
    CHECK(!fragment_ipv4(p, 1500, f, &err));
    Ipv4Packet small = sample_packet(100);
    small.h.dont_fragment = true;
    CHECK(fragment_ipv4(small, 1500, f));
    CHECK_EQ(f.size(), size_t(1));
}

TEST(ipv4_fragment_of_fragment) {
    // A router may fragment a fragment again (smaller MTU downstream); MF must stay set on the last piece.
    Ipv4Packet p = sample_packet(4000);
    std::vector<Ipv4Packet> first, second;
    CHECK(fragment_ipv4(p, 1500, first));
    CHECK(fragment_ipv4(first[0], 600, second));
    CHECK(second.back().h.more_fragments);
    Reassembler r;
    std::optional<Ipv4Packet> whole;
    for (auto& x : second) r.add(x);
    for (size_t i = 1; i < first.size(); ++i) whole = r.add(first[i]);
    CHECK(whole.has_value());
    if (whole) CHECK(whole->payload == p.payload);
}

// ---------------------------------------------------------------- subnet
TEST(cidr_arithmetic) {
    Cidr c;
    CHECK(parse_cidr("192.168.10.77/26", c));
    CHECK_EQ(ipv4_to_string(c.network()), std::string("192.168.10.64"));
    CHECK_EQ(ipv4_to_string(c.broadcast()), std::string("192.168.10.127"));
    CHECK_EQ(ipv4_to_string(c.mask()), std::string("255.255.255.192"));
    CHECK_EQ(c.usable_hosts(), uint64_t(62));
    CHECK(c.contains(ipv4(192, 168, 10, 100)));
    CHECK(!c.contains(ipv4(192, 168, 10, 128)));
    CHECK(!parse_cidr("10.0.0.0/33", c));
    CHECK(!parse_cidr("10.0.0.0", c));
}

TEST(vlsm_allocation) {
    Cidr base;
    CHECK(parse_cidr("192.168.10.0/24", base));
    std::vector<VlsmAllocation> out;
    CHECK(vlsm_allocate(base, {{"A", 12}, {"B", 60}, {"C", 2}, {"D", 30}}, out));
    CHECK_EQ(out.size(), size_t(4));
    CHECK_EQ(out[0].block.str(), std::string("192.168.10.0/26"));      // 60 hosts
    CHECK_EQ(out[1].block.str(), std::string("192.168.10.64/27"));     // 30 hosts
    CHECK_EQ(out[2].block.str(), std::string("192.168.10.96/28"));     // 12 hosts
    CHECK_EQ(out[3].block.str(), std::string("192.168.10.112/30"));    // 2 hosts
    CHECK_EQ(out[0].name, std::string("B"));
    std::string err;
    CHECK(!vlsm_allocate(base, {{"big", 200}, {"big2", 100}}, out, &err));   // 256 + 128 does not fit
    CHECK(!err.empty());
}

TEST(equal_split) {
    Cidr base;
    CHECK(parse_cidr("10.0.0.0/24", base));
    std::vector<Cidr> parts;
    CHECK(split_equal(base, 5, parts));       // rounds up to 8
    CHECK_EQ(parts.size(), size_t(8));
    CHECK_EQ(parts[1].str(), std::string("10.0.0.32/27"));
}

TEST(longest_prefix_match_wins) {
    ForwardingTable t;
    auto add = [&](const char* c, const char* iface) {
        Route r;
        parse_cidr(c, r.dest);
        r.iface = iface;
        t.add(r);
    };
    add("0.0.0.0/0", "default");
    add("10.0.0.0/8", "wide");
    add("10.1.0.0/16", "mid");
    add("10.1.2.0/24", "narrow");
    CHECK_EQ(t.lookup(ipv4(10, 1, 2, 3))->iface, std::string("narrow"));
    CHECK_EQ(t.lookup(ipv4(10, 1, 9, 9))->iface, std::string("mid"));
    CHECK_EQ(t.lookup(ipv4(10, 9, 9, 9))->iface, std::string("wide"));
    CHECK_EQ(t.lookup(ipv4(8, 8, 8, 8))->iface, std::string("default"));
    CHECK_EQ(t.matches(ipv4(10, 1, 2, 3)).size(), size_t(4));
    ForwardingTable empty;
    CHECK(empty.lookup(ipv4(1, 1, 1, 1)) == nullptr);
}

// ---------------------------------------------------------------- NAT
TEST(checksum_incremental_matches_recompute) {
    Bytes b{0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x0a, 0x08, 0x08, 0x08, 0x08};
    uint16_t before = internet_checksum(b);
    uint32_t old_src = 0xc0a8010a, new_src = 0xcb000705;
    b[12] = 0xcb; b[13] = 0x00; b[14] = 0x07; b[15] = 0x05;
    uint16_t full = internet_checksum(b);
    CHECK_EQ(checksum_adjust32(before, old_src, new_src), full);
}

TEST(nat_udp_round_trip_keeps_checksums) {
    NatConfig cfg;
    cfg.outside_ip = ipv4(203, 0, 113, 5);
    Nat nat(cfg);
    Bytes out = make_udp_packet(ipv4(192, 168, 1, 10), 5000, ipv4(8, 8, 8, 8), 53, to_bytes("query"));
    CHECK(packet_checksums_ok(out));
    NatResult r = nat.outbound(out, 0);
    CHECK(r.ok);
    CHECK(packet_checksums_ok(r.packet));
    Ipv4Packet p;
    CHECK(decode_ipv4(r.packet, p));
    CHECK_EQ(p.h.src, cfg.outside_ip);
    ByteReader rd(p.payload);
    uint16_t mapped = rd.u16();
    CHECK_EQ(mapped, uint16_t(40000));

    Bytes reply = make_udp_packet(ipv4(8, 8, 8, 8), 53, cfg.outside_ip, mapped, to_bytes("answer"));
    NatResult in = nat.inbound(reply, 1);
    CHECK(in.ok);
    CHECK(packet_checksums_ok(in.packet));
    Ipv4Packet q;
    CHECK(decode_ipv4(in.packet, q));
    CHECK_EQ(q.h.dst, ipv4(192, 168, 1, 10));
    ByteReader rq(q.payload);
    rq.u16();
    CHECK_EQ(rq.u16(), uint16_t(5000));
    // The translated reply must equal a packet built from scratch for the inside host.
    CHECK(in.packet == make_udp_packet(ipv4(8, 8, 8, 8), 53, ipv4(192, 168, 1, 10), 5000, to_bytes("answer")));
}

TEST(nat_tcp_icmp_and_port_collisions) {
    NatConfig cfg;
    cfg.outside_ip = ipv4(203, 0, 113, 5);
    Nat nat(cfg);
    Bytes a = make_tcp_packet(ipv4(192, 168, 1, 10), 5000, ipv4(1, 2, 3, 4), 80, 1, 0x02, {});
    Bytes b = make_tcp_packet(ipv4(192, 168, 1, 11), 5000, ipv4(1, 2, 3, 4), 80, 1, 0x02, to_bytes("data!"));
    NatResult ra = nat.outbound(a, 0), rb = nat.outbound(b, 0);
    CHECK(ra.ok && rb.ok);
    CHECK(packet_checksums_ok(ra.packet) && packet_checksums_ok(rb.packet));
    CHECK(ra.packet != rb.packet);
    CHECK_EQ(nat.size(), size_t(2));
    Bytes ping = make_icmp_echo_packet(ipv4(192, 168, 1, 10), ipv4(1, 2, 3, 4), 99, 1, to_bytes("x"));
    NatResult rp = nat.outbound(ping, 0);
    CHECK(rp.ok);
    CHECK(packet_checksums_ok(rp.packet));
}

TEST(nat_drops_unmapped_and_expires) {
    NatConfig cfg;
    cfg.outside_ip = ipv4(203, 0, 113, 5);
    Nat nat(cfg);
    Bytes stray = make_udp_packet(ipv4(8, 8, 8, 8), 53, cfg.outside_ip, 41234, to_bytes("x"));
    CHECK(!nat.inbound(stray, 0).ok);
    nat.outbound(make_udp_packet(ipv4(192, 168, 1, 10), 5000, ipv4(8, 8, 8, 8), 53, to_bytes("q")), 0);
    CHECK_EQ(nat.expire(10), size_t(0));
    CHECK_EQ(nat.expire(100), size_t(1));      // UDP timeout is 30 s
    CHECK_EQ(nat.size(), size_t(0));
}

// ---------------------------------------------------------------- ICMP
TEST(icmp_echo_round_trip) {
    IcmpMessage m = make_echo(true, 0x1234, 7, to_bytes("abcdef"));
    Bytes w = encode_icmp(m);
    CHECK_EQ(internet_checksum(w), uint16_t(0));
    IcmpMessage q;
    CHECK(decode_icmp(w, q));
    CHECK_EQ(q.type, ICMP_ECHO_REQUEST);
    CHECK_EQ(q.id(), uint16_t(0x1234));
    CHECK_EQ(q.seq(), uint16_t(7));
    w[9] ^= 1;
    CHECK(!decode_icmp(w, q));
}

TEST(icmp_chain_ping_and_traceroute_ttl) {
    Simulator sim;
    Rng rng(1);
    Ipv4Addr me = ipv4(10, 0, 0, 2);
    RouterChain chain(sim, rng, me, {{"R1", ipv4(10, 0, 1, 1), 0.002}, {"R2", ipv4(10, 0, 2, 1), 0.005}, {"R3", ipv4(10, 0, 3, 1), 0.01}},
                      {"host", ipv4(10, 0, 4, 10), 0.003});
    auto probe = [&](uint8_t ttl, bool udp, Ipv4Addr dst, IcmpMessage& m, Ipv4Packet& ip) {
        Ipv4Packet p;
        p.h.src = me;
        p.h.dst = dst;
        p.h.ttl = ttl;
        p.h.protocol = udp ? PROTO_UDP : PROTO_ICMP;
        if (udp) {
            ByteWriter w;
            w.u16(40000).u16(33434).u16(8).u16(0);
            p.payload = w.take();
        } else {
            p.payload = encode_icmp(make_echo(true, 1, 1, to_bytes("hi")));
        }
        bool got = false;
        chain.send(encode_ipv4(p), [&](const Bytes& r) { got = decode_ipv4(r, ip) && decode_icmp(ip.payload, m); });
        sim.run();
        return got;
    };
    IcmpMessage m;
    Ipv4Packet ip;
    for (int ttl = 1; ttl <= 3; ++ttl) {                       // dies at router ttl
        CHECK(probe(uint8_t(ttl), true, ipv4(10, 0, 4, 10), m, ip));
        CHECK_EQ(m.type, ICMP_TIME_EXCEEDED);
        CHECK_EQ(ip.h.src, ipv4(10, 0, uint8_t(ttl), 1));
    }
    CHECK(probe(4, true, ipv4(10, 0, 4, 10), m, ip));          // reaches the host: closed UDP port
    CHECK_EQ(m.type, ICMP_DEST_UNREACHABLE);
    CHECK_EQ(m.code, UNREACH_PORT);
    CHECK_EQ(ip.h.src, ipv4(10, 0, 4, 10));
    CHECK(probe(64, false, ipv4(10, 0, 4, 10), m, ip));
    CHECK_EQ(m.type, ICMP_ECHO_REPLY);
    CHECK(probe(64, false, ipv4(172, 16, 0, 1), m, ip));       // no route
    CHECK_EQ(m.type, ICMP_DEST_UNREACHABLE);
    CHECK_EQ(m.code, UNREACH_NET);
    CHECK(probe(64, true, ipv4(10, 0, 4, 99), m, ip));         // subnet exists, host does not
    CHECK_EQ(m.code, UNREACH_HOST);
}

TEST(icmp_error_quotes_original_header) {
    Bytes orig = make_udp_packet(ipv4(1, 1, 1, 1), 1, ipv4(2, 2, 2, 2), 2, Bytes(40, 9));
    IcmpMessage e = make_icmp_error(ICMP_TIME_EXCEEDED, 0, orig);
    CHECK_EQ(e.data.size(), size_t(28));
    CHECK(std::equal(e.data.begin(), e.data.end(), orig.begin()));
}

// ---------------------------------------------------------------- IGMP
TEST(igmp_message_round_trip) {
    IgmpMessage m;
    m.type = IGMP_V2_REPORT;
    m.group = ipv4(224, 1, 1, 1);
    Bytes w = encode_igmp(m);
    CHECK_EQ(w.size(), size_t(8));
    CHECK_EQ(internet_checksum(w), uint16_t(0));
    IgmpMessage q;
    CHECK(decode_igmp(w, q));
    CHECK_EQ(q.group, m.group);
    CHECK_EQ(q.type, IGMP_V2_REPORT);
    Bytes ip = wrap_igmp(ipv4(192, 168, 1, 11), m.group, m);
    Ipv4Packet p;
    CHECK(decode_ipv4(ip, p));
    CHECK_EQ(p.h.ttl, uint8_t(1));
    CHECK_EQ(p.h.protocol, PROTO_IGMP);
    CHECK(multicast_mac(ipv4(224, 129, 1, 1)) == (MacAddr{0x01, 0x00, 0x5e, 0x01, 0x01, 0x01}));   // top bit of the 23 dropped
}

TEST(igmp_lan_join_suppress_leave) {
    Simulator sim;
    Rng rng(1);
    IgmpLan lan(sim, rng, 3);
    Ipv4Addr g = ipv4(224, 1, 1, 1);
    lan.start();
    sim.schedule(1, [&] { lan.host_join(0, g); });
    sim.schedule(2, [&] { lan.host_join(1, g); });
    sim.run(50);
    CHECK(lan.router_groups().count(g) == 1);
    int before = lan.reports_sent();
    sim.run(135);                        // second general query at t=125: two members, suppression -> one report
    CHECK_EQ(lan.reports_sent() - before, 1);
    CHECK_EQ(lan.reports_suppressed(), 1);
    sim.schedule(1, [&] { lan.host_leave(0, g); });
    sim.schedule(2, [&] { lan.host_leave(1, g); });
    sim.run(150);
    CHECK(lan.router_groups().count(g) == 0);   // verified with group-specific queries, nobody answered
}

// ---------------------------------------------------------------- DHCP
static DhcpServerConfig test_cfg() {
    DhcpServerConfig c;
    c.server_ip = ipv4(192, 168, 1, 1);
    c.pool_first = ipv4(192, 168, 1, 100);
    c.pool_last = ipv4(192, 168, 1, 102);
    c.mask = ipv4(255, 255, 255, 0);
    c.router = ipv4(192, 168, 1, 1);
    c.dns = ipv4(192, 168, 1, 53);
    c.lease_seconds = 100;
    return c;
}

TEST(dhcp_message_round_trip_and_bootp) {
    DhcpMessage m;
    m.xid = 0x3903f326;
    m.chaddr = make_mac(5);
    m.flags = 0x8000;
    m.yiaddr = ipv4(192, 168, 1, 100);
    m.sname = "server";
    m.set_type(DhcpType::OFFER);
    m.set_ip(OPT_SERVER_ID, ipv4(192, 168, 1, 1));
    m.set_u32(OPT_LEASE_TIME, 3600);
    Bytes w = encode_dhcp(m);
    CHECK(w.size() >= 300);
    CHECK_EQ(w[236], uint8_t(0x63));              // magic cookie 99.130.83.99
    CHECK_EQ(w[237], uint8_t(0x82));
    DhcpMessage q;
    CHECK(decode_dhcp(w, q));
    CHECK_EQ(q.xid, m.xid);
    CHECK(q.chaddr == m.chaddr);
    CHECK_EQ(q.yiaddr, m.yiaddr);
    CHECK_EQ(q.sname, std::string("server"));
    CHECK(q.type() && *q.type() == DhcpType::OFFER);
    uint32_t lease = q.opt_u32(OPT_LEASE_TIME).value_or(0);
    Ipv4Addr sid = q.opt_ip(OPT_SERVER_ID).value_or(0);
    CHECK_EQ(lease, uint32_t(3600));
    CHECK_EQ(sid, ipv4(192, 168, 1, 1));
    // Plain BOOTP: 236 bytes, no cookie, still decodes.
    Bytes boot(w.begin(), w.begin() + 236);
    DhcpMessage b;
    CHECK(decode_dhcp(boot, b));
    CHECK(!b.has_cookie);
    CHECK(!b.type().has_value());
    CHECK(!decode_dhcp(Bytes(100, 0), b));
}

TEST(dhcp_dora_and_lease_release) {
    DhcpServer srv(test_cfg());
    DhcpClient c1(make_mac(1), 100), c2(make_mac(2), 200);
    auto dora = [&](DhcpClient& c, double now) {
        auto offer = srv.handle(c.start(now), now);
        CHECK(offer.has_value());
        auto req = c.on_message(*offer, now);
        CHECK(req.has_value());
        auto ack = srv.handle(*req, now);
        CHECK(ack.has_value());
        c.on_message(*ack, now);
    };
    dora(c1, 0);
    dora(c2, 0);
    CHECK(c1.state() == DhcpState::BOUND);
    CHECK_EQ(c1.ip(), ipv4(192, 168, 1, 100));
    CHECK_EQ(c2.ip(), ipv4(192, 168, 1, 101));
    CHECK_EQ(srv.free_addresses(1), size_t(1));
    CHECK_NEAR(c1.t1_at(), 50.0, 1e-9);
    CHECK_NEAR(c1.t2_at(), 87.0, 1e-9);

    auto rel = c1.release();
    CHECK(rel.has_value());
    srv.handle(*rel, 2);
    CHECK_EQ(srv.free_addresses(2), size_t(2));
    DhcpClient c3(make_mac(3), 300);
    auto offer = srv.handle(c3.start(3), 3);
    CHECK(offer.has_value());
    CHECK_EQ(offer->yiaddr, ipv4(192, 168, 1, 100));     // the released address is reused
}

TEST(dhcp_pool_exhaustion_nak_and_renew) {
    DhcpServer srv(test_cfg());
    std::vector<DhcpClient> cs;
    for (uint32_t i = 0; i < 4; ++i) cs.emplace_back(make_mac(i + 1), 1000 + i * 10);
    for (int i = 0; i < 3; ++i) {
        auto offer = srv.handle(cs[size_t(i)].start(0), 0);
        CHECK(offer.has_value());
        auto ack = srv.handle(*cs[size_t(i)].on_message(*offer, 0), 0);
        cs[size_t(i)].on_message(*ack, 0);
    }
    CHECK(!srv.handle(cs[3].start(0), 0).has_value());    // pool empty: no OFFER
    // Renewal at T1: unicast REQUEST with ciaddr, server answers ACK and extends the lease.
    auto renew = cs[0].on_timer(50);
    CHECK(renew.has_value());
    CHECK(cs[0].state() == DhcpState::RENEWING);
    auto ack = srv.handle(*renew, 50);
    CHECK(ack.has_value());
    CHECK(*ack->type() == DhcpType::ACK);
    cs[0].on_message(*ack, 50);
    CHECK(cs[0].state() == DhcpState::BOUND);
    CHECK_NEAR(cs[0].expires_at(), 150.0, 1e-9);
    // Asking for an address someone else holds gets a NAK.
    DhcpMessage greedy;
    greedy.chaddr = make_mac(9);
    greedy.xid = 5;
    greedy.set_type(DhcpType::REQUEST);
    greedy.set_ip(OPT_REQUESTED_IP, cs[1].ip());
    auto nak = srv.handle(greedy, 60);
    CHECK(nak.has_value());
    CHECK(*nak->type() == DhcpType::NAK);
}

// ---------------------------------------------------------------- IPv6
TEST(ipv6_compression_rfc5952) {
    Ipv6Addr a;
    CHECK(parse_ipv6("2001:0db8:0000:0000:0000:ff00:0042:8329", a));
    CHECK_EQ(ipv6_to_string(a), std::string("2001:db8::ff00:42:8329"));
    CHECK_EQ(ipv6_expanded(a), std::string("2001:0db8:0000:0000:0000:ff00:0042:8329"));
    CHECK(parse_ipv6("2001:db8:0:0:1:0:0:1", a));
    CHECK_EQ(ipv6_to_string(a), std::string("2001:db8::1:0:0:1"));      // tie: first run wins
    CHECK(parse_ipv6("2001:db8:0:1:1:1:1:1", a));
    CHECK_EQ(ipv6_to_string(a), std::string("2001:db8:0:1:1:1:1:1"));   // a single zero group is not compressed
    CHECK(parse_ipv6("0:0:0:0:0:0:0:0", a));
    CHECK_EQ(ipv6_to_string(a), std::string("::"));
    CHECK(parse_ipv6("0:0:0:0:0:0:0:1", a));
    CHECK_EQ(ipv6_to_string(a), std::string("::1"));
    CHECK(parse_ipv6("2001:DB8::", a));
    CHECK_EQ(ipv6_to_string(a), std::string("2001:db8::"));
    CHECK(parse_ipv6("::ffff:192.0.2.128", a));
    CHECK_EQ(ipv6_to_string(a), std::string("::ffff:c000:280"));
}

TEST(ipv6_rejects_bad_text) {
    Ipv6Addr a;
    CHECK(!parse_ipv6("2001:db8::1::2", a));
    CHECK(!parse_ipv6("1:2:3:4:5:6:7", a));
    CHECK(!parse_ipv6("1:2:3:4:5:6:7:8:9", a));
    CHECK(!parse_ipv6("12345::1", a));
    CHECK(!parse_ipv6("g::1", a));
    CHECK(!parse_ipv6("", a));
}

TEST(ipv6_eui64) {
    MacAddr mac{0x00, 0x1b, 0x63, 0x84, 0x45, 0xe6};
    CHECK_EQ(ipv6_to_string(link_local_from_mac(mac)), std::string("fe80::21b:63ff:fe84:45e6"));
    Ipv6Addr prefix;
    CHECK(parse_ipv6("2001:db8:1:2::", prefix));
    CHECK_EQ(ipv6_to_string(address_from_prefix(prefix, mac)), std::string("2001:db8:1:2:21b:63ff:fe84:45e6"));
    CHECK_EQ(ipv6_to_string(solicited_node(address_from_prefix(prefix, mac))), std::string("ff02::1:ff84:45e6"));
}

TEST(ipv6_packet_extension_chain_round_trip) {
    Ipv6Packet p;
    CHECK(parse_ipv6("2001:db8::1", p.h.src));
    CHECK(parse_ipv6("2001:db8::2", p.h.dst));
    p.h.traffic_class = 0x28;
    p.h.flow_label = 0xabcde;
    p.h.hop_limit = 17;
    p.ext.push_back(make_options_header(NH_HOP_BY_HOP, router_alert_option()));
    p.ext.push_back(make_routing_header(2, 1, Bytes(4, 0)));
    p.ext.push_back(make_fragment_header(185, true, 0x11223344));
    p.ext.push_back(make_options_header(NH_DEST_OPTIONS, Bytes{}));
    p.upper_proto = NH_UDP;
    p.payload = to_bytes("payload!");
    Bytes w = encode_ipv6(p);
    CHECK_EQ(w[0] >> 4, 6);
    CHECK_EQ(w[6], NH_HOP_BY_HOP);
    Ipv6Packet q;
    std::string err;
    CHECK(decode_ipv6(w, q, &err));
    CHECK_EQ(q.ext.size(), size_t(4));
    CHECK_EQ(q.ext[0].type, NH_HOP_BY_HOP);
    CHECK_EQ(q.ext[1].type, NH_ROUTING);
    CHECK_EQ(q.ext[2].type, NH_FRAGMENT);
    CHECK_EQ(q.ext[3].type, NH_DEST_OPTIONS);
    CHECK_EQ(q.upper_proto, NH_UDP);
    CHECK(q.payload == p.payload);
    CHECK(q.h.src == p.h.src && q.h.dst == p.h.dst);
    CHECK_EQ(q.h.flow_label, uint32_t(0xabcde));
    CHECK_EQ(q.h.traffic_class, uint8_t(0x28));
    CHECK_EQ(q.h.hop_limit, uint8_t(17));
    CHECK(w.size() == size_t(40) + q.h.payload_length);
    CHECK(!decode_ipv6(Bytes(w.begin(), w.begin() + 30), q));
    CHECK_EQ(describe_chain(q), std::string("IPv6 -> Hop-by-Hop -> Routing -> Fragment -> Destination Options -> UDP"));
}

// ---------------------------------------------------------------- switching
TEST(switching_vc_vs_datagram) {
    Topology t;
    t.add_link("H1", "S1", 1);
    t.add_link("S1", "S2", 2);
    t.add_link("S1", "S3", 5);
    t.add_link("S2", "S3", 1);
    t.add_link("S2", "S4", 2);
    t.add_link("S3", "S4", 2);
    t.add_link("S4", "H2", 1);
    VirtualCircuitNet vc(t);
    DatagramNet dg(t);
    Circuit c;
    double setup = 0;
    CHECK(vc.setup("H1", "H2", c, &setup));
    CHECK_EQ(c.path.size(), size_t(5));                 // H1 S1 S2 S4 H2
    CHECK_NEAR(setup, 12.0, 1e-9);                      // round trip of 6 ms
    std::vector<VcEntry> s2 = vc.table("S2");
    CHECK_EQ(s2.size(), size_t(1));
    if (!s2.empty()) {
        CHECK(s2[0].in_node == "S1");
        CHECK(s2[0].out_node == "S4");
    }
    CHECK(vc.send(c.id, 1).delivered);
    CHECK(dg.send("H1", "H2", 1).delivered);

    t.set_link_state("S2", "S4", false);
    PacketTrace v = vc.send(c.id, 2);
    CHECK(!v.delivered);                                // circuit is broken
    PacketTrace d = dg.send("H1", "H2", 2);
    CHECK(d.delivered);                                 // datagram goes around via S3
    CHECK_EQ(d.path.size(), size_t(6));
    CHECK_NEAR(d.latency_ms, 7.0, 1e-9);
    vc.teardown(c.id);
    Circuit c2;
    CHECK(vc.setup("H1", "H2", c2, nullptr));
    CHECK(vc.send(c2.id, 3).delivered);
    t.set_link_state("S4", "H2", false);
    CHECK(!dg.send("H1", "H2", 4).delivered);
}

TEST_MAIN()
