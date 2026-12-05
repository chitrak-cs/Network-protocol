// ============================================================================
// test_routing.cpp - DV vs Dijkstra, count-to-infinity, RIP codec, BGP, EIGRP, RPF
// ============================================================================

#include "test.hpp"

#include "netproto/routing/bgp.hpp"
#include "netproto/routing/dv.hpp"
#include "netproto/routing/eigrp.hpp"
#include "netproto/routing/ls.hpp"
#include "netproto/routing/multicast.hpp"
#include "netproto/routing/ospf.hpp"
#include "netproto/routing/rip.hpp"

using namespace netproto;
using namespace netproto::routing;

TEST(dv_matches_dijkstra) {
    Topology t = Topology::textbook();
    DvNetwork net(t, DvMode::Plain);
    net.converge();
    for (int r = 0; r < t.size(); ++r) {
        SpfResult s = dijkstra(t, r);
        for (int d = 0; d < t.size(); ++d) CHECK_EQ(net.route(r, d).cost, s.dist[size_t(d)]);
    }
}

TEST(dv_count_to_infinity_and_poison_reverse) {
    Topology t = Topology::line3();
    int a = t.id("A"), b = t.id("B"), c = t.id("C");
    DvNetwork plain(t, DvMode::Plain);
    plain.converge();
    plain.break_link(b, c);
    plain.converge();
    CHECK(plain.max_finite_cost(a, c) > 8);
    CHECK_EQ(plain.route(a, c).cost, DV_INF);

    DvNetwork poison(t, DvMode::PoisonReverse);
    poison.converge();
    poison.break_link(b, c);
    poison.converge();
    CHECK_EQ(poison.max_finite_cost(a, c), 2);
    CHECK_EQ(poison.route(a, c).cost, DV_INF);

    DvNetwork split(t, DvMode::SplitHorizon);
    split.converge();
    split.break_link(b, c);
    split.converge();
    CHECK_EQ(split.max_finite_cost(a, c), 2);
}

TEST(ls_flooding_gives_identical_databases) {
    Topology t = Topology::textbook();
    LsNetwork net(t);
    net.start();
    CHECK(net.databases_identical());
    CHECK_EQ(net.db(0).size(), size_t(6));
    for (int r = 0; r < t.size(); ++r) CHECK(net.spf(r).dist == dijkstra(t, r).dist);
    net.break_link(t.id("A"), t.id("D"));
    CHECK(net.databases_identical());
    CHECK_EQ(net.db(3).find(0)->seq, uint32_t(2));
}

TEST(rip_message_round_trip) {
    RipMessage m;
    for (int i = 0; i < 3; ++i) {
        RipEntry e;
        e.addr = rip_network_of(i);
        e.mask = RIP_MASK24;
        e.next_hop = i == 1 ? rip_address_of(7) : 0;
        e.tag = uint16_t(i);
        e.metric = uint32_t(i == 2 ? 16 : i + 1);
        m.entries.push_back(e);
    }
    Bytes w = m.encode();
    CHECK_EQ(w.size(), size_t(4 + 3 * 20));
    CHECK_EQ(w[0], uint8_t(2));
    CHECK_EQ(w[1], uint8_t(2));
    RipMessage back;
    std::string err;
    CHECK(RipMessage::decode(w, back, err));
    CHECK(back.entries == m.entries);
    CHECK(rip_is_infinity(back.entries[2].metric));
    CHECK(!rip_is_infinity(back.entries[0].metric));
}

TEST(rip_rejects_bad_messages) {
    RipMessage m, out;
    RipEntry e;
    e.metric = 17;
    m.entries.push_back(e);
    std::string err;
    CHECK(!RipMessage::decode(m.encode(), out, err));
    CHECK(!RipMessage::decode(Bytes{2, 2, 0}, out, err));
    Bytes w = RipMessage::whole_table_request().encode();
    CHECK(RipMessage::decode(w, out, err));
    CHECK(out.is_whole_table_request());
}

TEST(rip_timeout_and_garbage_collection) {
    RipTimers tm{3, 18, 12};
    RipNode a(0, "A", rip_network_of(0), RIP_MASK24, tm);
    RipNode b(1, "B", rip_network_of(1), RIP_MASK24, tm);
    for (const RipMessage& m : b.make_response(0, false)) a.on_response(1, rip_address_of(1), m, 1.0);
    const RipRoute* r = a.find(rip_network_of(1), RIP_MASK24);
    CHECK(r != nullptr);
    CHECK_EQ(r->metric, 2);
    a.tick(10.0);
    CHECK_EQ(a.find(rip_network_of(1), RIP_MASK24)->metric, 2);
    a.tick(19.5);   // 18 s after last update
    CHECK_EQ(a.find(rip_network_of(1), RIP_MASK24)->metric, RIP_INFINITY);
    a.tick(19.5 + 12);
    CHECK(a.find(rip_network_of(1), RIP_MASK24) == nullptr);
}

TEST(rip_sim_converges) {
    Topology t = Topology::textbook();
    RipSim sim(t, RipTimers::scaled(10), 1, -2);
    sim.start();
    sim.run(15);
    for (int r = 0; r < t.size(); ++r) CHECK_EQ(sim.node(r).routes().size(), size_t(6));
    CHECK_EQ(sim.node(0).find(rip_network_of(5), RIP_MASK24)->metric, 4 - 1);   // A-D-E-F is 3 hops: metric 1 + 3 - 1
}

TEST(ospf_adjacencies_and_spf) {
    Topology t = Topology::textbook();
    OspfNetwork net(t, 10, 40, -2);
    net.start();
    net.run(60);
    CHECK(net.all_adjacencies_full());
    for (int r = 0; r < t.size(); ++r) CHECK(net.router(r).routes.dist == dijkstra(t, r).dist);
    net.fail_link(0, 3);
    net.run(150);
    Topology after = t;
    after.remove_link(0, 3);
    CHECK(net.router(0).routes.dist == dijkstra(after, 0).dist);
}

TEST(bgp_rejects_own_as) {
    BgpSpeaker s(100);
    BgpUpdate u;
    u.prefix = "10.0.0.0/8";
    u.as_path = {200, 100, 300};
    std::string why;
    CHECK(!s.receive(200, u, &why));
    CHECK_EQ(s.loops_rejected(), 1);
    s.decide(u.prefix);
    CHECK(s.best(u.prefix) == nullptr);
    u.as_path = {200, 300};
    CHECK(s.receive(200, u));
    s.decide(u.prefix);
    CHECK(s.best(u.prefix) != nullptr);
}

TEST(bgp_local_pref_beats_path_length) {
    BgpSpeaker s(100);
    s.set_import_pref(200, 200);
    BgpUpdate longp{"p", {200, 1, 2, 3}, false}, shortp{"p", {300, 3}, false};
    s.receive(200, longp);
    s.receive(300, shortp);
    s.decide("p");
    CHECK_EQ(s.best("p")->from_as, 200);
    BgpSpeaker t(100);
    t.receive(200, longp);
    t.receive(300, shortp);
    t.decide("p");
    CHECK_EQ(t.best("p")->from_as, 300);
}

TEST(bgp_network_policy) {
    Topology t;
    t.add_link("AS100", "AS200", 1);
    t.add_link("AS100", "AS300", 1);
    t.add_link("AS200", "AS400", 1);
    t.add_link("AS300", "AS400", 1);
    t.add_link("AS400", "AS500", 1);
    BgpNetwork net(t);
    net.originate(4, "p");
    net.run();
    CHECK_EQ(net.speaker(0).best("p")->as_path.size(), size_t(3));
    BgpNetwork net2(t);
    net2.set_pref(0, 2, 200);
    net2.originate(4, "p");
    net2.run();
    CHECK_EQ(net2.speaker(0).best("p")->from_as, 300);
}

TEST(eigrp_feasible_successor) {
    Topology t = Topology::textbook();
    int f = t.id("F"), a = t.id("A");
    int fd = 0;
    auto v = eigrp_analyze(t, f, a, &fd);
    CHECK_EQ(fd, 4);
    for (const auto& e : v) {
        if (t.name(e.neighbor) == "D") CHECK(e.successor);
        if (t.name(e.neighbor) == "C") CHECK(e.feasible && !e.successor);   // RD 3 < FD 4
        if (t.name(e.neighbor) == "B") CHECK(!e.feasible);                  // RD 5 >= FD 4
    }
}

TEST(eigrp_dual_local_vs_active) {
    Topology t = Topology::textbook();
    int f = t.id("F");
    EigrpNetwork n1(t, f);
    n1.start();
    CHECK_EQ(n1.dist(0), 4);
    uint64_t q = n1.queries();
    n1.fail_link(t.id("B"), t.id("D"));      // B has feasible successors: no query
    CHECK_EQ(n1.queries(), q);
    CHECK_EQ(n1.dist(t.id("B")), 6);
    EigrpNetwork n2(t, f);
    n2.start();
    n2.fail_link(t.id("D"), t.id("E"));      // D has none: diffusing computation
    CHECK(n2.queries() > 0);
    Topology after = t;
    after.remove_link(t.id("D"), t.id("E"));
    SpfResult s = dijkstra(after, f);
    for (int r = 0; r < t.size(); ++r) CHECK_EQ(n2.dist(r), s.dist[size_t(r)]);
}

TEST(multicast_rpf_drops_non_rpf_copies) {
    Topology t;
    t.add_link("A", "B", 1);
    t.add_link("A", "C", 1);
    t.add_link("B", "C", 1);
    McastResult r = flood_rpf(t, 0, {1, 2});
    CHECK(r.rpf_drops >= 2);          // B->C and C->B copies are not on the RPF interface
    CHECK_EQ(r.delivered.size(), size_t(2));
    CHECK_EQ(r.transmissions, 4);
    McastResult p = pruned_tree(t, 0, {1});
    CHECK_EQ(p.transmissions, 1);
}

TEST(multicast_shared_vs_source_tree) {
    Topology t = Topology::textbook();
    std::set<int> members{t.id("B"), t.id("F")};
    McastResult src = pruned_tree(t, 0, members);
    McastResult sh = shared_tree(t, t.id("D"), 0, members);
    CHECK_EQ(src.transmissions, 4);
    CHECK(sh.avg_delay() >= src.avg_delay());
    CHECK(sh.state_routers.size() <= size_t(t.size()));
}

TEST(topology_file) {
    Topology t, o;
    std::string err;
    CHECK(!Topology::load("/nonexistent/topo.txt", o, err));
    CHECK_EQ(Topology::textbook().edges().size(), size_t(10));
}

TEST_MAIN()
