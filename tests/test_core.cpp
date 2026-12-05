// ============================================================================
// test_core.cpp - byte buffers, checksums, simulator, args
// ============================================================================

#include "test.hpp"

#include "netproto/core/args.hpp"
#include "netproto/core/bytes.hpp"
#include "netproto/core/checksum.hpp"
#include "netproto/core/sim.hpp"

using namespace netproto;

TEST(writer_reader_round_trip) {
    ByteWriter w;
    w.u8(0x12).u16(0x3456).u32(0x789abcde).str("hi");
    CHECK_EQ(w.size(), size_t(9));
    ByteReader r(w.data());
    CHECK_EQ(r.u8(), uint8_t(0x12));
    CHECK_EQ(r.u16(), uint16_t(0x3456));
    CHECK_EQ(r.u32(), uint32_t(0x789abcde));
    CHECK_EQ(r.str(2), std::string("hi"));
    CHECK(r.ok());
    r.u8();
    CHECK(!r.ok());
}

TEST(rfc1071_example) {
    // RFC 1071 section 3: bytes 00 01 f2 03 f4 f5 f6 f7 sum to 0xddf2, checksum 0x220d.
    Bytes b{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    CHECK_EQ(internet_checksum(b), uint16_t(0x220d));
}

TEST(checksum_verifies_to_zero) {
    Bytes b{0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x00, 0x02};
    uint16_t c = internet_checksum(b);
    b[10] = uint8_t(c >> 8);
    b[11] = uint8_t(c);
    CHECK_EQ(internet_checksum(b), uint16_t(0));
}

TEST(crc32_check_value) {
    CHECK_EQ(crc32_ieee(to_bytes("123456789")), uint32_t(0xCBF43926));
}

TEST(ipv4_and_mac_text) {
    Ipv4Addr a;
    CHECK(parse_ipv4("192.168.1.20", a));
    CHECK_EQ(a, ipv4(192, 168, 1, 20));
    CHECK_EQ(ipv4_to_string(a), std::string("192.168.1.20"));
    CHECK(!parse_ipv4("300.1.1.1", a));
    MacAddr m;
    CHECK(parse_mac("02:00:00:00:00:2a", m));
    CHECK(m == make_mac(42));
}

TEST(simulator_orders_events) {
    Simulator sim;
    std::string order;
    sim.schedule(2.0, [&] { order += "c"; });
    sim.schedule(1.0, [&] { order += "a"; });
    sim.schedule(1.0, [&] { order += "b"; });
    auto id = sim.schedule(1.5, [&] { order += "X"; });
    sim.cancel(id);
    sim.run();
    CHECK_EQ(order, std::string("abc"));
    CHECK_NEAR(sim.now(), 2.0, 1e-12);
}

TEST(args_parse) {
    Args a = Args::from({"--stations", "7", "--trace", "--p=0.5", "file.txt", "--bad", "x"});
    CHECK_EQ(a.get_int("stations", 1), 7);
    CHECK(a.flag("trace"));
    CHECK_NEAR(a.get_double("p", 0), 0.5, 1e-12);
    CHECK_EQ(a.positional().size(), size_t(1));
    CHECK_EQ(a.get_int("bad", 3), 3);
    CHECK_EQ(a.errors().size(), size_t(1));
}

TEST_MAIN()
