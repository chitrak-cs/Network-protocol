// ============================================================================
// demos_a.cpp - errordetect, framing and arq demos
// ============================================================================

#include "demos.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/core/console.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/link/arq.hpp"
#include "netproto/link/errordetect.hpp"
#include "netproto/link/framing.hpp"

#include <algorithm>
#include <functional>

namespace netproto::link {

namespace {

std::string hex8(uint32_t v, int digits) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%0*X", digits, v);
    return buf;
}

void flip_bit(Bytes& b, size_t bit) { b[bit / 8] ^= uint8_t(0x80u >> (bit % 8)); }

} // namespace

// ============================================================================
// errordetect
// ============================================================================

int demo_errordetect(const Args& args) {
    int trials = std::max(100, args.get_int("trials", 2000));
    std::string text = args.get_string("text", "HELLO");
    Rng rng(uint64_t(args.get_int("seed", 1)));
    Bytes msg = to_bytes(text);

    heading("Check values of the message \"" + text + "\"");
    kv("bytes", to_hex(msg));
    kv("even parity bit", std::to_string(parity_bit(msg)));
    kv("odd parity bit", std::to_string(parity_bit(msg, true)));
    Parity2D p2 = parity_2d(msg);
    kv("2-D parity", "rows=" + to_hex(p2.row) + " column byte=" + hex8(p2.col, 2));
    kv("Internet checksum", hex8(internet_checksum(msg), 4) + "  (RFC 1071)");
    size_t ncrc = 0;
    const CrcSpec* const* crcs = all_crcs(ncrc);
    for (size_t i = 0; i < ncrc; ++i) {
        const CrcSpec& s = *crcs[i];
        kv(s.name, hex8(crc_compute(s, msg), s.width / 4));
    }

    heading("CRC catalogue: check value over \"123456789\"");
    Table t({"algorithm", "width", "poly", "computed", "expected", "ok"});
    Bytes nine = to_bytes("123456789");
    for (size_t i = 0; i < ncrc; ++i) {
        const CrcSpec& s = *crcs[i];
        uint32_t c = crc_compute(s, nine);
        t.row({s.name, std::to_string(s.width), hex8(s.poly, s.width / 4), hex8(c, s.width / 4), hex8(s.check, s.width / 4),
               c == s.check ? "yes" : "NO"});
    }
    t.print();

    heading("2-D parity: locate and correct one flipped bit");
    Bytes block = to_bytes("NET!");
    Parity2D bp = parity_2d(block);
    Bytes damaged = block;
    flip_bit(damaged, 9);   // byte 1, bit 1 (from the MSB)
    kv("sent", bits_string(block));
    kv("received", bits_string(damaged));
    Parity2DResult r = parity_2d_check(damaged, bp);
    kv("result", r == Parity2DResult::CORRECTED ? "single-bit error located (row 1, column 1) and corrected" : "?");
    kv("repaired", bits_string(damaged) + (damaged == block ? "   (matches the original)" : ""));

    heading("Hamming(7,4): single-error correction");
    Table h({"data", "codeword", "flipped pos", "received", "syndrome", "decoded"});
    for (uint8_t nib : {uint8_t(0x4), uint8_t(0xA), uint8_t(0xF)}) {
        uint8_t cw = hamming74_encode(nib);
        int pos = rng.int_in(1, 7);
        uint8_t rx = cw ^ uint8_t(1u << (pos - 1));
        Hamming74Result d = hamming74_decode(rx);
        auto b7 = [](uint8_t v) {
            std::string s;
            for (int p = 7; p >= 1; --p) s += (v >> (p - 1) & 1) ? '1' : '0';   // position 7 .. 1
            return s;
        };
        h.row({b7(nib).substr(3), b7(cw), std::to_string(pos), b7(rx), std::to_string(d.error_pos),
               b7(d.nibble).substr(3) + (d.nibble == nib ? "  ok" : "  WRONG")});
    }
    h.print();
    int fixed = 0, total = 0;
    for (int nib = 0; nib < 16; ++nib)
        for (int pos = 1; pos <= 7; ++pos) {
            ++total;
            fixed += hamming74_decode(uint8_t(hamming74_encode(uint8_t(nib)) ^ (1u << (pos - 1)))).nibble == nib;
        }
    kv("exhaustive test", std::to_string(fixed) + " of " + std::to_string(total) + " single-bit errors corrected");
    kv("code rate", "4/7 = 57%  (3 of every 7 bits are redundancy)");

    heading("Detection matrix: % of damaged 16-byte messages whose check value changes");
    struct Scheme { const char* name; std::function<uint64_t(const Bytes&)> sig; };
    std::vector<Scheme> schemes = {
        {"parity", [](const Bytes& b) { return uint64_t(parity_bit(b)); }},
        {"2-D parity", [](const Bytes& b) {
             Parity2D q = parity_2d(b);
             uint64_t h2 = q.col;
             for (uint8_t x : q.row) h2 = h2 * 1315423911u + x + 1;
             return h2; }},
        {"checksum", [](const Bytes& b) { return uint64_t(internet_checksum(b)); }},
        {"CRC-8", [](const Bytes& b) { return uint64_t(crc_compute(CRC8, b)); }},
        {"CRC-16", [](const Bytes& b) { return uint64_t(crc_compute(CRC16_X25, b)); }},
        {"CRC-32", [](const Bytes& b) { return uint64_t(crc32_ieee(b)); }},
    };
    enum Pattern { BITS, BURST, RANDOM };
    struct Err { const char* name; Pattern kind; int n; };
    std::vector<Err> errs = {{"1 bit", BITS, 1},      {"2 bits", BITS, 2},       {"3 bits", BITS, 3},
                             {"5 bits", BITS, 5},     {"burst of 8", BURST, 8},  {"burst of 16", BURST, 16},
                             {"burst of 17", BURST, 17}, {"burst of 32", BURST, 32}, {"random garbage", RANDOM, 0}};
    std::vector<std::string> head{"error"};
    for (const Scheme& s : schemes) head.push_back(s.name);
    Table m(head);
    const size_t BITS_TOTAL = 128;
    for (const Err& e : errs) {
        std::vector<int> caught(schemes.size(), 0);
        for (int k = 0; k < trials; ++k) {
            Bytes orig(16);
            for (uint8_t& x : orig) x = uint8_t(rng.int_in(0, 255));
            Bytes bad = orig;
            if (e.kind == BITS) {
                std::vector<size_t> pos;
                while (int(pos.size()) < e.n) {
                    size_t p = size_t(rng.int_in(0, int(BITS_TOTAL) - 1));
                    if (std::find(pos.begin(), pos.end(), p) == pos.end()) pos.push_back(p);
                }
                for (size_t p : pos) flip_bit(bad, p);
            } else if (e.kind == BURST) {
                // A burst of length L: first and last bit of the window are wrong, the rest random.
                size_t start = size_t(rng.int_in(0, int(BITS_TOTAL) - e.n));
                flip_bit(bad, start);
                flip_bit(bad, start + size_t(e.n) - 1);
                for (int i = 1; i < e.n - 1; ++i)
                    if (rng.chance(0.5)) flip_bit(bad, start + size_t(i));
            } else {
                for (uint8_t& x : bad) x = uint8_t(rng.int_in(0, 255));
                if (bad == orig) bad[0] ^= 1;
            }
            for (size_t s = 0; s < schemes.size(); ++s)
                if (schemes[s].sig(orig) != schemes[s].sig(bad)) ++caught[s];
        }
        std::vector<std::string> row{e.name};
        for (int c : caught) row.push_back(fmt(100.0 * c / trials, 2));
        m.row(row);
    }
    m.print();
    sayln("  " + std::to_string(trials) + " random messages per row. A CRC with r check bits catches every burst up to r bits,");
    sayln("  every odd number of errors if (x+1) divides the polynomial, and all but 2^-r of longer bursts.");
    return 0;
}

// ============================================================================
// framing
// ============================================================================

int demo_framing(const Args& args) {
    Rng rng(uint64_t(args.get_int("seed", 1)));

    heading("Byte stuffing (flag 0x7E, escape 0x7D)");
    Bytes data{0x41, 0x7E, 0x42, 0x7D, 0x43, 0x7E, 0x7E};
    Bytes stuffed = byte_stuff(data);
    Bytes frame = byte_frame(data);
    kv("data", to_hex(data) + "   (contains flags and an escape)");
    kv("stuffed", to_hex(stuffed));
    kv("on the wire", to_hex(frame));
    bool ok = false;
    kv("unstuffed", to_hex(byte_unstuff(stuffed, &ok)) + (byte_unstuff(stuffed) == data ? "   round trip ok" : "   MISMATCH"));
    Bytes stream = byte_frame(to_bytes("one"));
    Bytes f2 = byte_frame(to_bytes("two"));
    stream.insert(stream.end(), f2.begin(), f2.end());
    auto parts = byte_deframe(stream);
    kv("two frames in a stream", std::to_string(parts.size()) + " found: \"" + to_string(parts[0]) + "\", \"" + to_string(parts[1]) + "\"");
    kv("overhead", "2 flags + 1 byte per FLAG/ESC in the data (worst case 2x)");

    heading("Bit stuffing (HDLC): a 0 after every five 1s");
    Bits bits = bytes_to_bits(Bytes{0x7E, 0xFF, 0x1F, 0xE0});
    Bits sb = bit_stuff(bits);
    kv("data bits", bits_to_string(bits));
    kv("stuffed", bits_to_string(sb) + "   (+" + std::to_string(sb.size() - bits.size()) + " bits)");
    Bits wire = bit_frame(bits);
    kv("framed", bits_to_string(wire));
    auto fr = bit_deframe(wire);
    kv("deframed", (fr.size() == 1 ? bits_to_string(fr[0]) : std::string("?")) + (fr.size() == 1 && fr[0] == bits ? "   round trip ok" : "   MISMATCH"));
    Bits abort_stream = wire;
    abort_stream.insert(abort_stream.end(), {1, 1, 1, 1, 1, 1, 1, 1, 0});   // seven+ 1s = abort
    kv("abort sequence", "8 ones in a row: receiver drops the frame in progress");

    heading("HDLC link set-up and data transfer (modulo-8 control field)");
    auto show = [](const char* dir, const HdlcFrame& f) {
        Bytes b = hdlc_encode(f);
        std::string d = hdlc_describe(f);
        while (d.size() < 18) d += ' ';
        sayln(std::string("  ") + dir + "  " + d + " " + to_hex(b));
    };
    HdlcFrame sabm; sabm.kind = HdlcKind::U; sabm.u_code = U_SABM; sabm.pf = true; sabm.address = 0x03;
    HdlcFrame ua; ua.kind = HdlcKind::U; ua.u_code = U_UA; ua.pf = true; ua.address = 0x03;
    HdlcFrame i0; i0.kind = HdlcKind::I; i0.ns = 0; i0.nr = 0; i0.address = 0x01; i0.info = to_bytes("Hi");
    HdlcFrame i1 = i0; i1.ns = 1; i1.info = to_bytes("there");
    HdlcFrame rr; rr.kind = HdlcKind::S; rr.s_type = HdlcSupervisory::RR; rr.nr = 2; rr.address = 0x03;
    HdlcFrame rej; rej.kind = HdlcKind::S; rej.s_type = HdlcSupervisory::REJ; rej.nr = 1; rej.pf = true; rej.address = 0x03;
    HdlcFrame disc; disc.kind = HdlcKind::U; disc.u_code = U_DISC; disc.pf = true; disc.address = 0x03;
    HdlcFrame ua2 = ua;
    sayln("  dir  frame              address control info... FCS-16 (low byte first)");
    show("A->B", sabm); show("B->A", ua); show("A->B", i0); show("A->B", i1);
    show("B->A", rr); show("B->A", rej); show("A->B", disc); show("B->A", ua2);
    Bytes body = hdlc_encode(i1);
    auto back = hdlc_decode(body);
    kv("decode I frame", back ? hdlc_describe(*back) + " info=\"" + to_string(back->info) + "\" fcs " + (back->fcs_ok ? "ok" : "BAD") : "failed");
    Bytes bad = body;
    flip_bit(bad, size_t(rng.int_in(0, int(bad.size()) * 8 - 1)));
    auto back2 = hdlc_decode(bad);
    kv("after one bit flip", back2 ? std::string("fcs ") + (back2->fcs_ok ? "ok" : "BAD, frame is discarded") : "malformed");
    Bits hb = bit_frame(bytes_to_bits(body, false));   // HDLC sends each octet least significant bit first
    kv("I frame as sent", std::to_string(hb.size()) + " bits incl. flags: " + bits_to_string(hb).substr(0, 60) + "...");

    heading("PPP in HDLC-like framing (RFC 1662)");
    ByteWriter opt;
    opt.u8(1).u8(4).u16(1500).u8(5).u8(6).u32(0x12345678);   // MRU 1500, Magic-Number
    Bytes lcp = lcp_packet(1, 1, opt.take());                   // Configure-Request
    Bytes ip = to_bytes("IPv4 datagram carrying a flag byte ~ and an escape }");
    struct Item { uint16_t proto; Bytes info; const char* what; };
    for (const Item& it : {Item{PPP_LCP, lcp, "LCP Configure-Request (MRU, Magic-Number)"},
                           Item{PPP_IPV4, ip, "IPv4 payload with 0x7E and 0x7D inside"}}) {
        Bytes w = ppp_encode(it.proto, it.info);
        Bytes plain = ppp_body(it.proto, it.info);
        sayln(std::string("  ") + it.what);
        kv("  before stuffing", "ff 03 " + to_hex(Bytes{uint8_t(it.proto >> 8), uint8_t(it.proto)}) + " ... fcs  (" + std::to_string(plain.size()) + " bytes)");
        kv("  on the wire", std::to_string(w.size()) + " bytes, 7e ... 7e; ACCM 0xFFFFFFFF escapes all bytes < 0x20");
        auto d = ppp_decode(w);
        kv("  decoded", d ? std::string(ppp_protocol_name(d->protocol)) + " (" + hex8(d->protocol, 4) + "), " + std::to_string(d->info.size()) + " info bytes, fcs " + (d->fcs_ok ? "ok" : "BAD") : "failed");
    }
    Bytes w = ppp_encode(PPP_IPV4, to_bytes("abc"));
    sayln("  full dump of a small frame:");
    say(hex_dump(w, "    "));
    return 0;
}

// ============================================================================
// arq
// ============================================================================

int demo_arq(const Args& args) {
    std::string which = args.get_string("proto", "all");
    ArqConfig base;
    base.frames = std::max(1, args.get_int("frames", 100));
    base.loss = std::min(0.95, std::max(0.0, args.get_double("loss", 0.3)));
    base.window = std::max(1, args.get_int("window", 4));
    base.prop_delay = args.get_double("prop", 0.05);
    base.tx_time = args.get_double("tx", 0.01);
    base.seed = uint64_t(args.get_int("seed", 1));
    int runs = std::max(1, args.get_int("runs", 5));

    std::vector<ArqProtocol> protos;
    if (which == "all" || which == "sw") protos.push_back(ArqProtocol::STOP_AND_WAIT);
    if (which == "all" || which == "gbn") protos.push_back(ArqProtocol::GO_BACK_N);
    if (which == "all" || which == "sr") protos.push_back(ArqProtocol::SELECTIVE_REPEAT);
    if (protos.empty()) {
        sayln("unknown --proto '" + which + "' (use sw, gbn, sr or all)");
        return 2;
    }

    if (args.flag("trace")) {
        for (ArqProtocol p : protos) {
            ArqConfig c = base;
            c.frames = std::min(c.frames, 10);
            c.trace = true;
            heading(std::string(arq_name(p)) + ": event trace, " + std::to_string(c.frames) + " frames, loss " + fmt(c.loss, 2));
            ArqResult r = run_arq(p, c);
            kv("delivered in order", std::to_string(r.delivered) + " of " + std::to_string(c.frames) + (r.in_order ? " (yes)" : " (NO)"));
            kv("data frames sent", std::to_string(r.data_sent) + " (" + std::to_string(r.retransmissions) + " retransmissions)");
        }
        return 0;
    }

    double a = base.prop_delay / base.tx_time;
    heading("Channel");
    kv("frame time tx", fmt(base.tx_time * 1000, 1) + " ms");
    kv("one-way propagation", fmt(base.prop_delay * 1000, 1) + " ms   (a = prop/tx = " + fmt(a, 1) + ")");
    kv("frames", std::to_string(base.frames));
    kv("loss", fmt(base.loss * 100, 0) + "% of data frames and of ACKs");
    kv("window (GBN, SR)", std::to_string(base.window) + "   (needed to fill the pipe: 1+2a = " + fmt(1 + 2 * a, 1) + ")");

    heading("One run per protocol");
    Table t({"protocol", "delivered", "in order", "data sent", "retx", "time (s)", "efficiency", "theory"});
    for (ArqProtocol p : protos) {
        ArqResult r = run_arq(p, base);
        t.row({arq_name(p), std::to_string(r.delivered) + "/" + std::to_string(base.frames), r.in_order && r.complete ? "yes" : "NO",
               std::to_string(r.data_sent), std::to_string(r.retransmissions), fmt(r.finish_time, 2), fmt(r.efficiency, 3),
               fmt(arq_theory_efficiency(p, base), 3)});
    }
    t.print();

    auto avg_eff = [&](ArqProtocol p, const ArqConfig& c) {
        double sum = 0;
        for (int k = 0; k < runs; ++k) {
            ArqConfig cc = c;
            cc.seed = base.seed + uint64_t(k);
            sum += run_arq(p, cc).efficiency;
        }
        return sum / runs;
    };

    heading("Efficiency vs loss probability (mean of " + std::to_string(runs) + " runs, window " + std::to_string(base.window) + ")");
    std::vector<std::string> head{"loss"};
    for (ArqProtocol p : protos) {
        head.push_back(std::string(arq_name(p)).substr(0, 4) == "Stop" ? "S&W sim" : p == ArqProtocol::GO_BACK_N ? "GBN sim" : "SR sim");
        head.push_back("theory");
    }
    Table lt(head);
    for (double loss : {0.0, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5}) {
        ArqConfig c = base;
        c.loss = loss;
        std::vector<std::string> row{fmt(loss, 2)};
        for (ArqProtocol p : protos) {
            row.push_back(fmt(avg_eff(p, c), 3));
            row.push_back(fmt(arq_theory_efficiency(p, c), 3));
        }
        lt.row(row);
    }
    lt.print();

    heading("Efficiency vs window size (loss " + fmt(base.loss, 2) + ")");
    std::vector<std::string> whead{"window"};
    for (ArqProtocol p : protos)
        if (p != ArqProtocol::STOP_AND_WAIT) {
            whead.push_back(p == ArqProtocol::GO_BACK_N ? "GBN sim" : "SR sim");
            whead.push_back("theory");
        }
    if (whead.size() > 1) {
        Table wt(whead);
        for (int w : {1, 2, 4, 8, 16, 32}) {
            ArqConfig c = base;
            c.window = w;
            std::vector<std::string> row{std::to_string(w)};
            for (ArqProtocol p : protos)
                if (p != ArqProtocol::STOP_AND_WAIT) {
                    row.push_back(fmt(avg_eff(p, c), 3));
                    row.push_back(fmt(arq_theory_efficiency(p, c), 3));
                }
            wt.row(row);
        }
        wt.print();
    }
    sayln("  Stop-and-Wait wastes 2a frame times per frame; a window of 1+2a keeps the link busy.");
    sayln("  With loss, Go-Back-N resends the whole window, Selective Repeat only the lost frame.");
    return 0;
}

} // namespace netproto::link
