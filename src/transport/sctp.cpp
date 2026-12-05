// ============================================================================
// sctp.cpp - SCTP packet and chunk codec (RFC 9260) and CRC32c
// ============================================================================

#include "netproto/transport/sctp.hpp"

#include <algorithm>
#include <cstdio>

namespace netproto::transport {

// ---------------------------------------------------------------------------
// CRC32c (Castagnoli): polynomial 0x1EDC6F41, reflected 0x82F63B78, init and final
// XOR 0xFFFFFFFF. Check value: CRC32c("123456789") = 0xE3069283.
// ---------------------------------------------------------------------------
uint32_t crc32c(const uint8_t* p, size_t n) {
    static uint32_t table[256];
    static bool ready = false;
    if (!ready) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? 0x82F63B78u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
        ready = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) crc = table[(crc ^ p[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

const char* sctp_chunk_name(uint8_t t) {
    switch (t) {
        case sctp::DATA: return "DATA";
        case sctp::INIT: return "INIT";
        case sctp::INIT_ACK: return "INIT-ACK";
        case sctp::SACK: return "SACK";
        case sctp::SHUTDOWN: return "SHUTDOWN";
        case sctp::SHUTDOWN_ACK: return "SHUTDOWN-ACK";
        case sctp::COOKIE_ECHO: return "COOKIE-ECHO";
        case sctp::COOKIE_ACK: return "COOKIE-ACK";
        case sctp::SHUTDOWN_COMPLETE: return "SHUTDOWN-COMPLETE";
    }
    return "chunk?";
}

// ---------------------------------------------------------------------------
// Packet
// ---------------------------------------------------------------------------
Bytes encode_sctp(const SctpPacket& p) {
    ByteWriter w;
    w.u16(p.src_port).u16(p.dst_port).u32(p.vtag).u32(0);
    for (const SctpChunk& c : p.chunks) {
        w.u8(c.type).u8(c.flags).u16(uint16_t(4 + c.value.size())).bytes(c.value);
        w.zeros((4 - c.value.size() % 4) % 4);   // chunks are padded to 32 bits (length excludes the padding)
    }
    uint32_t crc = crc32c(w.data());
    for (int i = 0; i < 4; ++i) w.patch_u8(8 + size_t(i), uint8_t(crc >> (8 * i)));   // little-endian on the wire
    return w.take();
}

bool decode_sctp(const Bytes& wire, SctpPacket& out, std::string* err) {
    auto fail = [&](const char* why) {
        if (err) *err = why;
        return false;
    };
    if (wire.size() < 12) return fail("shorter than the SCTP common header");
    Bytes copy = wire;
    uint32_t got = uint32_t(copy[8]) | uint32_t(copy[9]) << 8 | uint32_t(copy[10]) << 16 | uint32_t(copy[11]) << 24;
    for (int i = 8; i < 12; ++i) copy[size_t(i)] = 0;
    if (crc32c(copy) != got) return fail("CRC32c mismatch");

    ByteReader r(wire);
    out = SctpPacket{};
    out.src_port = r.u16();
    out.dst_port = r.u16();
    out.vtag = r.u32();
    r.skip(4);
    while (r.remaining() > 0) {
        if (r.remaining() < 4) return fail("truncated chunk header");
        SctpChunk c;
        c.type = r.u8();
        c.flags = r.u8();
        uint16_t len = r.u16();
        if (len < 4 || size_t(len - 4) > r.remaining()) return fail("bad chunk length");
        c.value = r.bytes(len - 4u);
        r.skip(std::min<size_t>((4 - (len % 4)) % 4, r.remaining()));
        out.chunks.push_back(std::move(c));
    }
    return true;
}

// ---------------------------------------------------------------------------
// Chunks
// ---------------------------------------------------------------------------
SctpChunk make_init(const InitChunk& c, bool ack) {
    ByteWriter w;
    w.u32(c.init_tag).u32(c.a_rwnd).u16(c.out_streams).u16(c.in_streams).u32(c.initial_tsn);
    if (ack && !c.cookie.empty()) {
        w.u16(sctp::PARAM_STATE_COOKIE).u16(uint16_t(4 + c.cookie.size())).bytes(c.cookie);
        w.zeros((4 - c.cookie.size() % 4) % 4);
    }
    return {ack ? sctp::INIT_ACK : sctp::INIT, 0, w.take()};
}

bool parse_init(const SctpChunk& ch, InitChunk& out) {
    if (ch.value.size() < 16) return false;
    ByteReader r(ch.value);
    out = InitChunk{};
    out.init_tag = r.u32();
    out.a_rwnd = r.u32();
    out.out_streams = r.u16();
    out.in_streams = r.u16();
    out.initial_tsn = r.u32();
    while (r.remaining() >= 4) {
        uint16_t type = r.u16(), len = r.u16();
        if (len < 4 || size_t(len - 4) > r.remaining()) return false;
        Bytes v = r.bytes(len - 4u);
        r.skip(std::min<size_t>((4 - (len % 4)) % 4, r.remaining()));
        if (type == sctp::PARAM_STATE_COOKIE) out.cookie = std::move(v);
    }
    return r.ok();
}

SctpChunk make_data(const DataChunk& c) {
    ByteWriter w;
    w.u32(c.tsn).u16(c.stream_id).u16(c.ssn).u32(c.ppid).bytes(c.data);
    return {sctp::DATA, c.flags, w.take()};
}

bool parse_data(const SctpChunk& ch, DataChunk& out) {
    if (ch.type != sctp::DATA || ch.value.size() < 12) return false;
    ByteReader r(ch.value);
    out.flags = ch.flags;
    out.tsn = r.u32();
    out.stream_id = r.u16();
    out.ssn = r.u16();
    out.ppid = r.u32();
    out.data = r.bytes(r.remaining());
    return true;
}

SctpChunk make_sack(const SackChunk& c) {
    ByteWriter w;
    w.u32(c.cum_tsn).u32(c.a_rwnd).u16(uint16_t(c.gaps.size())).u16(uint16_t(c.dup_tsns.size()));
    for (const auto& g : c.gaps) w.u16(g.first).u16(g.second);
    for (uint32_t d : c.dup_tsns) w.u32(d);
    return {sctp::SACK, 0, w.take()};
}

bool parse_sack(const SctpChunk& ch, SackChunk& out) {
    if (ch.type != sctp::SACK || ch.value.size() < 12) return false;
    ByteReader r(ch.value);
    out = SackChunk{};
    out.cum_tsn = r.u32();
    out.a_rwnd = r.u32();
    uint16_t ngaps = r.u16(), ndups = r.u16();
    for (uint16_t i = 0; i < ngaps; ++i) {
        uint16_t s = r.u16(), e = r.u16();
        out.gaps.emplace_back(s, e);
    }
    for (uint16_t i = 0; i < ndups; ++i) out.dup_tsns.push_back(r.u32());
    return r.ok();
}

SctpChunk make_cookie_echo(const Bytes& cookie) { return {sctp::COOKIE_ECHO, 0, cookie}; }
SctpChunk make_simple(uint8_t type) { return {type, 0, {}}; }
SctpChunk make_shutdown(uint32_t cum_tsn) {
    ByteWriter w;
    w.u32(cum_tsn);
    return {sctp::SHUTDOWN, 0, w.take()};
}

std::string describe_sctp(const SctpPacket& p) {
    std::string s;
    char buf[160];
    for (const SctpChunk& c : p.chunks) {
        if (!s.empty()) s += " + ";
        s += sctp_chunk_name(c.type);
        if (c.type == sctp::DATA) {
            DataChunk d;
            if (parse_data(c, d)) {
                std::snprintf(buf, sizeof(buf), "(tsn=%u sid=%u ssn=%u len=%zu)", d.tsn, d.stream_id, d.ssn, d.data.size());
                s += buf;
            }
        } else if (c.type == sctp::SACK) {
            SackChunk k;
            if (parse_sack(c, k)) {
                std::snprintf(buf, sizeof(buf), "(cum=%u", k.cum_tsn);
                s += buf;
                for (const auto& g : k.gaps) {
                    std::snprintf(buf, sizeof(buf), " gap=%u-%u", k.cum_tsn + g.first, k.cum_tsn + g.second);
                    s += buf;
                }
                s += ")";
            }
        } else if (c.type == sctp::INIT || c.type == sctp::INIT_ACK) {
            InitChunk i;
            if (parse_init(c, i)) {
                std::snprintf(buf, sizeof(buf), "(tag=0x%08x streams=%u/%u tsn=%u%s)", i.init_tag, i.out_streams,
                              i.in_streams, i.initial_tsn, i.cookie.empty() ? "" : " +cookie");
                s += buf;
            }
        }
    }
    return s;
}

} // namespace netproto::transport
