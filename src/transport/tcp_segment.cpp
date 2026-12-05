// ============================================================================
// tcp_segment.cpp - TCP header codec (RFC 9293 3.1) and the RFC 6298 RTO estimator
// ============================================================================

#include "netproto/transport/tcp.hpp"

#include "netproto/core/checksum.hpp"
#include "netproto/transport/ipv4_local.hpp"

#include <algorithm>
#include <cmath>

namespace netproto::transport {

// ---------------------------------------------------------------------------
// Header:  ports | seq | ack | data offset + flags | window | checksum | urgent | options
// Options: kind 2 len 4 MSS (RFC 9293), kind 3 len 3 window scale (RFC 7323),
//          kind 1 NOP padding, kind 0 end of list.
// ---------------------------------------------------------------------------
Bytes encode_tcp(const TcpSegment& s, Ipv4Addr src, Ipv4Addr dst) {
    ByteWriter opt;
    if (s.has_mss) opt.u8(2).u8(4).u16(s.mss);
    if (s.has_wscale) opt.u8(1).u8(3).u8(3).u8(s.wscale);   // NOP keeps the option 32-bit aligned
    while (opt.size() % 4) opt.u8(0);                       // end-of-list / padding

    ByteWriter w(20 + opt.size() + s.payload.size());
    size_t hdr_len = 20 + opt.size();
    w.u16(s.src_port).u16(s.dst_port).u32(s.seq).u32(s.ack);
    w.u8(uint8_t((hdr_len / 4) << 4)).u8(s.flags).u16(s.window).u16(0).u16(s.urgent);
    w.bytes(opt.data()).bytes(s.payload);
    w.patch_u16(16, pseudo_header_checksum(src, dst, PROTO_TCP, w.data()));
    return w.take();
}

bool decode_tcp(const Bytes& wire, Ipv4Addr src, Ipv4Addr dst, TcpSegment& out, std::string* err) {
    auto fail = [&](const char* why) {
        if (err) *err = why;
        return false;
    };
    if (wire.size() < 20) return fail("shorter than the 20-byte TCP header");
    if (pseudo_header_checksum(src, dst, PROTO_TCP, wire) != 0) return fail("checksum mismatch");

    ByteReader r(wire);
    out = TcpSegment{};
    out.src_port = r.u16();
    out.dst_port = r.u16();
    out.seq = r.u32();
    out.ack = r.u32();
    size_t hdr_len = size_t(r.u8() >> 4) * 4;
    out.flags = r.u8();
    out.window = r.u16();
    out.checksum = r.u16();
    out.urgent = r.u16();
    if (hdr_len < 20 || hdr_len > wire.size()) return fail("bad data offset");

    ByteReader o(wire.data() + 20, hdr_len - 20);
    while (o.remaining() > 0 && o.ok()) {
        uint8_t kind = o.u8();
        if (kind == 0) break;
        if (kind == 1) continue;
        uint8_t len = o.u8();
        if (len < 2 || size_t(len - 2) > o.remaining()) return fail("bad option length");
        if (kind == 2 && len == 4) {
            out.has_mss = true;
            out.mss = o.u16();
        } else if (kind == 3 && len == 3) {
            out.has_wscale = true;
            out.wscale = o.u8();
        } else {
            o.skip(len - 2u);   // unknown option: skip it
        }
    }
    out.payload.assign(wire.begin() + long(hdr_len), wire.end());
    return true;
}

std::string tcp_flags_string(uint8_t f) {
    std::string s;
    auto add = [&](uint8_t bit, const char* n) {
        if (f & bit) s += (s.empty() ? "" : ",") + std::string(n);
    };
    add(tcpflag::SYN, "SYN");
    add(tcpflag::FIN, "FIN");
    add(tcpflag::RST, "RST");
    add(tcpflag::PSH, "PSH");
    add(tcpflag::ACK, "ACK");
    add(tcpflag::URG, "URG");
    return s.empty() ? "-" : s;
}

const char* to_string(TcpState s) {
    switch (s) {
        case TcpState::CLOSED: return "CLOSED";
        case TcpState::LISTEN: return "LISTEN";
        case TcpState::SYN_SENT: return "SYN_SENT";
        case TcpState::SYN_RCVD: return "SYN_RCVD";
        case TcpState::ESTABLISHED: return "ESTABLISHED";
        case TcpState::FIN_WAIT_1: return "FIN_WAIT_1";
        case TcpState::FIN_WAIT_2: return "FIN_WAIT_2";
        case TcpState::CLOSE_WAIT: return "CLOSE_WAIT";
        case TcpState::CLOSING: return "CLOSING";
        case TcpState::LAST_ACK: return "LAST_ACK";
        case TcpState::TIME_WAIT: return "TIME_WAIT";
    }
    return "?";
}

// ---------------------------------------------------------------------------
// RFC 6298 section 2:
//   first measurement R:  SRTT = R, RTTVAR = R/2, RTO = SRTT + max(G, 4*RTTVAR)
//   later measurements:   RTTVAR = (1-1/4)*RTTVAR + 1/4*|SRTT-R|
//                         SRTT   = (1-1/8)*SRTT   + 1/8*R
// RTO is never below min (1 s recommended) and the sender backs off by doubling.
// ---------------------------------------------------------------------------
void RtoEstimator::sample(double r) {
    if (!have_) {
        srtt_ = r;
        rttvar_ = r / 2;
        have_ = true;
    } else {
        rttvar_ = 0.75 * rttvar_ + 0.25 * std::fabs(srtt_ - r);
        srtt_ = 0.875 * srtt_ + 0.125 * r;
    }
    rto_ = std::min(max_, std::max(min_, srtt_ + std::max(g_, 4 * rttvar_)));
}

void RtoEstimator::backoff() { rto_ = std::min(max_, rto_ * 2); }

} // namespace netproto::transport
