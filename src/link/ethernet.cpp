// ============================================================================
// ethernet.cpp - Ethernet II / IEEE 802.3 encoder and decoder
// ============================================================================

#include "netproto/link/ethernet.hpp"

#include "netproto/core/checksum.hpp"

#include <algorithm>

namespace netproto::link {

const MacAddr STP_MULTICAST{0x01, 0x80, 0xC2, 0x00, 0x00, 0x00};

namespace {
void append_fcs(Bytes& frame) {
    uint32_t fcs = crc32_ieee(frame);
    for (int i = 0; i < 4; ++i) frame.push_back(uint8_t(fcs >> (8 * i)));   // LSB first
}
} // namespace

std::optional<Bytes> eth2_encode(const MacAddr& dst, const MacAddr& src, uint16_t ethertype, const Bytes& payload,
                                 bool with_fcs) {
    if (payload.size() > ETH_MAX_PAYLOAD || ethertype < 0x0600) return std::nullopt;
    ByteWriter w(ETH_MAX_FRAME);
    w.bytes(dst.data(), 6).bytes(src.data(), 6).u16(ethertype).bytes(payload);
    if (payload.size() < ETH_MIN_PAYLOAD) w.zeros(ETH_MIN_PAYLOAD - payload.size());
    Bytes f = w.take();
    if (with_fcs) append_fcs(f);
    return f;
}

std::optional<Bytes> eth8023_encode(const MacAddr& dst, const MacAddr& src, uint8_t dsap, uint8_t ssap,
                                    uint8_t control, const Bytes& data, bool with_fcs) {
    size_t len = 3 + data.size();
    if (len > ETH_MAX_PAYLOAD) return std::nullopt;
    ByteWriter w(ETH_MAX_FRAME);
    w.bytes(dst.data(), 6).bytes(src.data(), 6).u16(uint16_t(len)).u8(dsap).u8(ssap).u8(control).bytes(data);
    if (len < ETH_MIN_PAYLOAD) w.zeros(ETH_MIN_PAYLOAD - len);
    Bytes f = w.take();
    if (with_fcs) append_fcs(f);
    return f;
}

std::optional<EthFrame> eth_decode(const Bytes& frame, bool has_fcs) {
    size_t tail = has_fcs ? ETH_FCS : 0;
    if (frame.size() < ETH_HEADER + tail) return std::nullopt;
    ByteReader r(frame);
    EthFrame f;
    Bytes d = r.bytes(6), s = r.bytes(6);
    std::copy(d.begin(), d.end(), f.dst.begin());
    std::copy(s.begin(), s.end(), f.src.begin());
    f.type_or_len = r.u16();
    size_t body_end = frame.size() - tail;
    if (has_fcs) {
        f.fcs_present = true;
        f.fcs = uint32_t(frame[body_end]) | uint32_t(frame[body_end + 1]) << 8 | uint32_t(frame[body_end + 2]) << 16 |
                uint32_t(frame[body_end + 3]) << 24;
        f.fcs_ok = crc32_ieee(frame.data(), body_end) == f.fcs;
    }
    size_t body = body_end - ETH_HEADER;
    if (f.type_or_len <= ETH_MAX_PAYLOAD) {
        f.is_8023 = true;
        size_t len = f.type_or_len;
        if (len < 3 || len > body) return std::nullopt;   // length field larger than the frame
        f.dsap = r.u8();
        f.ssap = r.u8();
        f.control = r.u8();
        f.payload = r.bytes(len - 3);
        f.pad = body - len;
    } else if (f.type_or_len >= 0x0600) {
        f.payload = r.bytes(body);
    } else {
        return std::nullopt;   // 1501..1535: undefined
    }
    return f;
}

size_t eth_wire_bytes(size_t payload_len) {
    size_t p = payload_len < ETH_MIN_PAYLOAD ? ETH_MIN_PAYLOAD : payload_len;
    return ETH_PREAMBLE_SFD + ETH_HEADER + p + ETH_FCS + ETH_IFG;
}

double eth_efficiency(size_t payload_len) { return double(payload_len) / double(eth_wire_bytes(payload_len)); }

const char* ethertype_name(uint16_t t) {
    switch (t) {
    case ETHERTYPE_IPV4: return "IPv4";
    case ETHERTYPE_ARP: return "ARP";
    case ETHERTYPE_RARP: return "RARP";
    case ETHERTYPE_VLAN: return "802.1Q VLAN";
    case ETHERTYPE_IPV6: return "IPv6";
    case ETHERTYPE_LOCAL_EXPERIMENTAL: return "local experimental";
    default: return "unknown";
    }
}

} // namespace netproto::link
