// ============================================================================
// framing.cpp - byte/bit stuffing, HDLC and PPP frames
// ============================================================================

#include "netproto/link/framing.hpp"

#include "netproto/link/errordetect.hpp"

namespace netproto::link {

// ---- byte stuffing -----------------------------------------------------------

Bytes byte_stuff(const Bytes& data, uint32_t accm) {
    Bytes out;
    out.reserve(data.size() + data.size() / 8 + 2);
    for (uint8_t b : data) {
        bool esc = b == FLAG_BYTE || b == ESC_BYTE || (b < 0x20 && (accm >> b & 1u));
        if (esc) {
            out.push_back(ESC_BYTE);
            out.push_back(b ^ ESC_XOR);
        } else {
            out.push_back(b);
        }
    }
    return out;
}

Bytes byte_unstuff(const Bytes& data, bool* ok) {
    Bytes out;
    bool good = true;
    for (size_t i = 0; i < data.size(); ++i) {
        if (data[i] == ESC_BYTE) {
            if (i + 1 >= data.size()) { good = false; break; }
            out.push_back(data[++i] ^ ESC_XOR);
        } else if (data[i] == FLAG_BYTE) {
            good = false;
        } else {
            out.push_back(data[i]);
        }
    }
    if (ok) *ok = good;
    return out;
}

Bytes byte_frame(const Bytes& payload, uint32_t accm) {
    Bytes out{FLAG_BYTE};
    Bytes s = byte_stuff(payload, accm);
    out.insert(out.end(), s.begin(), s.end());
    out.push_back(FLAG_BYTE);
    return out;
}

std::vector<Bytes> byte_deframe(const Bytes& stream) {
    std::vector<Bytes> frames;
    Bytes cur;
    bool in_frame = false;
    for (uint8_t b : stream) {
        if (b == FLAG_BYTE) {
            if (in_frame && !cur.empty()) {
                bool ok = true;
                Bytes f = byte_unstuff(cur, &ok);
                if (ok) frames.push_back(std::move(f));
            }
            cur.clear();
            in_frame = true;
        } else if (in_frame) {
            cur.push_back(b);
        }
    }
    return frames;
}

// ---- bit stuffing --------------------------------------------------------------

Bits bytes_to_bits(const Bytes& data, bool msb_first) {
    Bits bits;
    bits.reserve(data.size() * 8);
    for (uint8_t b : data)
        for (int k = 0; k < 8; ++k) bits.push_back(msb_first ? (b >> (7 - k) & 1) : (b >> k & 1));
    return bits;
}

Bytes bits_to_bytes(const Bits& bits, bool msb_first, bool* ok) {
    if (ok) *ok = bits.size() % 8 == 0;
    Bytes out;
    for (size_t i = 0; i + 8 <= bits.size(); i += 8) {
        uint8_t b = 0;
        for (int k = 0; k < 8; ++k) b |= uint8_t(bits[i + k] << (msb_first ? 7 - k : k));
        out.push_back(b);
    }
    return out;
}

std::string bits_to_string(const Bits& bits) {
    std::string s;
    for (size_t i = 0; i < bits.size(); ++i) {
        if (i && i % 8 == 0) s += ' ';
        s += bits[i] ? '1' : '0';
    }
    return s;
}

Bits bit_stuff(const Bits& data) {
    Bits out;
    int ones = 0;
    for (uint8_t b : data) {
        out.push_back(b);
        if (b) {
            if (++ones == 5) { out.push_back(0); ones = 0; }   // never let six 1s appear in data
        } else {
            ones = 0;
        }
    }
    return out;
}

Bits bit_unstuff(const Bits& data, bool* ok) {
    Bits out;
    bool good = true;
    int ones = 0;
    for (size_t i = 0; i < data.size(); ++i) {
        uint8_t b = data[i];
        if (b) {
            out.push_back(1);
            if (++ones >= 6) good = false;   // six 1s cannot occur in stuffed data
        } else {
            if (ones != 5) out.push_back(0);   // after five 1s the 0 is the stuffed one
            ones = 0;
        }
    }
    if (ok) *ok = good;
    return out;
}

Bits bit_flag() { return {0, 1, 1, 1, 1, 1, 1, 0}; }

Bits bit_frame(const Bits& payload) {
    Bits out = bit_flag();
    Bits s = bit_stuff(payload);
    out.insert(out.end(), s.begin(), s.end());
    Bits f = bit_flag();
    out.insert(out.end(), f.begin(), f.end());
    return out;
}

std::vector<Bits> bit_deframe(const Bits& stream) {
    std::vector<Bits> frames;
    Bits cur;
    bool in_frame = false;
    int ones = 0;
    for (uint8_t b : stream) {
        if (b) {
            cur.push_back(1);
            if (++ones >= 7) {          // abort sequence: drop the frame, hunt for a flag
                cur.clear();
                in_frame = false;
            }
            continue;
        }
        if (ones == 6) {                // 0 111111 0: a flag. cur ends with "0 111111".
            if (in_frame && cur.size() > 7) {
                cur.resize(cur.size() - 7);
                frames.push_back(cur);
            }
            cur.clear();
            in_frame = true;
            ones = 0;
            continue;
        }
        if (ones != 5) cur.push_back(0);   // a 0 after five 1s was stuffed: drop it
        ones = 0;
    }
    return frames;
}

// ---- HDLC --------------------------------------------------------------------

uint8_t hdlc_control_byte(const HdlcFrame& f) {
    uint8_t pf = f.pf ? 0x10 : 0x00;
    switch (f.kind) {
    case HdlcKind::I: return uint8_t((f.ns & 7) << 1 | pf | (f.nr & 7) << 5);
    case HdlcKind::S: return uint8_t(0x01 | (uint8_t(f.s_type) & 3) << 2 | pf | (f.nr & 7) << 5);
    case HdlcKind::U: return uint8_t((f.u_code & ~0x10) | pf);
    }
    return 0;
}

std::string hdlc_describe(const HdlcFrame& f) {
    std::string pf = f.pf ? ",P/F" : "";
    switch (f.kind) {
    case HdlcKind::I: return "I(ns=" + std::to_string(f.ns) + ",nr=" + std::to_string(f.nr) + pf + ")";
    case HdlcKind::S: {
        static const char* names[] = {"RR", "RNR", "REJ", "SREJ"};
        return std::string(names[uint8_t(f.s_type) & 3]) + "(nr=" + std::to_string(f.nr) + pf + ")";
    }
    case HdlcKind::U: {
        const char* n = "U?";
        switch (f.u_code) {
        case U_SABM: n = "SABM"; break;
        case U_UA: n = "UA"; break;
        case U_DISC: n = "DISC"; break;
        case U_DM: n = "DM"; break;
        case U_UI: n = "UI"; break;
        case U_FRMR: n = "FRMR"; break;
        case U_SNRM: n = "SNRM"; break;
        default: break;
        }
        return std::string(n) + (f.pf ? "(P/F)" : "");
    }
    }
    return "?";
}

static void append_fcs16(Bytes& b) {
    uint32_t fcs = crc_compute(CRC16_X25, b);
    b.push_back(uint8_t(fcs));        // least significant octet first (RFC 1662)
    b.push_back(uint8_t(fcs >> 8));
}

static bool check_fcs16(const Bytes& b) {
    if (b.size() < 2) return false;
    uint32_t want = crc_compute(CRC16_X25, b.data(), b.size() - 2);
    uint32_t got = uint32_t(b[b.size() - 2]) | uint32_t(b[b.size() - 1]) << 8;
    return want == got;
}

Bytes hdlc_encode(const HdlcFrame& f) {
    Bytes b{f.address, hdlc_control_byte(f)};
    if (f.kind == HdlcKind::I || (f.kind == HdlcKind::U && f.u_code == U_UI)) b.insert(b.end(), f.info.begin(), f.info.end());
    append_fcs16(b);
    return b;
}

std::optional<HdlcFrame> hdlc_decode(const Bytes& body) {
    if (body.size() < 4) return std::nullopt;
    HdlcFrame f;
    f.fcs_ok = check_fcs16(body);
    f.address = body[0];
    uint8_t c = body[1];
    f.pf = (c & 0x10) != 0;
    size_t info_off = 2;
    if ((c & 1) == 0) {
        f.kind = HdlcKind::I;
        f.ns = c >> 1 & 7;
        f.nr = c >> 5 & 7;
    } else if ((c & 3) == 1) {
        f.kind = HdlcKind::S;
        f.s_type = HdlcSupervisory(c >> 2 & 3);
        f.nr = c >> 5 & 7;
    } else {
        f.kind = HdlcKind::U;
        f.u_code = c & ~0x10;
    }
    if (f.kind == HdlcKind::I || (f.kind == HdlcKind::U && f.u_code == U_UI))
        f.info.assign(body.begin() + long(info_off), body.end() - 2);
    return f;
}

// ---- PPP ---------------------------------------------------------------------

const char* ppp_protocol_name(uint16_t p) {
    switch (p) {
    case PPP_IPV4: return "IPv4";
    case PPP_IPV6: return "IPv6";
    case PPP_IPCP: return "IPCP";
    case PPP_LCP: return "LCP";
    case PPP_PAP: return "PAP";
    case PPP_CHAP: return "CHAP";
    default: return "?";
    }
}

Bytes ppp_body(uint16_t protocol, const Bytes& info) {
    ByteWriter w;
    w.u8(0xFF).u8(0x03).u16(protocol).bytes(info);   // all-stations address, UI control
    Bytes b = w.take();
    append_fcs16(b);
    return b;
}

Bytes ppp_encode(uint16_t protocol, const Bytes& info, uint32_t accm) {
    return byte_frame(ppp_body(protocol, info), accm);
}

std::optional<PppFrame> ppp_decode(const Bytes& wire) {
    std::vector<Bytes> frames = byte_deframe(wire);
    if (frames.empty()) return std::nullopt;
    const Bytes& b = frames.front();
    if (b.size() < 6 || b[0] != 0xFF || b[1] != 0x03) return std::nullopt;
    PppFrame f;
    f.fcs_ok = check_fcs16(b);
    f.protocol = uint16_t(b[2] << 8 | b[3]);
    f.info.assign(b.begin() + 4, b.end() - 2);
    return f;
}

Bytes lcp_packet(uint8_t code, uint8_t id, const Bytes& options) {
    ByteWriter w;
    w.u8(code).u8(id).u16(uint16_t(4 + options.size())).bytes(options);
    return w.take();
}

} // namespace netproto::link
