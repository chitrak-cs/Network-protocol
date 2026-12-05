#pragma once
// ============================================================================
// framing.hpp - how a receiver finds where a frame starts and ends
//
//   * byte stuffing with FLAG 0x7E and ESC 0x7D (the scheme of PPP, RFC 1662)
//   * bit stuffing: after five 1s the sender inserts a 0 (HDLC, ISO 13239)
//   * HDLC frame: Address, Control (I / S / U), Information, FCS-16
//   * PPP in HDLC-like framing (RFC 1662): FF 03, Protocol, Information, FCS-16
//     with byte stuffing and the Async-Control-Character-Map
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <optional>
#include <vector>

namespace netproto::link {

constexpr uint8_t FLAG_BYTE = 0x7E;
constexpr uint8_t ESC_BYTE = 0x7D;
constexpr uint8_t ESC_XOR = 0x20;

// ---- byte stuffing -----------------------------------------------------------
// FLAG and ESC inside the data become ESC, byte^0x20. Bytes < 0x20 whose bit is set in
// `accm` are escaped too (PPP asynchronous links use accm = 0xFFFFFFFF by default).
Bytes byte_stuff(const Bytes& data, uint32_t accm = 0);
// Reverses byte_stuff. ok is false on a dangling ESC or a bare FLAG inside the data.
Bytes byte_unstuff(const Bytes& data, bool* ok = nullptr);
// FLAG + stuffed data + FLAG.
Bytes byte_frame(const Bytes& payload, uint32_t accm = 0);
// Splits a byte stream into frames at FLAGs and unstuffs each (empty frames between
// back-to-back flags are skipped).
std::vector<Bytes> byte_deframe(const Bytes& stream);

// ---- bit stuffing --------------------------------------------------------------
using Bits = std::vector<uint8_t>;   // one 0/1 per element

Bits bytes_to_bits(const Bytes& data, bool msb_first = true);
Bytes bits_to_bytes(const Bits& bits, bool msb_first = true, bool* ok = nullptr);   // ok=false if not a multiple of 8
std::string bits_to_string(const Bits& bits);                                       // "0111 1110 ..."
Bits bit_stuff(const Bits& data);
Bits bit_unstuff(const Bits& data, bool* ok = nullptr);
Bits bit_flag();                                                                      // 01111110
// Flag + stuffed data + flag.
Bits bit_frame(const Bits& payload);
// Scans a bit stream: flags delimit frames, a stuffed 0 after five 1s is removed, seven 1s
// in a row abort the current frame.
std::vector<Bits> bit_deframe(const Bits& stream);

// ---- HDLC (ISO 13239 / ITU-T X.25 LAPB, modulo-8 control field) -------------------
enum class HdlcKind { I, S, U };
enum class HdlcSupervisory : uint8_t { RR = 0, RNR = 1, REJ = 2, SREJ = 3 };
// U-frame commands/responses: the control byte with the P/F bit cleared.
enum HdlcUCode : uint8_t { U_SABM = 0x2F, U_UA = 0x63, U_DISC = 0x43, U_DM = 0x0F, U_UI = 0x03, U_FRMR = 0x87, U_SNRM = 0x83 };

struct HdlcFrame {
    uint8_t address = 0x01;
    HdlcKind kind = HdlcKind::I;
    uint8_t ns = 0;                       // I: send sequence number (0..7)
    uint8_t nr = 0;                       // I and S: receive sequence number (0..7)
    bool pf = false;                      // Poll/Final
    HdlcSupervisory s_type = HdlcSupervisory::RR;
    uint8_t u_code = 0;                   // U: HdlcUCode
    Bytes info;                           // I and UI frames
    bool fcs_ok = true;                   // filled by decode
};
uint8_t hdlc_control_byte(const HdlcFrame& f);
std::string hdlc_describe(const HdlcFrame& f);   // "I(ns=2,nr=5,P)" etc.
// Address + Control + Info + FCS-16 (CRC-16/X-25, low byte first). No flags, no stuffing.
Bytes hdlc_encode(const HdlcFrame& f);
std::optional<HdlcFrame> hdlc_decode(const Bytes& body);

// ---- PPP (RFC 1662) ----------------------------------------------------------------
constexpr uint16_t PPP_IPV4 = 0x0021, PPP_IPV6 = 0x0057, PPP_IPCP = 0x8021, PPP_LCP = 0xC021, PPP_PAP = 0xC023,
                   PPP_CHAP = 0xC223;
const char* ppp_protocol_name(uint16_t proto);

struct PppFrame {
    uint16_t protocol = PPP_IPV4;
    Bytes info;
    bool fcs_ok = true;
};
// The FCS covers Address, Control, Protocol and Information (RFC 1662 section 3.3).
// Result: FLAG, stuffed(FF 03 proto info fcs), FLAG.
Bytes ppp_encode(uint16_t protocol, const Bytes& info, uint32_t accm = 0xFFFFFFFFu);
std::optional<PppFrame> ppp_decode(const Bytes& wire);
// Bytes of the frame before stuffing and flags (for showing the fields).
Bytes ppp_body(uint16_t protocol, const Bytes& info);

// LCP packet: Code, Identifier, Length, options (type, length, data...).
Bytes lcp_packet(uint8_t code, uint8_t id, const Bytes& options);

} // namespace netproto::link
