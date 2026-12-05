#pragma once
// ============================================================================
// ethernet.hpp - Ethernet II and IEEE 802.3 frames with the CRC-32 FCS
//
//   Ethernet II :  dst(6) src(6) EtherType(2) payload(46..1500) FCS(4)
//   IEEE 802.3  :  dst(6) src(6) Length(2)    LLC(3) data      FCS(4)
//
// The 2-byte field is a Length when it is <= 1500 and an EtherType when it is >= 0x0600
// (IEEE 802.3 section 3.2.6). Payloads shorter than 46 bytes are padded with zeros so a
// frame is at least 64 bytes with the FCS; that is what makes collisions detectable
// (the 512-bit slot time). The FCS is the CRC-32 of everything before it, sent least
// significant byte first. Frames in a pcap file (LinkType ETHERNET) carry no FCS.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <optional>

namespace netproto::link {

constexpr uint16_t ETHERTYPE_IPV4 = 0x0800, ETHERTYPE_ARP = 0x0806, ETHERTYPE_RARP = 0x8035,
                   ETHERTYPE_VLAN = 0x8100, ETHERTYPE_IPV6 = 0x86DD, ETHERTYPE_LOCAL_EXPERIMENTAL = 0x88B5;
constexpr size_t ETH_HEADER = 14, ETH_FCS = 4, ETH_MIN_PAYLOAD = 46, ETH_MAX_PAYLOAD = 1500;
constexpr size_t ETH_MIN_FRAME = 64, ETH_MAX_FRAME = 1518;   // including the FCS
constexpr size_t ETH_PREAMBLE_SFD = 8, ETH_IFG = 12;          // bytes of wire time per frame

extern const MacAddr STP_MULTICAST;   // 01:80:C2:00:00:00, the bridge group address

struct EthFrame {
    MacAddr dst{}, src{};
    uint16_t type_or_len = 0;
    bool is_8023 = false;      // true when type_or_len is a length (LLC follows)
    // 802.3 only:
    uint8_t dsap = 0, ssap = 0, control = 0;
    Bytes payload;             // 802.3: exactly `length - 3` bytes, padding removed.
                               // Ethernet II: everything up to the FCS (padding included).
    size_t pad = 0;            // bytes of padding found/added (802.3 decode, II encode)
    bool fcs_present = false;
    bool fcs_ok = false;
    uint32_t fcs = 0;
};

// Ethernet II. Returns nullopt when the payload exceeds 1500 bytes.
std::optional<Bytes> eth2_encode(const MacAddr& dst, const MacAddr& src, uint16_t ethertype, const Bytes& payload,
                                 bool with_fcs = true);
// IEEE 802.3 with an LLC header (DSAP, SSAP, Control). Total LLC+data must be <= 1500.
std::optional<Bytes> eth8023_encode(const MacAddr& dst, const MacAddr& src, uint8_t dsap, uint8_t ssap,
                                    uint8_t control, const Bytes& data, bool with_fcs = true);

// Parses either kind. `has_fcs` says whether the last 4 bytes are an FCS to verify.
std::optional<EthFrame> eth_decode(const Bytes& frame, bool has_fcs = true);

// 64-bit time on the wire for a payload: preamble + header + padded payload + FCS + IFG.
size_t eth_wire_bytes(size_t payload_len);
// Share of the wire time that carries payload (e.g. 0.57 for a 1-byte payload, 0.975 at 1500).
double eth_efficiency(size_t payload_len);

const char* ethertype_name(uint16_t t);

} // namespace netproto::link
