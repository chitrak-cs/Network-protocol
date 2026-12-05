#pragma once
// ============================================================================
// wifi.hpp - IEEE 802.11 MAC frame builder and parser (IEEE 802.11-2020 sec. 9)
//
// Everything in an 802.11 frame is LITTLE-endian (unlike the rest of this
// project), so this module writes its fields byte by byte.
//
//   Frame Control (2) | Duration/ID (2) | Addr1 (6) | Addr2 (6) | Addr3 (6) |
//   Sequence Control (2) | [Addr4 (6)] | [QoS Control (2)] | Frame Body | FCS (4)
//
// Frame Control byte 0: version(2) type(2) subtype(4); byte 1: ToDS FromDS
// MoreFrag Retry PwrMgt MoreData Protected Order (bit 0 first). Control frames
// are shorter (RTS has 2 addresses, CTS and ACK only 1).
//
// Address roles depend on the ToDS / FromDS bits (Table 9-60):
//   ToDS FromDS  Addr1  Addr2  Addr3  Addr4   used for
//     0     0     DA     SA     BSSID   -      ad hoc (IBSS), management
//     0     1     DA     BSSID  SA      -      AP to station
//     1     0     BSSID  SA     DA      -      station to AP
//     1     1     RA     TA     DA      SA     wireless distribution system (AP to AP)
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <string>
#include <utility>
#include <vector>

namespace netproto::mac {

enum class WifiType : uint8_t { MGMT = 0, CTRL = 1, DATA = 2 };

namespace wifi_subtype {
// management
constexpr uint8_t ASSOC_REQ = 0, ASSOC_RESP = 1, PROBE_REQ = 4, PROBE_RESP = 5, BEACON = 8, DISASSOC = 10, AUTH = 11, DEAUTH = 12;
// control
constexpr uint8_t PS_POLL = 10, RTS = 11, CTS = 12, ACK = 13, CF_END = 14;
// data
constexpr uint8_t DATA = 0, NULL_FUNC = 4, QOS_DATA = 8;
} // namespace wifi_subtype

struct WifiFrame {
    uint8_t version = 0;
    WifiType type = WifiType::DATA;
    uint8_t subtype = 0;
    bool to_ds = false, from_ds = false, more_frag = false, retry = false;
    bool pwr_mgmt = false, more_data = false, protected_frame = false, order = false;
    uint16_t duration = 0;           // microseconds of NAV (or the AID in a PS-Poll)
    MacAddr addr1{}, addr2{}, addr3{}, addr4{};
    uint16_t seq_num = 0;            // 12 bits
    uint8_t frag_num = 0;            // 4 bits
    uint16_t qos = 0;
    Bytes body;
};

// Encoding appends the FCS (CRC-32, little-endian). Returns the whole frame.
Bytes wifi_encode(const WifiFrame& f, bool with_fcs = true);
// Parses a frame that ends with an FCS. Returns false if it is too short or malformed;
// fcs_ok tells whether the CRC matched.
bool wifi_decode(const Bytes& raw, WifiFrame& out, bool& fcs_ok);

// Header layout helpers.
bool wifi_has_addr3(const WifiFrame& f);   // false for CTS, ACK, RTS ...
bool wifi_has_addr4(const WifiFrame& f);   // ToDS and FromDS both set
bool wifi_has_qos(const WifiFrame& f);
int wifi_addr_count(const WifiFrame& f);   // number of addresses present (1..4)

// ---- the To DS / From DS address rules -------------------------------------
enum class WifiDir { IBSS, FROM_AP, TO_AP, WDS };

// Builds a data frame carrying `payload` (wrapped in LLC/SNAP with `ethertype`).
// `bssid` is the AP; `ra`/`ta` are only used for WDS (4 addresses).
WifiFrame wifi_make_data(WifiDir dir, const MacAddr& sa, const MacAddr& da, const MacAddr& bssid, const Bytes& payload,
                         uint16_t seq, uint16_t ethertype = 0x88B5, const MacAddr& ra = {}, const MacAddr& ta = {});
// Reads the logical addresses back out of a parsed frame, whatever the direction.
MacAddr wifi_dest(const WifiFrame& f);       // final destination (DA)
MacAddr wifi_source(const WifiFrame& f);     // original source (SA)
MacAddr wifi_bssid(const WifiFrame& f);      // zeros for WDS and control frames
WifiDir wifi_direction(const WifiFrame& f);
const char* wifi_dir_name(WifiDir d);

// ---- control and management builders ----------------------------------------
WifiFrame wifi_make_rts(const MacAddr& ra, const MacAddr& ta, uint16_t duration_us);
WifiFrame wifi_make_cts(const MacAddr& ra, uint16_t duration_us);
WifiFrame wifi_make_ack(const MacAddr& ra);

// Information element list: (id, data). SSID = 0, Supported Rates = 1, DS Parameter Set = 3.
using WifiIes = std::vector<std::pair<uint8_t, Bytes>>;
Bytes wifi_encode_ies(const WifiIes& ies);
WifiIes wifi_parse_ies(const Bytes& b, size_t offset);

WifiFrame wifi_make_beacon(const MacAddr& bssid, const std::string& ssid, uint8_t channel, uint64_t timestamp_us, uint16_t seq);
WifiFrame wifi_make_probe_req(const MacAddr& sta, const std::string& ssid, uint16_t seq);
WifiFrame wifi_make_probe_resp(const MacAddr& sta, const MacAddr& bssid, const std::string& ssid, uint8_t channel, uint16_t seq);
WifiFrame wifi_make_auth(const MacAddr& dst, const MacAddr& src, const MacAddr& bssid, uint16_t auth_seq, uint16_t status, uint16_t seq);
WifiFrame wifi_make_assoc_req(const MacAddr& sta, const MacAddr& bssid, const std::string& ssid, uint16_t seq);
WifiFrame wifi_make_assoc_resp(const MacAddr& sta, const MacAddr& bssid, uint16_t status, uint16_t aid, uint16_t seq);

// One-line description: "Data  STA -> AP  ToDS  seq 3  A1=... ".
std::string wifi_summary(const WifiFrame& f);
std::string wifi_subtype_name(WifiType t, uint8_t subtype);

} // namespace netproto::mac
