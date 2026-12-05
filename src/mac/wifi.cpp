// ============================================================================
// wifi.cpp - IEEE 802.11 frame encoder / decoder (see wifi.hpp)
// ============================================================================

#include "netproto/mac/wifi.hpp"

#include "netproto/core/checksum.hpp"

namespace netproto::mac {

namespace {

void put16(Bytes& b, uint16_t v) { b.push_back(uint8_t(v)); b.push_back(uint8_t(v >> 8)); }
void put32(Bytes& b, uint32_t v) { put16(b, uint16_t(v)); put16(b, uint16_t(v >> 16)); }
void put_mac(Bytes& b, const MacAddr& m) { b.insert(b.end(), m.begin(), m.end()); }
uint16_t get16(ByteReader& r) { uint16_t lo = r.u8(); return uint16_t(lo | (r.u8() << 8)); }
MacAddr get_mac(ByteReader& r) {
    MacAddr m{};
    for (auto& x : m) x = r.u8();
    return m;
}

bool is_ctrl_2addr(uint8_t st) { return st == wifi_subtype::PS_POLL || st == wifi_subtype::RTS || st == wifi_subtype::CF_END; }

Bytes ssid_bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
const Bytes RATES{0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24};   // 1 2 5.5 11 6 9 12 18 Mb/s (0x80 = basic)

void fixed_header(WifiFrame& f, WifiType t, uint8_t st, const MacAddr& a1, const MacAddr& a2, const MacAddr& a3, uint16_t seq) {
    f.type = t;
    f.subtype = st;
    f.addr1 = a1;
    f.addr2 = a2;
    f.addr3 = a3;
    f.seq_num = seq & 0x0fff;
}

} // namespace

bool wifi_has_addr3(const WifiFrame& f) { return f.type != WifiType::CTRL; }
bool wifi_has_addr4(const WifiFrame& f) { return f.type != WifiType::CTRL && f.to_ds && f.from_ds; }
bool wifi_has_qos(const WifiFrame& f) { return f.type == WifiType::DATA && (f.subtype & 0x8); }
int wifi_addr_count(const WifiFrame& f) {
    if (f.type == WifiType::CTRL) return is_ctrl_2addr(f.subtype) ? 2 : 1;
    return wifi_has_addr4(f) ? 4 : 3;
}

Bytes wifi_encode(const WifiFrame& f, bool with_fcs) {
    Bytes b;
    b.push_back(uint8_t((f.version & 3) | (uint8_t(f.type) << 2) | (f.subtype << 4)));
    b.push_back(uint8_t((f.to_ds ? 1 : 0) | (f.from_ds ? 2 : 0) | (f.more_frag ? 4 : 0) | (f.retry ? 8 : 0) |
                        (f.pwr_mgmt ? 16 : 0) | (f.more_data ? 32 : 0) | (f.protected_frame ? 64 : 0) | (f.order ? 128 : 0)));
    put16(b, f.duration);
    put_mac(b, f.addr1);
    if (wifi_addr_count(f) >= 2) put_mac(b, f.addr2);
    if (f.type != WifiType::CTRL) {
        put_mac(b, f.addr3);
        put16(b, uint16_t((f.seq_num << 4) | (f.frag_num & 0xf)));
        if (wifi_has_addr4(f)) put_mac(b, f.addr4);
        if (wifi_has_qos(f)) put16(b, f.qos);
    }
    b.insert(b.end(), f.body.begin(), f.body.end());
    if (with_fcs) put32(b, crc32_ieee(b));   // CRC-32 sent least significant byte first
    return b;
}

bool wifi_decode(const Bytes& raw, WifiFrame& f, bool& fcs_ok) {
    if (raw.size() < 10 + 4) return false;
    size_t body_end = raw.size() - 4;
    uint32_t want = uint32_t(raw[body_end]) | uint32_t(raw[body_end + 1]) << 8 | uint32_t(raw[body_end + 2]) << 16 |
                    uint32_t(raw[body_end + 3]) << 24;
    fcs_ok = crc32_ieee(raw.data(), body_end) == want;
    ByteReader r(raw.data(), body_end);
    f = WifiFrame{};
    uint8_t b0 = r.u8(), b1 = r.u8();
    f.version = b0 & 3;
    f.type = WifiType((b0 >> 2) & 3);
    f.subtype = uint8_t(b0 >> 4);
    f.to_ds = b1 & 1;
    f.from_ds = b1 & 2;
    f.more_frag = b1 & 4;
    f.retry = b1 & 8;
    f.pwr_mgmt = b1 & 16;
    f.more_data = b1 & 32;
    f.protected_frame = b1 & 64;
    f.order = b1 & 128;
    f.duration = get16(r);
    f.addr1 = get_mac(r);
    if (f.type == WifiType::CTRL) {
        if (wifi_addr_count(f) >= 2) f.addr2 = get_mac(r);
    } else {
        f.addr2 = get_mac(r);
        f.addr3 = get_mac(r);
        uint16_t sc = get16(r);
        f.seq_num = sc >> 4;
        f.frag_num = sc & 0xf;
        if (wifi_has_addr4(f)) f.addr4 = get_mac(r);
        if (wifi_has_qos(f)) f.qos = get16(r);
    }
    if (!r.ok()) return false;
    f.body = r.bytes(r.remaining());
    return true;
}

// ---- address rules ------------------------------------------------------------
WifiFrame wifi_make_data(WifiDir dir, const MacAddr& sa, const MacAddr& da, const MacAddr& bssid, const Bytes& payload,
                         uint16_t seq, uint16_t ethertype, const MacAddr& ra, const MacAddr& ta) {
    WifiFrame f;
    f.type = WifiType::DATA;
    f.subtype = wifi_subtype::DATA;
    f.seq_num = seq & 0x0fff;
    switch (dir) {
    case WifiDir::IBSS: f.addr1 = da; f.addr2 = sa; f.addr3 = bssid; break;
    case WifiDir::FROM_AP: f.from_ds = true; f.addr1 = da; f.addr2 = bssid; f.addr3 = sa; break;
    case WifiDir::TO_AP: f.to_ds = true; f.addr1 = bssid; f.addr2 = sa; f.addr3 = da; break;
    case WifiDir::WDS: f.to_ds = f.from_ds = true; f.addr1 = ra; f.addr2 = ta; f.addr3 = da; f.addr4 = sa; break;
    }
    // LLC/SNAP header: DSAP AA, SSAP AA, control 03, OUI 000000, ethertype.
    f.body = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, uint8_t(ethertype >> 8), uint8_t(ethertype)};
    f.body.insert(f.body.end(), payload.begin(), payload.end());
    return f;
}

WifiDir wifi_direction(const WifiFrame& f) {
    if (f.to_ds && f.from_ds) return WifiDir::WDS;
    if (f.to_ds) return WifiDir::TO_AP;
    if (f.from_ds) return WifiDir::FROM_AP;
    return WifiDir::IBSS;
}

const char* wifi_dir_name(WifiDir d) {
    switch (d) {
    case WifiDir::IBSS: return "ToDS=0 FromDS=0";
    case WifiDir::FROM_AP: return "ToDS=0 FromDS=1";
    case WifiDir::TO_AP: return "ToDS=1 FromDS=0";
    case WifiDir::WDS: return "ToDS=1 FromDS=1";
    }
    return "?";
}

MacAddr wifi_dest(const WifiFrame& f) {
    switch (wifi_direction(f)) {
    case WifiDir::IBSS: case WifiDir::FROM_AP: return f.addr1;
    case WifiDir::TO_AP: case WifiDir::WDS: return f.addr3;
    }
    return {};
}

MacAddr wifi_source(const WifiFrame& f) {
    switch (wifi_direction(f)) {
    case WifiDir::IBSS: case WifiDir::TO_AP: return f.addr2;
    case WifiDir::FROM_AP: return f.addr3;
    case WifiDir::WDS: return f.addr4;
    }
    return {};
}

MacAddr wifi_bssid(const WifiFrame& f) {
    if (f.type == WifiType::CTRL) return {};
    switch (wifi_direction(f)) {
    case WifiDir::IBSS: return f.addr3;
    case WifiDir::FROM_AP: return f.addr2;
    case WifiDir::TO_AP: return f.addr1;
    case WifiDir::WDS: return {};
    }
    return {};
}

// ---- control frames -------------------------------------------------------------
WifiFrame wifi_make_rts(const MacAddr& ra, const MacAddr& ta, uint16_t duration_us) {
    WifiFrame f;
    f.type = WifiType::CTRL;
    f.subtype = wifi_subtype::RTS;
    f.duration = duration_us;
    f.addr1 = ra;
    f.addr2 = ta;
    return f;
}

WifiFrame wifi_make_cts(const MacAddr& ra, uint16_t duration_us) {
    WifiFrame f;
    f.type = WifiType::CTRL;
    f.subtype = wifi_subtype::CTS;
    f.duration = duration_us;
    f.addr1 = ra;
    return f;
}

WifiFrame wifi_make_ack(const MacAddr& ra) {
    WifiFrame f;
    f.type = WifiType::CTRL;
    f.subtype = wifi_subtype::ACK;
    f.addr1 = ra;
    return f;
}

// ---- management frames ----------------------------------------------------------
Bytes wifi_encode_ies(const WifiIes& ies) {
    Bytes b;
    for (const auto& ie : ies) {
        b.push_back(ie.first);
        b.push_back(uint8_t(ie.second.size()));
        b.insert(b.end(), ie.second.begin(), ie.second.end());
    }
    return b;
}

WifiIes wifi_parse_ies(const Bytes& b, size_t off) {
    WifiIes v;
    while (off + 2 <= b.size()) {
        uint8_t id = b[off], len = b[off + 1];
        if (off + 2 + len > b.size()) break;
        v.push_back({id, Bytes(b.begin() + long(off) + 2, b.begin() + long(off) + 2 + len)});
        off += 2 + size_t(len);
    }
    return v;
}

WifiFrame wifi_make_beacon(const MacAddr& bssid, const std::string& ssid, uint8_t channel, uint64_t ts_us, uint16_t seq) {
    WifiFrame f;
    fixed_header(f, WifiType::MGMT, wifi_subtype::BEACON, MAC_BROADCAST, bssid, bssid, seq);
    for (int i = 0; i < 8; ++i) f.body.push_back(uint8_t(ts_us >> (8 * i)));   // timestamp
    put16(f.body, 100);                                                        // beacon interval, 100 TU = 102.4 ms
    put16(f.body, 0x0401);                                                     // capability: ESS + short slot
    Bytes ies = wifi_encode_ies({{0, ssid_bytes(ssid)}, {1, RATES}, {3, {channel}}});
    f.body.insert(f.body.end(), ies.begin(), ies.end());
    return f;
}

WifiFrame wifi_make_probe_req(const MacAddr& sta, const std::string& ssid, uint16_t seq) {
    WifiFrame f;
    fixed_header(f, WifiType::MGMT, wifi_subtype::PROBE_REQ, MAC_BROADCAST, sta, MAC_BROADCAST, seq);
    f.body = wifi_encode_ies({{0, ssid_bytes(ssid)}, {1, RATES}});
    return f;
}

WifiFrame wifi_make_probe_resp(const MacAddr& sta, const MacAddr& bssid, const std::string& ssid, uint8_t channel, uint16_t seq) {
    WifiFrame f = wifi_make_beacon(bssid, ssid, channel, 0, seq);
    f.subtype = wifi_subtype::PROBE_RESP;
    f.addr1 = sta;
    return f;
}

WifiFrame wifi_make_auth(const MacAddr& dst, const MacAddr& src, const MacAddr& bssid, uint16_t auth_seq, uint16_t status, uint16_t seq) {
    WifiFrame f;
    fixed_header(f, WifiType::MGMT, wifi_subtype::AUTH, dst, src, bssid, seq);
    put16(f.body, 0);          // algorithm: open system
    put16(f.body, auth_seq);
    put16(f.body, status);
    return f;
}

WifiFrame wifi_make_assoc_req(const MacAddr& sta, const MacAddr& bssid, const std::string& ssid, uint16_t seq) {
    WifiFrame f;
    fixed_header(f, WifiType::MGMT, wifi_subtype::ASSOC_REQ, bssid, sta, bssid, seq);
    put16(f.body, 0x0401);     // capability
    put16(f.body, 10);         // listen interval
    Bytes ies = wifi_encode_ies({{0, ssid_bytes(ssid)}, {1, RATES}});
    f.body.insert(f.body.end(), ies.begin(), ies.end());
    return f;
}

WifiFrame wifi_make_assoc_resp(const MacAddr& sta, const MacAddr& bssid, uint16_t status, uint16_t aid, uint16_t seq) {
    WifiFrame f;
    fixed_header(f, WifiType::MGMT, wifi_subtype::ASSOC_RESP, sta, bssid, bssid, seq);
    put16(f.body, 0x0401);
    put16(f.body, status);
    put16(f.body, uint16_t(0xc000 | aid));   // the two top bits of the AID field are always 1
    Bytes ies = wifi_encode_ies({{1, RATES}});
    f.body.insert(f.body.end(), ies.begin(), ies.end());
    return f;
}

std::string wifi_subtype_name(WifiType t, uint8_t st) {
    namespace s = wifi_subtype;
    switch (t) {
    case WifiType::MGMT:
        switch (st) {
        case s::ASSOC_REQ: return "Association Request";
        case s::ASSOC_RESP: return "Association Response";
        case s::PROBE_REQ: return "Probe Request";
        case s::PROBE_RESP: return "Probe Response";
        case s::BEACON: return "Beacon";
        case s::DISASSOC: return "Disassociation";
        case s::AUTH: return "Authentication";
        case s::DEAUTH: return "Deauthentication";
        }
        return "Management";
    case WifiType::CTRL:
        switch (st) {
        case s::PS_POLL: return "PS-Poll";
        case s::RTS: return "RTS";
        case s::CTS: return "CTS";
        case s::ACK: return "ACK";
        case s::CF_END: return "CF-End";
        }
        return "Control";
    case WifiType::DATA:
        switch (st) {
        case s::DATA: return "Data";
        case s::NULL_FUNC: return "Null";
        case s::QOS_DATA: return "QoS Data";
        }
        return "Data";
    }
    return "?";
}

std::string wifi_summary(const WifiFrame& f) {
    std::string s = wifi_subtype_name(f.type, f.subtype);
    s += "  A1=" + mac_to_string(f.addr1);
    if (wifi_addr_count(f) >= 2) s += " A2=" + mac_to_string(f.addr2);
    if (wifi_addr_count(f) >= 3) s += " A3=" + mac_to_string(f.addr3);
    if (wifi_has_addr4(f)) s += " A4=" + mac_to_string(f.addr4);
    if (f.type == WifiType::DATA) s += std::string("  [") + wifi_dir_name(wifi_direction(f)) + "]";
    if (f.type != WifiType::CTRL) s += "  seq " + std::to_string(f.seq_num);
    else if (f.duration) s += "  dur " + std::to_string(f.duration) + "us";
    return s;
}

} // namespace netproto::mac
