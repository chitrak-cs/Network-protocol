// ============================================================================
// bytes.cpp - address formatting and hex dumps
// ============================================================================

#include "netproto/core/bytes.hpp"
#include "netproto/core/console.hpp"

#include <cstdio>
#include <iomanip>
#include <sstream>

namespace netproto {

std::string mac_to_string(const MacAddr& m) {
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

bool parse_mac(const std::string& s, MacAddr& out) {
    unsigned v[6];
    char tail;
    if (std::sscanf(s.c_str(), "%2x:%2x:%2x:%2x:%2x:%2x%c", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &tail) != 6)
        return false;
    for (int i = 0; i < 6; ++i) out[i] = uint8_t(v[i]);
    return true;
}

MacAddr make_mac(uint32_t id) {
    return {0x02, 0x00, 0x00, uint8_t(id >> 16), uint8_t(id >> 8), uint8_t(id)};
}

std::string ipv4_to_string(Ipv4Addr a) {
    return std::to_string(a >> 24) + "." + std::to_string((a >> 16) & 0xff) + "." +
           std::to_string((a >> 8) & 0xff) + "." + std::to_string(a & 0xff);
}

bool parse_ipv4(const std::string& s, Ipv4Addr& out) {
    unsigned v[4];
    char tail;
    if (std::sscanf(s.c_str(), "%u.%u.%u.%u%c", &v[0], &v[1], &v[2], &v[3], &tail) != 4) return false;
    for (unsigned x : v)
        if (x > 255) return false;
    out = ipv4(uint8_t(v[0]), uint8_t(v[1]), uint8_t(v[2]), uint8_t(v[3]));
    return true;
}

Ipv4Addr ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return (uint32_t(a) << 24) | (uint32_t(b) << 16) | (uint32_t(c) << 8) | d;
}

std::string to_hex(const uint8_t* p, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s += digits[p[i] >> 4];
        s += digits[p[i] & 0xf];
    }
    return s;
}

std::string hex_dump(const uint8_t* p, size_t n, const std::string& indent) {
    std::ostringstream oss;
    for (size_t i = 0; i < n; i += 16) {
        oss << indent << color::CYAN << std::hex << std::setw(4) << std::setfill('0') << i << color::RESET << "  ";
        for (size_t j = 0; j < 16; ++j) {
            if (i + j < n) oss << std::hex << std::setw(2) << std::setfill('0') << int(p[i + j]) << ' ';
            else oss << "   ";
            if (j == 7) oss << ' ';
        }
        oss << " |" << color::YELLOW;
        for (size_t j = 0; j < 16 && i + j < n; ++j) {
            char c = char(p[i + j]);
            oss << ((c >= 32 && c <= 126) ? c : '.');
        }
        oss << color::RESET << "|\n";
    }
    return oss.str();
}

} // namespace netproto
