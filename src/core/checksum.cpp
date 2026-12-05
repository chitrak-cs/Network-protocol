// ============================================================================
// checksum.cpp - Internet checksum (RFC 1071) and CRC-32 (IEEE 802.3)
// ============================================================================

#include "netproto/core/checksum.hpp"

namespace netproto {

uint32_t checksum_add(uint32_t sum, const uint8_t* p, size_t n) {
    // Add 16-bit big-endian words; an odd trailing byte is padded with zero.
    size_t i = 0;
    for (; i + 1 < n; i += 2) sum += uint32_t(p[i] << 8 | p[i + 1]);
    if (i < n) sum += uint32_t(p[i] << 8);
    return sum;
}

uint16_t checksum_fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return uint16_t(~sum);
}

uint16_t pseudo_header_checksum(Ipv4Addr src, Ipv4Addr dst, uint8_t proto, const uint8_t* seg, size_t n) {
    ByteWriter ph(12);
    ph.u32(src).u32(dst).u8(0).u8(proto).u16(uint16_t(n));
    uint32_t sum = checksum_add(0, ph.data().data(), ph.size());
    return checksum_fold(checksum_add(sum, seg, n));
}

uint32_t crc32_ieee(const uint8_t* p, size_t n) {
    static uint32_t table[256];
    static bool ready = false;
    if (!ready) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
        ready = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) crc = table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

} // namespace netproto
