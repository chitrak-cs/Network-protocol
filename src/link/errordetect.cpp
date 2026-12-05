// ============================================================================
// errordetect.cpp - parity, CRC engine and Hamming(7,4)
// ============================================================================

#include "netproto/link/errordetect.hpp"

namespace netproto::link {

// ---- parity ----------------------------------------------------------------

static int popcount8(uint8_t v) {
    int n = 0;
    for (; v; v &= uint8_t(v - 1)) ++n;
    return n;
}

bool parity_bit(const Bytes& data, bool odd) {
    int ones = 0;
    for (uint8_t b : data) ones += popcount8(b);
    bool bit = (ones & 1) != 0;   // even parity: set the bit when the count of 1s is odd
    return odd ? !bit : bit;
}

Parity2D parity_2d(const Bytes& data) {
    Parity2D p;
    for (uint8_t b : data) {
        p.row.push_back(uint8_t(popcount8(b) & 1));
        p.col ^= b;
    }
    return p;
}

Parity2DResult parity_2d_check(Bytes& data, const Parity2D& p) {
    std::vector<size_t> bad_rows;
    for (size_t i = 0; i < data.size() && i < p.row.size(); ++i)
        if ((popcount8(data[i]) & 1) != p.row[i]) bad_rows.push_back(i);
    uint8_t col = 0;
    for (uint8_t b : data) col ^= b;
    uint8_t bad_cols = uint8_t(col ^ p.col);
    if (bad_rows.empty() && bad_cols == 0) return Parity2DResult::OK;
    if (bad_rows.size() == 1 && popcount8(bad_cols) == 1) {
        data[bad_rows[0]] ^= bad_cols;   // flip the bit at (row, column)
        return Parity2DResult::CORRECTED;
    }
    return Parity2DResult::DETECTED;
}

// ---- CRC -------------------------------------------------------------------

const CrcSpec CRC8{"CRC-8", 8, 0x07, 0x00, false, false, 0x00, 0xF4};
const CrcSpec CRC16_CCITT_FALSE{"CRC-16/CCITT-FALSE", 16, 0x1021, 0xFFFF, false, false, 0x0000, 0x29B1};
const CrcSpec CRC16_ARC{"CRC-16/ARC", 16, 0x8005, 0x0000, true, true, 0x0000, 0xBB3D};
const CrcSpec CRC16_X25{"CRC-16/X-25", 16, 0x1021, 0xFFFF, true, true, 0xFFFF, 0x906E};
const CrcSpec CRC32_IEEE{"CRC-32", 32, 0x04C11DB7, 0xFFFFFFFF, true, true, 0xFFFFFFFF, 0xCBF43926};

const CrcSpec* const* all_crcs(size_t& count) {
    static const CrcSpec* const list[] = {&CRC8, &CRC16_CCITT_FALSE, &CRC16_ARC, &CRC16_X25, &CRC32_IEEE};
    count = sizeof(list) / sizeof(list[0]);
    return list;
}

static uint32_t reflect(uint32_t v, int bits) {
    uint32_t r = 0;
    for (int i = 0; i < bits; ++i)
        if (v & (1u << i)) r |= 1u << (bits - 1 - i);
    return r;
}

// Long division of the message (times x^width) by the generator polynomial, one bit at a
// time: shift the register left, and whenever a 1 falls off the top, XOR in the polynomial.
uint32_t crc_compute(const CrcSpec& s, const uint8_t* p, size_t n) {
    const uint32_t mask = s.width == 32 ? 0xFFFFFFFFu : ((1u << s.width) - 1);
    const uint32_t top = 1u << (s.width - 1);
    uint32_t reg = s.init & mask;
    for (size_t i = 0; i < n; ++i) {
        uint32_t byte = s.refin ? reflect(p[i], 8) : p[i];
        reg ^= byte << (s.width - 8);
        for (int k = 0; k < 8; ++k) reg = (reg & top) ? ((reg << 1) ^ s.poly) : (reg << 1);
        reg &= mask;
    }
    if (s.refout) reg = reflect(reg, s.width);
    return (reg ^ s.xorout) & mask;
}

// ---- Hamming(7,4) ----------------------------------------------------------

static const int DATA_POS[4] = {3, 5, 6, 7};

uint8_t hamming74_encode(uint8_t nibble) {
    uint8_t cw = 0;
    int syn = 0;
    for (int i = 0; i < 4; ++i)
        if (nibble & (1u << i)) {
            cw |= uint8_t(1u << (DATA_POS[i] - 1));
            syn ^= DATA_POS[i];
        }
    // The parity bits are the bits of `syn`: they make the final syndrome zero.
    if (syn & 1) cw |= 1u << 0;   // position 1
    if (syn & 2) cw |= 1u << 1;   // position 2
    if (syn & 4) cw |= 1u << 3;   // position 4
    return cw;
}

Hamming74Result hamming74_decode(uint8_t cw) {
    int syn = 0;
    for (int pos = 1; pos <= 7; ++pos)
        if (cw & (1u << (pos - 1))) syn ^= pos;
    if (syn) cw ^= uint8_t(1u << (syn - 1));
    uint8_t nib = 0;
    for (int i = 0; i < 4; ++i)
        if (cw & (1u << (DATA_POS[i] - 1))) nib |= uint8_t(1u << i);
    return {nib, syn};
}

Bytes hamming74_encode_bytes(const Bytes& data) {
    Bytes out;
    for (uint8_t b : data) {
        out.push_back(hamming74_encode(b >> 4));
        out.push_back(hamming74_encode(b & 0x0f));
    }
    return out;
}

Bytes hamming74_decode_bytes(const Bytes& coded, int* corrected) {
    Bytes out;
    if (corrected) *corrected = 0;
    for (size_t i = 0; i + 1 < coded.size(); i += 2) {
        Hamming74Result hi = hamming74_decode(coded[i]), lo = hamming74_decode(coded[i + 1]);
        if (corrected) *corrected += (hi.error_pos != 0) + (lo.error_pos != 0);
        out.push_back(uint8_t(hi.nibble << 4 | lo.nibble));
    }
    return out;
}

std::string bits_string(const Bytes& data) {
    std::string s;
    for (size_t i = 0; i < data.size(); ++i) {
        if (i) s += ' ';
        for (int k = 7; k >= 0; --k) s += (data[i] >> k & 1) ? '1' : '0';
    }
    return s;
}

} // namespace netproto::link
