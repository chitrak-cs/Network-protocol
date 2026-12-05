#pragma once
// ============================================================================
// errordetect.hpp - error detection and correction codes of the data link layer
//
//   * parity bit (even/odd) and two-dimensional parity (detects and locates a
//     single flipped bit, so it can correct it)
//   * Internet checksum (RFC 1071), re-exported from core for the comparison
//   * CRC-8, CRC-16 (CCITT-FALSE, ARC, X-25 = the HDLC/PPP FCS) and CRC-32
//     (IEEE 802.3), all from one generic bitwise engine (Rocksoft model)
//   * Hamming(7,4): corrects every single-bit error in a 7-bit codeword
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <cstdint>
#include <string>

namespace netproto::link {

// ---- parity ----------------------------------------------------------------
// Parity bit over all bits of `data`: even parity makes the total number of 1s even.
bool parity_bit(const Bytes& data, bool odd = false);

// 2-D parity: one parity bit per byte (row) and one parity byte over the columns.
struct Parity2D {
    Bytes row;       // row[i] is 0/1: parity of data[i]
    uint8_t col = 0; // bit k = parity of bit k over all bytes
};
Parity2D parity_2d(const Bytes& data);

enum class Parity2DResult { OK, CORRECTED, DETECTED };
// Checks `data` against the stored parities. A single flipped data bit shows up as one
// bad row and one bad column: its position is repaired in place (CORRECTED). Other
// patterns that break parity are DETECTED only.
Parity2DResult parity_2d_check(Bytes& data, const Parity2D& p);

// ---- CRC (Rocksoft parameter model) ------------------------------------------
struct CrcSpec {
    const char* name;
    int width;        // 8, 16 or 32
    uint32_t poly;    // normal (MSB-first) form
    uint32_t init;
    bool refin, refout;
    uint32_t xorout;
    uint32_t check;   // result for the ASCII string "123456789"
};

extern const CrcSpec CRC8, CRC16_CCITT_FALSE, CRC16_ARC, CRC16_X25, CRC32_IEEE;
const CrcSpec* const* all_crcs(size_t& count);

uint32_t crc_compute(const CrcSpec& spec, const uint8_t* p, size_t n);
inline uint32_t crc_compute(const CrcSpec& spec, const Bytes& b) { return crc_compute(spec, b.data(), b.size()); }

// ---- Hamming(7,4) -------------------------------------------------------------
// Codeword bit i (0..6, LSB first) is "position" i+1. Positions 1, 2 and 4 hold parity,
// positions 3, 5, 6, 7 hold the data bits d0..d3. The XOR of the positions of all set
// bits is the syndrome: 0 when intact, otherwise the position of the flipped bit.
uint8_t hamming74_encode(uint8_t nibble);
struct Hamming74Result {
    uint8_t nibble;      // decoded (and corrected) data
    int error_pos;       // 0 = none, else 1..7 = position that was repaired
};
Hamming74Result hamming74_decode(uint8_t codeword);

// Whole bytes: each byte becomes two codewords.
Bytes hamming74_encode_bytes(const Bytes& data);
Bytes hamming74_decode_bytes(const Bytes& coded, int* corrected = nullptr);

// "0110 1001" style rendering of a byte string, for demos.
std::string bits_string(const Bytes& data);

} // namespace netproto::link
