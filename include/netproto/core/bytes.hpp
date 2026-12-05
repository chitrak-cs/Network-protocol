#pragma once
// ============================================================================
// bytes.hpp - byte buffers in network byte order (big-endian)
//
// Every protocol in this project builds its wire format with ByteWriter and
// parses it with ByteReader. Neither casts structs onto raw memory, so there are
// no padding or alignment surprises and the byte order is always explicit.
// ============================================================================

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace netproto {

using Bytes = std::vector<uint8_t>;

// ----------------------------------------------------------------------------
// ByteWriter: appends big-endian fields to a growing buffer.
// ----------------------------------------------------------------------------
class ByteWriter {
public:
    ByteWriter() = default;
    explicit ByteWriter(size_t reserve) { buf_.reserve(reserve); }

    ByteWriter& u8(uint8_t v) { buf_.push_back(v); return *this; }
    ByteWriter& u16(uint16_t v) { u8(uint8_t(v >> 8)); return u8(uint8_t(v)); }
    ByteWriter& u32(uint32_t v) { u16(uint16_t(v >> 16)); return u16(uint16_t(v)); }
    ByteWriter& u64(uint64_t v) { u32(uint32_t(v >> 32)); return u32(uint32_t(v)); }
    ByteWriter& bytes(const uint8_t* p, size_t n) { buf_.insert(buf_.end(), p, p + n); return *this; }
    ByteWriter& bytes(const Bytes& b) { return bytes(b.data(), b.size()); }
    ByteWriter& str(const std::string& s) { return bytes(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
    ByteWriter& zeros(size_t n) { buf_.insert(buf_.end(), n, 0); return *this; }

    // Overwrites a field that was written earlier (lengths, checksums).
    void patch_u8(size_t off, uint8_t v) { buf_.at(off) = v; }
    void patch_u16(size_t off, uint16_t v) { buf_.at(off) = uint8_t(v >> 8); buf_.at(off + 1) = uint8_t(v); }
    void patch_u32(size_t off, uint32_t v) { patch_u16(off, uint16_t(v >> 16)); patch_u16(off + 2, uint16_t(v)); }

    size_t size() const { return buf_.size(); }
    const Bytes& data() const { return buf_; }
    Bytes take() { return std::move(buf_); }

private:
    Bytes buf_;
};

// ----------------------------------------------------------------------------
// ByteReader: reads big-endian fields. Reading past the end does not throw; it
// returns 0 and clears ok(), so a parser checks ok() once at the end.
// ----------------------------------------------------------------------------
class ByteReader {
public:
    ByteReader(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    explicit ByteReader(const Bytes& b) : p_(b.data()), n_(b.size()) {}

    uint8_t u8() { if (!need(1)) return 0; return p_[pos_++]; }
    uint16_t u16() { if (!need(2)) return 0; uint16_t v = uint16_t(p_[pos_] << 8 | p_[pos_ + 1]); pos_ += 2; return v; }
    uint32_t u32() { uint32_t hi = u16(); return (hi << 16) | u16(); }
    uint64_t u64() { uint64_t hi = u32(); return (hi << 32) | u32(); }
    Bytes bytes(size_t n) { if (!need(n)) return {}; Bytes b(p_ + pos_, p_ + pos_ + n); pos_ += n; return b; }
    std::string str(size_t n) { Bytes b = bytes(n); return std::string(b.begin(), b.end()); }
    void skip(size_t n) { if (need(n)) pos_ += n; }
    void seek(size_t pos) { if (pos <= n_) pos_ = pos; else ok_ = false; }

    size_t pos() const { return pos_; }
    size_t size() const { return n_; }
    size_t remaining() const { return n_ - pos_; }
    const uint8_t* cursor() const { return p_ + pos_; }
    const uint8_t* base() const { return p_; }
    bool ok() const { return ok_; }

private:
    bool need(size_t k) { if (pos_ + k > n_) { ok_ = false; pos_ = n_; return false; } return true; }
    const uint8_t* p_;
    size_t n_;
    size_t pos_ = 0;
    bool ok_ = true;
};

// ----------------------------------------------------------------------------
// Addresses. Ipv4Addr is a host-order uint32_t so arithmetic (masks, ranges)
// reads naturally; ByteWriter::u32 puts it on the wire in network order.
// ----------------------------------------------------------------------------
using MacAddr = std::array<uint8_t, 6>;
using Ipv4Addr = uint32_t;

constexpr MacAddr MAC_BROADCAST{0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

std::string mac_to_string(const MacAddr& mac);
bool parse_mac(const std::string& s, MacAddr& out);
MacAddr make_mac(uint32_t id);            // 02:00:00:xx:xx:xx, locally administered

std::string ipv4_to_string(Ipv4Addr a);
bool parse_ipv4(const std::string& s, Ipv4Addr& out);
Ipv4Addr ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d);

// Offset | 16 hex bytes | printable ASCII
std::string hex_dump(const uint8_t* p, size_t n, const std::string& indent = "  ");
inline std::string hex_dump(const Bytes& b, const std::string& indent = "  ") { return hex_dump(b.data(), b.size(), indent); }
std::string to_hex(const uint8_t* p, size_t n);   // "0a1b2c"
inline std::string to_hex(const Bytes& b) { return to_hex(b.data(), b.size()); }

inline Bytes to_bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
inline std::string to_string(const Bytes& b) { return std::string(b.begin(), b.end()); }

} // namespace netproto
