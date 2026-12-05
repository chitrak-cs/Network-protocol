// ============================================================================
// pcap.cpp - libpcap file format (magic 0xa1b2c3d4, version 2.4)
// ============================================================================

#include "netproto/core/pcap.hpp"

#include <filesystem>

namespace netproto {

namespace {
// The pcap header is written in host byte order; readers detect it from the magic.
template <typename T>
void put(std::FILE* f, T v) { std::fwrite(&v, sizeof(v), 1, f); }
}

PcapWriter::PcapWriter(const std::string& path, LinkType type) : path_(path) {
    std::error_code ec;
    std::filesystem::path parent = std::filesystem::path(path).parent_path();
    if (!parent.empty()) std::filesystem::create_directories(parent, ec);
    f_ = std::fopen(path.c_str(), "wb");
    if (!f_) return;
    put<uint32_t>(f_, 0xa1b2c3d4);   // magic, microsecond timestamps
    put<uint16_t>(f_, 2);            // version major
    put<uint16_t>(f_, 4);            // version minor
    put<int32_t>(f_, 0);             // timezone offset
    put<uint32_t>(f_, 0);            // timestamp accuracy
    put<uint32_t>(f_, 65535);        // snap length
    put<uint32_t>(f_, static_cast<uint32_t>(type));
}

PcapWriter::~PcapWriter() {
    if (f_) std::fclose(f_);
}

void PcapWriter::write(const Bytes& frame, double time_s) { write(frame.data(), frame.size(), time_s); }

void PcapWriter::write(const uint8_t* p, size_t n, double time_s) {
    if (!f_) return;
    if (time_s < 0) time_s = 0;
    uint32_t sec = static_cast<uint32_t>(time_s);
    uint32_t usec = static_cast<uint32_t>((time_s - sec) * 1e6);
    put<uint32_t>(f_, sec);
    put<uint32_t>(f_, usec);
    put<uint32_t>(f_, static_cast<uint32_t>(n));
    put<uint32_t>(f_, static_cast<uint32_t>(n));
    std::fwrite(p, 1, n, f_);
    ++count_;
}

} // namespace netproto
