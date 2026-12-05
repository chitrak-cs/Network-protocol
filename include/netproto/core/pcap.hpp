#pragma once
// ============================================================================
// pcap.hpp - writes classic libpcap capture files that Wireshark can open
//
// Simulated frames are written with their simulated timestamp, so a capture
// of a CSMA/CD run or a TCP transfer shows the real protocol timeline.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <cstdio>
#include <string>

namespace netproto {

enum class LinkType : uint32_t {
    ETHERNET = 1,       // Ethernet II / 802.3 (without FCS)
    IEEE802_11 = 105,   // 802.11 MAC frames
    RAW_IP = 101,       // raw IPv4/IPv6 packets, no link header
    USER0 = 147,        // private use: for formats Wireshark has no dissector for
};

class PcapWriter {
public:
    // Creates the parent folder if needed. ok() is false when the file could not be opened.
    PcapWriter(const std::string& path, LinkType type);
    ~PcapWriter();
    PcapWriter(const PcapWriter&) = delete;
    PcapWriter& operator=(const PcapWriter&) = delete;

    bool ok() const { return f_ != nullptr; }
    void write(const Bytes& frame, double time_s);
    void write(const uint8_t* p, size_t n, double time_s);
    size_t count() const { return count_; }
    const std::string& path() const { return path_; }

private:
    std::FILE* f_ = nullptr;
    std::string path_;
    size_t count_ = 0;
};

} // namespace netproto
