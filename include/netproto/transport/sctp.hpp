#pragma once
// ============================================================================
// sctp.hpp - Stream Control Transmission Protocol (RFC 9260, formerly RFC 4960)
//
// Common header (12 bytes):  source port | destination port | verification tag | CRC32c
// then chunks, each:         type (1) | flags (1) | length (2) | value ... | padding to 4 bytes
//
//   INIT, INIT-ACK, COOKIE-ECHO, COOKIE-ACK   the four-way handshake
//   DATA (TSN, stream id, stream sequence number SSN, payload protocol id)
//   SACK (cumulative TSN ack, a_rwnd, gap ack blocks, duplicate TSNs)
//   SHUTDOWN, SHUTDOWN-ACK, SHUTDOWN-COMPLETE
//
// Why SCTP exists next to TCP: messages are kept apart (framing), one association
// carries several independent streams (a lost chunk blocks only its own stream),
// and the server stays stateless until the client proves its address by echoing
// the cookie (no SYN-flood state). The checksum is CRC32c, not the Internet checksum.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <functional>
#include <set>
#include <string>
#include <vector>

namespace netproto::transport {

uint32_t crc32c(const uint8_t* p, size_t n);
inline uint32_t crc32c(const Bytes& b) { return crc32c(b.data(), b.size()); }

namespace sctp {
constexpr uint8_t DATA = 0, INIT = 1, INIT_ACK = 2, SACK = 3, SHUTDOWN = 7, SHUTDOWN_ACK = 8,
                  COOKIE_ECHO = 10, COOKIE_ACK = 11, SHUTDOWN_COMPLETE = 14;
constexpr uint8_t DATA_E = 0x01, DATA_B = 0x02, DATA_U = 0x04;   // end, beginning, unordered flags
constexpr uint16_t PARAM_STATE_COOKIE = 7;
}

const char* sctp_chunk_name(uint8_t type);

struct SctpChunk {
    uint8_t type = 0;
    uint8_t flags = 0;
    Bytes value;               // chunk value (without the 4-byte chunk header)
};

struct SctpPacket {
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint32_t vtag = 0;         // verification tag
    std::vector<SctpChunk> chunks;
};

// The CRC32c goes into the checksum field with its bytes in little-endian order
// (as Linux and Wireshark do), computed with the field set to zero.
Bytes encode_sctp(const SctpPacket& p);
bool decode_sctp(const Bytes& wire, SctpPacket& out, std::string* err = nullptr);

// ---- typed chunks ---------------------------------------------------------------
struct InitChunk {
    uint32_t init_tag = 0;         // the tag the peer must put in its packets' vtag
    uint32_t a_rwnd = 0;
    uint16_t out_streams = 0;
    uint16_t in_streams = 0;
    uint32_t initial_tsn = 0;
    Bytes cookie;                  // only in INIT-ACK (State Cookie parameter)
};
SctpChunk make_init(const InitChunk& c, bool ack);
bool parse_init(const SctpChunk& ch, InitChunk& out);

struct DataChunk {
    uint8_t flags = sctp::DATA_B | sctp::DATA_E;   // whole message in one chunk
    uint32_t tsn = 0;
    uint16_t stream_id = 0;
    uint16_t ssn = 0;
    uint32_t ppid = 0;
    Bytes data;
};
SctpChunk make_data(const DataChunk& c);
bool parse_data(const SctpChunk& ch, DataChunk& out);

struct SackChunk {
    uint32_t cum_tsn = 0;
    uint32_t a_rwnd = 0;
    std::vector<std::pair<uint16_t, uint16_t>> gaps;   // [start,end] offsets from cum_tsn (inclusive)
    std::vector<uint32_t> dup_tsns;
};
SctpChunk make_sack(const SackChunk& c);
bool parse_sack(const SctpChunk& ch, SackChunk& out);

SctpChunk make_cookie_echo(const Bytes& cookie);
SctpChunk make_simple(uint8_t type);                       // COOKIE-ACK, SHUTDOWN-ACK, SHUTDOWN-COMPLETE
SctpChunk make_shutdown(uint32_t cum_tsn);

// One-line description of a packet, e.g. "DATA(tsn=1000 sid=1 ssn=0)".
std::string describe_sctp(const SctpPacket& p);

// ---- simulation -------------------------------------------------------------------
struct SctpSimConfig {
    int streams = 3;
    int messages = 12;                  // message i goes to stream i % streams
    double msg_interval_ms = 2.0;       // the application writes one message every 2 ms
    double bw_mbps = 10.0;
    double delay_ms = 20.0;
    double loss = 0.0;                  // random loss of DATA packets
    std::set<int> drop_messages = {1};  // message indexes whose first DATA packet is lost
    uint64_t seed = 1;
    bool trace = false;
    std::string pcap_path;
    std::function<void(const std::string& kind, double t, const std::string& line)> on_event;
};

struct SctpDelivery {
    int msg = 0;                        // message index
    uint16_t stream = 0;
    uint16_t ssn = 0;
    uint32_t tsn = 0;
    double arrival = 0;                 // first time the chunk reached the receiver
    double sctp_delivered = 0;          // delivered to the application: per-stream order
    double tcp_like_delivered = 0;      // what one ordered byte stream would have done: TSN order
    bool retransmitted = false;
    std::string text;
};

struct SctpSimResult {
    bool handshake_ok = false;
    bool shutdown_ok = false;
    bool cookie_checked = false;        // server rebuilt and verified the cookie MAC
    double t_established = 0;
    double t_end = 0;
    std::vector<SctpDelivery> deliveries;
    int retransmissions = 0, fast_retransmits = 0, timeouts = 0, packets_sent = 0, packets_lost = 0;
    size_t pcap_packets = 0;
    std::string pcap_path;
};

SctpSimResult run_sctp_sim(const SctpSimConfig& cfg);

} // namespace netproto::transport
