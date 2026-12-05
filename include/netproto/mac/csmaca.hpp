#pragma once
// ============================================================================
// csmaca.hpp - CSMA/CA, the IEEE 802.11 DCF (Distributed Coordination Function)
//
// Radios cannot listen while they talk, so collisions cannot be detected;
// 802.11 avoids them and acknowledges every unicast frame instead:
//   - wait until the medium has been idle for DIFS, then count down a random
//     backoff in slots (frozen while the medium is busy)
//   - DATA, then SIFS, then ACK. No ACK: double the contention window
//     (CWmin 31 .. CWmax 1023) and try again, up to 7 retries
//   - optional RTS/CTS: a short RTS/CTS exchange first reserves the medium; every
//     station that hears either frame sets its NAV (virtual carrier sense) for
//     the duration written in the frame, so a hidden terminal that cannot hear
//     the sender still hears the receiver's CTS and keeps quiet
// Timing constants are those of 802.11b (slot 20 us, SIFS 10 us, DIFS 50 us).
// ============================================================================

#include <cstdint>
#include <vector>

namespace netproto::mac {

enum class CaTopology {
    FULLY_CONNECTED,   // everybody hears everybody
    HIDDEN,            // senders form two groups that cannot hear each other, both reach the receiver
};

struct CsmacaConfig {
    CaTopology topology = CaTopology::FULLY_CONNECTED;
    int senders = 4;            // saturated senders, all sending to node 0
    bool rts_cts = false;
    int payload = 1000;         // bytes of data per frame
    double duration_s = 2.0;
    int cw_min = 31;
    int cw_max = 1023;
    int retry_limit = 7;
    uint64_t seed = 1;
    bool trace = false;
};

struct CsmacaStats {
    uint64_t delivered = 0;        // frames acknowledged
    uint64_t dropped = 0;          // gave up after the retry limit
    uint64_t data_lost = 0;        // DATA frames corrupted at the receiver (collision)
    uint64_t rts_lost = 0;         // RTS frames corrupted at the receiver
    uint64_t cts_timeouts = 0;
    uint64_t ack_timeouts = 0;
    double throughput_mbps = 0;    // payload bits delivered per second
    double airtime_wasted = 0;     // fraction of time spent in frames that were lost
    std::vector<uint64_t> per_sender;
};

CsmacaStats run_csmaca(const CsmacaConfig& cfg);

// 802.11b timing helpers (microseconds), exposed for the demo and the tests.
int ca_frame_time_us(int bytes, double rate_mbps);   // PLCP preamble + header (192 us) + bits/rate
constexpr int CA_SLOT_US = 20;
constexpr int CA_SIFS_US = 10;
constexpr int CA_DIFS_US = CA_SIFS_US + 2 * CA_SLOT_US;

} // namespace netproto::mac
