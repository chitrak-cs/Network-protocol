#pragma once
// ============================================================================
// csma.hpp - carrier sense multiple access: 1-persistent, non-persistent and
// p-persistent (Kleinrock & Tobagi 1975; Tanenbaum "Computer Networks" 4.2).
//
// A station listens before it talks. What it does when the channel is busy is
// the difference between the variants:
//   1-persistent   keep listening, send the instant the channel goes idle
//                  (probability 1) - two waiters always collide
//   non-persistent wait a random time, then listen again
//   p-persistent   on an idle slot send with probability p, else wait a slot
//
// There is no collision detection here: a collided frame is sent in full and
// the missing acknowledgement tells the sender. Time unit = one frame time;
// `a` is the one-way propagation delay in frame times (stations only hear a
// transmission `a` after it starts, which is what makes collisions possible).
// ============================================================================

#include <cstdint>
#include <string>

namespace netproto::mac {

enum class CsmaMode { ONE_PERSISTENT, NON_PERSISTENT, P_PERSISTENT };
std::string csma_mode_name(CsmaMode m);

struct CsmaConfig {
    CsmaMode mode = CsmaMode::ONE_PERSISTENT;
    int stations = 20;
    double load = 0.5;         // new frames per frame time, summed over all stations
    double a = 0.01;           // propagation delay / frame time
    double p = 0.1;            // p-persistent: transmit probability per idle slot (slot = a)
    double retry_mean = 5.0;   // mean random wait (frame times) after a collision
    double nonp_wait = 1.0;    // non-persistent: mean random wait when the channel is busy
    double duration = 5000;    // frame times
    uint64_t seed = 1;
};

struct CsmaResult {
    double S = 0;              // delivered frames per frame time (channel utilisation)
    double G = 0;              // attempts per frame time incl. retransmissions (non-persistent: every channel look-up)
    uint64_t attempts = 0, successes = 0, collisions = 0;
    double mean_delay = 0;     // arrival to delivery, frame times
};

CsmaResult run_csma(const CsmaConfig& cfg);

// Kleinrock-Tobagi throughput for 1-persistent and non-persistent CSMA (NaN for p-persistent).
double csma_theory(CsmaMode mode, double G, double a);

} // namespace netproto::mac
