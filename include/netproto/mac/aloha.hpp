#pragma once
// ============================================================================
// aloha.hpp - pure and slotted ALOHA (Abramson, University of Hawaii, 1970)
//
// Infinite population of stations; new frames plus retransmissions form a
// Poisson process of G attempts per frame time. Time unit = one frame time.
//
//   pure ALOHA    : a frame is lost if any other frame starts within +-1 frame
//                   time, vulnerable period 2  ->  S = G * e^(-2G), max 0.184 at G=0.5
//   slotted ALOHA : frames start only on slot boundaries, vulnerable period 1
//                   ->  S = G * e^(-G), max 0.368 at G=1
// ============================================================================

#include <cstdint>

namespace netproto::mac {

struct AlohaConfig {
    bool slotted = false;
    double G = 1.0;           // offered load: attempts per frame time
    double duration = 20000;  // simulated length in frame times
    uint64_t seed = 1;
};

struct AlohaResult {
    double G = 0;         // measured attempts per frame time
    double S = 0;         // measured throughput (successful frames per frame time)
    uint64_t attempts = 0;
    uint64_t successes = 0;
    uint64_t collided = 0;
};

AlohaResult run_aloha(const AlohaConfig& cfg);

// Textbook throughput for load G.
double aloha_theory(bool slotted, double G);

} // namespace netproto::mac
