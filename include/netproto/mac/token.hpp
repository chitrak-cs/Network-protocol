#pragma once
// ============================================================================
// token.hpp - controlled access: token passing (IEEE 802.5 / FDDI style ring)
// and centralised polling
//
// No contention at all: only the station that holds the token (or has just been
// polled) may transmit, so there are no collisions, delay is bounded, and the
// price is overhead - the token walk (ring) or a poll and a reply (polling).
// Time unit = one frame transmission time.
//
// Mean delay for exhaustive service (a station empties its queue before
// passing the token), symmetric load, M/G/1 with vacations (Takagi):
//     W = lambda*T^2 / (2(1-rho)) + R(1 - rho/N) / (2(1-rho))
// where lambda is the total arrival rate, rho = lambda*T and R the total walk
// time of one cycle. Mean frame delay = W + T.
// ============================================================================

#include <cstdint>
#include <vector>

namespace netproto::mac {

enum class TokenScheme { RING, POLLING };

struct TokenConfig {
    TokenScheme scheme = TokenScheme::RING;
    int stations = 8;
    double load = 0.5;        // offered load: frames per frame time, summed over stations
    double hop = 0.05;        // ring: time to pass the token to the next station; polling: poll and reply each take this
    int frames_per_turn = 0;  // 0 = exhaustive (send until the queue is empty), k = at most k frames per visit
    double hot_factor = 1.0;  // station 0 generates this many times the load of the others
    double duration = 20000;  // frame times
    uint64_t seed = 1;
    bool trace = false;
};

struct TokenStats {
    double throughput = 0;               // frames per frame time
    double mean_delay = 0;               // arrival to end of transmission, frame times
    double max_delay = 0;
    double mean_cycle = 0;               // time between two visits to station 0
    uint64_t delivered = 0;
    std::vector<double> station_delay;   // mean delay per station
    std::vector<uint64_t> station_frames;
};

TokenStats run_token(const TokenConfig& cfg);

// Takagi formula above (exhaustive service, equal load); the cycle walk is stations*hop for a ring
// and 2*stations*hop for polling.
double token_theory_delay(const TokenConfig& cfg);

} // namespace netproto::mac
