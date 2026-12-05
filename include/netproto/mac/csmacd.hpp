#pragma once
// ============================================================================
// csmacd.hpp - CSMA/CD with binary exponential backoff (IEEE 802.3, classic
// 10 Mb/s shared Ethernet)
//
//  1. Listen. Wait until the medium has been idle for the 96-bit inter-frame gap.
//  2. Transmit while listening. If another station's signal arrives, a collision
//     is detected: stop, send a 32-bit jam so everyone notices, and abort.
//  3. After the n-th collision of one frame wait r slot times, r uniform in
//     [0, 2^min(n,10) - 1]  (binary exponential backoff). A slot is 512 bit
//     times (51.2 us), which is 2x the worst-case propagation delay.
//  4. Give up after 16 attempts.
//
// A frame must last at least one slot (the 64-byte minimum) so a sender is
// still transmitting when the collision signal gets back to it.
// ============================================================================

#include "netproto/core/rng.hpp"

#include <cstdint>
#include <vector>

namespace netproto::mac {

// Number of equally likely backoff choices after the n-th collision: 2^min(n,10).
int csmacd_backoff_range(int collisions);
// Draws r in [0, backoff_range(n) - 1] slot times.
int csmacd_backoff_slots(int collisions, Rng& rng);

struct CsmacdConfig {
    int stations = 5;
    double bit_rate = 10e6;
    int frame_bytes = 512;      // on-the-wire frame size (preamble and FCS ignored)
    double tau_us = 25.6;       // worst-case one-way propagation delay
    double load = 0;            // total offered load as a fraction of capacity; 0 = every station always has a frame
    double duration_s = 0.5;
    int max_attempts = 16;
    uint64_t seed = 1;
    bool trace = false;
};

struct CsmacdStats {
    uint64_t successes = 0;
    uint64_t collision_events = 0;   // groups of stations that collided together
    uint64_t aborts = 0;             // individual transmissions aborted by a collision
    uint64_t dropped = 0;            // frames abandoned after 16 attempts
    uint64_t attempts = 0;
    double utilization = 0;          // fraction of time carrying good frames
    double mean_attempts = 0;        // transmission attempts per delivered frame
    double mean_delay_ms = 0;        // queueing + contention + transmission
    std::vector<uint64_t> per_station;   // delivered frames per station
    std::vector<uint64_t> attempts_hist; // [k] = frames delivered on attempt k (1..16)
};

CsmacdStats run_csmacd(const CsmacdConfig& cfg);

// Approximate efficiency for N saturated stations: T / (T + 2*tau/A), with
// A = (1 - 1/N)^(N-1) the chance that exactly one station wins a contention slot.
double csmacd_theory_efficiency(int stations, double frame_time_us, double tau_us);

} // namespace netproto::mac
