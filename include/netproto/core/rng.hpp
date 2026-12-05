#pragma once
// ============================================================================
// rng.hpp - seeded random numbers, so every simulation run is repeatable
// ============================================================================

#include <cstdint>
#include <random>

namespace netproto {

class Rng {
public:
    explicit Rng(uint64_t seed = 1) : eng_(seed) {}

    double uniform() { return std::uniform_real_distribution<double>(0.0, 1.0)(eng_); }
    int int_in(int lo, int hi) { return std::uniform_int_distribution<int>(lo, hi)(eng_); }  // inclusive
    bool chance(double p) { return uniform() < p; }
    double exponential(double mean) { return std::exponential_distribution<double>(1.0 / mean)(eng_); }
    std::mt19937_64& engine() { return eng_; }

private:
    std::mt19937_64 eng_;
};

} // namespace netproto
