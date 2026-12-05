#pragma once
// ============================================================================
// channelization.hpp - FDMA, TDMA and CDMA: share the medium by splitting it
//
//   FDMA  each station gets its own frequency band (with guard bands)
//   TDMA  each station gets a recurring time slot (with guard times)
//   CDMA  everyone transmits at once on the same band, each bit is spread with a
//         station-specific chip sequence. Walsh codes are the rows of a Hadamard
//         matrix: any two rows have inner product 0, so summing all signals and
//         correlating with one code recovers exactly that station's bits
//         (Forouzan, Data Communications and Networking, ch. 12).
// ============================================================================

#include <vector>

namespace netproto::mac {

struct FdmaChannel { int station; double f_lo_hz, f_hi_hz; };
// Splits `total_hz` into n equal bands, separated by guard bands.
std::vector<FdmaChannel> fdma_plan(double total_hz, int stations, double guard_hz);

struct TdmaSlot { int frame; int station; double start_s, end_s; };
// `frames` repeating frames of n slots, each slot followed by a guard time.
std::vector<TdmaSlot> tdma_schedule(int stations, double slot_s, double guard_s, int frames);

// Walsh table of order n (n must be a power of two): W(1) = [+1], W(2n) = [[W,W],[W,-W]].
using Chips = std::vector<int>;
std::vector<Chips> walsh_matrix(int n);

// Data symbols are +1 (bit 1), -1 (bit 0) or 0 (station silent).
std::vector<int> bits_to_symbols(const std::vector<int>& bits);
std::vector<int> symbols_to_bits(const std::vector<int>& symbols);

// Spreads each symbol into code.size() chips: symbol * code.
std::vector<double> cdma_spread(const std::vector<int>& symbols, const Chips& code);
// Adds the stations' signals sample by sample (the shared medium).
std::vector<double> cdma_sum(const std::vector<std::vector<double>>& signals);
// Despreads: inner product of each chip block with the code, divided by the code length.
// Result is ~ +1, -1 or 0 per symbol.
std::vector<double> cdma_correlate(const std::vector<double>& signal, const Chips& code);
// Hard decision: >0.5 -> +1, < -0.5 -> -1, else 0 (silent).
std::vector<int> cdma_decide(const std::vector<double>& correlation);

} // namespace netproto::mac
