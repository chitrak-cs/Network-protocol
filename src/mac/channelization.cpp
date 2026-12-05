// ============================================================================
// channelization.cpp - FDMA / TDMA schedules and CDMA with Walsh codes
// ============================================================================

#include "netproto/mac/channelization.hpp"

#include <cmath>
#include <stdexcept>

namespace netproto::mac {

std::vector<FdmaChannel> fdma_plan(double total_hz, int stations, double guard_hz) {
    std::vector<FdmaChannel> v;
    double band = (total_hz - guard_hz * (stations - 1)) / stations;
    for (int i = 0; i < stations; ++i) {
        double lo = i * (band + guard_hz);
        v.push_back({i, lo, lo + band});
    }
    return v;
}

std::vector<TdmaSlot> tdma_schedule(int stations, double slot_s, double guard_s, int frames) {
    std::vector<TdmaSlot> v;
    double t = 0;
    for (int f = 0; f < frames; ++f)
        for (int i = 0; i < stations; ++i) {
            v.push_back({f, i, t, t + slot_s});
            t += slot_s + guard_s;
        }
    return v;
}

std::vector<Chips> walsh_matrix(int n) {
    if (n < 1 || (n & (n - 1)) != 0) throw std::invalid_argument("Walsh order must be a power of two");
    std::vector<Chips> w{{1}};
    while (int(w.size()) < n) {
        size_t m = w.size();
        std::vector<Chips> next(2 * m);
        for (size_t r = 0; r < m; ++r) {
            for (size_t c = 0; c < m; ++c) {
                next[r].push_back(w[r][c]);
                next[r + m].push_back(w[r][c]);
            }
            for (size_t c = 0; c < m; ++c) {
                next[r].push_back(w[r][c]);
                next[r + m].push_back(-w[r][c]);
            }
        }
        w = std::move(next);
    }
    return w;
}

std::vector<int> bits_to_symbols(const std::vector<int>& bits) {
    std::vector<int> s;
    for (int b : bits) s.push_back(b ? 1 : -1);
    return s;
}

std::vector<int> symbols_to_bits(const std::vector<int>& symbols) {
    std::vector<int> b;
    for (int s : symbols) b.push_back(s > 0 ? 1 : 0);
    return b;
}

std::vector<double> cdma_spread(const std::vector<int>& symbols, const Chips& code) {
    std::vector<double> out;
    for (int s : symbols)
        for (int c : code) out.push_back(double(s * c));
    return out;
}

std::vector<double> cdma_sum(const std::vector<std::vector<double>>& signals) {
    std::vector<double> sum;
    for (const auto& s : signals) {
        if (sum.size() < s.size()) sum.resize(s.size(), 0.0);
        for (size_t i = 0; i < s.size(); ++i) sum[i] += s[i];
    }
    return sum;
}

std::vector<double> cdma_correlate(const std::vector<double>& signal, const Chips& code) {
    std::vector<double> out;
    size_t n = code.size();
    for (size_t base = 0; base + n <= signal.size(); base += n) {
        double acc = 0;
        for (size_t i = 0; i < n; ++i) acc += signal[base + i] * code[i];
        out.push_back(acc / double(n));
    }
    return out;
}

std::vector<int> cdma_decide(const std::vector<double>& corr) {
    std::vector<int> out;
    for (double c : corr) out.push_back(c > 0.5 ? 1 : (c < -0.5 ? -1 : 0));
    return out;
}

} // namespace netproto::mac
