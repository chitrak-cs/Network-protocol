// ============================================================================
// token.cpp - token ring and polling simulation (see token.hpp)
// ============================================================================

#include "netproto/mac/token.hpp"

#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"

#include <algorithm>
#include <deque>

namespace netproto::mac {

double token_theory_delay(const TokenConfig& c) {
    double rho = c.load;
    double walk = c.stations * c.hop * (c.scheme == TokenScheme::POLLING ? 2 : 1);
    double w = rho / (2 * (1 - rho)) + walk * (1 - rho / c.stations) / (2 * (1 - rho));
    return w + 1.0;
}

namespace {

class TokenSim {
public:
    explicit TokenSim(const TokenConfig& c) : c_(c), rng_(c.seed), q_(size_t(c.stations)) {
        sim_.set_trace(c.trace);
        stats_.station_delay.assign(size_t(c.stations), 0);
        stats_.station_frames.assign(size_t(c.stations), 0);
    }

    TokenStats run() {
        double weights = c_.hot_factor + (c_.stations - 1);
        for (int i = 0; i < c_.stations; ++i) {
            double share = (i == 0 ? c_.hot_factor : 1.0) / weights;
            schedule_arrival(i, c_.load * share);
        }
        sim_.schedule(0, [this] { visit(0); });
        sim_.run(c_.duration);
        for (size_t i = 0; i < stats_.station_delay.size(); ++i)
            if (stats_.station_frames[i]) stats_.station_delay[i] /= double(stats_.station_frames[i]);
        stats_.throughput = double(stats_.delivered) / c_.duration;
        stats_.mean_delay = stats_.delivered ? total_delay_ / double(stats_.delivered) : 0;
        stats_.mean_cycle = cycles_ ? cycle_sum_ / double(cycles_) : 0;
        return stats_;
    }

private:
    void schedule_arrival(int i, double rate) {
        sim_.schedule(rng_.exponential(1.0 / rate), [this, i, rate] {
            q_[size_t(i)].push_back(sim_.now());
            schedule_arrival(i, rate);
        });
    }

    // The token arrives at (ring) or the controller polls (polling) station i.
    void visit(int i) {
        if (i == 0) {
            if (last_visit0_ >= 0) { cycle_sum_ += sim_.now() - last_visit0_; ++cycles_; }
            last_visit0_ = sim_.now();
        }
        if (c_.scheme == TokenScheme::RING) {
            serve(i, 0);
        } else {
            sim_.schedule(c_.hop, [this, i] {          // the poll reaches the station
                if (q_[size_t(i)].empty()) {
                    sim_.trace("ctrl", "poll S" + std::to_string(i) + ": nothing to send");
                    sim_.schedule(c_.hop, [this, i] { next(i); });   // short "no data" reply
                } else {
                    serve(i, 0);
                }
            });
        }
    }

    void serve(int i, int sent) {
        auto& q = q_[size_t(i)];
        bool may_send = !q.empty() && (c_.frames_per_turn == 0 || sent < c_.frames_per_turn);
        if (!may_send) { next(i); return; }
        double arrived = q.front();
        q.pop_front();
        sim_.schedule(1.0, [this, i, sent, arrived] {
            double d = sim_.now() - arrived;
            total_delay_ += d;
            stats_.max_delay = std::max(stats_.max_delay, d);
            stats_.station_delay[size_t(i)] += d;
            ++stats_.station_frames[size_t(i)];
            ++stats_.delivered;
            sim_.trace("S" + std::to_string(i), "frame sent, delay " + std::to_string(d));
            serve(i, sent + 1);
        });
    }

    void next(int i) {
        int n = (i + 1) % c_.stations;
        if (c_.scheme == TokenScheme::RING) {
            sim_.trace("S" + std::to_string(i), "passes token to S" + std::to_string(n));
            sim_.schedule(c_.hop, [this, n] { visit(n); });
        } else {
            visit(n);
        }
    }

    TokenConfig c_;
    Simulator sim_;
    Rng rng_;
    std::vector<std::deque<double>> q_;
    TokenStats stats_;
    double total_delay_ = 0, last_visit0_ = -1, cycle_sum_ = 0;
    uint64_t cycles_ = 0;
};

} // namespace

TokenStats run_token(const TokenConfig& cfg) {
    TokenSim s(cfg);
    return s.run();
}

} // namespace netproto::mac
