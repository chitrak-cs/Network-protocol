// ============================================================================
// csma.cpp - event-driven CSMA simulation (see csma.hpp)
// ============================================================================

#include "netproto/mac/csma.hpp"

#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"

#include <algorithm>
#include <cmath>
#include <deque>
#include <functional>
#include <vector>

namespace netproto::mac {

std::string csma_mode_name(CsmaMode m) {
    switch (m) {
    case CsmaMode::ONE_PERSISTENT: return "1-persistent";
    case CsmaMode::NON_PERSISTENT: return "non-persistent";
    case CsmaMode::P_PERSISTENT: return "p-persistent";
    }
    return "?";
}

double csma_theory(CsmaMode mode, double G, double a) {
    if (mode == CsmaMode::NON_PERSISTENT)
        return G * std::exp(-a * G) / (G * (1 + 2 * a) + std::exp(-a * G));
    if (mode == CsmaMode::ONE_PERSISTENT) {
        double num = G * (1 + G + a * G * (1 + G + a * G / 2)) * std::exp(-G * (1 + 2 * a));
        double den = G * (1 + 2 * a) - (1 - std::exp(-a * G)) + (1 + a * G) * std::exp(-G * (1 + a));
        return num / den;
    }
    return std::nan("");
}

namespace {

struct Tx {
    double start, end;
    bool collided = false;
    bool done = false;
};

class CsmaSim {
public:
    explicit CsmaSim(const CsmaConfig& c) : c_(c), rng_(c.seed), st_(size_t(c.stations)) {}

    CsmaResult run() {
        double per_station = c_.load / c_.stations;
        for (int i = 0; i < c_.stations; ++i) schedule_arrival(i, per_station);
        sim_.run(c_.duration);
        CsmaResult r;
        r.S = double(successes_) / c_.duration;
        // Non-persistent: every look at the channel is a (re)scheduled attempt in the Kleinrock-Tobagi sense of G.
        r.G = double(c_.mode == CsmaMode::NON_PERSISTENT ? senses_ : attempts_) / c_.duration;
        r.attempts = attempts_;
        r.successes = successes_;
        r.collisions = collisions_;
        r.mean_delay = successes_ ? delay_sum_ / double(successes_) : 0;
        return r;
    }

private:
    struct Station {
        std::deque<double> queue;   // arrival times of waiting frames
        bool busy = false;          // working on the head frame
    };

    void schedule_arrival(int i, double rate) {
        sim_.schedule(rng_.exponential(1.0 / rate), [this, i, rate] {
            Station& s = st_[size_t(i)];
            s.queue.push_back(sim_.now());
            if (!s.busy) { s.busy = true; sense(i); }
            schedule_arrival(i, rate);
        });
    }

    // A transmission is audible `a` after it starts until `a` after it ends.
    bool perceived_busy(double t, double* idle_at) const {
        bool busy = false;
        double until = t;
        for (const Tx& x : txs_)
            if (x.start + c_.a <= t && t < x.end + c_.a) { busy = true; until = std::max(until, x.end + c_.a); }
        if (idle_at) *idle_at = until;
        return busy;
    }

    void sense(int i) {
        ++senses_;
        double idle_at = 0;
        bool busy = perceived_busy(sim_.now(), &idle_at);
        switch (c_.mode) {
        case CsmaMode::ONE_PERSISTENT:
            if (busy) sim_.schedule_at(idle_at, [this, i] { sense(i); });   // persist: send the moment it frees up
            else transmit(i);
            break;
        case CsmaMode::NON_PERSISTENT:
            if (busy) sim_.schedule(rng_.exponential(c_.nonp_wait), [this, i] { sense(i); });
            else transmit(i);
            break;
        case CsmaMode::P_PERSISTENT:
            if (busy) sim_.schedule_at(idle_at, [this, i] { sense(i); });
            else if (rng_.chance(c_.p)) transmit(i);
            else sim_.schedule(c_.a, [this, i] { sense(i); });              // defer one slot, listen again
            break;
        }
    }

    void transmit(int i) {
        double now = sim_.now();
        txs_.erase(std::remove_if(txs_.begin(), txs_.end(), [&](const Tx& x) { return x.done && x.end + 2 * c_.a < now; }),
                   txs_.end());
        txs_.push_back({now, now + 1.0});
        size_t id = txs_.size() - 1;
        for (size_t j = 0; j < id; ++j)
            if (!txs_[j].done) txs_[j].collided = txs_[id].collided = true;
        ++attempts_;
        // Tx indices shift when old entries are erased, so identify the frame by its start time.
        double start = now;
        sim_.schedule(1.0, [this, i, start] { finish(i, start); });
    }

    void finish(int i, double start) {
        bool ok = false;
        for (Tx& x : txs_)
            if (x.start == start && !x.done) { x.done = true; ok = !x.collided; break; }
        Station& s = st_[size_t(i)];
        if (ok) {
            ++successes_;
            delay_sum_ += sim_.now() - s.queue.front();
            s.queue.pop_front();
            if (s.queue.empty()) s.busy = false; else sense(i);
        } else {
            ++collisions_;
            sim_.schedule(rng_.exponential(c_.retry_mean), [this, i] { sense(i); });   // no ACK: back off, try again
        }
    }

    CsmaConfig c_;
    Simulator sim_;
    Rng rng_;
    std::vector<Station> st_;
    std::vector<Tx> txs_;
    uint64_t senses_ = 0, attempts_ = 0, successes_ = 0, collisions_ = 0;
    double delay_sum_ = 0;
};

} // namespace

CsmaResult run_csma(const CsmaConfig& cfg) {
    CsmaConfig c = cfg;
    if (c.a < 1e-4) c.a = 1e-4;
    CsmaSim s(c);
    return s.run();
}

} // namespace netproto::mac
