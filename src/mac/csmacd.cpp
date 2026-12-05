// ============================================================================
// csmacd.cpp - CSMA/CD bus simulation (see csmacd.hpp)
//
// Stations sit at equal spacing along one bus; the two ends are `tau` apart, so
// stations i and j are tau*|i-j|/(N-1) apart. A station that starts sending
// before another station's signal has reached it cannot have heard it, so the
// two collide; each notices when the other's signal arrives, then jams and stops.
// ============================================================================

#include "netproto/mac/csmacd.hpp"

#include "netproto/core/console.hpp"
#include "netproto/core/sim.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <deque>
#include <functional>

namespace netproto::mac {

int csmacd_backoff_range(int collisions) { return 1 << std::min(std::max(collisions, 0), 10); }

int csmacd_backoff_slots(int collisions, Rng& rng) { return rng.int_in(0, csmacd_backoff_range(collisions) - 1); }

double csmacd_theory_efficiency(int stations, double frame_time_us, double tau_us) {
    double a = stations > 1 ? std::pow(1.0 - 1.0 / stations, stations - 1) : 1.0;
    return frame_time_us / (frame_time_us + 2 * tau_us / a);
}

namespace {

constexpr int JAM_BITS = 32;
constexpr int IFG_BITS = 96;
constexpr int SLOT_BITS = 512;
// A signal that arrives within a nanosecond of a decision is treated as arriving at the same instant
// (a station waiting out the inter-frame gap cannot hear a frame that starts at the same moment).
constexpr double EPS = 1e-9;

struct Tx {
    int station = 0;
    double start = 0;
    double energy_end = 0;     // when the station stops putting energy on the wire
    double detect = 1e300;     // when it hears a collision
    bool collided = false;
    bool done = false;
    Simulator::EventId end_ev = 0;
    Simulator::EventId abort_ev = 0;
};

class CsmacdSim {
public:
    explicit CsmacdSim(const CsmacdConfig& c)
        : c_(c), rng_(c.seed), st_(size_t(c.stations)) {
        bit_ = 1.0 / c_.bit_rate;
        frame_s_ = c_.frame_bytes * 8 * bit_;
        tau_ = c_.tau_us * 1e-6;
        if (frame_s_ < 2 * tau_) frame_s_ = 2 * tau_;   // CD only works if the frame outlasts the round trip
        sim_.set_trace(c_.trace);
        stats_.per_station.assign(size_t(c_.stations), 0);
        stats_.attempts_hist.assign(size_t(c_.max_attempts) + 1, 0);
    }

    CsmacdStats run() {
        if (c_.load <= 0) {
            for (int i = 0; i < c_.stations; ++i) {
                st_[size_t(i)].has_frame = true;
                st_[size_t(i)].arrival = 0;
                sim_.schedule(rng_.uniform() * 1e-6, [this, i] { try_send(i); });
            }
        } else {
            double rate = c_.load / (frame_s_ * c_.stations);   // frames per second per station
            for (int i = 0; i < c_.stations; ++i) schedule_arrival(i, rate);
        }
        sim_.run(c_.duration_s);
        stats_.utilization = double(stats_.successes) * frame_s_ / c_.duration_s;
        stats_.mean_attempts = stats_.successes ? double(attempts_ok_) / double(stats_.successes) : 0;
        stats_.mean_delay_ms = stats_.successes ? delay_sum_ / double(stats_.successes) * 1e3 : 0;
        return stats_;
    }

private:
    struct Station {
        bool has_frame = false;
        std::deque<double> queue;   // arrivals waiting behind the head frame (Poisson mode)
        double arrival = 0;         // arrival time of the head frame
        int collisions = 0;         // collisions suffered by the head frame
        int attempts = 0;
    };

    std::string name(int i) const { return "S" + std::to_string(i); }
    // One-way propagation delay between two stations on the bus.
    double delay(int i, int j) const { return c_.stations > 1 ? tau_ * std::abs(i - j) / double(c_.stations - 1) : 0.0; }

    void schedule_arrival(int i, double rate) {
        sim_.schedule(rng_.exponential(1.0 / rate), [this, i, rate] {
            Station& s = st_[size_t(i)];
            if (!s.has_frame) { s.has_frame = true; s.arrival = sim_.now(); s.collisions = s.attempts = 0; try_send(i); }
            else s.queue.push_back(sim_.now());
            schedule_arrival(i, rate);
        });
    }

    // Carrier sense: other stations' energy is heard tau after it starts until tau after it stops.
    bool perceived_busy(int self, double t, double* idle_at) const {
        bool busy = false;
        double until = t;
        for (const Tx& x : txs_)
            if (x.station != self && !x.done && x.start + delay(self, x.station) + EPS <= t && t < x.energy_end + delay(self, x.station)) {
                busy = true;
                until = std::max(until, x.energy_end + delay(self, x.station));
            }
        if (idle_at) *idle_at = until;
        return busy;
    }

    void try_send(int i) {
        if (!st_[size_t(i)].has_frame) return;
        double idle_at = 0;
        if (perceived_busy(i, sim_.now(), &idle_at)) {
            // 1-persistent: wait for idle, then the inter-frame gap, then re-check.
            sim_.schedule_at(idle_at + IFG_BITS * bit_, [this, i] { try_send(i); });
            return;
        }
        begin_tx(i);
    }

    void begin_tx(int i) {
        double now = sim_.now();
        txs_.erase(std::remove_if(txs_.begin(), txs_.end(), [&](const Tx& x) { return x.done && x.energy_end + 2 * tau_ < now; }),
                   txs_.end());
        Station& s = st_[size_t(i)];
        ++s.attempts;
        ++stats_.attempts;
        Tx t;
        t.station = i;
        t.start = now;
        t.energy_end = now + frame_s_;
        txs_.push_back(t);
        Tx& me = txs_.back();
        me.end_ev = sim_.schedule_at(me.energy_end, [this, i, now] { end_tx(i, now); });
        sim_.trace(name(i), "starts frame (attempt " + std::to_string(s.attempts) + ")");

        // Collision with every live transmission whose signal has not reached this station yet.
        size_t mine = txs_.size() - 1;
        std::vector<size_t> partners;
        for (size_t k = 0; k < mine; ++k)
            if (!txs_[k].done && txs_[k].energy_end > now && now < txs_[k].start + delay(i, txs_[k].station) + EPS) partners.push_back(k);
        if (partners.empty()) return;
        bool fresh = true;
        for (size_t k : partners) if (txs_[k].collided) fresh = false;
        if (fresh) ++stats_.collision_events;
        sim_.trace("bus", "COLLISION between " + name(i) + " and " + std::to_string(partners.size()) + " other station(s)");
        txs_[mine].collided = true;
        for (size_t k : partners) {
            txs_[k].collided = true;
            // Each side notices when the other's signal arrives.
            hear(mine, txs_[k].start + delay(i, txs_[k].station));
            hear(k, now + delay(i, txs_[k].station));
        }
    }

    // Station of tx k will detect a collision at time `det` (if earlier than what it already knows).
    void hear(size_t k, double det) {
        Tx& x = txs_[k];
        if (det >= x.detect) return;
        x.detect = det;
        if (x.abort_ev) sim_.cancel(x.abort_ev);
        int who = x.station;
        double st0 = x.start;
        x.abort_ev = sim_.schedule_at(det, [this, who, st0] { abort_tx(who, st0); });
    }

    Tx* find(int station, double start) {
        for (Tx& x : txs_) if (x.station == station && x.start == start) return &x;
        return nullptr;
    }

    // Collision heard: stop the frame, jam, then back off.
    void abort_tx(int i, double start) {
        Tx* x = find(i, start);
        if (!x || x->done) return;
        sim_.cancel(x->end_ev);
        x->energy_end = sim_.now() + JAM_BITS * bit_;
        x->end_ev = sim_.schedule_at(x->energy_end, [this, i, start] { end_tx(i, start); });
        sim_.trace(name(i), "detects collision, sends jam");
    }

    void end_tx(int i, double start) {
        Tx* x = find(i, start);
        if (!x || x->done) return;
        x->done = true;
        Station& s = st_[size_t(i)];
        if (!x->collided) {
            ++stats_.successes;
            ++stats_.per_station[size_t(i)];
            ++stats_.attempts_hist[size_t(std::min(s.attempts, c_.max_attempts))];
            attempts_ok_ += uint64_t(s.attempts);
            delay_sum_ += sim_.now() - s.arrival;
            sim_.trace(name(i), "frame delivered after " + std::to_string(s.attempts) + " attempt(s)");
            next_frame(i);
            return;
        }
        ++stats_.aborts;
        ++s.collisions;
        if (s.attempts >= c_.max_attempts) {
            ++stats_.dropped;
            sim_.trace(name(i), "16 attempts failed, frame dropped");
            next_frame(i);
            return;
        }
        int r = csmacd_backoff_slots(s.collisions, rng_);
        sim_.trace(name(i), "collision #" + std::to_string(s.collisions) + ": backoff r=" + std::to_string(r) + " of 0.." +
                                std::to_string(csmacd_backoff_range(s.collisions) - 1) + " slots");
        sim_.schedule(r * SLOT_BITS * bit_, [this, i] { try_send(i); });
    }

    void next_frame(int i) {
        Station& s = st_[size_t(i)];
        s.collisions = s.attempts = 0;
        if (c_.load > 0) {
            if (s.queue.empty()) { s.has_frame = false; return; }
            s.arrival = s.queue.front();
            s.queue.pop_front();
        } else {
            s.arrival = sim_.now();
        }
        sim_.schedule(IFG_BITS * bit_, [this, i] { try_send(i); });
    }

    CsmacdConfig c_;
    Simulator sim_;
    Rng rng_;
    std::vector<Station> st_;
    std::vector<Tx> txs_;
    CsmacdStats stats_;
    double bit_ = 0, frame_s_ = 0, tau_ = 0, delay_sum_ = 0;
    uint64_t attempts_ok_ = 0;
};

} // namespace

CsmacdStats run_csmacd(const CsmacdConfig& cfg) {
    CsmacdSim s(cfg);
    return s.run();
}

} // namespace netproto::mac
