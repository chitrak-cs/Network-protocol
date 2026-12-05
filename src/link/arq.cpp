// ============================================================================
// arq.cpp - sliding-window retransmission protocols on the core Simulator
// ============================================================================

#include "netproto/link/arq.hpp"

#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"

#include <algorithm>
#include <cstdio>

namespace netproto::link {

const char* arq_name(ArqProtocol p) {
    switch (p) {
    case ArqProtocol::STOP_AND_WAIT: return "Stop-and-Wait";
    case ArqProtocol::GO_BACK_N: return "Go-Back-N";
    case ArqProtocol::SELECTIVE_REPEAT: return "Selective Repeat";
    }
    return "?";
}

namespace {

class ArqRun {
public:
    ArqRun(ArqProtocol proto, const ArqConfig& cfg)
        : proto_(proto), cfg_(cfg), rng_(cfg.seed), n_(std::max(1, cfg.frames)) {
        window_ = proto == ArqProtocol::STOP_AND_WAIT ? 1 : std::max(1, cfg.window);
        timeout_ = cfg.timeout > 0 ? cfg.timeout : 2 * cfg.prop_delay + 2 * cfg.tx_time;
        acked_.assign(size_t(n_), 0);
        timers_.assign(size_t(n_), 0);
        has_timer_.assign(size_t(n_), 0);
        got_.assign(size_t(n_), 0);
        sim_.set_trace(cfg.trace);
    }

    ArqResult run() {
        fill_window();
        sim_.run(cfg_.max_time);
        res_.complete = base_ == n_;
        res_.delivered = int(res_.delivered_order.size());
        res_.retransmissions = res_.data_sent - n_;
        res_.in_order = res_.delivered == n_;
        for (int i = 0; i < res_.delivered && res_.in_order; ++i)
            if (res_.delivered_order[size_t(i)] != i) res_.in_order = false;
        if (!res_.complete) res_.finish_time = sim_.now();
        res_.efficiency = res_.finish_time > 0 ? n_ * cfg_.tx_time / res_.finish_time : 0.0;
        return res_;
    }

private:
    bool selective() const { return proto_ == ArqProtocol::SELECTIVE_REPEAT; }

    // Puts frame `seq` on the wire. The link is busy for tx_time per frame, so frames sent
    // in a burst leave back to back.
    void send_frame(int seq, bool retx) {
        double start = std::max(sim_.now(), link_free_);
        double leave = start + cfg_.tx_time;
        link_free_ = leave;
        ++res_.data_sent;
        bool lost = rng_.chance(cfg_.loss);
        sim_.schedule_at(start, [this, seq, retx, lost] {
            sim_.trace("sender", std::string(retx ? "RESEND " : "send   ") + "DATA " + std::to_string(seq) +
                                     (lost ? "   ... lost on the link" : ""));
        });
        if (!lost) sim_.schedule_at(leave + cfg_.prop_delay, [this, seq] { on_data(seq); });
        if (selective()) arm_frame_timer(seq, leave);
        else if (seq == base_) arm_window_timer(leave);
    }

    void fill_window() {
        while (next_ < base_ + window_ && next_ < n_) {
            send_frame(next_, false);
            ++next_;
        }
    }

    // ---- timers ---------------------------------------------------------------
    void arm_window_timer(double from) {
        if (has_timer_[0]) sim_.cancel(timers_[0]);
        has_timer_[0] = 1;
        timers_[0] = sim_.schedule_at(from + timeout_, [this] { on_window_timeout(); });
    }
    void stop_window_timer() {
        if (has_timer_[0]) sim_.cancel(timers_[0]);
        has_timer_[0] = 0;
    }
    void arm_frame_timer(int seq, double from) {
        size_t i = size_t(seq);
        if (has_timer_[i]) sim_.cancel(timers_[i]);
        has_timer_[i] = 1;
        timers_[i] = sim_.schedule_at(from + timeout_, [this, seq] { on_frame_timeout(seq); });
    }

    void on_window_timeout() {   // Stop-and-Wait / Go-Back-N: go back to the base
        sim_.trace("sender", "TIMEOUT, go back to " + std::to_string(base_) + " (resend " +
                                 std::to_string(next_ - base_) + " frame" + (next_ - base_ == 1 ? ")" : "s)"));
        for (int s = base_; s < next_; ++s) send_frame(s, true);
    }
    void on_frame_timeout(int seq) {   // Selective Repeat: only the frame that timed out
        has_timer_[size_t(seq)] = 0;
        if (acked_[size_t(seq)]) return;
        sim_.trace("sender", "TIMEOUT for " + std::to_string(seq));
        send_frame(seq, true);
    }

    // ---- receiver -----------------------------------------------------------------
    void deliver(int seq) {
        res_.delivered_order.push_back(seq);
        sim_.trace("receiver", "deliver " + std::to_string(seq) + " to the network layer");
    }

    void on_data(int seq) {
        if (!selective()) {
            if (seq == expected_) {
                deliver(seq);
                ++expected_;
            } else {
                sim_.trace("receiver", "DATA " + std::to_string(seq) + " is not the expected " +
                                           std::to_string(expected_) + ", discarded");
            }
            if (expected_ > 0) send_ack(expected_);   // cumulative: "next frame I want"
            return;
        }
        if (seq >= expected_ + window_ || seq < expected_ - window_) return;
        if (seq >= expected_ && !got_[size_t(seq)]) {
            got_[size_t(seq)] = 1;
            if (seq != expected_) sim_.trace("receiver", "DATA " + std::to_string(seq) + " buffered (out of order)");
            while (expected_ < n_ && got_[size_t(expected_)]) deliver(expected_++);
        }
        send_ack(seq);   // also for duplicates: the earlier ACK may have been lost
    }

    void send_ack(int n) {
        ++res_.acks_sent;
        bool lost = rng_.chance(cfg_.loss);
        sim_.trace("receiver", "ACK " + std::to_string(n) + (lost ? "   ... lost on the link" : ""));
        if (!lost) sim_.schedule(cfg_.prop_delay, [this, n] { on_ack(n); });
    }

    // ---- sender, ACK side ------------------------------------------------------------
    void on_ack(int n) {
        if (!selective()) {
            if (n <= base_) return;               // duplicate ACK
            base_ = std::min(n, next_);
            sim_.trace("sender", "ACK " + std::to_string(n) + " -> window base is now " + std::to_string(base_));
            if (base_ == n_) return finish();
            if (base_ == next_) stop_window_timer();
            else arm_window_timer(sim_.now());
            fill_window();
            return;
        }
        if (n < 0 || n >= n_ || acked_[size_t(n)]) return;
        acked_[size_t(n)] = 1;
        if (has_timer_[size_t(n)]) sim_.cancel(timers_[size_t(n)]);
        has_timer_[size_t(n)] = 0;
        sim_.trace("sender", "ACK " + std::to_string(n));
        while (base_ < n_ && acked_[size_t(base_)]) ++base_;
        if (base_ == n_) return finish();
        fill_window();
    }

    void finish() {
        res_.finish_time = sim_.now();
        sim_.stop();
    }

    ArqProtocol proto_;
    ArqConfig cfg_;
    Simulator sim_;
    Rng rng_;
    int n_, window_ = 1;
    double timeout_ = 0.1;
    double link_free_ = 0.0;
    int base_ = 0, next_ = 0, expected_ = 0;
    std::vector<char> acked_, has_timer_, got_;
    std::vector<Simulator::EventId> timers_;
    ArqResult res_;
};

} // namespace

ArqResult run_arq(ArqProtocol proto, const ArqConfig& cfg) {
    ArqRun r(proto, cfg);
    return r.run();
}

double arq_theory_efficiency(ArqProtocol proto, const ArqConfig& cfg) {
    double a = cfg.prop_delay / cfg.tx_time;
    double p = cfg.loss;
    double round_trip_fail = 1.0 - (1.0 - p) * (1.0 - p);   // data or ACK lost
    double w = proto == ArqProtocol::STOP_AND_WAIT ? 1.0 : double(cfg.window);
    switch (proto) {
    case ArqProtocol::STOP_AND_WAIT: {
        // success takes 1+2a frame times; each failed attempt costs the timeout (2a+2)
        double t = (1 + 2 * a) + (2 + 2 * a) * round_trip_fail / (1 - round_trip_fail);
        return 1.0 / t;
    }
    case ArqProtocol::GO_BACK_N:
        if (w >= 1 + 2 * a) return (1 - p) / (1 + 2 * a * p);
        return w * (1 - p) / ((1 + 2 * a) * (1 - p + w * p));
    case ArqProtocol::SELECTIVE_REPEAT:
        if (w >= 1 + 2 * a) return 1 - round_trip_fail;
        return w * (1 - round_trip_fail) / (1 + 2 * a);
    }
    return 0.0;
}

} // namespace netproto::link
