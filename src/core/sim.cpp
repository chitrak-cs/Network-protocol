// ============================================================================
// sim.cpp - event queue of the discrete-event simulator
// ============================================================================

#include "netproto/core/sim.hpp"
#include "netproto/core/console.hpp"

#include <cstdio>

namespace netproto {

Simulator::EventId Simulator::schedule_at(double t, Action fn) {
    if (t < now_) t = now_;
    EventId id = next_seq_++;
    cancelled_.push_back(false);
    q_.push(Event{t, id, std::move(fn)});
    return id;
}

void Simulator::cancel(EventId id) {
    if (id < cancelled_.size()) cancelled_[id] = true;
}

uint64_t Simulator::run(double until) {
    stopped_ = false;
    uint64_t count = 0;
    while (!q_.empty() && !stopped_) {
        if (q_.top().t > until) {
            now_ = until;
            break;
        }
        Event ev = q_.top();
        q_.pop();
        if (cancelled_[ev.seq]) continue;
        now_ = ev.t;
        ev.fn();
        ++count;
    }
    return count;
}

void Simulator::trace(const std::string& who, const std::string& text) const {
    if (!trace_) return;
    char ts[32];
    std::snprintf(ts, sizeof(ts), "[%10.6f] ", now_);
    sayln(color::DIM + ts + color::RESET + color::BOLD + who + color::RESET + ": " + text);
}

} // namespace netproto
