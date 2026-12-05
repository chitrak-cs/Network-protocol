#pragma once
// ============================================================================
// sim.hpp - discrete-event simulator
//
// Time is a double in seconds. Events scheduled for the same instant run in
// the order they were scheduled (a sequence number breaks ties), so runs are
// deterministic. Shared media, links, timers and routers are all built from
// schedule() calls.
// ============================================================================

#include <cstdint>
#include <functional>
#include <queue>
#include <string>
#include <vector>

namespace netproto {

class Simulator {
public:
    using Action = std::function<void()>;
    using EventId = uint64_t;

    double now() const { return now_; }

    // Runs `fn` after `delay` seconds (>= 0). Returns an id usable with cancel().
    EventId schedule(double delay, Action fn) { return schedule_at(now_ + (delay < 0 ? 0 : delay), std::move(fn)); }
    EventId schedule_at(double t, Action fn);
    // Cancelled events are skipped when they come up (timers that were stopped).
    void cancel(EventId id);

    // Processes events in time order until the queue is empty, stop() is called
    // or the next event is later than `until`. Returns the number of events run.
    uint64_t run(double until = 1e300);
    void stop() { stopped_ = true; }
    bool empty() const { return q_.empty(); }

    // Event trace: "[  0.001234] who: text". Off unless enabled.
    void set_trace(bool on) { trace_ = on; }
    bool tracing() const { return trace_; }
    void trace(const std::string& who, const std::string& text) const;

private:
    struct Event {
        double t;
        uint64_t seq;
        Action fn;
        bool operator>(const Event& o) const { return t != o.t ? t > o.t : seq > o.seq; }
    };
    std::priority_queue<Event, std::vector<Event>, std::greater<Event>> q_;
    std::vector<bool> cancelled_;
    double now_ = 0.0;
    uint64_t next_seq_ = 0;
    bool stopped_ = false;
    bool trace_ = false;
};

} // namespace netproto
