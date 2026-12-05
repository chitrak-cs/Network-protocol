// ============================================================================
// csmaca.cpp - 802.11 DCF simulation (see csmaca.hpp)
//
// Time is kept in integer microseconds so "the same slot" is exact. Node 0 is
// the receiver (an AP); nodes 1..N are saturated senders. A station notices a
// transmission CCA_US after it starts, which is why two stations whose
// backoff expires in the same microsecond transmit together and collide.
// ============================================================================

#include "netproto/mac/csmaca.hpp"

#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <string>

namespace netproto::mac {

int ca_frame_time_us(int bytes, double rate_mbps) { return 192 + int(std::ceil(bytes * 8 / rate_mbps)); }

namespace {

constexpr int CCA_US = 1;
constexpr double DATA_MBPS = 11.0;
constexpr double BASIC_MBPS = 1.0;
constexpr int MAC_OVERHEAD = 28;   // 24-byte header + 4-byte FCS

enum class Kind { RTS, CTS, DATA, ACK };
enum class State { CONTEND, TX, WAIT_CTS, WAIT_ACK, RESPOND };

const char* kind_name(Kind k) {
    switch (k) {
    case Kind::RTS: return "RTS";
    case Kind::CTS: return "CTS";
    case Kind::DATA: return "DATA";
    case Kind::ACK: return "ACK";
    }
    return "?";
}

struct Tx {
    int src, dst;
    Kind kind;
    int64_t start, end;
    int duration;     // NAV duration field (us) after this frame ends
    bool done = false;
};

struct Node {
    State state = State::CONTEND;
    int cw = 0, retry = 0;
    int backoff = 0;                 // slots left
    bool counting = false;
    int64_t count_from = 0;          // when the DIFS ended and slots began
    Simulator::EventId timer = 0, timeout = 0;
    int64_t nav_until = 0;
};

class CaSim {
public:
    explicit CaSim(const CsmacaConfig& c) : c_(c), rng_(c.seed) {
        n_ = c.senders + 1;
        nodes_.resize(size_t(n_));
        hears_.assign(size_t(n_), std::vector<bool>(size_t(n_), true));
        if (c.topology == CaTopology::HIDDEN)
            for (int i = 1; i < n_; ++i)
                for (int j = 1; j < n_; ++j)
                    if (i % 2 != j % 2) hears_[size_t(i)][size_t(j)] = false;   // odd and even senders are hidden from each other
        sim_.set_trace(c.trace);
        stats_.per_sender.assign(size_t(c.senders), 0);
        data_us_ = ca_frame_time_us(c.payload + MAC_OVERHEAD, DATA_MBPS);
        rts_us_ = ca_frame_time_us(20, BASIC_MBPS);
        cts_us_ = ca_frame_time_us(14, BASIC_MBPS);
        ack_us_ = cts_us_;
    }

    CsmacaStats run() {
        for (int i = 1; i < n_; ++i) {
            nodes_[size_t(i)].cw = c_.cw_min;
            new_backoff(i);
            sim_.schedule(0, [this, i] { reeval(i); });
        }
        sim_.run(c_.duration_s);
        stats_.throughput_mbps = double(stats_.delivered) * c_.payload * 8 / c_.duration_s / 1e6;
        stats_.airtime_wasted = double(wasted_us_) / (c_.duration_s * 1e6);
        return stats_;
    }

private:
    int64_t now_us() const { return int64_t(std::llround(sim_.now() * 1e6)); }
    void at(int64_t us, Simulator::Action fn) { sim_.schedule_at(double(us) * 1e-6, std::move(fn)); }
    Simulator::EventId at_id(int64_t us, Simulator::Action fn) { return sim_.schedule_at(double(us) * 1e-6, std::move(fn)); }
    std::string nm(int i) const { return i == 0 ? "AP" : "STA" + std::to_string(i); }

    void new_backoff(int i) { nodes_[size_t(i)].backoff = rng_.int_in(0, nodes_[size_t(i)].cw); }

    bool sensed_busy(int n, int64_t t) const {
        for (const Tx& x : txs_)
            if (!x.done && x.src != n && hears_[size_t(n)][size_t(x.src)] && x.start + CCA_US <= t) return true;
        return false;
    }

    // Called whenever the medium may have changed for a node that is contending.
    void reeval(int n) {
        Node& nd = nodes_[size_t(n)];
        if (n == 0 || nd.state != State::CONTEND) return;   // node 0 only answers, it never contends
        int64_t t = now_us();
        bool idle = !sensed_busy(n, t) && t >= nd.nav_until;
        if (idle && !nd.counting) {
            nd.counting = true;
            nd.count_from = t + CA_DIFS_US;
            nd.timer = at_id(nd.count_from + int64_t(nd.backoff) * CA_SLOT_US, [this, n] { backoff_done(n); });
        } else if (!idle && nd.counting) {
            int64_t elapsed = t > nd.count_from ? (t - nd.count_from) / CA_SLOT_US : 0;
            nd.backoff = int(std::max<int64_t>(0, nd.backoff - elapsed));   // freeze the countdown
            sim_.cancel(nd.timer);
            nd.counting = false;
        }
    }

    void backoff_done(int n) {
        Node& nd = nodes_[size_t(n)];
        nd.counting = false;
        nd.state = State::TX;
        if (c_.rts_cts) {
            int dur = 3 * CA_SIFS_US + cts_us_ + data_us_ + ack_us_;
            begin_tx(n, 0, Kind::RTS, rts_us_, dur);
        } else {
            begin_tx(n, 0, Kind::DATA, data_us_, CA_SIFS_US + ack_us_);
        }
    }

    void begin_tx(int src, int dst, Kind kind, int len_us, int duration) {
        int64_t t = now_us();
        if (txs_.size() > 64)
            txs_.erase(std::remove_if(txs_.begin(), txs_.end(), [&](const Tx& x) { return x.done && x.end < t - 100000; }), txs_.end());
        txs_.push_back({src, dst, kind, t, t + len_us, duration});
        int64_t start = t, end = t + len_us;
        sim_.trace(nm(src), std::string("sends ") + kind_name(kind) + " to " + nm(dst) + " (" + std::to_string(len_us) + " us, NAV " +
                                std::to_string(duration) + " us)");
        at(end, [this, src, start] { end_tx(src, start); });
        for (int i = 0; i < n_; ++i)
            if (i != src) {
                at(start + CCA_US, [this, i] { reeval(i); });
                at(end + CCA_US, [this, i] { reeval(i); });
            }
    }

    // Frame received correctly at r: audible, r not transmitting, nothing else audible at r overlapped it.
    bool received_ok(const Tx& tx, int r) const {
        if (!hears_[size_t(r)][size_t(tx.src)]) return false;
        for (const Tx& o : txs_) {
            if (&o == &tx) continue;
            if (!(o.start < tx.end && o.end > tx.start)) continue;
            if (o.src == r) return false;
            if (hears_[size_t(r)][size_t(o.src)]) return false;
        }
        return true;
    }

    void end_tx(int src, int64_t start) {
        Tx* p = nullptr;
        for (Tx& x : txs_) if (x.src == src && x.start == start && !x.done) { p = &x; break; }
        if (!p) return;
        p->done = true;
        Tx tx = *p;     // copy: txs_ may be pruned later
        bool dest_ok = received_ok(*p, tx.dst);
        if (!dest_ok && (tx.kind == Kind::DATA || tx.kind == Kind::RTS)) {
            wasted_us_ += tx.end - tx.start;
            if (tx.kind == Kind::DATA) ++stats_.data_lost; else ++stats_.rts_lost;
            sim_.trace("medium", std::string(kind_name(tx.kind)) + " from " + nm(src) + " corrupted at " + nm(tx.dst));
        }
        // Everyone else who decoded the frame sets the NAV from its duration field.
        for (int r = 0; r < n_; ++r) {
            if (r == src || r == tx.dst || tx.duration == 0) continue;
            if (received_ok(*p, r)) {
                int64_t until = tx.end + tx.duration;
                if (until > nodes_[size_t(r)].nav_until) {
                    nodes_[size_t(r)].nav_until = until;
                    at(until + CCA_US, [this, r] { reeval(r); });
                }
            }
        }
        Node& s = nodes_[size_t(src)];
        switch (tx.kind) {
        case Kind::RTS:
            s.state = State::WAIT_CTS;
            s.timeout = at_id(tx.end + CA_SIFS_US + cts_us_ + 2 * CA_SLOT_US, [this, src] { cts_timeout(src); });
            if (dest_ok) at(tx.end + CA_SIFS_US, [this, src, tx] { send_response(Kind::CTS, src, tx); });
            break;
        case Kind::DATA:
            s.state = State::WAIT_ACK;
            s.timeout = at_id(tx.end + CA_SIFS_US + ack_us_ + 2 * CA_SLOT_US, [this, src] { ack_timeout(src); });
            if (dest_ok) at(tx.end + CA_SIFS_US, [this, src, tx] { send_response(Kind::ACK, src, tx); });
            break;
        case Kind::CTS:
            if (dest_ok && nodes_[size_t(tx.dst)].state == State::WAIT_CTS) {
                int d = tx.dst;
                sim_.cancel(nodes_[size_t(d)].timeout);
                nodes_[size_t(d)].state = State::TX;
                at(tx.end + CA_SIFS_US, [this, d] { begin_tx(d, 0, Kind::DATA, data_us_, CA_SIFS_US + ack_us_); });
            }
            break;
        case Kind::ACK:
            if (dest_ok && nodes_[size_t(tx.dst)].state == State::WAIT_ACK) {
                int d = tx.dst;
                sim_.cancel(nodes_[size_t(d)].timeout);
                ++stats_.delivered;
                ++stats_.per_sender[size_t(d - 1)];
                nodes_[size_t(d)].cw = c_.cw_min;
                nodes_[size_t(d)].retry = 0;
                finish_attempt(d);
            }
            break;
        }
    }

    // Receiver answers after SIFS without sensing the medium.
    void send_response(Kind kind, int to, const Tx& req) {
        int dur = 0, len = ack_us_;
        if (kind == Kind::CTS) {
            dur = req.duration - CA_SIFS_US - cts_us_;
            len = cts_us_;
        }
        begin_tx(0, to, kind, len, dur);
    }

    void cts_timeout(int n) { ++stats_.cts_timeouts; failed(n); }
    void ack_timeout(int n) { ++stats_.ack_timeouts; failed(n); }

    void failed(int n) {
        Node& nd = nodes_[size_t(n)];
        ++nd.retry;
        if (nd.retry > c_.retry_limit) {
            ++stats_.dropped;
            nd.retry = 0;
            nd.cw = c_.cw_min;
        } else {
            nd.cw = std::min(2 * nd.cw + 1, c_.cw_max);   // contention window doubles
        }
        sim_.trace(nm(n), "no response, CW=" + std::to_string(nd.cw) + " retry " + std::to_string(nd.retry));
        finish_attempt(n);
    }

    void finish_attempt(int n) {
        nodes_[size_t(n)].state = State::CONTEND;
        new_backoff(n);
        reeval(n);
    }

    CsmacaConfig c_;
    Simulator sim_;
    Rng rng_;
    int n_ = 0;
    std::vector<Node> nodes_;
    std::vector<std::vector<bool>> hears_;
    std::vector<Tx> txs_;
    CsmacaStats stats_;
    int data_us_ = 0, rts_us_ = 0, cts_us_ = 0, ack_us_ = 0;
    int64_t wasted_us_ = 0;
};

} // namespace

CsmacaStats run_csmaca(const CsmacaConfig& cfg) {
    CaSim s(cfg);
    return s.run();
}

} // namespace netproto::mac
