// ============================================================================
// tcp_endpoint.cpp - one TCP endpoint: state machine, sliding window, RTO, Reno
//
// RFC 9293 (state machine, sequence numbers), RFC 6298 (timer), RFC 5681 (Reno).
//
//   client                          server
//   CLOSED                          LISTEN
//   SYN_SENT    --- SYN ------->    SYN_RCVD
//   ESTABLISHED <-- SYN,ACK -----
//               --- ACK ------->    ESTABLISHED
//                  ... data / ACKs ...
//   FIN_WAIT_1  --- FIN ------->    CLOSE_WAIT
//   FIN_WAIT_2  <-- ACK ---------
//               <-- FIN --------    LAST_ACK
//   TIME_WAIT   --- ACK ------->    CLOSED
//   (2*MSL)
//   CLOSED
// ============================================================================

#include "netproto/transport/tcp.hpp"

#include <algorithm>
#include <cstdio>

namespace netproto::transport {

using namespace tcpflag;

TcpEndpoint::TcpEndpoint(Simulator& sim, std::string name, Ipv4Addr addr, uint16_t port, TcpConfig cfg, uint32_t iss)
    : sim_(sim), name_(std::move(name)), addr_(addr), port_(port), cfg_(cfg), iss_(iss),
      snd_una_(iss), snd_nxt_(iss), snd_max_(iss), mss_(cfg.mss), rto_(cfg.min_rto, 60.0, 1.0) {
    ssthresh_ = cfg_.initial_ssthresh ? cfg_.initial_ssthresh : 0x40000000u;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
void TcpEndpoint::say_event(const std::string& text) const {
    if (log_) log_(name_, text);
}

void TcpEndpoint::set_state(TcpState s) {
    if (s == state_) return;
    say_event(std::string("state ") + to_string(state_) + " -> " + to_string(s));
    state_ = s;
    if (s == TcpState::TIME_WAIT) start_time_wait();
    if (s == TcpState::CLOSED) stop_rto();
}

// Keep the connection around for 2*MSL so a lost final ACK can be answered.
void TcpEndpoint::start_time_wait() {
    if (tw_armed_) sim_.cancel(tw_id_);
    tw_armed_ = true;
    tw_id_ = sim_.schedule(cfg_.time_wait, [this] {
        tw_armed_ = false;
        set_state(TcpState::CLOSED);
    });
}

void TcpEndpoint::note(const std::string& event) {
    stats_.max_cwnd = std::max(stats_.max_cwnd, cwnd_);
    samples_.push_back({sim_.now(), cwnd_, ssthresh_, flight(), event});
}

uint32_t TcpEndpoint::adv_window() const {
    uint32_t w = cfg_.rcv_buf > ooo_bytes_ ? cfg_.rcv_buf - ooo_bytes_ : 0;
    return w;
}

std::string TcpEndpoint::describe(const TcpSegment& s) const {
    char buf[200];
    uint32_t rel_seq = s.seq - iss_;
    std::string text = tcp_flags_string(s.flags);
    std::snprintf(buf, sizeof(buf), " seq=%u", rel_seq);
    text += buf;
    if (s.has(ACK)) {
        std::snprintf(buf, sizeof(buf), " ack=%u", s.ack - irs_);
        text += buf;
    }
    std::snprintf(buf, sizeof(buf), " win=%u len=%zu", unsigned(s.window), s.payload.size());
    text += buf;
    if (s.has_mss) text += " mss=" + std::to_string(s.mss);
    if (s.has_wscale) text += " wscale=" + std::to_string(s.wscale);
    return text;
}

void TcpEndpoint::adopt_syn_options(const TcpSegment& s) {
    mss_ = std::min<uint32_t>(cfg_.mss, s.has_mss ? s.mss : 536);
    // Window scaling is used only if both SYNs carried the option (RFC 7323).
    ws_ok_ = cfg_.wscale >= 0 && s.has_wscale;
    snd_wscale_ = ws_ok_ ? s.wscale : 0;
    rcv_wscale_ = ws_ok_ ? cfg_.wscale : 0;
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------
void TcpEndpoint::emit(uint32_t seq, uint8_t flags, const Bytes& payload, bool syn_options) {
    TcpSegment s;
    s.src_port = port_;
    s.dst_port = peer_port_;
    s.seq = seq;
    s.flags = flags;
    s.payload = payload;
    if (flags & ACK) s.ack = rcv_nxt_;
    if (flags & SYN) {
        s.window = uint16_t(std::min<uint32_t>(cfg_.rcv_buf, 0xFFFF));   // never scaled in a SYN
    } else {
        s.window = uint16_t(std::min<uint32_t>(adv_window() >> rcv_wscale_, 0xFFFF));
    }
    if (syn_options) {
        s.has_mss = true;
        s.mss = cfg_.mss;
        if (cfg_.wscale >= 0 && (!(flags & ACK) || ws_ok_)) {
            s.has_wscale = true;
            s.wscale = uint8_t(cfg_.wscale);
        }
    }

    uint32_t consumed = uint32_t(payload.size()) + ((flags & SYN) ? 1 : 0) + ((flags & FIN) ? 1 : 0);
    if (consumed) {
        bool retx = seq_lt(seq, snd_max_);
        if (seq_gt(seq + consumed, snd_max_)) snd_max_ = seq + consumed;
        if (retx) {
            ++stats_.retransmits;
            timing_ = false;                       // Karn: never time a retransmitted segment
        } else if (!timing_) {
            timing_ = true;
            rtt_seq_ = seq + consumed;
            rtt_start_ = sim_.now();
        }
        if (!rto_armed_) arm_rto();
    }
    ++stats_.segments_sent;
    if (!payload.empty()) ++stats_.data_segments_sent;
    if (out_) out_(s);
}

void TcpEndpoint::send_syn(bool with_ack) { emit(iss_, with_ack ? uint8_t(SYN | ACK) : uint8_t(SYN), {}, true); }

void TcpEndpoint::send_ack() { emit(snd_nxt_, ACK, {}); }

uint32_t TcpEndpoint::send_data_at(uint32_t seq) {
    uint32_t off = seq - (iss_ + 1);
    uint32_t len = uint32_t(std::min<size_t>(mss_, sndbuf_.size() - off));
    Bytes payload(sndbuf_.begin() + off, sndbuf_.begin() + off + len);
    bool last = seq + len == data_end_seq();
    emit(seq, uint8_t(ACK | (last ? PSH : 0)), payload);
    return len;
}

// Send as much new data as min(cwnd, receiver window) allows, then the FIN.
void TcpEndpoint::try_send() {
    switch (state_) {
        case TcpState::ESTABLISHED:
        case TcpState::CLOSE_WAIT:
        case TcpState::FIN_WAIT_1:
        case TcpState::CLOSING:
        case TcpState::LAST_ACK: break;
        default: return;
    }
    for (;;) {
        uint32_t end = data_end_seq();
        if (!seq_lt(snd_nxt_, end)) break;
        uint32_t limit = std::min(cwnd_, snd_wnd_);
        uint32_t fl = flight();
        uint32_t len = std::min<uint32_t>(end - snd_nxt_, mss_);
        // With nothing in flight one segment always goes out (it doubles as a window probe).
        if (fl > 0 && (fl >= limit || len > limit - fl)) break;
        snd_nxt_ += send_data_at(snd_nxt_);
    }
    if (fin_wanted_ && snd_nxt_ == data_end_seq()) {
        bool first = !fin_sent_;
        if (first && state_ != TcpState::ESTABLISHED && state_ != TcpState::CLOSE_WAIT) return;
        fin_seq_ = data_end_seq();
        emit(fin_seq_, uint8_t(FIN | ACK), {});
        snd_nxt_ = fin_seq_ + 1;
        if (first) {
            fin_sent_ = true;
            set_state(state_ == TcpState::ESTABLISHED ? TcpState::FIN_WAIT_1 : TcpState::LAST_ACK);
        }
    }
}

// ---------------------------------------------------------------------------
// Application calls
// ---------------------------------------------------------------------------
void TcpEndpoint::listen() { set_state(TcpState::LISTEN); }

void TcpEndpoint::connect(Ipv4Addr dst, uint16_t dst_port) {
    peer_addr_ = dst;
    peer_port_ = dst_port;
    set_state(TcpState::SYN_SENT);
    snd_nxt_ = iss_ + 1;
    send_syn(false);
}

void TcpEndpoint::send(const Bytes& data) {
    sndbuf_.insert(sndbuf_.end(), data.begin(), data.end());
    try_send();
}

void TcpEndpoint::close() {
    if (state_ == TcpState::CLOSED) {
        set_state(TcpState::CLOSED);
        return;
    }
    fin_wanted_ = true;   // sent after the queued data once the connection is established
    try_send();
}

// ---------------------------------------------------------------------------
// Timers (RFC 6298)
// ---------------------------------------------------------------------------
void TcpEndpoint::arm_rto() {
    if (rto_armed_) sim_.cancel(rto_id_);
    rto_armed_ = true;
    rto_id_ = sim_.schedule(rto_.rto(), [this] { on_rto(); });
}

void TcpEndpoint::stop_rto() {
    if (rto_armed_) sim_.cancel(rto_id_);
    rto_armed_ = false;
}

void TcpEndpoint::on_rto() {
    rto_armed_ = false;
    if (!outstanding() || state_ == TcpState::CLOSED) return;
    if (++retries_ > cfg_.max_retries) {
        aborted_ = true;
        say_event("giving up after " + std::to_string(cfg_.max_retries) + " retransmissions");
        set_state(TcpState::CLOSED);
        return;
    }
    ++stats_.timeouts;
    rto_.backoff();            // RTO <- 2*RTO (5.5)
    timing_ = false;
    if (state_ == TcpState::SYN_SENT || state_ == TcpState::SYN_RCVD) {
        say_event("timeout, resending " + std::string(state_ == TcpState::SYN_SENT ? "SYN" : "SYN,ACK"));
        send_syn(state_ == TcpState::SYN_RCVD);
        return;
    }
    // RFC 5681 3.1: ssthresh = max(FlightSize/2, 2*SMSS), cwnd = 1 segment, go-back to snd_una.
    ssthresh_ = std::max(flight() / 2, 2 * mss_);
    cwnd_ = mss_;
    in_recovery_ = false;
    dupacks_ = 0;
    snd_nxt_ = snd_una_;
    note("timeout");
    say_event("timeout, rto now " + std::to_string(rto_.rto()).substr(0, 5) + "s, cwnd=" + std::to_string(cwnd_) +
              " ssthresh=" + std::to_string(ssthresh_));
    try_send();
    if (!rto_armed_ && outstanding()) arm_rto();
}

// ---------------------------------------------------------------------------
// Established
// ---------------------------------------------------------------------------
void TcpEndpoint::established() {
    cwnd_ = cfg_.initial_cwnd_segments * mss_;
    established_at_ = sim_.now();
    set_state(TcpState::ESTABLISHED);
    note("established");
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------
void TcpEndpoint::receive(const TcpSegment& s) {
    switch (state_) {
        case TcpState::CLOSED: return;
        case TcpState::LISTEN:
            if (s.has(SYN) && !s.has(ACK)) {
                peer_port_ = s.src_port;
                irs_ = s.seq;
                rcv_nxt_ = s.seq + 1;
                adopt_syn_options(s);
                snd_wnd_ = s.window;
                snd_nxt_ = iss_ + 1;
                set_state(TcpState::SYN_RCVD);
                send_syn(true);
            }
            return;
        case TcpState::SYN_SENT:
            if (s.has(SYN) && s.has(ACK) && s.ack == iss_ + 1) {
                irs_ = s.seq;
                rcv_nxt_ = s.seq + 1;
                adopt_syn_options(s);
                snd_wnd_ = s.window;
                if (timing_) rto_.sample(sim_.now() - rtt_start_);
                timing_ = false;
                snd_una_ = s.ack;
                retries_ = 0;
                stop_rto();
                established();
                send_ack();
                try_send();
            }
            return;
        default: break;
    }

    // Synchronized states from here on.
    if (s.has(SYN)) {
        // A retransmitted SYN (peer lost our SYN,ACK) or SYN,ACK (peer lost our ACK).
        if (state_ == TcpState::SYN_RCVD && !s.has(ACK)) send_syn(true);
        else if (s.has(ACK)) send_ack();
        return;
    }
    if (!s.has(ACK)) return;

    if (state_ == TcpState::SYN_RCVD) {
        if (s.ack != iss_ + 1) return;
        if (timing_) rto_.sample(sim_.now() - rtt_start_);
        timing_ = false;
        snd_una_ = s.ack;
        snd_wnd_ = uint32_t(s.window) << snd_wscale_;
        retries_ = 0;
        stop_rto();
        established();
    }

    handle_ack(s);
    handle_payload(s);
    try_send();
}

void TcpEndpoint::handle_ack(const TcpSegment& s) {
    uint32_t ack = s.ack;
    if (seq_gt(ack, snd_max_)) {      // acknowledges something we never sent
        send_ack();
        return;
    }
    if (seq_lt(ack, snd_una_)) return;   // old duplicate

    uint32_t new_wnd = uint32_t(s.window) << snd_wscale_;
    // RFC 5681 also wants an unchanged window, but a receiver that queues out-of-order data shrinks its
    // window with every duplicate ACK, so (like real stacks) that condition is not checked here.
    bool pure_dup = ack == snd_una_ && s.payload.empty() && !s.has(FIN) && outstanding();
    snd_wnd_ = new_wnd;

    if (ack == snd_una_) {
        if (!pure_dup) return;
        // RFC 5681 3.2: duplicate ACK
        ++stats_.dup_acks;
        ++dupacks_;
        if (!in_recovery_ && dupacks_ == 3 && seq_lt(snd_una_, data_end_seq())) {
            // Fast retransmit: three duplicate ACKs mean a segment was lost, but later ones got through.
            ssthresh_ = std::max(flight() / 2, 2 * mss_);
            ++stats_.fast_retransmits;
            stats_.dup_acks_at_fast_retransmit = dupacks_;
            say_event("3 duplicate ACKs: fast retransmit seq=" + std::to_string(snd_una_ - iss_));
            send_data_at(snd_una_);
            cwnd_ = ssthresh_ + 3 * mss_;      // fast recovery: inflate by the 3 segments that left the network
            in_recovery_ = true;
            note("fast-retransmit");
        } else if (in_recovery_) {
            cwnd_ += mss_;                     // each further dup ACK = another segment has left the network
            note("dupack-inflate");
        }
        return;
    }

    // ---- new data acknowledged ----
    uint32_t acked = ack - snd_una_;
    // RFC 7661: do not keep growing cwnd while the receiver's window, not cwnd, limits the sender.
    bool cwnd_limited = flight() + 2 * mss_ >= cwnd_;
    if (timing_ && seq_geq(ack, rtt_seq_)) {
        rto_.sample(sim_.now() - rtt_start_);
        timing_ = false;
    }
    snd_una_ = ack;
    if (seq_lt(snd_nxt_, snd_una_)) snd_nxt_ = snd_una_;
    retries_ = 0;
    dupacks_ = 0;

    if (in_recovery_) {
        cwnd_ = ssthresh_;                     // deflate: leave fast recovery (Reno)
        in_recovery_ = false;
        note("recovery-exit");
    } else if (!cwnd_limited) {
        note("ack-rwnd-limited");
    } else if (cwnd_ < ssthresh_) {
        cwnd_ += std::min(acked, mss_);        // slow start: +1 MSS per ACK, doubling every RTT
        note("ack-slow-start");
    } else {
        cwnd_ += std::max<uint32_t>(1, mss_ * mss_ / cwnd_);   // congestion avoidance: ~+1 MSS per RTT
        note("ack-cong-avoid");
    }

    if (outstanding()) arm_rto();
    else stop_rto();

    bool fin_acked = fin_sent_ && snd_una_ == fin_seq_ + 1;
    if (fin_acked) {
        all_acked_at_ = sim_.now();
        if (state_ == TcpState::FIN_WAIT_1) set_state(TcpState::FIN_WAIT_2);
        else if (state_ == TcpState::CLOSING) set_state(TcpState::TIME_WAIT);
        else if (state_ == TcpState::LAST_ACK) set_state(TcpState::CLOSED);
    }
}

void TcpEndpoint::handle_payload(const TcpSegment& s) {
    bool takes_data = state_ == TcpState::ESTABLISHED || state_ == TcpState::FIN_WAIT_1 || state_ == TcpState::FIN_WAIT_2;
    size_t orig_len = s.payload.size();
    if (!takes_data) {
        // CLOSE_WAIT, CLOSING, LAST_ACK, TIME_WAIT: the peer is retransmitting; just re-ACK.
        if (s.has(FIN) || orig_len) {
            if (state_ == TcpState::TIME_WAIT && s.has(FIN)) start_time_wait();
            send_ack();
        }
        return;
    }

    if (orig_len) {
        uint32_t seq = s.seq;
        Bytes data = s.payload;
        if (seq_lt(seq, rcv_nxt_)) {                 // overlaps what we already have: trim the old part
            uint32_t skip = rcv_nxt_ - seq;
            if (skip >= data.size()) data.clear();
            else data.erase(data.begin(), data.begin() + skip);
            seq = rcv_nxt_;
        }
        if (data.empty()) {
            send_ack();                              // pure duplicate
        } else if (seq == rcv_nxt_) {
            received_.insert(received_.end(), data.begin(), data.end());
            rcv_nxt_ += uint32_t(data.size());
            // Pull in segments that were waiting behind the hole.
            while (!ooo_.empty()) {
                auto it = ooo_.begin();
                uint32_t start = irs_ + 1 + it->first;
                if (seq_gt(start, rcv_nxt_)) break;
                uint32_t end = start + uint32_t(it->second.size());
                if (seq_gt(end, rcv_nxt_)) {
                    uint32_t skip = rcv_nxt_ - start;
                    received_.insert(received_.end(), it->second.begin() + skip, it->second.end());
                    rcv_nxt_ = end;
                }
                ooo_bytes_ -= uint32_t(it->second.size());
                ooo_.erase(it);
            }
            last_data_at_ = sim_.now();
            send_ack();
        } else {
            // A hole: keep the segment, answer with a duplicate ACK for rcv_nxt (this is what
            // drives the sender's fast retransmit).
            if (seq - rcv_nxt_ < cfg_.rcv_buf) {
                uint32_t key = seq - (irs_ + 1);
                if (!ooo_.count(key)) {
                    ooo_bytes_ += uint32_t(data.size());
                    ooo_[key] = std::move(data);
                }
            }
            send_ack();
        }
    }

    if (s.has(FIN)) {
        uint32_t fin_at = s.seq + uint32_t(orig_len);
        if (fin_at == rcv_nxt_) {
            ++rcv_nxt_;
            send_ack();
            bool fin_acked = fin_sent_ && snd_una_ == fin_seq_ + 1;
            if (state_ == TcpState::ESTABLISHED) {
                set_state(TcpState::CLOSE_WAIT);
                if (cfg_.close_when_peer_closes) close();
            } else if (state_ == TcpState::FIN_WAIT_1) {
                set_state(fin_acked ? TcpState::TIME_WAIT : TcpState::CLOSING);   // CLOSING = simultaneous close
            } else if (state_ == TcpState::FIN_WAIT_2) {
                set_state(TcpState::TIME_WAIT);
            }
        } else {
            send_ack();    // FIN beyond a hole (dropped, peer will resend) or an old duplicate
        }
    }
}

} // namespace netproto::transport
