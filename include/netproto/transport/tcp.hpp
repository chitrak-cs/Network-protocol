#pragma once
// ============================================================================
// tcp.hpp - TCP from scratch (RFC 793 / RFC 9293) on the discrete-event simulator
//
//  * segment codec with MSS and window-scale options, checksum over the IPv4
//    pseudo-header (RFC 9293 3.1, RFC 7323 for window scale)
//  * RtoEstimator: retransmission timer of RFC 6298 (SRTT, RTTVAR, Karn, backoff)
//  * TcpEndpoint: the full state machine (CLOSED ... TIME_WAIT), sliding window with
//    the receiver-advertised window, cumulative ACKs, and Reno congestion control
//    (slow start, congestion avoidance, fast retransmit / fast recovery, RFC 5681)
//  * run_tcp_sim: two endpoints joined by a link with bandwidth, delay, loss and a
//    drop-tail queue; writes a pcap (RAW_IP) and a cwnd CSV
//
// Simplifications (on purpose): no urgent data, no RST generation, no SACK, ACKs
// are not delayed, the application reads data instantly, and a segment is never
// corrupted (loss is whole-segment). Sequence numbers are real 32-bit values
// compared modulo 2^32.
// ============================================================================

#include "netproto/core/bytes.hpp"
#include "netproto/core/sim.hpp"

#include <functional>
#include <map>
#include <string>
#include <vector>

namespace netproto::transport {

// ---- segment ----------------------------------------------------------------
namespace tcpflag {
constexpr uint8_t FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10, URG = 0x20;
}

struct TcpSegment {
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint32_t seq = 0;
    uint32_t ack = 0;
    uint8_t flags = 0;
    uint16_t window = 0;       // as on the wire (before scaling)
    uint16_t urgent = 0;
    bool has_mss = false;
    uint16_t mss = 0;
    bool has_wscale = false;
    uint8_t wscale = 0;
    Bytes payload;
    uint16_t checksum = 0;     // filled by decode_tcp

    bool has(uint8_t f) const { return (flags & f) != 0; }
};

Bytes encode_tcp(const TcpSegment& seg, Ipv4Addr src, Ipv4Addr dst);
bool decode_tcp(const Bytes& wire, Ipv4Addr src, Ipv4Addr dst, TcpSegment& out, std::string* err = nullptr);
std::string tcp_flags_string(uint8_t flags);   // "SYN,ACK"

// Sequence-number comparison modulo 2^32.
inline bool seq_lt(uint32_t a, uint32_t b) { return int32_t(a - b) < 0; }
inline bool seq_leq(uint32_t a, uint32_t b) { return int32_t(a - b) <= 0; }
inline bool seq_gt(uint32_t a, uint32_t b) { return int32_t(a - b) > 0; }
inline bool seq_geq(uint32_t a, uint32_t b) { return int32_t(a - b) >= 0; }

// ---- RFC 6298 retransmission timer --------------------------------------------
class RtoEstimator {
public:
    // initial: RTO before any sample (1 s); granularity G of the clock.
    explicit RtoEstimator(double min_rto = 1.0, double max_rto = 60.0, double initial = 1.0, double granularity = 0.001)
        : min_(min_rto), max_(max_rto), g_(granularity), rto_(initial < min_rto ? min_rto : initial) {}

    // A round-trip measurement R of a segment that was NOT retransmitted (Karn).
    void sample(double r);
    // Timer expired: RTO <- 2 * RTO (capped).
    void backoff();

    double rto() const { return rto_; }
    double srtt() const { return srtt_; }
    double rttvar() const { return rttvar_; }
    bool has_sample() const { return have_; }

private:
    double min_, max_, g_;
    double srtt_ = 0, rttvar_ = 0, rto_;
    bool have_ = false;
};

// ---- endpoint -----------------------------------------------------------------
enum class TcpState {
    CLOSED, LISTEN, SYN_SENT, SYN_RCVD, ESTABLISHED,
    FIN_WAIT_1, FIN_WAIT_2, CLOSE_WAIT, CLOSING, LAST_ACK, TIME_WAIT
};
const char* to_string(TcpState s);

struct TcpConfig {
    uint16_t mss = 1460;
    uint32_t rcv_buf = 65535;          // receive buffer = largest window we advertise
    int wscale = -1;                   // window-scale shift to offer, -1 = do not use the option
    uint32_t initial_cwnd_segments = 1;
    uint32_t initial_ssthresh = 0;     // bytes, 0 = effectively infinite
    double min_rto = 1.0;              // RFC 6298 recommends 1 s
    double time_wait = 2.0;            // 2 * MSL, with a short MSL for the demo
    int max_retries = 15;              // consecutive timeouts before the connection is aborted
    bool close_when_peer_closes = true;  // application calls close() on seeing the peer's FIN
};

struct TcpStats {
    uint64_t segments_sent = 0;
    uint64_t data_segments_sent = 0;
    uint64_t retransmits = 0;          // data, SYN or FIN segments sent again
    uint64_t timeouts = 0;             // RTO expirations
    uint64_t fast_retransmits = 0;
    uint64_t dup_acks = 0;             // duplicate ACKs received
    uint64_t dup_acks_at_fast_retransmit = 0;
    uint32_t max_cwnd = 0;
};

struct CwndSample {
    double t;
    uint32_t cwnd;
    uint32_t ssthresh;
    uint32_t flight;
    std::string event;                 // "ack", "fast-retransmit", "timeout", ...
};

class TcpEndpoint {
public:
    using Output = std::function<void(const TcpSegment&)>;
    using Log = std::function<void(const std::string& who, const std::string& text)>;

    TcpEndpoint(Simulator& sim, std::string name, Ipv4Addr addr, uint16_t port, TcpConfig cfg, uint32_t iss);

    void set_output(Output o) { out_ = std::move(o); }
    void set_log(Log l) { log_ = std::move(l); }

    // Application calls
    void listen();                                   // passive open
    void connect(Ipv4Addr dst, uint16_t dst_port);   // active open
    void send(const Bytes& data);                    // queue data (may be called before ESTABLISHED)
    void close();                                    // queue a FIN after the data

    // Network input: a segment that has passed the checksum
    void receive(const TcpSegment& seg);

    TcpState state() const { return state_; }
    const Bytes& received() const { return received_; }
    const TcpStats& stats() const { return stats_; }
    const std::vector<CwndSample>& cwnd_samples() const { return samples_; }
    const RtoEstimator& rto() const { return rto_; }
    uint32_t cwnd() const { return cwnd_; }
    uint32_t ssthresh() const { return ssthresh_; }
    uint32_t iss() const { return iss_; }
    uint32_t irs() const { return irs_; }
    uint32_t mss() const { return mss_; }
    uint32_t snd_wnd() const { return snd_wnd_; }
    Ipv4Addr addr() const { return addr_; }
    uint16_t port() const { return port_; }
    const std::string& name() const { return name_; }
    bool aborted() const { return aborted_; }
    double established_at() const { return established_at_; }
    double last_data_at() const { return last_data_at_; }   // when the last new byte arrived in order
    double all_acked_at() const { return all_acked_at_; }   // when our data (and FIN) were fully acknowledged
    // "SYN,ACK seq=0 ack=1 win=65535 len=0" with sequence numbers relative to the ISS / IRS.
    std::string describe(const TcpSegment& s) const;

private:
    // output
    void emit(uint32_t seq, uint8_t flags, const Bytes& payload, bool syn_options = false);
    void send_syn(bool with_ack);
    void send_ack();
    uint32_t send_data_at(uint32_t seq);
    void try_send();
    // input
    void handle_ack(const TcpSegment& s);
    void handle_payload(const TcpSegment& s);
    void adopt_syn_options(const TcpSegment& s);
    // timers
    void arm_rto();
    void stop_rto();
    void on_rto();
    // helpers
    void set_state(TcpState s);
    void start_time_wait();
    void established();
    void note(const std::string& event);
    void say_event(const std::string& text) const;
    uint32_t data_end_seq() const { return iss_ + 1 + uint32_t(sndbuf_.size()); }
    uint32_t flight() const { return snd_nxt_ - snd_una_; }
    uint32_t adv_window() const;
    bool outstanding() const { return snd_una_ != snd_max_; }

    Simulator& sim_;
    std::string name_;
    Ipv4Addr addr_;
    uint16_t port_;
    TcpConfig cfg_;
    Ipv4Addr peer_addr_ = 0;
    uint16_t peer_port_ = 0;
    Output out_;
    Log log_;
    TcpState state_ = TcpState::CLOSED;

    // send side (RFC 9293 3.3.1)
    uint32_t iss_;
    uint32_t snd_una_, snd_nxt_, snd_max_;
    uint32_t snd_wnd_ = 0;                  // peer's window in bytes
    Bytes sndbuf_;                          // all application data; byte i has sequence iss+1+i
    bool fin_wanted_ = false, fin_sent_ = false;
    uint32_t fin_seq_ = 0;
    uint32_t mss_;                          // effective MSS = min(ours, peer's)
    int snd_wscale_ = 0, rcv_wscale_ = 0;
    bool ws_ok_ = false;

    // receive side
    uint32_t irs_ = 0, rcv_nxt_ = 0;
    Bytes received_;
    std::map<uint32_t, Bytes> ooo_;         // out-of-order data, key = offset from irs+1
    uint32_t ooo_bytes_ = 0;

    // congestion control (Reno)
    uint32_t cwnd_ = 0, ssthresh_ = 0;
    uint32_t dupacks_ = 0;
    bool in_recovery_ = false;

    // retransmission timer, Karn
    RtoEstimator rto_;
    Simulator::EventId rto_id_ = 0;
    bool rto_armed_ = false;
    int retries_ = 0;
    bool timing_ = false;
    uint32_t rtt_seq_ = 0;
    double rtt_start_ = 0;
    Simulator::EventId tw_id_ = 0;
    bool tw_armed_ = false;

    bool aborted_ = false;
    double established_at_ = -1, last_data_at_ = -1, all_acked_at_ = -1;
    TcpStats stats_;
    std::vector<CwndSample> samples_;
};

// ---- two endpoints over a simulated link -------------------------------------
struct TcpSimConfig {
    size_t bytes = 200000;
    double bw_mbps = 10.0;
    double delay_ms = 20.0;            // one-way propagation delay
    double loss = 0.01;                // probability a segment is lost (each direction)
    int queue_pkts = 40;               // drop-tail queue in front of the link, in 1500-byte packets
    uint64_t seed = 1;
    TcpConfig client;                  // the sender
    TcpConfig server;                  // the receiver
    bool trace = false;                // log every segment
    std::string pcap_path;             // "" = no pcap
    std::string csv_path;              // "" = no cwnd CSV
    double max_time = 3600;            // simulated seconds
    bool both_close = false;           // server also closes right after the handshake (simultaneous close)
    // Test hook: return true to drop this segment (from_client = direction).
    std::function<bool(const TcpSegment&, bool from_client)> drop_hook;
    // Called for every state change / notable event / (with trace) segment.
    // kind: "state", "event", "seg".
    std::function<void(const std::string& kind, double t, const std::string& line)> on_event;
};

struct LinkStats {
    uint64_t sent = 0, random_lost = 0, queue_dropped = 0, hook_dropped = 0, bytes = 0;
};

struct TcpSimResult {
    bool data_ok = false;              // receiver got exactly the bytes that were sent
    size_t bytes = 0;
    double t_established = 0;
    double t_data_done = 0;            // last byte delivered in order
    double t_end = 0;
    double goodput_mbps = 0;
    TcpState client_state = TcpState::CLOSED, server_state = TcpState::CLOSED;
    TcpStats client, server;
    uint32_t final_cwnd = 0, final_ssthresh = 0, mss = 0;
    double srtt = 0, rto = 0;
    LinkStats fwd, rev;                // client->server, server->client
    std::vector<CwndSample> cwnd;      // the sender's cwnd history
    std::string pcap_path, csv_path;
    size_t pcap_packets = 0;
};

TcpSimResult run_tcp_sim(const TcpSimConfig& cfg);

} // namespace netproto::transport
