#pragma once
// ============================================================================
// arq.hpp - Automatic Repeat reQuest: Stop-and-Wait, Go-Back-N, Selective Repeat
//
// A sender pushes numbered frames over a link with transmission time tx and one-way
// propagation delay prop; each data frame and each acknowledgement is lost independently
// with probability `loss`. Everything runs on the core Simulator, so a run is
// deterministic for a given seed.
//
//   Stop-and-Wait      window 1; waits for the ACK of every frame
//   Go-Back-N          window W; cumulative ACK (n = "everything below n arrived");
//                      one timer; a timeout resends the whole window from the base
//   Selective Repeat   window W; individual ACKs, per-frame timers; the receiver buffers
//                      out-of-order frames and delivers them in order
//
// Sequence numbers are unbounded integers here (no wrap-around), which keeps the demo
// readable; a real protocol needs 2W sequence numbers for Selective Repeat and W+1 for GBN.
// ============================================================================

#include <cstdint>
#include <vector>

namespace netproto::link {

enum class ArqProtocol { STOP_AND_WAIT, GO_BACK_N, SELECTIVE_REPEAT };
const char* arq_name(ArqProtocol p);

struct ArqConfig {
    int frames = 100;          // frames to deliver
    double tx_time = 0.01;     // seconds to put one frame on the wire
    double prop_delay = 0.05;  // one-way propagation delay
    double loss = 0.1;         // loss probability of each data frame and each ACK
    int window = 4;            // sender window (ignored by Stop-and-Wait)
    double timeout = 0.0;      // retransmission timeout; 0 = 2*prop + 2*tx
    uint64_t seed = 1;
    bool trace = false;        // print every send / receive / timeout
    double max_time = 1e4;     // give up after this much simulated time
};

struct ArqResult {
    bool complete = false;           // every frame was delivered and acknowledged
    bool in_order = false;           // receiver got 0,1,2,... without gaps or duplicates
    int delivered = 0;
    int data_sent = 0;               // transmissions of data frames, retransmissions included
    int retransmissions = 0;
    int acks_sent = 0;
    double finish_time = 0.0;
    double efficiency = 0.0;         // frames * tx / finish_time (1.0 = link never idle)
    std::vector<int> delivered_order;
};

ArqResult run_arq(ArqProtocol proto, const ArqConfig& cfg);

// Textbook approximation for comparison with the simulation (Stallings, Data and Computer
// Communications): a = prop/tx; the ceiling is min(1, W/(1+2a)), reduced by retransmissions.
double arq_theory_efficiency(ArqProtocol proto, const ArqConfig& cfg);

} // namespace netproto::link
