#pragma once
// ============================================================================
// bluetooth.hpp - Bluetooth BR/EDR piconet (Bluetooth Core Spec, Baseband and L2CAP)
//
// One master and up to 7 active slaves (3-bit AM_ADDR 1..7) share a frequency
// hopping channel: 79 channels of 1 MHz, a new one every 625 us slot = 1600
// hops/s. Time is a TDD: the master transmits in even slots, the slave it
// addressed answers in the next odd slot. A packet may span 1, 3 or 5 slots
// and then stays on the frequency of its first slot.
//
// Simplification: the hop selection kernel of the spec (permutation/adder
// network over the master's BD_ADDR and clock) is replaced by a keyed hash of
// the same inputs. It is uniform over the 79 channels and identical for every
// device that knows the master address and clock, which is all a simulation needs.
// ============================================================================

#include "netproto/core/bytes.hpp"
#include "netproto/core/rng.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace netproto::mac {

constexpr int BT_CHANNELS = 79;
constexpr double BT_SLOT_S = 625e-6;

// Channel (0..78 = 2402..2480 MHz) used in the slot `slot` of the piconet whose master has address `master_lap_uap`.
int bt_hop_channel(uint32_t master_addr, uint32_t slot);

// ---- baseband packet header (18 bits: AM_ADDR 3, TYPE 4, FLOW 1, ARQN 1, SEQN 1, HEC 8) ----
struct BtHeader {
    uint8_t am_addr = 0;   // 0 = broadcast, 1..7 active slaves
    uint8_t type = 0;
    bool flow = true, arqn = false, seqn = false;
};
// Header Error Check: LFSR with generator x^8+x^7+x^5+x^2+x+1, seeded with the master's UAP.
uint8_t bt_hec(uint8_t uap, uint16_t header10);
uint32_t bt_header_encode(const BtHeader& h, uint8_t uap);               // 18 bits, first bit sent = bit 0
bool bt_header_decode(uint32_t bits18, uint8_t uap, BtHeader& out);      // false if the HEC fails
std::vector<uint8_t> bt_fec13(uint32_t bits, int n);                     // each bit sent 3 times (rate 1/3 FEC), 3n bits
bool bt_fec13_decode(const std::vector<uint8_t>& coded, uint32_t& bits); // majority vote

// ---- ACL packet types ----
enum class BtPacket { POLL, DM1, DH1, DH3, DH5 };
int bt_packet_slots(BtPacket p);
int bt_packet_max_payload(BtPacket p);        // user bytes
uint8_t bt_packet_type_code(BtPacket p);
const char* bt_packet_name(BtPacket p);
bool bt_packet_parse(const std::string& s, BtPacket& out);   // "dh1", "dh3", ...

// ---- L2CAP basic frame: length (2, LE) | channel id (2, LE) | payload ----
Bytes l2cap_encode(uint16_t cid, const Bytes& payload);
bool l2cap_decode(const Bytes& frame, uint16_t& cid, Bytes& payload);
// Cuts an L2CAP frame into baseband payloads of at most `max_payload` bytes.
std::vector<Bytes> bt_fragment(const Bytes& frame, int max_payload);
// True when `received` holds a complete L2CAP frame (header length + 4 bytes).
bool l2cap_complete(const Bytes& received);

struct PiconetConfig {
    int slaves = 3;                       // 1..7
    BtPacket down = BtPacket::DH5;        // master to slave data packets
    BtPacket up = BtPacket::DH1;          // slave to master
    int sdu_bytes = 600;                  // L2CAP payload per SDU
    double duration_s = 1.0;
    double packet_loss = 0.0;             // random loss probability per data packet
    bool wifi_interference = false;       // channels 30..51 (one 22 MHz Wi-Fi channel) lose 90% of packets
    uint32_t master_addr = 0x9e8b33;      // LAP of the master
    uint64_t seed = 1;
    bool trace = false;
};

struct PiconetStats {
    std::vector<uint64_t> sdus_down, sdus_up;   // delivered per slave
    uint64_t packets = 0, retransmissions = 0;
    uint64_t slots_used = 0, slots_total = 0;
    double down_kbps = 0, up_kbps = 0;          // user payload goodput, summed over slaves
    std::vector<uint64_t> channel_use;          // hops per channel
    bool reassembly_ok = true;                  // every delivered SDU matched the sent bytes
};

PiconetStats run_piconet(const PiconetConfig& cfg);

// Raw one-direction rate of a packet type if the other direction answers with 1-slot packets, kbit/s.
double bt_theory_kbps(BtPacket data, BtPacket reverse);

} // namespace netproto::mac
