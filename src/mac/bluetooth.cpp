// ============================================================================
// bluetooth.cpp - piconet baseband and L2CAP (see bluetooth.hpp)
// ============================================================================

#include "netproto/mac/bluetooth.hpp"

#include "netproto/core/sim.hpp"

#include <algorithm>
#include <deque>

namespace netproto::mac {

int bt_hop_channel(uint32_t master_addr, uint32_t slot) {
    // splitmix64 over (address, slot): a stand-in for the spec's hop selection kernel.
    uint64_t x = (uint64_t(master_addr) << 32) ^ slot;
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return int(x % BT_CHANNELS);
}

uint8_t bt_hec(uint8_t uap, uint16_t header10) {
    uint8_t reg = uap;
    for (int i = 0; i < 10; ++i) {
        int bit = (header10 >> i) & 1;                 // header bits go in least significant first
        int fb = ((reg >> 7) & 1) ^ bit;
        reg = uint8_t(reg << 1);
        if (fb) reg ^= 0xA7;                           // x^7 + x^5 + x^2 + x + 1 (the x^8 term is implicit)
    }
    return reg;
}

uint32_t bt_header_encode(const BtHeader& h, uint8_t uap) {
    uint16_t h10 = uint16_t((h.am_addr & 7) | ((h.type & 15) << 3) | (h.flow ? 1 << 7 : 0) | (h.arqn ? 1 << 8 : 0) | (h.seqn ? 1 << 9 : 0));
    return uint32_t(h10) | (uint32_t(bt_hec(uap, h10)) << 10);
}

bool bt_header_decode(uint32_t bits, uint8_t uap, BtHeader& out) {
    uint16_t h10 = uint16_t(bits & 0x3ff);
    if (bt_hec(uap, h10) != ((bits >> 10) & 0xff)) return false;
    out.am_addr = h10 & 7;
    out.type = (h10 >> 3) & 15;
    out.flow = h10 & (1 << 7);
    out.arqn = h10 & (1 << 8);
    out.seqn = h10 & (1 << 9);
    return true;
}

std::vector<uint8_t> bt_fec13(uint32_t bits, int n) {
    std::vector<uint8_t> v;
    for (int i = 0; i < n; ++i) {
        uint8_t b = (bits >> i) & 1;
        v.insert(v.end(), 3, b);
    }
    return v;
}

bool bt_fec13_decode(const std::vector<uint8_t>& coded, uint32_t& bits) {
    if (coded.size() % 3 != 0) return false;
    bits = 0;
    for (size_t i = 0; i < coded.size() / 3; ++i) {
        int ones = coded[3 * i] + coded[3 * i + 1] + coded[3 * i + 2];
        if (ones >= 2) bits |= 1u << i;
    }
    return true;
}

int bt_packet_slots(BtPacket p) {
    switch (p) {
    case BtPacket::DH3: return 3;
    case BtPacket::DH5: return 5;
    default: return 1;
    }
}

int bt_packet_max_payload(BtPacket p) {
    switch (p) {
    case BtPacket::DM1: return 17;
    case BtPacket::DH1: return 27;
    case BtPacket::DH3: return 183;
    case BtPacket::DH5: return 339;
    default: return 0;
    }
}

uint8_t bt_packet_type_code(BtPacket p) {
    switch (p) {
    case BtPacket::POLL: return 1;
    case BtPacket::DM1: return 3;
    case BtPacket::DH1: return 4;
    case BtPacket::DH3: return 11;
    case BtPacket::DH5: return 15;
    }
    return 0;
}

const char* bt_packet_name(BtPacket p) {
    switch (p) {
    case BtPacket::POLL: return "POLL";
    case BtPacket::DM1: return "DM1";
    case BtPacket::DH1: return "DH1";
    case BtPacket::DH3: return "DH3";
    case BtPacket::DH5: return "DH5";
    }
    return "?";
}

bool bt_packet_parse(const std::string& s, BtPacket& out) {
    std::string l;
    for (char c : s) l += char(std::tolower(static_cast<unsigned char>(c)));
    if (l == "dm1") out = BtPacket::DM1;
    else if (l == "dh1") out = BtPacket::DH1;
    else if (l == "dh3") out = BtPacket::DH3;
    else if (l == "dh5") out = BtPacket::DH5;
    else return false;
    return true;
}

Bytes l2cap_encode(uint16_t cid, const Bytes& payload) {
    Bytes b;
    uint16_t len = uint16_t(payload.size());
    b.push_back(uint8_t(len));
    b.push_back(uint8_t(len >> 8));
    b.push_back(uint8_t(cid));
    b.push_back(uint8_t(cid >> 8));
    b.insert(b.end(), payload.begin(), payload.end());
    return b;
}

bool l2cap_decode(const Bytes& f, uint16_t& cid, Bytes& payload) {
    if (f.size() < 4) return false;
    size_t len = size_t(f[0]) | size_t(f[1]) << 8;
    if (f.size() != 4 + len) return false;
    cid = uint16_t(f[2] | f[3] << 8);
    payload.assign(f.begin() + 4, f.end());
    return true;
}

std::vector<Bytes> bt_fragment(const Bytes& frame, int max_payload) {
    std::vector<Bytes> v;
    for (size_t off = 0; off < frame.size(); off += size_t(max_payload))
        v.emplace_back(frame.begin() + long(off), frame.begin() + long(std::min(frame.size(), off + size_t(max_payload))));
    return v;
}

bool l2cap_complete(const Bytes& r) {
    if (r.size() < 4) return false;
    return r.size() >= 4 + (size_t(r[0]) | size_t(r[1]) << 8);
}

double bt_theory_kbps(BtPacket data, BtPacket reverse) {
    double slots = bt_packet_slots(data) + bt_packet_slots(reverse);
    return bt_packet_max_payload(data) * 8 / (slots * BT_SLOT_S) / 1e3;
}

namespace {

// One direction of one link: a saturated stream of SDUs cut into baseband fragments.
struct Stream {
    std::deque<Bytes> pending;       // fragments of the SDU being sent
    Bytes sdu;                       // original SDU bytes, for verification
    Bytes rx;                        // reassembly buffer on the other side
    uint64_t delivered = 0;
    bool seqn = false;
};

class PiconetSim {
public:
    explicit PiconetSim(const PiconetConfig& c) : c_(c), rng_(c.seed), down_(size_t(c.slaves)), up_(size_t(c.slaves)) {
        sim_.set_trace(c.trace);
        stats_.sdus_down.assign(size_t(c.slaves), 0);
        stats_.sdus_up.assign(size_t(c.slaves), 0);
        stats_.channel_use.assign(BT_CHANNELS, 0);
        for (size_t i = 0; i < down_.size(); ++i) {
            refill_dir(down_[i], true);
            refill_dir(up_[i], false);
        }
    }

    PiconetStats run() {
        sim_.schedule(0, [this] { exchange(0, 0); });
        sim_.run(c_.duration_s);
        stats_.slots_total = uint64_t(c_.duration_s / BT_SLOT_S);
        for (int i = 0; i < c_.slaves; ++i) {
            stats_.down_kbps += double(stats_.sdus_down[size_t(i)]) * c_.sdu_bytes * 8 / c_.duration_s / 1e3;
            stats_.up_kbps += double(stats_.sdus_up[size_t(i)]) * c_.sdu_bytes * 8 / c_.duration_s / 1e3;
        }
        return stats_;
    }

private:
    // Next SDU of a saturated stream, cut for the packet type of this direction.
    void refill_dir(Stream& s, bool downlink) {
        Bytes payload(size_t(c_.sdu_bytes));
        for (size_t i = 0; i < payload.size(); ++i) payload[i] = uint8_t(rng_.int_in(0, 255));
        s.sdu = payload;
        Bytes frame = l2cap_encode(0x0040, payload);
        s.pending.clear();
        for (auto& f : bt_fragment(frame, bt_packet_max_payload(downlink ? c_.down : c_.up))) s.pending.push_back(std::move(f));
        s.rx.clear();
    }

    bool lost(int channel) {
        if (c_.wifi_interference && channel >= 30 && channel <= 51 && rng_.chance(0.9)) return true;
        return rng_.chance(c_.packet_loss);
    }

    // Sends one packet of `s` (or a POLL/NULL when nothing is queued). Returns slots used.
    // `downlink` selects the packet type; the packet hops on the channel of `slot`.
    int send_one(Stream& s, int slave, bool downlink, uint32_t slot) {
        int channel = bt_hop_channel(c_.master_addr, slot);
        ++stats_.packets;
        BtPacket type = downlink ? c_.down : c_.up;
        int slots = bt_packet_slots(type);
        ++stats_.channel_use[size_t(channel)];   // a multi-slot packet stays on the frequency of its first slot
        stats_.slots_used += uint64_t(slots);
        if (s.pending.empty()) refill_dir(s, downlink);
        bool bad = lost(channel);
        sim_.trace(downlink ? "master" : "slave" + std::to_string(slave + 1),
                   std::string(bt_packet_name(type)) + (downlink ? " -> slave " : " -> master ") + std::to_string(slave + 1) +
                       ", slot " + std::to_string(slot) + ", ch " + std::to_string(channel) + (bad ? "  LOST (NAK, will retransmit)" : ""));
        if (bad) {
            ++stats_.retransmissions;       // ARQN=NAK comes back, the same fragment is sent again next time
            return slots;
        }
        s.rx.insert(s.rx.end(), s.pending.front().begin(), s.pending.front().end());
        s.pending.pop_front();
        s.seqn = !s.seqn;
        if (l2cap_complete(s.rx)) {
            uint16_t cid;
            Bytes payload;
            if (!l2cap_decode(s.rx, cid, payload) || payload != s.sdu) stats_.reassembly_ok = false;
            ++s.delivered;
            if (downlink) ++stats_.sdus_down[size_t(slave)]; else ++stats_.sdus_up[size_t(slave)];
        }
        return slots;
    }

    // Master polls slave `i` at slot `slot` (even): its packet, then the slave's reply.
    void exchange(int i, uint32_t slot) {
        int m = send_one(down_[size_t(i)], i, true, slot);
        int s = send_one(up_[size_t(i)], i, false, slot + uint32_t(m));
        uint32_t next_slot = slot + uint32_t(m + s);
        int next = (i + 1) % c_.slaves;
        sim_.schedule_at(double(next_slot) * BT_SLOT_S, [this, next, next_slot] { exchange(next, next_slot); });
    }

    PiconetConfig c_;
    Simulator sim_;
    Rng rng_;
    std::vector<Stream> down_, up_;
    PiconetStats stats_;
};

} // namespace

PiconetStats run_piconet(const PiconetConfig& cfg) {
    PiconetConfig c = cfg;
    c.slaves = std::min(7, std::max(1, c.slaves));
    PiconetSim s(c);
    return s.run();
}

} // namespace netproto::mac
