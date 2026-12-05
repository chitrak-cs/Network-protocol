// ============================================================================
// sctp_sim.cpp - SCTP association over a simulated link (RFC 9260)
//
//   client                                   server (stateless until COOKIE-ECHO)
//   INIT(tag A, streams, TSN) ------------>
//                          <---------------- INIT-ACK(tag B, ..., State Cookie)
//   COOKIE-ECHO(cookie) ------------------>   verifies the cookie's MAC, only now
//                          <---------------- COOKIE-ACK                allocates state
//   DATA(tsn, stream, ssn) --------------->
//                          <---------------- SACK(cum tsn, gap blocks)
//   SHUTDOWN -------------->  <-- SHUTDOWN-ACK,  SHUTDOWN-COMPLETE -->
//
// Multi-stream delivery: the receiver orders messages per stream (SSN) and not
// across streams, so a lost chunk delays only its own stream. For comparison the
// result also records when each message would have been delivered by a single
// ordered byte stream (TCP): only after every lower TSN had arrived.
// Control packets are never lost in this simulation; DATA packets can be (random
// loss or drop_messages). There is no congestion control here, only the
// retransmission machinery: SACK-driven fast retransmit and a T3 timer.
// ============================================================================

#include "netproto/transport/sctp.hpp"

#include "netproto/core/pcap.hpp"
#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/transport/ipv4_local.hpp"

#include <algorithm>
#include <cstdio>
#include <map>
#include <memory>

namespace netproto::transport {

namespace {

bool seq_leq_u32(uint32_t a, uint32_t b) { return int32_t(a - b) <= 0; }

struct Outstanding {
    DataChunk chunk;
    int msg = 0;
    bool acked = false;
    int misses = 0;
    int sends = 0;
    double rto = 0;
};

struct Pending {
    int msg;
    uint32_t tsn;
    std::string text;
};

} // namespace

SctpSimResult run_sctp_sim(const SctpSimConfig& cfg) {
    Simulator sim;
    Rng rng(cfg.seed);
    SctpSimResult res;
    const Ipv4Addr ip_c = ipv4(10, 0, 0, 1), ip_s = ipv4(10, 0, 0, 2);
    const uint16_t port_c = 5000, port_s = 5001;
    const uint32_t tag_c = 0xA1B2C3D4u, tag_s = 0x5E6F7081u;
    const uint32_t tsn_c = 1000, tsn_s = 7000;
    const uint32_t secret = uint32_t(rng.engine()());      // the server's cookie key

    auto event = [&](const std::string& kind, const std::string& line) {
        if (cfg.on_event) cfg.on_event(kind, sim.now(), line);
    };

    std::unique_ptr<PcapWriter> pcap;
    if (!cfg.pcap_path.empty()) pcap = std::make_unique<PcapWriter>(cfg.pcap_path, LinkType::RAW_IP);
    uint16_t ip_id = 1;
    double busy[2] = {0, 0};
    const double bw = cfg.bw_mbps * 1e6, delay = cfg.delay_ms / 1000.0;

    // The server's handlers are declared first so the sender lambda can call them.
    std::function<void(const SctpPacket&)> server_rx, client_rx;
    std::set<int> hook_dropped;       // messages whose first transmission was already dropped

    auto xmit = [&](bool from_client, const SctpPacket& pk) {
        Bytes wire = encode_sctp(pk);
        Ipv4Addr s = from_client ? ip_c : ip_s, d = from_client ? ip_s : ip_c;
        Bytes ip = wrap_ipv4(s, d, PROTO_SCTP, wire, ip_id++);
        if (pcap && pcap->ok()) pcap->write(ip, sim.now());
        ++res.packets_sent;
        // Only DATA can be lost.
        bool lost = false;
        for (const SctpChunk& c : pk.chunks) {
            if (c.type != sctp::DATA) continue;
            DataChunk dc;
            parse_data(c, dc);
            int msg = int(dc.tsn - tsn_c);
            if (cfg.drop_messages.count(msg) && !hook_dropped.count(msg)) {
                hook_dropped.insert(msg);
                lost = true;
            } else if (cfg.loss > 0 && rng.chance(cfg.loss)) {
                lost = true;
            }
        }
        double& b = busy[from_client ? 0 : 1];
        b = std::max(sim.now(), b) + double(ip.size()) * 8.0 / bw;
        if (lost) ++res.packets_lost;
        if (cfg.trace)
            event("seg", std::string(from_client ? "client -> server  " : "server -> client  ") + describe_sctp(pk) +
                             (lost ? "   X lost on the wire" : ""));
        if (lost) return;
        sim.schedule_at(b + delay, [&, wire, from_client] {
            SctpPacket parsed;
            if (!decode_sctp(wire, parsed)) return;
            (from_client ? server_rx : client_rx)(parsed);
        });
    };
    auto to_server = [&](uint32_t vtag, std::vector<SctpChunk> chunks) {
        xmit(true, SctpPacket{port_c, port_s, vtag, std::move(chunks)});
    };
    auto to_client = [&](uint32_t vtag, std::vector<SctpChunk> chunks) {
        xmit(false, SctpPacket{port_s, port_c, vtag, std::move(chunks)});
    };

    // ---- messages -----------------------------------------------------------------
    const int n = cfg.messages;
    const int streams = std::max(1, cfg.streams);
    std::vector<SctpDelivery> dl(static_cast<size_t>(std::max(0, n)));
    std::vector<uint16_t> next_ssn_tx(static_cast<size_t>(streams), 0);
    std::map<uint32_t, Outstanding> out;

    // ---- client (sender) ---------------------------------------------------------------
    bool established = false, shutting_down = false;
    const double base_rto = std::max(0.05, 4 * (2 * delay));

    std::function<void(uint32_t)> arm_t3;
    auto send_chunk = [&](uint32_t tsn) {
        Outstanding& o = out[tsn];
        if (o.sends++ > 0) {
            ++res.retransmissions;
            dl[size_t(o.msg)].retransmitted = true;
        }
        to_server(tag_s, {make_data(o.chunk)});
    };
    arm_t3 = [&](uint32_t tsn) {
        sim.schedule(out[tsn].rto, [&, tsn] {
            Outstanding& o = out[tsn];
            if (o.acked) return;
            ++res.timeouts;
            event("event", "client: T3-rtx timer expired for tsn " + std::to_string(tsn) + ", retransmit");
            o.rto *= 2;
            send_chunk(tsn);
            arm_t3(tsn);
        });
    };
    auto start_shutdown = [&] {
        if (shutting_down) return;
        shutting_down = true;
        event("state", "client: all DATA acknowledged, sending SHUTDOWN");
        to_server(tag_s, {make_shutdown(tsn_c + uint32_t(n) - 1)});
    };

    client_rx = [&](const SctpPacket& pk) {
        for (const SctpChunk& c : pk.chunks) {
            if (c.type == sctp::INIT_ACK) {
                InitChunk ia;
                if (!parse_init(c, ia) || pk.vtag != tag_c) return;
                event("state", "client: INIT-ACK received (peer tag 0x" + to_hex(Bytes{uint8_t(ia.init_tag >> 24), uint8_t(ia.init_tag >> 16), uint8_t(ia.init_tag >> 8), uint8_t(ia.init_tag)}) +
                                   ", cookie " + std::to_string(ia.cookie.size()) + " bytes), echoing the cookie");
                to_server(ia.init_tag, {make_cookie_echo(ia.cookie)});
            } else if (c.type == sctp::COOKIE_ACK) {
                if (established) return;
                established = true;
                res.handshake_ok = true;
                res.t_established = sim.now();
                event("state", "client: COOKIE-ACK received, association ESTABLISHED");
                for (int i = 0; i < n; ++i) {
                    sim.schedule(double(i) * cfg.msg_interval_ms / 1000.0, [&, i] {
                        uint16_t sid = uint16_t(i % streams);
                        DataChunk d;
                        d.tsn = tsn_c + uint32_t(i);
                        d.stream_id = sid;
                        d.ssn = next_ssn_tx[sid]++;
                        d.data = to_bytes("message " + std::to_string(i) + " on stream " + std::to_string(sid));
                        Outstanding o;
                        o.chunk = d;
                        o.msg = i;
                        o.rto = base_rto;
                        out[d.tsn] = o;
                        dl[size_t(i)].msg = i;
                        dl[size_t(i)].stream = sid;
                        dl[size_t(i)].ssn = d.ssn;
                        dl[size_t(i)].tsn = d.tsn;
                        dl[size_t(i)].text = to_string(d.data);
                        send_chunk(d.tsn);
                        arm_t3(d.tsn);
                    });
                }
                if (n == 0) start_shutdown();
            } else if (c.type == sctp::SACK) {
                SackChunk sk;
                if (!parse_sack(c, sk)) continue;
                uint32_t highest = sk.cum_tsn;
                for (auto& [tsn, o] : out)
                    if (!o.acked && seq_leq_u32(tsn, sk.cum_tsn)) o.acked = true;
                for (const auto& g : sk.gaps) {
                    for (uint32_t t = sk.cum_tsn + g.first; t <= sk.cum_tsn + g.second; ++t)
                        if (out.count(t)) out[t].acked = true;
                    highest = std::max(highest, sk.cum_tsn + g.second);
                }
                // Missing-report counting (RFC 9260 7.2.4): a chunk below the highest SACKed TSN that
                // is still unacknowledged was "passed over"; the third report triggers fast retransmit.
                for (auto& [tsn, o] : out) {
                    if (o.acked || tsn >= highest) continue;
                    if (++o.misses == 3) {
                        ++res.fast_retransmits;
                        event("event", "client: 3 SACK reports miss tsn " + std::to_string(tsn) + ", fast retransmit");
                        send_chunk(tsn);
                    }
                }
                bool all = !out.empty() && static_cast<int>(out.size()) == n;
                for (auto& [tsn, o] : out) all = all && o.acked;
                if (all) start_shutdown();
            } else if (c.type == sctp::SHUTDOWN_ACK) {
                event("state", "client: SHUTDOWN-ACK received, sending SHUTDOWN-COMPLETE, association closed");
                to_server(tag_s, {make_simple(sctp::SHUTDOWN_COMPLETE)});
                res.shutdown_ok = true;
                res.t_end = sim.now();
            }
        }
    };

    // ---- server (receiver) ----------------------------------------------------------------
    uint32_t cum = tsn_c - 1;
    std::set<uint32_t> got;
    std::vector<uint16_t> next_ssn_rx(static_cast<size_t>(streams), 0);
    std::vector<std::map<uint16_t, Pending>> held(static_cast<size_t>(streams));
    std::map<uint32_t, double> arrival;
    bool server_assoc = false;

    auto cookie_mac = [&](const Bytes& body) {
        ByteWriter w;
        w.u32(secret).bytes(body);
        return crc32c(w.data());   // a real stack uses HMAC; CRC32c with a secret key shows the idea
    };

    server_rx = [&](const SctpPacket& pk) {
        for (const SctpChunk& c : pk.chunks) {
            if (c.type == sctp::INIT) {
                InitChunk in;
                if (!parse_init(c, in)) return;
                // Build the cookie from what the INIT told us, sign it, keep NO state.
                ByteWriter body;
                body.u32(in.init_tag).u32(tag_s).u32(in.initial_tsn).u16(in.out_streams).u16(in.in_streams);
                ByteWriter cookie;
                cookie.bytes(body.data()).u32(cookie_mac(body.data()));
                event("state", "server: INIT received, replying INIT-ACK with a signed cookie, no state kept");
                InitChunk ia{tag_s, 65535, uint16_t(streams), uint16_t(streams), tsn_s, cookie.take()};
                to_client(in.init_tag, {make_init(ia, true)});
            } else if (c.type == sctp::COOKIE_ECHO) {
                const Bytes& ck = c.value;
                if (ck.size() != 20) return;
                Bytes body(ck.begin(), ck.begin() + 16);
                uint32_t mac = uint32_t(ck[16]) << 24 | uint32_t(ck[17]) << 16 | uint32_t(ck[18]) << 8 | ck[19];
                if (mac != cookie_mac(body)) {
                    event("state", "server: COOKIE-ECHO with a bad MAC, ignored");
                    return;
                }
                res.cookie_checked = true;
                server_assoc = true;
                event("state", "server: cookie MAC verified, association created, ESTABLISHED");
                to_client(tag_c, {make_simple(sctp::COOKIE_ACK)});
            } else if (c.type == sctp::DATA && server_assoc) {
                DataChunk d;
                if (!parse_data(c, d)) continue;
                SackChunk sk;
                if (got.count(d.tsn) || d.tsn <= cum) {
                    sk.dup_tsns.push_back(d.tsn);
                } else {
                    got.insert(d.tsn);
                    int msg = int(d.tsn - tsn_c);
                    arrival[d.tsn] = sim.now();
                    dl[size_t(msg)].arrival = sim.now();
                    while (got.count(cum + 1)) ++cum;
                    // Per-stream ordered delivery by SSN.
                    held[d.stream_id][d.ssn] = {msg, d.tsn, to_string(d.data)};
                    auto& q = held[d.stream_id];
                    while (q.count(next_ssn_rx[d.stream_id])) {
                        Pending p = q[next_ssn_rx[d.stream_id]];
                        q.erase(next_ssn_rx[d.stream_id]);
                        ++next_ssn_rx[d.stream_id];
                        dl[size_t(p.msg)].sctp_delivered = sim.now();
                    }
                }
                sk.cum_tsn = cum;
                sk.a_rwnd = 65535;
                // Gap ack blocks: runs of received TSNs above the cumulative ack point.
                uint32_t run_start = 0, prev = 0;
                bool in_run = false;
                for (uint32_t t : got) {
                    if (t <= cum) continue;
                    if (in_run && t == prev + 1) {
                        prev = t;
                        continue;
                    }
                    if (in_run) sk.gaps.emplace_back(uint16_t(run_start - cum), uint16_t(prev - cum));
                    run_start = prev = t;
                    in_run = true;
                }
                if (in_run) sk.gaps.emplace_back(uint16_t(run_start - cum), uint16_t(prev - cum));
                to_client(tag_c, {make_sack(sk)});
            } else if (c.type == sctp::SHUTDOWN) {
                event("state", "server: SHUTDOWN received, replying SHUTDOWN-ACK");
                to_client(tag_c, {make_simple(sctp::SHUTDOWN_ACK)});
            } else if (c.type == sctp::SHUTDOWN_COMPLETE) {
                server_assoc = false;
                event("state", "server: SHUTDOWN-COMPLETE received, association closed");
            }
        }
    };

    // ---- go -----------------------------------------------------------------------------------
    event("state", "client: sending INIT (verification tag 0 in the common header)");
    InitChunk init{tag_c, 65535, uint16_t(streams), uint16_t(streams), tsn_c, {}};
    to_server(0, {make_init(init, false)});
    sim.run(600);

    // One ordered byte stream would hand message i to the application only after every lower TSN had arrived.
    double running = 0;
    for (int i = 0; i < n; ++i) {
        running = std::max(running, dl[size_t(i)].arrival);
        dl[size_t(i)].tcp_like_delivered = running;
    }
    res.deliveries = dl;
    if (pcap) {
        res.pcap_path = pcap->path();
        res.pcap_packets = pcap->count();
    }
    return res;
}

} // namespace netproto::transport
