// ============================================================================
// demo_sctp.cpp - "netproto sctp": cookie handshake and multi-stream delivery
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/transport/demos.hpp"
#include "netproto/transport/sctp.hpp"

#include <cctype>
#include <cstdlib>
#include <sstream>
#include <algorithm>

namespace netproto::transport {

int run_sctp_demo(const Args& a) {
    SctpSimConfig cfg;
    cfg.streams = std::max(1, a.get_int("streams", 3));
    cfg.messages = std::max(1, a.get_int("messages", 12));
    cfg.loss = a.get_double("loss", 0.0);
    cfg.delay_ms = a.get_double("delay-ms", 20.0);
    cfg.seed = uint64_t(a.get_int("seed", 1));
    cfg.trace = a.flag("trace");
    cfg.pcap_path = a.get_string("pcap", "captures/sctp.pcap");
    std::string drop = a.get_string("drop", "1");
    cfg.drop_messages.clear();
    if (drop != "none") {
        std::stringstream ss(drop);
        std::string tok;
        while (std::getline(ss, tok, ','))
            if (!tok.empty() && std::isdigit(static_cast<unsigned char>(tok[0]))) cfg.drop_messages.insert(std::atoi(tok.c_str()));
    }

    heading("SCTP association (RFC 9260)");
    kv("streams / messages", std::to_string(cfg.streams) + " / " + std::to_string(cfg.messages));
    std::string dl;
    for (int m : cfg.drop_messages) dl += (dl.empty() ? "" : ",") + std::to_string(m);
    kv("first DATA lost for", dl.empty() ? "nothing" : "message " + dl);

    int shown_events = 0;
    cfg.on_event = [&](const std::string& kind, double t, const std::string& line) {
        if (kind == "event" && ++shown_events > 12) return;
        sayln(color::DIM + "[" + fmt(t * 1000, 2) + " ms] " + color::RESET + line);
    };
    SctpSimResult r = run_sctp_sim(cfg);

    heading("Delivery to the application (times in ms after the association came up)");
    Table t({"msg", "stream", "ssn", "tsn", "arrived", "SCTP delivers", "one TCP stream", "SCTP gain"});
    double total_gain = 0;
    for (const SctpDelivery& d : r.deliveries) {
        double base = r.t_established * 1000;
        double gain = (d.tcp_like_delivered - d.sctp_delivered) * 1000;
        total_gain += gain;
        t.row({std::to_string(d.msg) + (d.retransmitted ? "*" : ""), std::to_string(d.stream), std::to_string(d.ssn),
               std::to_string(d.tsn), fmt(d.arrival * 1000 - base, 1), fmt(d.sctp_delivered * 1000 - base, 1),
               fmt(d.tcp_like_delivered * 1000 - base, 1), gain > 0.05 ? fmt(gain, 1) : "-"});
    }
    t.print();
    sayln("  * = needed a retransmission. Within one stream order is kept (a later message waits for the");
    sayln("    lost one); other streams are delivered on arrival. One ordered stream makes everyone wait.");

    heading("Summary");
    kv("handshake", r.handshake_ok ? color::GREEN + "4-way, cookie verified" + color::RESET : color::RED + "failed" + color::RESET);
    kv("shutdown", r.shutdown_ok ? color::GREEN + "3-way, clean" + color::RESET : color::RED + "incomplete" + color::RESET);
    kv("packets / lost", std::to_string(r.packets_sent) + " / " + std::to_string(r.packets_lost));
    kv("retransmissions", std::to_string(r.retransmissions) + " (" + std::to_string(r.fast_retransmits) + " fast, " +
                              std::to_string(r.timeouts) + " by timer)");
    kv("hol delay avoided", fmt(total_gain, 1) + " ms avoided by SCTP across all messages");
    if (!r.pcap_path.empty()) kv("pcap", r.pcap_path + " (" + std::to_string(r.pcap_packets) + " packets, IP proto 132)");
    return (r.handshake_ok && r.shutdown_ok) ? 0 : 1;
}

} // namespace netproto::transport
