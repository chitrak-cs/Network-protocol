// ============================================================================
// register.cpp - registers the demos of the mac module
// ============================================================================

#include "netproto/core/registry.hpp"
#include "netproto/mac/demos.hpp"

namespace netproto {

void register_mac_demos(Registry& r) {
    using namespace netproto::mac;
    r.add({"aloha", "mac", "Pure and slotted ALOHA: throughput vs offered load against G*e^-2G and G*e^-G",
           "--duration N   simulated frame times per run (default 20000)\n"
           "--gmax X       largest offered load G in the table (default 3)",
           demo_aloha});
    r.add({"csma", "mac", "1-persistent, non-persistent and p-persistent CSMA: throughput vs load",
           "--stations N   number of stations (default 20)\n"
           "--a X          propagation delay / frame time (default 0.01)\n"
           "--p X          p for p-persistent CSMA (default 0.1)\n"
           "--duration N   simulated frame times per run (default 3000)",
           demo_csma});
    r.add({"csmacd", "mac", "CSMA/CD with binary exponential backoff (IEEE 802.3): event trace and statistics",
           "--stations N   stations on the bus (default 5)\n"
           "--frame BYTES  frame size (default 512)\n"
           "--tau US       worst-case one-way propagation delay in microseconds (default 25.6)\n"
           "--load X       offered load as a fraction of capacity, 0 = saturated (default 0)\n"
           "--duration S   simulated seconds (default 0.5)\n"
           "--trace        print every event (use a short --duration)",
           demo_csmacd});
    r.add({"csmaca", "mac", "CSMA/CA (802.11 DCF) with DIFS/SIFS, contention window, RTS/CTS and the hidden terminal",
           "--senders N    saturated senders (default 4)\n"
           "--payload B    data bytes per frame (default 1000)\n"
           "--duration S   simulated seconds (default 2)\n"
           "--rts          run one scenario with RTS/CTS on (otherwise a comparison table)\n"
           "--hidden       run one scenario with two groups of hidden senders\n"
           "--trace        print every frame of a single scenario (use --duration 0.02)",
           demo_csmaca});
    r.add({"token", "mac", "Token ring and polling (controlled access): throughput and per-station delay",
           "--stations N   stations (default 8)\n"
           "--hop X        token pass / poll time in frame times (default 0.05)\n"
           "--frames K     frames per turn, 0 = until the queue is empty (default 0)\n"
           "--load X       load for the per-station table (default 0.7)\n"
           "--hot X        station 0 generates X times the load of the others (default 1)\n"
           "--duration N   simulated frame times per run (default 20000)",
           demo_token});
    r.add({"channelization", "mac", "FDMA and TDMA schedules; CDMA with Walsh codes (spread, sum, decode)",
           "--stations N   stations, power of two for CDMA (default 4)\n"
           "--bits N       data bits per station (default 8)\n"
           "--noise S      Gaussian noise sigma added to the channel (default 0)\n"
           "--silent K     station K stays silent (default none)",
           demo_channelization});
    r.add({"wifi", "mac", "IEEE 802.11 frame builder/parser: To DS / From DS addresses, written to a pcap",
           "--pcap PATH    output file (default captures/wifi.pcap)",
           demo_wifi});
    r.add({"bluetooth", "mac", "Bluetooth piconet: master + slaves, 1600 hops/s, TDD slots, L2CAP over baseband packets",
           "--slaves N     active slaves 1..7 (default 3)\n"
           "--down TYPE    master-to-slave packet: dm1, dh1, dh3, dh5 (default dh5)\n"
           "--up TYPE      slave-to-master packet (default dh1)\n"
           "--sdu BYTES    L2CAP payload size (default 600)\n"
           "--loss P       random packet loss probability (default 0)\n"
           "--wifi         add 802.11 interference on Bluetooth channels 30..51\n"
           "--duration S   simulated seconds (default 1)\n"
           "--trace        print every packet (use --duration 0.01)",
           demo_bluetooth});
}

} // namespace netproto
