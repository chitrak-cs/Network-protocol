// ============================================================================
// register.cpp - demos of the transport module: udp, tcp, sockets, sctp
// ============================================================================

#include "netproto/core/registry.hpp"
#include "netproto/transport/demos.hpp"

namespace netproto {

void register_transport_demos(Registry& r) {
    using namespace transport;
    r.add({"udp", "transport", "UDP header + pseudo-header checksum, real UDP echo on localhost (RFC 768)",
           "--count N        datagrams to echo (default 3)\n"
           "--msg TEXT       text of the first datagram (default \"hello udp\")\n"
           "--port P         server port (default 0 = ephemeral)\n"
           "--timeout-ms N   receive timeout (default 1000)\n"
           "--pcap PATH      capture file (default captures/udp.pcap)",
           run_udp_demo, false});
    r.add({"tcp", "transport",
           "TCP from scratch: handshake, state machine, sliding window, RTO, Reno (RFC 9293, 6298, 5681)",
           "--bytes N        bytes to transfer (default 300000)\n"
           "--loss P         loss probability per segment, both ways (default 0.02)\n"
           "--delay-ms N     one-way propagation delay (default 20)\n"
           "--bw-mbps N      link bandwidth (default 10)\n"
           "--queue N        router queue in packets (default 40)\n"
           "--iw N           initial cwnd in segments (default 1)\n"
           "--rcv-buf N      receiver buffer / window in bytes (default 65535)\n"
           "--wscale N       offer window scaling with shift N (default off)\n"
           "--mss N          maximum segment size (default 1460)\n"
           "--simultaneous-close   server closes at once too (FIN_WAIT/CLOSING path)\n"
           "--trace          print every segment\n"
           "--pcap PATH      capture file (default captures/tcp.pcap)\n"
           "--csv PATH       cwnd over time (default captures/tcp_cwnd.csv)",
           run_tcp_demo, true});
    r.add({"sockets", "transport", "Real TCP echo (bind/listen/accept/connect) and a select() multi-client server",
           "--clients N      clients for the select() server (default 4)\n"
           "--messages N     messages per client (default 3)\n"
           "--port P         server port (default 0 = ephemeral)\n"
           "--timeout-ms N   timeout for every blocking call (default 3000)",
           run_sockets_demo, false});
    r.add({"sctp", "transport", "SCTP chunks, CRC32c, 4-way cookie handshake, multi-stream delivery (RFC 9260)",
           "--streams N      streams in the association (default 3)\n"
           "--messages N     messages, round-robin over the streams (default 12)\n"
           "--drop LIST      comma list of message numbers whose first DATA is lost, or none (default 1)\n"
           "--loss P         extra random loss of DATA packets (default 0)\n"
           "--delay-ms N     one-way delay (default 20)\n"
           "--trace          print every packet\n"
           "--pcap PATH      capture file (default captures/sctp.pcap)",
           run_sctp_demo, true});
}

} // namespace netproto
