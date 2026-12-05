// ============================================================================
// demo_sockets.cpp - "netproto sockets": the sockets API with real TCP
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/transport/demos.hpp"
#include "netproto/transport/sockets.hpp"
#include <algorithm>

namespace netproto::transport {

int run_sockets_demo(const Args& a) {
    int clients = std::max(1, a.get_int("clients", 4));
    int msgs = std::max(1, a.get_int("messages", 3));
    uint16_t port = uint16_t(a.get_int("port", 0));
    int timeout = a.get_int("timeout-ms", 3000);

    heading("TCP echo: socket, bind, listen, accept / connect");
    std::vector<std::string> m = {"hello tcp", "TCP is a byte stream, not messages", "bye"};
    TcpEchoReport e = run_tcp_echo(m, timeout, port);
    if (!e.error.empty()) {
        sayln(color::RED + "  error: " + e.error + color::RESET);
        return 1;
    }
    for (const std::string& l : e.server_log) sayln("  server: " + l);
    for (size_t i = 0; i < e.sent.size() && i < e.echoed.size(); ++i)
        sayln("  client: sent \"" + e.sent[i] + "\", got back \"" + e.echoed[i] + "\"");
    kv("result", e.ok ? color::GREEN + "echo correct" + color::RESET : color::RED + "echo failed" + color::RESET);

    heading("select(): one thread, " + std::to_string(clients) + " clients at once");
    SelectReport s = run_select_server(clients, msgs, timeout, 0);
    if (!s.error.empty()) {
        sayln(color::RED + "  error: " + s.error + color::RESET);
        return 1;
    }
    size_t shown = 0;
    for (const std::string& l : s.server_log) {
        if (++shown > 16) {
            sayln("  ... (" + std::to_string(s.server_log.size() - 16) + " more server events)");
            break;
        }
        sayln("  server: " + l);
    }
    for (const std::string& r : s.client_results) sayln("  " + r);
    kv("connections served", std::to_string(s.served) + " of " + std::to_string(s.clients));
    kv("open at the same time", std::to_string(s.max_concurrent));
    kv("bytes echoed", std::to_string(s.bytes_echoed));
    kv("result", s.ok ? color::GREEN + "all clients served by one select() loop" + color::RESET
                      : color::RED + "failed" + color::RESET);
    return (e.ok && s.ok) ? 0 : 1;
}

} // namespace netproto::transport
