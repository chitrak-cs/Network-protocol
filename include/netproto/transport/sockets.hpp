#pragma once
// ============================================================================
// sockets.hpp - the Berkeley sockets API with real TCP on 127.0.0.1
//
// Server side:  socket() -> bind() -> listen() -> accept() -> recv()/send() -> close()
// Client side:  socket() -> connect() -> send()/recv() -> close()
//
// run_tcp_echo: a one-client-at-a-time echo server in a thread.
// run_select_server: one thread serves many clients at once with select(): the
// listening socket and every client socket sit in one fd_set, and select() says
// which are readable (a new connection to accept(), or data to echo).
// Every blocking call has a timeout, and everything binds to 127.0.0.1 only.
// ============================================================================

#include <cstdint>
#include <string>
#include <vector>

namespace netproto::transport {

struct TcpEchoReport {
    uint16_t port = 0;
    std::vector<std::string> sent, echoed;
    std::vector<std::string> server_log;     // what the server saw, in order
    bool ok = false;
    std::string error;
};

TcpEchoReport run_tcp_echo(const std::vector<std::string>& messages, int timeout_ms = 2000, uint16_t port = 0);

struct SelectReport {
    uint16_t port = 0;
    int clients = 0;
    int served = 0;                          // connections the server saw close
    int max_concurrent = 0;                  // most client sockets open at the same time
    size_t bytes_echoed = 0;
    std::vector<std::string> server_log;
    std::vector<std::string> client_results; // one line per client
    bool ok = false;
    std::string error;
};

SelectReport run_select_server(int clients, int messages_per_client, int timeout_ms = 3000, uint16_t port = 0);

} // namespace netproto::transport
