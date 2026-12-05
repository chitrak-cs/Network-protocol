#pragma once
// ============================================================================
// net.hpp - small POSIX socket helpers shared by the application demos
//
// Everything binds/connects on 127.0.0.1 by default and every blocking call has
// a timeout (poll()), so a demo or a test can never hang. Also provides the
// "C:" / "S:" dialogue logging used by all text protocols.
// ============================================================================

#include "netproto/core/bytes.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace netproto::app {

// ----------------------------------------------------------------------------
// RAII file descriptor
// ----------------------------------------------------------------------------
class Socket {
public:
    Socket() = default;
    explicit Socket(int fd) : fd_(fd) {}
    Socket(Socket&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
    Socket& operator=(Socket&& o) noexcept;
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    ~Socket() { close(); }
    int fd() const { return fd_; }
    bool valid() const { return fd_ >= 0; }
    void close();

private:
    int fd_ = -1;
};

// Listening TCP socket on 127.0.0.1. `port` 0 = ephemeral; the chosen port is written back.
Socket tcp_listen(uint16_t& port, int backlog = 8);
// Accepts one connection; returns an invalid Socket on timeout.
Socket tcp_accept(const Socket& listener, int timeout_ms);
Socket tcp_connect(const std::string& host, uint16_t port, int timeout_ms = 2000);
// UDP socket bound to 127.0.0.1 (`port` 0 = ephemeral, written back).
Socket udp_bind(uint16_t& port);
// UDP socket that is not bound (client side).
Socket udp_client();

bool wait_readable(int fd, int timeout_ms);
bool send_all(const Socket& s, const void* data, size_t n);
inline bool send_all(const Socket& s, const std::string& text) { return send_all(s, text.data(), text.size()); }
inline bool send_all(const Socket& s, const Bytes& b) { return send_all(s, b.data(), b.size()); }

// recv with a timeout: >0 bytes read, 0 peer closed, -1 error, -2 timeout.
long recv_some(const Socket& s, uint8_t* buf, size_t n, int timeout_ms);

bool udp_send_to(const Socket& s, const std::string& ip, uint16_t port, const Bytes& data);
// Returns false on timeout. Fills the sender address.
bool udp_recv_from(const Socket& s, Bytes& out, std::string& from_ip, uint16_t& from_port, int timeout_ms);

// ----------------------------------------------------------------------------
// LineReader: buffered reads of CRLF lines / exact byte counts / delimited blocks.
// An optional stop flag lets a server thread leave an idle read quickly.
// ----------------------------------------------------------------------------
class LineReader {
public:
    explicit LineReader(const Socket& s, int timeout_ms = 2000, const std::atomic<bool>* stop = nullptr)
        : s_(s), timeout_ms_(timeout_ms), stop_(stop) {}
    bool read_line(std::string& line);                       // CRLF (or LF) stripped
    bool read_exact(size_t n, std::string& out);
    bool read_until(const std::string& delim, std::string& out);   // delimiter kept
    bool eof() const { return eof_; }
    bool timed_out() const { return timed_out_; }
    std::string& buffer() { return buf_; }

private:
    bool fill();
    const Socket& s_;
    int timeout_ms_;
    const std::atomic<bool>* stop_;
    std::string buf_;
    bool eof_ = false, timed_out_ = false;
};

// ----------------------------------------------------------------------------
// Server thread: runs `body(stop_flag)` until stop() / destruction.
// ----------------------------------------------------------------------------
class ServerThread {
public:
    explicit ServerThread(std::function<void(const std::atomic<bool>&)> body);
    ~ServerThread() { stop(); }
    void stop();

private:
    std::atomic<bool> stop_{false};
    std::thread th_;
};

// Accept loop for line protocols: calls `handler(conn)` for each connection until stopped.
void serve_tcp(const Socket& listener, const std::atomic<bool>& stop, const std::function<void(Socket&)>& handler);

// ----------------------------------------------------------------------------
// Console logging of dialogues
// ----------------------------------------------------------------------------
std::string printable(const std::string& s);        // CR/LF stripped at the end, control bytes as \xNN
void log_c(const std::string& text);                // "C: text" (client, green)
void log_s(const std::string& text);                // "S: text" (server, yellow)
void set_quiet(bool q);                             // silences log_c/log_s (not notes)
void log_note(const std::string& text);             // "   # text" (dim)
void log_who(const std::string& who, const std::string& text);   // custom prefix

} // namespace netproto::app
