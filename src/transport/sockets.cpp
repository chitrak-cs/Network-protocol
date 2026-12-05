// ============================================================================
// sockets.cpp - real TCP echo server/client and a select()-based multi-client
// server over 127.0.0.1
// ============================================================================

#include "netproto/transport/sockets.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>
#include <algorithm>

namespace netproto::transport {

namespace {

// Closes the descriptor when it goes out of scope.
class Fd {
public:
    Fd() = default;
    explicit Fd(int fd) : fd_(fd) {}
    ~Fd() { reset(); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    Fd& operator=(Fd&& o) noexcept {
        if (this != &o) {
            reset();
            fd_ = o.fd_;
            o.fd_ = -1;
        }
        return *this;
    }
    Fd(Fd&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
    int get() const { return fd_; }
    void reset() {
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
    }

private:
    int fd_ = -1;
};

void set_timeouts(int fd, int ms) {
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

sockaddr_in loopback(uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    return a;
}

// socket + bind + listen on 127.0.0.1:port; reports the port actually chosen.
bool open_listener(Fd& fd, uint16_t& port, std::string& err) {
    fd = Fd(socket(AF_INET, SOCK_STREAM, 0));
    if (fd.get() < 0) {
        err = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    int one = 1;
    setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in a = loopback(port);
    socklen_t len = sizeof(a);
    if (bind(fd.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0 ||
        listen(fd.get(), 16) < 0 || getsockname(fd.get(), reinterpret_cast<sockaddr*>(&a), &len) < 0) {
        err = std::string("bind/listen: ") + std::strerror(errno);
        return false;
    }
    port = ntohs(a.sin_port);
    return true;
}

bool send_all(int fd, const char* p, size_t n) {
    while (n > 0) {
        ssize_t k = send(fd, p, n, MSG_NOSIGNAL);
        if (k <= 0) return false;
        p += k;
        n -= size_t(k);
    }
    return true;
}

// Reads exactly n bytes (TCP is a byte stream: one recv() may return less).
bool recv_exact(int fd, std::string& out, size_t n) {
    out.clear();
    char buf[2048];
    while (out.size() < n) {
        ssize_t k = recv(fd, buf, std::min(sizeof(buf), n - out.size()), 0);
        if (k <= 0) return false;
        out.append(buf, size_t(k));
    }
    return true;
}

std::string peer_text(const sockaddr_in& a) {
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a.sin_addr, ip, sizeof(ip));
    return std::string(ip) + ":" + std::to_string(ntohs(a.sin_port));
}

struct SafeLog {
    std::mutex m;
    std::vector<std::string> lines;
    void add(const std::string& s) {
        std::lock_guard<std::mutex> l(m);
        lines.push_back(s);
    }
};

} // namespace

// ---------------------------------------------------------------------------
// Simple echo: accept one connection, echo until the client closes
// ---------------------------------------------------------------------------
TcpEchoReport run_tcp_echo(const std::vector<std::string>& messages, int timeout_ms, uint16_t port) {
    TcpEchoReport rep;
    rep.sent = messages;
    Fd listener;
    if (!open_listener(listener, port, rep.error)) return rep;
    rep.port = port;
    SafeLog log;
    log.add("socket(), bind(127.0.0.1:" + std::to_string(port) + "), listen()");

    std::thread server([&] {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(listener.get(), &rd);
        timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        if (select(listener.get() + 1, &rd, nullptr, nullptr, &tv) <= 0) {   // accept() with a timeout
            log.add("accept timed out");
            return;
        }
        sockaddr_in peer{};
        socklen_t plen = sizeof(peer);
        Fd conn(accept(listener.get(), reinterpret_cast<sockaddr*>(&peer), &plen));
        if (conn.get() < 0) return;
        set_timeouts(conn.get(), timeout_ms);
        log.add("accept() -> connection from " + peer_text(peer));
        char buf[2048];
        for (;;) {
            ssize_t n = recv(conn.get(), buf, sizeof(buf), 0);
            if (n <= 0) {
                log.add(n == 0 ? "recv() = 0: client closed, server closes too" : "recv() timed out");
                break;
            }
            log.add("recv() " + std::to_string(n) + " bytes, echoing");
            if (!send_all(conn.get(), buf, size_t(n))) break;
        }
    });

    {
        Fd c(socket(AF_INET, SOCK_STREAM, 0));
        sockaddr_in a = loopback(port);
        if (c.get() < 0) {
            rep.error = std::string("socket: ") + std::strerror(errno);
        } else {
            set_timeouts(c.get(), timeout_ms);
            if (connect(c.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) {
                rep.error = std::string("connect: ") + std::strerror(errno);
            } else {
                for (const std::string& m : messages) {
                    std::string back;
                    if (!send_all(c.get(), m.data(), m.size()) || !recv_exact(c.get(), back, m.size())) {
                        rep.error = "send/recv failed or timed out";
                        break;
                    }
                    rep.echoed.push_back(back);
                }
            }
        }
    }   // client socket closed here -> the server sees EOF
    server.join();
    rep.server_log = log.lines;
    rep.ok = rep.error.empty() && rep.echoed == rep.sent;
    return rep;
}

// ---------------------------------------------------------------------------
// select() server: one thread, many clients
// ---------------------------------------------------------------------------
SelectReport run_select_server(int clients, int messages_per_client, int timeout_ms, uint16_t port) {
    SelectReport rep;
    rep.clients = clients;
    Fd listener;
    if (!open_listener(listener, port, rep.error)) return rep;
    rep.port = port;
    SafeLog log;
    log.add("listening on 127.0.0.1:" + std::to_string(port) + ", one select() loop for all sockets");

    std::atomic<int> connected{0};
    std::atomic<size_t> echoed_bytes{0};
    std::atomic<int> max_open{0};
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    std::thread server([&] {
        std::vector<int> conns;
        while (rep.served < clients && std::chrono::steady_clock::now() < deadline) {
            fd_set rd;
            FD_ZERO(&rd);
            FD_SET(listener.get(), &rd);
            int maxfd = listener.get();
            for (int fd : conns) {
                FD_SET(fd, &rd);
                maxfd = std::max(maxfd, fd);
            }
            timeval tv{0, 100 * 1000};
            int ready = select(maxfd + 1, &rd, nullptr, nullptr, &tv);
            if (ready <= 0) continue;
            if (FD_ISSET(listener.get(), &rd)) {
                sockaddr_in peer{};
                socklen_t plen = sizeof(peer);
                int fd = accept(listener.get(), reinterpret_cast<sockaddr*>(&peer), &plen);
                if (fd >= 0) {
                    conns.push_back(fd);
                    max_open = std::max<int>(max_open, int(conns.size()));
                    log.add("select: listener readable, accept() fd " + std::to_string(fd) + " from " + peer_text(peer) +
                            " (" + std::to_string(conns.size()) + " open)");
                }
            }
            for (size_t i = 0; i < conns.size();) {
                int fd = conns[i];
                if (!FD_ISSET(fd, &rd)) {
                    ++i;
                    continue;
                }
                char buf[2048];
                ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
                if (n > 0) {
                    send_all(fd, buf, size_t(n));
                    echoed_bytes += size_t(n);
                    log.add("select: fd " + std::to_string(fd) + " readable, echoed " + std::to_string(n) + " bytes");
                    ++i;
                } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    ++i;
                } else {
                    log.add("select: fd " + std::to_string(fd) + " closed by client");
                    ::close(fd);
                    conns.erase(conns.begin() + long(i));
                    ++rep.served;
                }
            }
        }
        for (int fd : conns) ::close(fd);
    });

    std::mutex res_m;
    std::vector<std::thread> threads;
    std::vector<std::string> results(static_cast<size_t>(clients));
    std::vector<bool> good(static_cast<size_t>(clients), false);
    for (int c = 0; c < clients; ++c) {
        threads.emplace_back([&, c] {
            Fd s(socket(AF_INET, SOCK_STREAM, 0));
            if (s.get() < 0) return;
            set_timeouts(s.get(), timeout_ms);
            sockaddr_in a = loopback(port);
            if (connect(s.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) {
                results[size_t(c)] = "client " + std::to_string(c) + ": connect failed";
                return;
            }
            ++connected;
            // Wait until every client is connected, so the server really has them all open at once.
            for (int w = 0; w < 200 && connected < clients; ++w) std::this_thread::sleep_for(std::chrono::milliseconds(5));
            int okc = 0;
            for (int m = 0; m < messages_per_client; ++m) {
                std::string msg = "client " + std::to_string(c) + " message " + std::to_string(m);
                std::string back;
                if (!send_all(s.get(), msg.data(), msg.size()) || !recv_exact(s.get(), back, msg.size())) break;
                if (back == msg) ++okc;
                std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            std::lock_guard<std::mutex> l(res_m);
            results[size_t(c)] = "client " + std::to_string(c) + ": " + std::to_string(okc) + "/" +
                                 std::to_string(messages_per_client) + " messages echoed correctly";
            good[size_t(c)] = okc == messages_per_client;
        });
    }
    for (auto& t : threads) t.join();   // client sockets close as the threads end
    server.join();

    rep.max_concurrent = max_open;
    rep.bytes_echoed = echoed_bytes;
    rep.server_log = log.lines;
    rep.client_results = results;
    bool all = true;
    for (bool g : good) all = all && g;
    rep.ok = rep.error.empty() && all && rep.served == clients;
    return rep;
}

} // namespace netproto::transport
