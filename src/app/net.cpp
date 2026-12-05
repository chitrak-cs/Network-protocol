// ============================================================================
// net.cpp - POSIX socket helpers and dialogue logging for the app module
// ============================================================================

#include "netproto/app/net.hpp"

#include "netproto/core/console.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <csignal>
#include <cstdio>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace netproto::app {

namespace {
sockaddr_in make_addr(const std::string& ip, uint16_t port) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &a.sin_addr);
    return a;
}
void fcntl_nonblock(int fd) { fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK); }
void fcntl_block(int fd) { fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) & ~O_NONBLOCK); }
void ignore_sigpipe() {
    static bool done = (std::signal(SIGPIPE, SIG_IGN), true);
    (void)done;
}
uint16_t local_port(int fd) {
    sockaddr_in a{};
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
    return ntohs(a.sin_port);
}
} // namespace

Socket& Socket::operator=(Socket&& o) noexcept {
    if (this != &o) {
        close();
        fd_ = o.fd_;
        o.fd_ = -1;
    }
    return *this;
}

void Socket::close() {
    if (fd_ >= 0) ::close(fd_);
    fd_ = -1;
}

Socket tcp_listen(uint16_t& port, int backlog) {
    ignore_sigpipe();
    Socket s(::socket(AF_INET, SOCK_STREAM, 0));
    if (!s.valid()) return {};
    int one = 1;
    setsockopt(s.fd(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in a = make_addr("127.0.0.1", port);
    if (::bind(s.fd(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || ::listen(s.fd(), backlog) != 0) return {};
    port = local_port(s.fd());
    return s;
}

Socket tcp_accept(const Socket& l, int timeout_ms) {
    if (!wait_readable(l.fd(), timeout_ms)) return {};
    return Socket(::accept(l.fd(), nullptr, nullptr));
}

Socket tcp_connect(const std::string& host, uint16_t port, int timeout_ms) {
    ignore_sigpipe();
    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || !res) return {};
    Socket s(::socket(AF_INET, SOCK_STREAM, 0));
    if (!s.valid()) { freeaddrinfo(res); return {}; }
    fcntl_nonblock(s.fd());
    int rc = ::connect(s.fd(), res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);
    if (rc != 0 && errno != EINPROGRESS) return {};
    if (rc != 0) {
        pollfd p{s.fd(), POLLOUT, 0};
        if (::poll(&p, 1, timeout_ms) <= 0) return {};
        int err = 0;
        socklen_t len = sizeof(err);
        getsockopt(s.fd(), SOL_SOCKET, SO_ERROR, &err, &len);
        if (err != 0) return {};
    }
    fcntl_block(s.fd());
    return s;
}

Socket udp_bind(uint16_t& port) {
    Socket s(::socket(AF_INET, SOCK_DGRAM, 0));
    if (!s.valid()) return {};
    sockaddr_in a = make_addr("127.0.0.1", port);
    if (::bind(s.fd(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) return {};
    port = local_port(s.fd());
    return s;
}

Socket udp_client() { return Socket(::socket(AF_INET, SOCK_DGRAM, 0)); }

bool wait_readable(int fd, int timeout_ms) {
    pollfd p{fd, POLLIN, 0};
    return ::poll(&p, 1, timeout_ms) > 0 && (p.revents & (POLLIN | POLLHUP | POLLERR));
}

bool send_all(const Socket& s, const void* data, size_t n) {
    const char* p = static_cast<const char*>(data);
    while (n > 0) {
        pollfd pf{s.fd(), POLLOUT, 0};
        if (::poll(&pf, 1, 2000) <= 0) return false;
        ssize_t k = ::send(s.fd(), p, n, MSG_NOSIGNAL);
        if (k <= 0) {
            if (errno == EINTR) continue;
            return false;
        }
        p += k;
        n -= size_t(k);
    }
    return true;
}

long recv_some(const Socket& s, uint8_t* buf, size_t n, int timeout_ms) {
    if (!wait_readable(s.fd(), timeout_ms)) return -2;
    ssize_t k = ::recv(s.fd(), buf, n, 0);
    return k < 0 ? -1 : k;
}

bool udp_send_to(const Socket& s, const std::string& ip, uint16_t port, const Bytes& data) {
    sockaddr_in a = make_addr(ip, port);
    return ::sendto(s.fd(), data.data(), data.size(), 0, reinterpret_cast<sockaddr*>(&a), sizeof(a)) ==
           ssize_t(data.size());
}

bool udp_recv_from(const Socket& s, Bytes& out, std::string& from_ip, uint16_t& from_port, int timeout_ms) {
    if (!wait_readable(s.fd(), timeout_ms)) return false;
    uint8_t buf[65536];
    sockaddr_in a{};
    socklen_t len = sizeof(a);
    ssize_t k = ::recvfrom(s.fd(), buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&a), &len);
    if (k < 0) return false;
    out.assign(buf, buf + k);
    char ip[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &a.sin_addr, ip, sizeof(ip));
    from_ip = ip;
    from_port = ntohs(a.sin_port);
    return true;
}

// ---- LineReader -------------------------------------------------------------
bool LineReader::fill() {
    int waited = 0;
    while (waited < timeout_ms_) {
        if (stop_ && stop_->load()) return false;
        uint8_t tmp[4096];
        long k = recv_some(s_, tmp, sizeof(tmp), 100);
        if (k == -2) { waited += 100; continue; }
        if (k <= 0) { eof_ = true; return false; }
        buf_.append(reinterpret_cast<char*>(tmp), size_t(k));
        return true;
    }
    timed_out_ = true;
    return false;
}

bool LineReader::read_line(std::string& line) {
    for (;;) {
        size_t nl = buf_.find('\n');
        if (nl != std::string::npos) {
            line = buf_.substr(0, nl);
            buf_.erase(0, nl + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return true;
        }
        if (!fill()) return false;
    }
}

bool LineReader::read_exact(size_t n, std::string& out) {
    while (buf_.size() < n)
        if (!fill()) return false;
    out = buf_.substr(0, n);
    buf_.erase(0, n);
    return true;
}

bool LineReader::read_until(const std::string& delim, std::string& out) {
    for (;;) {
        size_t p = buf_.find(delim);
        if (p != std::string::npos) {
            out = buf_.substr(0, p + delim.size());
            buf_.erase(0, p + delim.size());
            return true;
        }
        if (!fill()) return false;
    }
}

// ---- server threads -----------------------------------------------------------
ServerThread::ServerThread(std::function<void(const std::atomic<bool>&)> body)
    : th_([this, body = std::move(body)] {
          try { body(stop_); } catch (...) {}
      }) {}

void ServerThread::stop() {
    stop_ = true;
    if (th_.joinable()) th_.join();
}

void serve_tcp(const Socket& listener, const std::atomic<bool>& stop, const std::function<void(Socket&)>& handler) {
    while (!stop.load()) {
        Socket c = tcp_accept(listener, 100);
        if (!c.valid()) continue;
        try { handler(c); } catch (...) {}
    }
}

// ---- logging ---------------------------------------------------------------------
std::string printable(const std::string& in) {
    std::string s = in;
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
    std::string out;
    for (unsigned char c : s) {
        if (c >= 32 && c < 127) out += char(c);
        else if (c == '\t') out += "    ";
        else if (c == '\r') out += "\\r";
        else if (c == '\n') out += "\\n";
        else { char b[8]; std::snprintf(b, sizeof(b), "\\x%02x", c); out += b; }
    }
    return out;
}

static std::atomic<bool> g_quiet{false};
void set_quiet(bool q) { g_quiet = q; }

void log_who(const std::string& who, const std::string& text) {
    if (g_quiet.load()) return;
    const std::string& col = who == "C" ? color::BOLD_GREEN : (who == "S" ? color::BOLD_YELLOW : color::BOLD_MAGENTA);
    sayln(col + who + ":" + color::RESET + " " + printable(text));
}
void log_c(const std::string& text) { log_who("C", text); }
void log_s(const std::string& text) { log_who("S", text); }
void log_note(const std::string& text) {
    if (g_quiet.load()) return;
    sayln(color::DIM + "   # " + text + color::RESET);
}

} // namespace netproto::app
