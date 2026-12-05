#pragma once
// ============================================================================
// ftp.hpp - mini FTP server and client (RFC 959)
//
// FTP uses two TCP connections: a control connection (text commands/replies, here
// on an ephemeral port) and a separate data connection per transfer. In passive
// mode the client sends PASV, the server opens a new listening port and announces
// it as "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)" (port = p1*256+p2) and the
// client connects to it before issuing LIST / RETR / STOR. The server serves a
// sandbox directory and never leaves it.
// ============================================================================

#include "netproto/app/net.hpp"
#include "netproto/core/args.hpp"

#include <memory>
#include <string>
#include <vector>

namespace netproto::app::ftp {

// "227 Entering Passive Mode (127,0,0,1,195,80)" -> ip "127.0.0.1", port 50000.
bool parse_pasv(const std::string& reply, std::string& ip, uint16_t& port);
std::string format_pasv(const std::string& ip, uint16_t port);          // "227 ..." line
// Resolves an FTP path against the cwd inside the sandbox ("/" = sandbox root); false if it escapes.
bool resolve_path(const std::string& cwd, const std::string& arg, std::string& out);

class FtpServer {
public:
    explicit FtpServer(std::string root) : root_(std::move(root)) {}
    bool start(uint16_t port = 0);
    void stop() { thread_.reset(); }
    uint16_t port() const { return port_; }

private:
    void session(Socket& c, const std::atomic<bool>& stop);
    std::string root_;
    Socket listener_;
    uint16_t port_ = 0;
    std::unique_ptr<ServerThread> thread_;
};

class FtpClient {
public:
    explicit FtpClient(bool verbose = true) : verbose_(verbose) {}
    bool connect(uint16_t port);
    bool login(const std::string& user, const std::string& pass);
    std::string pwd();
    bool list(std::string& out);
    bool retr(const std::string& name, std::string& out);
    bool stor(const std::string& name, const std::string& data);
    int command(const std::string& line, std::string* text = nullptr);   // returns reply code
    bool quit();

private:
    bool open_data(std::string verb_line, Socket& data, int expect_code);
    int read_reply(std::string* text);
    [[maybe_unused]] bool verbose_;   // kept for API symmetry; the server prints the dialogue
    Socket ctl_;
    std::unique_ptr<LineReader> rd_;
};

// Creates a fresh temporary sandbox with a few files; returns its path.
std::string make_sandbox();
void remove_sandbox(const std::string& path);

int run_ftp_demo(const Args& args);

} // namespace netproto::app::ftp
