#pragma once
// ============================================================================
// mail.hpp - base64 and MIME (RFC 4648, RFC 2045/2046), SMTP (RFC 5321) and
// POP3 (RFC 1939) over localhost, plus the in-memory mailbox they share
//
// SMTP is a lock-step text dialogue: the client sends a command line, the server
// answers with a 3-digit code (250-/250 mean "more lines follow"/"last line").
// DATA switches to message mode: lines until "<CRLF>.<CRLF>"; a content line that
// starts with "." gets one extra "." (dot-stuffing) so the terminator is unique.
// MIME turns the single text body into parts separated by a boundary; binary
// attachments travel as base64 (3 bytes -> 4 ASCII chars, lines <= 76 chars).
// POP3 then lets the user download (RETR) and delete (DELE) those messages.
// ============================================================================

#include "netproto/app/net.hpp"
#include "netproto/core/args.hpp"

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace netproto::app {

// ---- base64 / MIME ------------------------------------------------------------------
std::string base64_encode(const uint8_t* p, size_t n);
inline std::string base64_encode(const std::string& s) { return base64_encode(reinterpret_cast<const uint8_t*>(s.data()), s.size()); }
inline std::string base64_encode(const Bytes& b) { return base64_encode(b.data(), b.size()); }
bool base64_decode(const std::string& text, Bytes& out);     // ignores whitespace, false on bad input
std::string wrap_lines(const std::string& s, size_t width = 76);    // CRLF-separated

struct MailMessage {
    std::string from;
    std::vector<std::string> to;
    std::string subject;
    std::string text;
    std::string attachment_name;       // empty = no attachment
    Bytes attachment;
};
// RFC 5322 headers + multipart/mixed body (text/plain part and a base64 attachment part).
std::string build_mime(const MailMessage& m, const std::string& boundary = "=_netproto_boundary_01");
// Finds a base64 part and decodes it; returns false if there is none.
bool extract_attachment(const std::string& raw, std::string& filename, Bytes& data);

// ---- SMTP helpers --------------------------------------------------------------------
std::string dot_stuff(const std::string& body);       // normalises to CRLF, stuffs leading dots, appends ".\r\n"
std::string dot_unstuff(const std::string& data);     // inverse, removes the terminator line

// ---- shared mailbox ---------------------------------------------------------------------
struct StoredMail {
    std::string from;
    std::string raw;       // full RFC 5322 message with CRLF line ends
};
class Mailbox {
public:
    void deliver(const std::string& user, StoredMail m);
    std::vector<StoredMail> messages(const std::string& user) const;
    // POP3 update state: removes the 1-based indexes in `del`.
    void remove(const std::string& user, const std::vector<size_t>& del);
    static std::string user_of(const std::string& address);   // "Alice@example.test" -> "alice"

private:
    mutable std::mutex mu_;
    std::map<std::string, std::vector<StoredMail>> boxes_;
};

// ---- SMTP server and client ------------------------------------------------------------------
class SmtpServer {
public:
    SmtpServer(Mailbox& box, std::string domain = "mail.example.test") : box_(box), domain_(std::move(domain)) {}
    bool start(uint16_t port = 0);
    void stop() { thread_.reset(); }
    uint16_t port() const { return port_; }

private:
    void session(Socket& c, const std::atomic<bool>& stop);
    Mailbox& box_;
    std::string domain_;
    Socket listener_;
    uint16_t port_ = 0;
    std::unique_ptr<ServerThread> thread_;
};

// Runs the whole client dialogue; logs C:/S: lines when `verbose`. Returns false on any non-2xx/3xx reply.
bool smtp_send(uint16_t port, const MailMessage& m, bool verbose = true);

// ---- POP3 ---------------------------------------------------------------------------------
class Pop3Server {
public:
    explicit Pop3Server(Mailbox& box) : box_(box) {}
    bool start(uint16_t port = 0);
    void stop() { thread_.reset(); }
    uint16_t port() const { return port_; }

private:
    void session(Socket& c, const std::atomic<bool>& stop);
    Mailbox& box_;
    Socket listener_;
    uint16_t port_ = 0;
    std::unique_ptr<ServerThread> thread_;
};

struct Pop3Result {
    bool ok = false;
    int count = 0;                       // from STAT
    std::vector<std::string> messages;   // RETR bodies, dot-unstuffed
};
// Logs in, STAT, LIST, RETR each message (when `retr`), optionally DELE them, QUIT.
Pop3Result pop3_fetch(uint16_t port, const std::string& user, const std::string& pass, bool retr, bool dele, bool verbose = true);

int run_smtp_demo(const Args& args);
int run_pop3_demo(const Args& args);

} // namespace netproto::app
