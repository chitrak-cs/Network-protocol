// ============================================================================
// mail.cpp - base64/MIME, SMTP server+client (RFC 5321), POP3 server+client (RFC 1939)
// ============================================================================

#include "netproto/app/mail.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>
#include <ctime>
#include <sstream>

namespace netproto::app {

// ---- base64 (RFC 4648) ----------------------------------------------------------------
namespace {
const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
std::string crlf(const std::string& s) {      // any line ending -> CRLF
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\r' && i + 1 < s.size() && s[i + 1] == '\n') continue;
        if (s[i] == '\n') out += "\r\n";
        else out += s[i];
    }
    return out;
}
std::string lower_s(std::string s) {
    for (char& c : s) c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
std::string upper_s(std::string s) {
    for (char& c : s) c = char(std::toupper(static_cast<unsigned char>(c)));
    return s;
}
} // namespace

std::string base64_encode(const uint8_t* p, size_t n) {
    std::string out;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = uint32_t(p[i]) << 16 | (i + 1 < n ? uint32_t(p[i + 1]) << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out += B64[(v >> 18) & 63];
        out += B64[(v >> 12) & 63];
        out += i + 1 < n ? B64[(v >> 6) & 63] : '=';
        out += i + 2 < n ? B64[v & 63] : '=';
    }
    return out;
}

bool base64_decode(const std::string& text, Bytes& out) {
    out.clear();
    uint32_t acc = 0;
    int bits = 0, pad = 0;
    for (char c : text) {
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '=') { ++pad; continue; }
        if (pad) return false;                       // data after padding
        const char* p = std::char_traits<char>::find(B64, 64, c);
        if (!p) return false;
        acc = acc << 6 | uint32_t(p - B64);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(uint8_t(acc >> bits));
            acc &= (1u << bits) - 1;
        }
    }
    return pad <= 2;
}

std::string wrap_lines(const std::string& s, size_t width) {
    std::string out;
    for (size_t i = 0; i < s.size(); i += width) out += s.substr(i, width) + "\r\n";
    return out;
}

std::string build_mime(const MailMessage& m, const std::string& b) {
    std::string to;
    for (const std::string& t : m.to) to += (to.empty() ? "" : ", ") + t;
    char date[64];
    std::time_t now = std::time(nullptr);
    std::tm tmv{};
    gmtime_r(&now, &tmv);
    std::strftime(date, sizeof(date), "%a, %d %b %Y %H:%M:%S +0000", &tmv);
    std::string s;
    s += "From: " + m.from + "\r\nTo: " + to + "\r\nSubject: " + m.subject + "\r\nDate: " + date + "\r\n";
    s += "MIME-Version: 1.0\r\n";
    if (m.attachment_name.empty()) {
        s += "Content-Type: text/plain; charset=us-ascii\r\n\r\n" + crlf(m.text) + "\r\n";
        return s;
    }
    s += "Content-Type: multipart/mixed; boundary=\"" + b + "\"\r\n\r\n";
    s += "This is a multi-part message in MIME format.\r\n";
    s += "--" + b + "\r\nContent-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 7bit\r\n\r\n" + crlf(m.text) + "\r\n";
    s += "--" + b + "\r\nContent-Type: application/octet-stream; name=\"" + m.attachment_name + "\"\r\n";
    s += "Content-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"" + m.attachment_name + "\"\r\n\r\n";
    s += wrap_lines(base64_encode(m.attachment));
    s += "--" + b + "--\r\n";
    return s;
}

bool extract_attachment(const std::string& raw, std::string& filename, Bytes& data) {
    std::string text = crlf(raw);
    size_t te = lower_s(text).find("content-transfer-encoding: base64");
    if (te == std::string::npos) return false;
    size_t fn = text.find("filename=\"", te);
    if (fn != std::string::npos) {
        fn += 10;
        filename = text.substr(fn, text.find('"', fn) - fn);
    }
    size_t body = text.find("\r\n\r\n", te);
    if (body == std::string::npos) return false;
    body += 4;
    size_t end = text.find("\r\n--", body);
    if (end == std::string::npos) end = text.size();
    return base64_decode(text.substr(body, end - body), data);
}

// ---- dot-stuffing ----------------------------------------------------------------------
std::string dot_stuff(const std::string& body) {
    std::string t = crlf(body), out;
    if (!t.empty() && t.size() >= 2 && t.compare(t.size() - 2, 2, "\r\n") != 0) t += "\r\n";
    if (t.empty()) t = "";
    bool line_start = true;
    for (char c : t) {
        if (line_start && c == '.') out += '.';
        out += c;
        line_start = (c == '\n');
    }
    return out + ".\r\n";
}

std::string dot_unstuff(const std::string& data) {
    std::string out;
    size_t pos = 0;
    while (pos < data.size()) {
        size_t nl = data.find("\r\n", pos);
        std::string line = data.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
        if (line == ".") break;
        if (!line.empty() && line[0] == '.') line.erase(0, 1);
        out += line + "\r\n";
        if (nl == std::string::npos) break;
        pos = nl + 2;
    }
    return out;
}

// ---- mailbox ------------------------------------------------------------------------------
std::string Mailbox::user_of(const std::string& address) {
    std::string a = address;
    size_t lt = a.find('<');
    if (lt != std::string::npos) a = a.substr(lt + 1, a.find('>') - lt - 1);
    return lower_s(a.substr(0, a.find('@')));
}
void Mailbox::deliver(const std::string& user, StoredMail m) {
    std::lock_guard<std::mutex> l(mu_);
    boxes_[user].push_back(std::move(m));
}
std::vector<StoredMail> Mailbox::messages(const std::string& user) const {
    std::lock_guard<std::mutex> l(mu_);
    auto it = boxes_.find(user);
    return it == boxes_.end() ? std::vector<StoredMail>{} : it->second;
}
void Mailbox::remove(const std::string& user, const std::vector<size_t>& del) {
    std::lock_guard<std::mutex> l(mu_);
    auto it = boxes_.find(user);
    if (it == boxes_.end()) return;
    std::vector<StoredMail> keep;
    for (size_t i = 0; i < it->second.size(); ++i)
        if (std::find(del.begin(), del.end(), i + 1) == del.end()) keep.push_back(it->second[i]);
    it->second = std::move(keep);
}

// ---- SMTP server ----------------------------------------------------------------------------
bool SmtpServer::start(uint16_t port) {
    port_ = port;
    listener_ = tcp_listen(port_);
    if (!listener_.valid()) return false;
    thread_ = std::make_unique<ServerThread>([this](const std::atomic<bool>& stop) {
        serve_tcp(listener_, stop, [&](Socket& c) { session(c, stop); });
    });
    return true;
}

void SmtpServer::session(Socket& c, const std::atomic<bool>& stop) {
    LineReader rd(c, 2000, &stop);
    auto reply = [&](const std::string& line) { log_s(line); send_all(c, line + "\r\n"); };
    reply("220 " + domain_ + " ESMTP netproto ready");
    std::string from;
    std::vector<std::string> rcpt;
    bool have_from = false, greeted = false;
    std::string line;
    while (rd.read_line(line)) {
        log_c(line);
        std::string up = upper_s(line);
        auto starts = [&](const char* p) { return up.rfind(p, 0) == 0; };
        if (starts("EHLO")) {
            greeted = true;
            log_s("250-" + domain_ + " greets you");
            log_s("250-SIZE 10485760");
            log_s("250-8BITMIME");
            log_s("250 HELP");
            send_all(c, "250-" + domain_ + " greets you\r\n250-SIZE 10485760\r\n250-8BITMIME\r\n250 HELP\r\n");
        } else if (starts("HELO")) {
            greeted = true;
            reply("250 " + domain_);
        } else if (starts("MAIL FROM:")) {
            if (!greeted) { reply("503 5.5.1 send HELO/EHLO first"); continue; }
            from = line.substr(10);
            while (!from.empty() && from[0] == ' ') from.erase(0, 1);
            have_from = true;
            rcpt.clear();
            reply("250 2.1.0 sender ok");
        } else if (starts("RCPT TO:")) {
            if (!have_from) { reply("503 5.5.1 need MAIL first"); continue; }
            std::string to = line.substr(8);
            while (!to.empty() && to[0] == ' ') to.erase(0, 1);
            rcpt.push_back(to);
            reply("250 2.1.5 recipient ok");
        } else if (starts("DATA")) {
            if (rcpt.empty()) { reply("503 5.5.1 need RCPT first"); continue; }
            reply("354 end data with <CRLF>.<CRLF>");
            std::string data;
            std::string l;
            size_t n = 0;
            bool done = false;
            while (rd.read_line(l)) {
                if (l == ".") { done = true; break; }
                log_c(l);
                ++n;
                data += l + "\r\n";
            }
            if (!done) break;
            (void)n;
            // data now still has the stuffed dots; remove one leading dot per line
            std::string clean = dot_unstuff(data + ".\r\n");
            for (const std::string& r : rcpt) box_.deliver(Mailbox::user_of(r), {from, clean});
            reply("250 2.0.0 queued, " + std::to_string(clean.size()) + " bytes");
            have_from = false;
            rcpt.clear();
        } else if (starts("RSET")) {
            have_from = false; rcpt.clear();
            reply("250 2.0.0 reset");
        } else if (starts("NOOP")) {
            reply("250 2.0.0 ok");
        } else if (starts("VRFY")) {
            reply("252 2.5.2 cannot VRFY user, but will accept message");
        } else if (starts("QUIT")) {
            reply("221 2.0.0 bye");
            return;
        } else {
            reply("500 5.5.2 command not recognized");
        }
    }
}

// ---- SMTP client ------------------------------------------------------------------------------
namespace {
// Reads one (possibly multi-line) reply; returns its code or -1.
int read_reply(LineReader& rd, bool verbose, std::string* last = nullptr) {
    std::string l;
    for (;;) {
        if (!rd.read_line(l)) return -1;
        if (verbose) log_s(l);
        if (last) *last = l;
        if (l.size() >= 4 && l[3] == '-') continue;
        if (l.size() >= 3) return std::atoi(l.substr(0, 3).c_str());
        return -1;
    }
}
} // namespace

bool smtp_send(uint16_t port, const MailMessage& m, bool verbose) {
    // The server logs its own lines; the client side uses plain silent reads to avoid double printing.
    Socket s = tcp_connect("127.0.0.1", port);
    if (!s.valid()) return false;
    LineReader rd(s, 2000);
    auto cmd = [&](const std::string& c, int expect) {
        if (verbose) { /* the server thread already prints both sides */ }
        send_all(s, c + "\r\n");
        int code = read_reply(rd, false);
        return code == expect;
    };
    if (read_reply(rd, false) != 220) return false;
    if (!cmd("EHLO client.example.test", 250)) return false;
    if (!cmd("MAIL FROM:<" + m.from + ">", 250)) return false;
    for (const std::string& t : m.to)
        if (!cmd("RCPT TO:<" + t + ">", 250)) return false;
    if (!cmd("DATA", 354)) return false;
    send_all(s, dot_stuff(build_mime(m)));
    if (read_reply(rd, false) != 250) return false;
    return cmd("QUIT", 221);
}

// ---- POP3 server ---------------------------------------------------------------------------------
bool Pop3Server::start(uint16_t port) {
    port_ = port;
    listener_ = tcp_listen(port_);
    if (!listener_.valid()) return false;
    thread_ = std::make_unique<ServerThread>([this](const std::atomic<bool>& stop) {
        serve_tcp(listener_, stop, [&](Socket& c) { session(c, stop); });
    });
    return true;
}

void Pop3Server::session(Socket& c, const std::atomic<bool>& stop) {
    LineReader rd(c, 2000, &stop);
    auto reply = [&](const std::string& line) { log_s(line); send_all(c, line + "\r\n"); };
    reply("+OK POP3 server ready");
    std::string user;
    bool authed = false;
    std::vector<StoredMail> msgs;
    std::vector<bool> deleted;
    std::string line;
    auto index = [&](const std::string& arg, size_t& i) {
        int n = std::atoi(arg.c_str());
        if (n < 1 || size_t(n) > msgs.size() || deleted[size_t(n) - 1]) return false;
        i = size_t(n) - 1;
        return true;
    };
    auto octets = [&](size_t i) { return msgs[i].raw.size(); };
    while (rd.read_line(line)) {
        std::string shown = line.rfind("PASS", 0) == 0 || line.rfind("pass", 0) == 0 ? "PASS ******" : line;
        log_c(shown);
        std::string cmd = upper_s(line.substr(0, line.find(' ')));
        std::string arg = line.find(' ') == std::string::npos ? "" : line.substr(line.find(' ') + 1);
        if (cmd == "USER" && !authed) {
            user = lower_s(arg);
            reply("+OK " + user + " is a valid mailbox");
        } else if (cmd == "PASS" && !authed) {
            if (user.empty() || arg != "secret") { reply("-ERR invalid password"); user.clear(); continue; }
            authed = true;
            msgs = box_.messages(user);
            deleted.assign(msgs.size(), false);
            reply("+OK maildrop has " + std::to_string(msgs.size()) + " messages");
        } else if (cmd == "QUIT") {
            if (authed) {
                std::vector<size_t> del;
                for (size_t i = 0; i < deleted.size(); ++i)
                    if (deleted[i]) del.push_back(i + 1);
                box_.remove(user, del);
            }
            reply("+OK bye");
            return;
        } else if (!authed) {
            reply("-ERR authenticate first");
        } else if (cmd == "STAT") {
            size_t n = 0, sz = 0;
            for (size_t i = 0; i < msgs.size(); ++i)
                if (!deleted[i]) { ++n; sz += octets(i); }
            reply("+OK " + std::to_string(n) + " " + std::to_string(sz));
        } else if (cmd == "LIST") {
            size_t i;
            if (!arg.empty()) {
                if (index(arg, i)) reply("+OK " + arg + " " + std::to_string(octets(i)));
                else reply("-ERR no such message");
            } else {
                std::string out = "+OK scan listing follows\r\n";
                log_s("+OK scan listing follows");
                for (size_t k = 0; k < msgs.size(); ++k)
                    if (!deleted[k]) {
                        std::string l = std::to_string(k + 1) + " " + std::to_string(octets(k));
                        log_s(l);
                        out += l + "\r\n";
                    }
                log_s(".");
                send_all(c, out + ".\r\n");
            }
        } else if (cmd == "RETR") {
            size_t i;
            if (!index(arg, i)) { reply("-ERR no such message"); continue; }
            log_s("+OK " + std::to_string(octets(i)) + " octets");
            std::string body = msgs[i].raw;
            std::string out = "+OK " + std::to_string(octets(i)) + " octets\r\n" + dot_stuff(body);
            // print the message lines compactly
            std::istringstream is(out.substr(out.find("\r\n") + 2));
            std::string l;
            while (std::getline(is, l)) log_s(l);
            send_all(c, out);
        } else if (cmd == "DELE") {
            size_t i;
            if (!index(arg, i)) { reply("-ERR no such message"); continue; }
            deleted[i] = true;
            reply("+OK message " + arg + " marked for deletion");
        } else if (cmd == "RSET") {
            deleted.assign(msgs.size(), false);
            reply("+OK maildrop restored");
        } else if (cmd == "NOOP") {
            reply("+OK");
        } else {
            reply("-ERR unknown command");
        }
    }
}

// ---- POP3 client ------------------------------------------------------------------------------------
Pop3Result pop3_fetch(uint16_t port, const std::string& user, const std::string& pass, bool retr, bool dele, bool) {
    Pop3Result res;
    Socket s = tcp_connect("127.0.0.1", port);
    if (!s.valid()) return res;
    LineReader rd(s, 2000);
    std::string l;
    auto one = [&](const std::string& c) {                // single-line response
        send_all(s, c + "\r\n");
        return rd.read_line(l) && l.rfind("+OK", 0) == 0;
    };
    auto multi = [&](const std::string& c, std::string& body) {
        if (!one(c)) return false;
        std::string data, line;
        while (rd.read_line(line)) {
            if (line == ".") { body = dot_unstuff(data + ".\r\n"); return true; }
            data += line + "\r\n";
        }
        return false;
    };
    if (!rd.read_line(l) || l.rfind("+OK", 0) != 0) return res;
    if (!one("USER " + user) || !one("PASS " + pass)) return res;
    if (!one("STAT")) return res;
    res.count = std::atoi(l.substr(4).c_str());
    std::string listing;
    if (!multi("LIST", listing)) return res;
    for (int i = 1; i <= res.count && retr; ++i) {
        std::string body;
        if (!multi("RETR " + std::to_string(i), body)) return res;
        res.messages.push_back(body);
        if (dele && !one("DELE " + std::to_string(i))) return res;
    }
    res.ok = one("QUIT");
    return res;
}

} // namespace netproto::app
