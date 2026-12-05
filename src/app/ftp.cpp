// ============================================================================
// ftp.cpp - FTP server/client with passive-mode data connections (RFC 959)
// ============================================================================

#include "netproto/app/ftp.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>

namespace netproto::app::ftp {

namespace fs = std::filesystem;

bool parse_pasv(const std::string& reply, std::string& ip, uint16_t& port) {
    size_t a = reply.find('('), b = reply.find(')');
    if (reply.rfind("227", 0) != 0 || a == std::string::npos || b == std::string::npos || b < a) return false;
    int v[6];
    size_t pos = a + 1;
    for (int i = 0; i < 6; ++i) {
        size_t end = reply.find_first_of(",)", pos);
        if (end == std::string::npos || end == pos) return false;
        for (size_t k = pos; k < end; ++k)
            if (!std::isdigit(static_cast<unsigned char>(reply[k]))) return false;
        v[i] = std::atoi(reply.substr(pos, end - pos).c_str());
        if (v[i] > 255) return false;
        pos = end + 1;
    }
    ip = std::to_string(v[0]) + "." + std::to_string(v[1]) + "." + std::to_string(v[2]) + "." + std::to_string(v[3]);
    port = uint16_t(v[4] * 256 + v[5]);
    return true;
}

std::string format_pasv(const std::string& ip, uint16_t port) {
    std::string h = ip;
    for (char& c : h)
        if (c == '.') c = ',';
    return "227 Entering Passive Mode (" + h + "," + std::to_string(port >> 8) + "," + std::to_string(port & 255) + ")";
}

bool resolve_path(const std::string& cwd, const std::string& arg, std::string& out) {
    std::string full = (!arg.empty() && arg[0] == '/') ? arg : cwd + "/" + arg;
    std::vector<std::string> parts;
    std::string cur;
    full += '/';
    for (char c : full) {
        if (c != '/') { cur += c; continue; }
        if (cur == "..") { if (parts.empty()) return false; parts.pop_back(); }
        else if (!cur.empty() && cur != ".") parts.push_back(cur);
        cur.clear();
    }
    out = "/";
    for (size_t i = 0; i < parts.size(); ++i) out += parts[i] + (i + 1 < parts.size() ? "/" : "");
    return true;
}

namespace {

std::string upper_s(std::string s) {
    for (char& c : s) c = char(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

std::string list_line(const fs::path& p) {
    struct stat st{};
    ::stat(p.c_str(), &st);
    char when[32];
    std::tm tmv{};
    localtime_r(&st.st_mtime, &tmv);
    std::strftime(when, sizeof(when), "%b %d %H:%M", &tmv);
    bool dir = S_ISDIR(st.st_mode);
    char buf[256];
    std::snprintf(buf, sizeof(buf), "%s 1 ftp ftp %8lld %s %s", dir ? "drwxr-xr-x" : "-rw-r--r--", (long long)st.st_size, when,
                  p.filename().c_str());
    return buf;
}

} // namespace

bool FtpServer::start(uint16_t port) {
    port_ = port;
    listener_ = tcp_listen(port_);
    if (!listener_.valid()) return false;
    thread_ = std::make_unique<ServerThread>([this](const std::atomic<bool>& stop) {
        serve_tcp(listener_, stop, [&](Socket& c) { session(c, stop); });
    });
    return true;
}

void FtpServer::session(Socket& c, const std::atomic<bool>& stop) {
    LineReader rd(c, 3000, &stop);
    auto reply = [&](const std::string& line) { log_s(line); send_all(c, line + "\r\n"); };
    reply("220 netproto FTP ready");
    std::string cwd = "/", user;
    bool authed = false;
    Socket pasv;                  // listening socket of the pending passive transfer
    std::string line;
    auto real = [&](const std::string& vpath) { return fs::path(root_) / vpath.substr(1); };
    auto data_conn = [&](Socket& d) {
        if (!pasv.valid()) { reply("425 use PASV first"); return false; }
        d = tcp_accept(pasv, 2000);
        pasv.close();
        if (!d.valid()) { reply("425 cannot open data connection"); return false; }
        return true;
    };
    while (rd.read_line(line)) {
        std::string shown = upper_s(line).rfind("PASS", 0) == 0 ? "PASS ******" : line;
        log_c(shown);
        std::string cmd = upper_s(line.substr(0, line.find(' ')));
        std::string arg = line.find(' ') == std::string::npos ? "" : line.substr(line.find(' ') + 1);
        if (cmd == "USER") { user = arg; reply("331 password required for " + arg); }
        else if (cmd == "PASS") {
            if (user.empty()) { reply("503 send USER first"); continue; }
            authed = true;
            reply("230 logged in");
        }
        else if (cmd == "QUIT") { reply("221 goodbye"); return; }
        else if (cmd == "NOOP") reply("200 ok");
        else if (cmd == "SYST") reply("215 UNIX Type: L8");
        else if (!authed) reply("530 please log in");
        else if (cmd == "PWD") reply("257 \"" + cwd + "\" is the current directory");
        else if (cmd == "TYPE") reply("200 type set to " + arg);
        else if (cmd == "CWD") {
            std::string np;
            std::error_code ec;
            if (resolve_path(cwd, arg, np) && fs::is_directory(real(np), ec)) { cwd = np; reply("250 directory changed to " + cwd); }
            else reply("550 no such directory");
        }
        else if (cmd == "PASV") {
            pasv.close();
            uint16_t p = 0;
            pasv = tcp_listen(p, 1);
            if (!pasv.valid()) { reply("421 no ports"); continue; }
            reply(format_pasv("127.0.0.1", p));
        }
        else if (cmd == "LIST") {
            std::string np;
            std::error_code ec;
            if (!resolve_path(cwd, arg.empty() || arg[0] == '-' ? "." : arg, np)) { reply("550 path outside sandbox"); continue; }
            Socket d;
            if (!data_conn(d)) continue;
            reply("150 opening data connection for listing");
            std::string out;
            if (fs::is_directory(real(np), ec)) {
                std::vector<std::string> lines;
                for (const auto& e : fs::directory_iterator(real(np), ec)) lines.push_back(list_line(e.path()));
                std::sort(lines.begin(), lines.end());
                for (const std::string& l : lines) out += l + "\r\n";
            }
            send_all(d, out);
            d.close();
            reply("226 transfer complete");
        }
        else if (cmd == "RETR") {
            std::string np;
            std::error_code ec;
            if (!resolve_path(cwd, arg, np) || !fs::is_regular_file(real(np), ec)) { reply("550 file not found"); pasv.close(); continue; }
            Socket d;
            if (!data_conn(d)) continue;
            std::ifstream f(real(np), std::ios::binary);
            std::stringstream ss;
            ss << f.rdbuf();
            reply("150 sending " + std::to_string(ss.str().size()) + " bytes");
            send_all(d, ss.str());
            d.close();
            reply("226 transfer complete");
        }
        else if (cmd == "STOR") {
            std::string np;
            if (!resolve_path(cwd, arg, np) || np == "/") { reply("553 bad file name"); pasv.close(); continue; }
            Socket d;
            if (!data_conn(d)) continue;
            reply("150 ready to receive");
            std::string data;
            uint8_t buf[4096];
            for (;;) {
                long k = recv_some(d, buf, sizeof(buf), 2000);
                if (k <= 0) break;
                data.append(reinterpret_cast<char*>(buf), size_t(k));
            }
            std::ofstream(real(np), std::ios::binary) << data;
            reply("226 stored " + std::to_string(data.size()) + " bytes");
        }
        else if (cmd == "DELE") {
            std::string np;
            std::error_code ec;
            if (resolve_path(cwd, arg, np) && fs::remove(real(np), ec)) reply("250 deleted");
            else reply("550 cannot delete");
        }
        else reply("502 command not implemented");
    }
}

// ---- client ------------------------------------------------------------------------------
int FtpClient::read_reply(std::string* text) {
    std::string l, all;
    for (;;) {
        if (!rd_ || !rd_->read_line(l)) return -1;
        all += l + "\n";
        if (l.size() >= 4 && l[3] == '-') continue;
        if (l.size() >= 3 && std::isdigit(static_cast<unsigned char>(l[0]))) {
            if (text) *text = l;
            return std::atoi(l.substr(0, 3).c_str());
        }
    }
}

bool FtpClient::connect(uint16_t port) {
    ctl_ = tcp_connect("127.0.0.1", port);
    if (!ctl_.valid()) return false;
    rd_ = std::make_unique<LineReader>(ctl_, 3000);
    return read_reply(nullptr) == 220;
}

int FtpClient::command(const std::string& line, std::string* text) {
    send_all(ctl_, line + "\r\n");
    return read_reply(text);
}

bool FtpClient::login(const std::string& user, const std::string& pass) {
    return command("USER " + user) == 331 && command("PASS " + pass) == 230;
}

std::string FtpClient::pwd() {
    std::string t;
    command("PWD", &t);
    size_t a = t.find('"'), b = t.find('"', a + 1);
    return a == std::string::npos || b == std::string::npos ? "" : t.substr(a + 1, b - a - 1);
}

bool FtpClient::open_data(std::string verb_line, Socket& data, int expect_code) {
    std::string t;
    if (command("PASV", &t) != 227) return false;
    std::string ip;
    uint16_t port;
    if (!parse_pasv(t, ip, port)) return false;
    data = tcp_connect(ip, port);
    if (!data.valid()) return false;
    return command(verb_line, &t) == expect_code;
}

bool FtpClient::list(std::string& out) {
    Socket d;
    if (!open_data("LIST", d, 150)) return false;
    out.clear();
    uint8_t buf[4096];
    for (long k; (k = recv_some(d, buf, sizeof(buf), 2000)) > 0;) out.append(reinterpret_cast<char*>(buf), size_t(k));
    return read_reply(nullptr) == 226;
}

bool FtpClient::retr(const std::string& name, std::string& out) {
    Socket d;
    if (!open_data("RETR " + name, d, 150)) return false;
    out.clear();
    uint8_t buf[4096];
    for (long k; (k = recv_some(d, buf, sizeof(buf), 2000)) > 0;) out.append(reinterpret_cast<char*>(buf), size_t(k));
    return read_reply(nullptr) == 226;
}

bool FtpClient::stor(const std::string& name, const std::string& data) {
    Socket d;
    if (!open_data("STOR " + name, d, 150)) return false;
    send_all(d, data);
    d.close();
    return read_reply(nullptr) == 226;
}

bool FtpClient::quit() { return command("QUIT") == 221; }

// ---- sandbox + demo ---------------------------------------------------------------------
std::string make_sandbox() {
    std::string tmpl = (fs::temp_directory_path() / "netproto-ftp-XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back(0);
    if (!mkdtemp(buf.data())) return "";
    std::string dir = buf.data();
    std::ofstream(dir + "/hello.txt") << "Hello from the FTP sandbox.\n";
    std::ofstream(dir + "/readme.txt") << "RFC 959: control connection + passive data connection.\n";
    return dir;
}

void remove_sandbox(const std::string& path) {
    if (path.find("netproto-ftp-") == std::string::npos) return;     // safety
    std::error_code ec;
    fs::remove_all(path, ec);
}

int run_ftp_demo(const Args& args) {
    heading("FTP (RFC 959)");
    std::string sandbox = make_sandbox();
    if (sandbox.empty()) { sayln("cannot create sandbox"); return 1; }
    int rc = 0;
    {
        FtpServer srv(sandbox);
        if (!srv.start(uint16_t(args.get_int("port", 0)))) { sayln("cannot bind port"); remove_sandbox(sandbox); return 1; }
        log_note("server on 127.0.0.1:" + std::to_string(srv.port()) + ", sandbox " + sandbox);
        FtpClient c;
        std::string text;
        auto step = [&](const std::string& what) { sayln(); log_note(what); };
        if (!c.connect(srv.port())) { sayln("connect failed"); rc = 1; }
        else {
            // The server prints the dialogue from its side (it sees both commands and replies).
            c.login("student", "secret");
            c.pwd();
            step("passive-mode directory listing (PASV, new data connection, LIST)");
            c.list(text);
            sayln(color::DIM + text.substr(0, text.find_last_not_of("\r\n") + 1) + color::RESET);
            step("download hello.txt (RETR)");
            c.retr("hello.txt", text);
            sayln(color::DIM + "   [data] " + printable(text) + color::RESET);
            step("upload upload.txt (STOR) and list again");
            c.stor("upload.txt", "uploaded by the demo client\n");
            c.list(text);
            sayln(color::DIM + text.substr(0, text.find_last_not_of("\r\n") + 1) + color::RESET);
            step("missing file and a path that tries to leave the sandbox");
            c.command("RETR missing.txt");
            c.command("CWD ../..");
            c.quit();
        }
        srv.stop();
    }
    remove_sandbox(sandbox);
    return rc;
}

} // namespace netproto::app::ftp
