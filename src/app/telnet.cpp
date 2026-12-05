// ============================================================================
// telnet.cpp - NVT, option negotiation, a tiny shell server and a scripted client
// ============================================================================

#include "netproto/app/telnet.hpp"

#include "netproto/core/console.hpp"

#include <cstdio>
#include <ctime>
#include <sstream>

namespace netproto::app::telnet {

std::string escape_iac(const std::string& data) {
    std::string out;
    for (char c : data) {
        out += c;
        if (uint8_t(c) == IAC) out += c;
    }
    return out;
}

namespace {
std::string verb_name(uint8_t v) {
    switch (v) {
    case WILL: return "WILL";
    case WONT: return "WONT";
    case DO: return "DO";
    case DONT: return "DONT";
    case GA: return "GA";
    default: return "CMD" + std::to_string(v);
    }
}
std::string opt_name(uint8_t o) {
    switch (o) {
    case OPT_ECHO: return "ECHO";
    case OPT_SGA: return "SUPPRESS-GO-AHEAD";
    case OPT_TTYPE: return "TERMINAL-TYPE";
    default: return "OPT" + std::to_string(o);
    }
}
} // namespace

std::string describe(const Command& c) { return "IAC " + verb_name(c.verb) + " " + opt_name(c.option); }

std::string command_bytes(uint8_t verb, uint8_t option) { return std::string{char(IAC), char(verb), char(option)}; }

std::string hex_bytes(const std::string& s) {
    std::string out;
    char b[4];
    for (size_t i = 0; i < s.size(); ++i) {
        std::snprintf(b, sizeof(b), "%02x", uint8_t(s[i]));
        out += (i ? " " : "") + std::string(b);
    }
    return out;
}

void Parser::feed(const std::string& raw, std::string& data, std::vector<Command>& cmds) {
    for (char ch : raw) {
        uint8_t c = uint8_t(ch);
        switch (st_) {
        case St::DATA:
            if (c == IAC) { st_ = St::IAC; break; }
            if (after_cr_ && c == 0) { after_cr_ = false; break; }      // CR NUL = bare CR
            after_cr_ = (c == '\r');
            data += ch;
            break;
        case St::IAC:
            if (c == IAC) { data += ch; st_ = St::DATA; }                  // escaped 255
            else if (c == WILL || c == WONT || c == DO || c == DONT) { verb_ = c; st_ = St::VERB; }
            else if (c == SB) st_ = St::SB;
            else { cmds.push_back({c, 0}); st_ = St::DATA; }               // GA, NOP, ...
            break;
        case St::VERB:
            cmds.push_back({verb_, c});
            st_ = St::DATA;
            break;
        case St::SB:
            if (c == IAC) st_ = St::SB_IAC;
            break;
        case St::SB_IAC:
            st_ = (c == SE) ? St::DATA : St::SB;
            break;
        }
    }
}

std::string shell(const std::string& line, bool& quit) {
    quit = false;
    std::istringstream is(line);
    std::string cmd;
    is >> cmd;
    std::string rest;
    std::getline(is, rest);
    if (!rest.empty() && rest[0] == ' ') rest.erase(0, 1);
    if (cmd.empty()) return "";
    if (cmd == "echo") return rest + "\r\n";
    if (cmd == "date") {
        char buf[64];
        std::time_t t = std::time(nullptr);
        std::tm tmv{};
        gmtime_r(&t, &tmv);
        std::strftime(buf, sizeof(buf), "%a %b %d %H:%M:%S UTC %Y", &tmv);
        return std::string(buf) + "\r\n";
    }
    if (cmd == "help") return "commands: echo TEXT, date, whoami, help, quit\r\n";
    if (cmd == "whoami") return "guest\r\n";
    if (cmd == "quit" || cmd == "exit") { quit = true; return "bye\r\n"; }
    return cmd + ": command not found\r\n";
}

// ---- server -------------------------------------------------------------------------
bool TelnetServer::start(uint16_t port) {
    port_ = port;
    listener_ = tcp_listen(port_);
    if (!listener_.valid()) return false;
    thread_ = std::make_unique<ServerThread>([this](const std::atomic<bool>& stop) {
        serve_tcp(listener_, stop, [&](Socket& c) { session(c, stop); });
    });
    return true;
}

void TelnetServer::session(Socket& c, const std::atomic<bool>& stop) {
    auto send_cmd = [&](uint8_t verb, uint8_t opt) {
        std::string b = command_bytes(verb, opt);
        log_who("S", hex_bytes(b) + "   " + describe({verb, opt}));
        send_all(c, b);
    };
    // The server wants to echo and to run character-at-a-time, and probes an option it does not need.
    send_cmd(WILL, OPT_ECHO);
    send_cmd(WILL, OPT_SGA);
    send_cmd(DO, OPT_TTYPE);
    auto say_text = [&](const std::string& t) { log_s("\"" + printable(t) + "\""); send_all(c, escape_iac(t)); };
    say_text("netproto telnet server\r\nnvt> ");

    Parser parser;
    std::string line;
    uint8_t buf[512];
    int idle = 0;
    while (!stop.load() && idle < 30) {
        long k = recv_some(c, buf, sizeof(buf), 100);
        if (k == -2) { ++idle; continue; }
        if (k <= 0) return;
        idle = 0;
        std::string raw(reinterpret_cast<char*>(buf), size_t(k)), data;
        std::vector<Command> cmds;
        parser.feed(raw, data, cmds);
        for (const Command& cm : cmds) {
            log_c(hex_bytes(command_bytes(cm.verb, cm.option)) + "   " + describe(cm));
            // Refuse every unknown option (RFC 855): DO x -> WONT x, WILL x -> DONT x.
            if (cm.verb == DO && cm.option != OPT_ECHO && cm.option != OPT_SGA) send_cmd(WONT, cm.option);
            else if (cm.verb == WILL && cm.option != OPT_SGA && cm.option != OPT_ECHO) send_cmd(DONT, cm.option);
        }
        for (char ch : data) {
            if (ch == '\n') {
                bool quit = false;
                std::string out = shell(line, quit);
                log_c("\"" + printable(line) + "\"");
                std::string reply = "\r\n" + out + (quit ? "" : "nvt> ");
                // The echo (WILL ECHO) already happened character by character.
                log_s("\"" + printable(reply) + "\"");
                send_all(c, escape_iac(reply));
                line.clear();
                if (quit) return;
            } else if (ch == '\r') {
                // CR is followed by LF or NUL; ignored here, the line ends at LF.
            } else {
                line += ch;
                send_all(c, escape_iac(std::string(1, ch)));       // echo
            }
        }
    }
}

// ---- demo ------------------------------------------------------------------------------
namespace {
// Reads until the prompt (or `end`) arrives, answering negotiation like a polite client.
std::string read_until_prompt(Socket& s, Parser& p, const std::string& end, bool answer, std::vector<Command>* seen = nullptr) {
    std::string text;
    uint8_t buf[512];
    while (text.size() < end.size() || text.compare(text.size() - end.size(), end.size(), end) != 0) {
        long k = recv_some(s, buf, sizeof(buf), 1500);
        if (k <= 0) break;
        std::vector<Command> cmds;
        p.feed(std::string(reinterpret_cast<char*>(buf), size_t(k)), text, cmds);
        for (const Command& c : cmds) {
            if (seen) seen->push_back(c);
            if (!answer) continue;
            uint8_t verb = 0;
            if (c.verb == WILL) verb = (c.option == OPT_ECHO || c.option == OPT_SGA) ? DO : DONT;
            else if (c.verb == DO) verb = c.option == OPT_SGA ? WILL : WONT;
            if (verb) {
                std::string b = command_bytes(verb, c.option);
                send_all(s, b);
            }
        }
    }
    return text;
}
} // namespace

int run_telnet_demo(const Args& args) {
    heading("Telnet / NVT (RFC 854-858)");
    TelnetServer srv;
    if (!srv.start(uint16_t(args.get_int("port", 0)))) { sayln("cannot bind port"); return 1; }
    log_note("server on 127.0.0.1:" + std::to_string(srv.port()) + "; lines show raw option bytes in hex");
    Socket s = tcp_connect("127.0.0.1", srv.port());
    if (!s.valid()) { sayln("connect failed"); return 1; }
    Parser p;
    sayln();
    log_note("negotiation: the server offers ECHO and SGA, probes TERMINAL-TYPE; the client accepts what it understands");
    std::string banner = read_until_prompt(s, p, "nvt> ", true);
    // Let the server see our answers before we type.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    sayln();
    log_note("data phase: client types lines, the server echoes each character and runs the command");
    const std::vector<std::string> script = {"help", std::string("echo caf\xff ok"), "date", "frobnicate", "quit"};
    for (const std::string& cmd : script) {
        std::string typed = cmd + "\r\n";
        std::string wire = escape_iac(typed);
        if (wire != typed) log_note("the data byte 0xff is sent as ff ff (IAC IAC) on the wire: " + hex_bytes(wire.substr(0, 14)) + " ...");
        if (!send_all(s, wire)) break;
        std::string out = read_until_prompt(s, p, cmd == "quit" ? "bye\r\n" : "nvt> ", false);
        (void)out;
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
    }
    srv.stop();
    return 0;
}

} // namespace netproto::app::telnet
