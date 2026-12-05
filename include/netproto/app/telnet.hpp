#pragma once
// ============================================================================
// telnet.hpp - Telnet / Network Virtual Terminal (RFC 854, 855, 857, 858)
//
// Telnet carries ordinary text (the NVT: 7-bit ASCII, lines end in CR LF, a bare
// CR is sent as CR NUL) plus in-band commands introduced by IAC (255). Option
// negotiation: WILL x (I offer to do x), WONT x, DO x (please do x), DONT x. Each
// side may refuse (WONT/DONT) anything it does not understand, so new options never
// break old peers. A data byte 255 is sent doubled (IAC IAC).
//   ECHO (1, RFC 857): the server echoes the typed characters.
//   SUPPRESS-GO-AHEAD (3, RFC 858): character-at-a-time full duplex.
// ============================================================================

#include "netproto/app/net.hpp"
#include "netproto/core/args.hpp"

#include <memory>
#include <string>
#include <vector>

namespace netproto::app::telnet {

enum : uint8_t {
    IAC = 255, DONT = 254, DO = 253, WONT = 252, WILL = 251, SB = 250, GA = 249, SE = 240,
    OPT_ECHO = 1, OPT_SGA = 3, OPT_TTYPE = 24,
};

// Doubles every 0xFF so user data cannot be mistaken for a command.
std::string escape_iac(const std::string& data);

struct Command {
    uint8_t verb = 0;     // WILL / WONT / DO / DONT (or another command byte)
    uint8_t option = 0;
};
std::string describe(const Command& c);                 // "IAC WILL ECHO"
std::string command_bytes(uint8_t verb, uint8_t option);   // 3 bytes
std::string hex_bytes(const std::string& s);            // "ff fb 01"

// Incremental parser: feed raw stream chunks, get plain data and commands.
// Handles IAC IAC -> 0xFF, drops NUL after CR, skips subnegotiations (SB ... IAC SE).
class Parser {
public:
    void feed(const std::string& raw, std::string& data, std::vector<Command>& cmds);

private:
    enum class St { DATA, IAC, VERB, SB, SB_IAC } st_ = St::DATA;
    uint8_t verb_ = 0;
    bool after_cr_ = false;
};

class TelnetServer {
public:
    bool start(uint16_t port = 0);
    void stop() { thread_.reset(); }
    uint16_t port() const { return port_; }

private:
    void session(Socket& c, const std::atomic<bool>& stop);
    Socket listener_;
    uint16_t port_ = 0;
    std::unique_ptr<ServerThread> thread_;
};

// Runs a command line in the server's tiny shell; returns output ("" for none) and sets quit.
std::string shell(const std::string& line, bool& quit);

int run_telnet_demo(const Args& args);

} // namespace netproto::app::telnet
