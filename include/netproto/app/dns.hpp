#pragma once
// ============================================================================
// dns.hpp - DNS messages (RFC 1035) with name compression, a tiny authoritative
// server and a client
//
// Wire format: 12-byte header (id, flags, 4 counts) then question, answer,
// authority and additional sections. A name is a list of length-prefixed labels
// ending in 0; a pointer (two bits 11 + 14-bit offset) lets a name reuse the
// tail of an earlier name, so "mail.example.test" after "www.example.test"
// costs 2 bytes for "example.test". UDP messages are limited to 512 bytes; a
// longer answer sets TC (truncated) and the client retries over TCP, where each
// message is preceded by a 2-byte length.
// Records: A, AAAA (RFC 3596), NS, CNAME, MX.
// ============================================================================

#include "netproto/app/net.hpp"
#include "netproto/core/args.hpp"
#include "netproto/core/bytes.hpp"

#include <memory>
#include <string>
#include <vector>

namespace netproto::app::dns {

enum Type : uint16_t { A = 1, NS = 2, CNAME = 5, MX = 15, AAAA = 28 };
enum Rcode : uint8_t { NOERROR = 0, FORMERR = 1, SERVFAIL = 2, NXDOMAIN = 3, NOTIMP = 4, REFUSED = 5 };

std::string type_name(uint16_t t);
bool parse_type(const std::string& s, uint16_t& out);

struct Question {
    std::string name;     // no trailing dot, "" is the root
    uint16_t type = A;
    uint16_t cls = 1;     // IN
};

struct Record {
    std::string name;
    uint16_t type = A;
    uint16_t cls = 1;
    uint32_t ttl = 300;
    Bytes addr;               // A (4 bytes), AAAA (16 bytes) or unknown rdata
    std::string target;       // NS, CNAME, MX exchange
    uint16_t preference = 0;  // MX
};

struct Message {
    uint16_t id = 0;
    bool qr = false, aa = false, tc = false, rd = true, ra = false;
    uint8_t opcode = 0;
    uint8_t rcode = 0;
    std::vector<Question> questions;
    std::vector<Record> answers, authority, additional;
};

Record make_a(const std::string& name, const std::string& ip, uint32_t ttl = 300);
Record make_aaaa(const std::string& name, const std::string& ip, uint32_t ttl = 300);
Record make_name_record(const std::string& name, uint16_t type, const std::string& target, uint32_t ttl = 300);  // NS/CNAME
Record make_mx(const std::string& name, uint16_t pref, const std::string& exchange, uint32_t ttl = 300);
std::string rdata_text(const Record& r);

Bytes encode(const Message& m, bool compress = true);
bool decode(const Bytes& wire, Message& out, std::string* error = nullptr);
std::string to_text(const Message& m);          // dig-like listing

// ---- authoritative zone ------------------------------------------------------
struct Zone {
    std::string origin;
    std::vector<Record> records;
};
Zone example_zone();                             // example.test, includes a big RRset to force TC
Message answer_query(const Zone& zone, const Message& query);

// Applies the 512-byte UDP limit: drops the answers and sets TC if the reply is too big.
Bytes encode_for_udp(Message m);

// ---- client ------------------------------------------------------------------
Message make_query(const std::string& name, uint16_t type, uint16_t id);
bool query_udp(const std::string& ip, uint16_t port, const Message& q, Message& resp, Bytes* raw = nullptr,
               int timeout_ms = 1500);
bool query_tcp(const std::string& ip, uint16_t port, const Message& q, Message& resp, int timeout_ms = 1500);

// Mini server: UDP and TCP on the same port of 127.0.0.1.
class DnsServer {
public:
    explicit DnsServer(Zone zone) : zone_(std::move(zone)) {}
    bool start(uint16_t port = 0);          // binds UDP+TCP, spawns the thread
    void stop() { thread_.reset(); }
    uint16_t port() const { return port_; }

private:
    Zone zone_;
    Socket udp_, tcp_;
    uint16_t port_ = 0;
    std::unique_ptr<ServerThread> thread_;
};

int run_dns_demo(const Args& args);

} // namespace netproto::app::dns
