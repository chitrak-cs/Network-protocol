#pragma once
// ============================================================================
// snmp.hpp - SNMPv1 (RFC 1157) messages in ASN.1 BER, and a simulated agent
//
// BER encodes every value as TLV: tag, length, value. Length < 128 is one byte,
// otherwise 0x80|n followed by n length bytes. INTEGER is two's complement with the
// fewest bytes; an OID packs the first two arcs as 40*a+b and every other arc in
// base 128 with the high bit set on all bytes but the last.
// An SNMPv1 message is SEQUENCE { version INTEGER 0, community OCTET STRING, PDU }
// where the PDU is context-tagged: GetRequest A0, GetNextRequest A1, GetResponse A2,
// holding request-id, error-status, error-index and the variable bindings list.
// ============================================================================

#include "netproto/app/net.hpp"
#include "netproto/core/args.hpp"
#include "netproto/core/bytes.hpp"

#include <map>
#include <memory>
#include <string>
#include <vector>

namespace netproto::app::snmp {

using Oid = std::vector<uint32_t>;

enum Tag : uint8_t {
    T_INTEGER = 0x02, T_OCTETS = 0x04, T_NULL = 0x05, T_OID = 0x06, T_SEQUENCE = 0x30,
    T_IPADDR = 0x40, T_COUNTER = 0x41, T_GAUGE = 0x42, T_TIMETICKS = 0x43,
    PDU_GET = 0xA0, PDU_GETNEXT = 0xA1, PDU_RESPONSE = 0xA2,
};
enum ErrorStatus : int { NO_ERROR = 0, TOO_BIG = 1, NO_SUCH_NAME = 2, BAD_VALUE = 3, READ_ONLY = 4, GEN_ERR = 5 };

// ---- BER primitives ---------------------------------------------------------------------
Bytes ber_length(size_t n);
Bytes ber_tlv(uint8_t tag, const Bytes& value);
Bytes ber_integer(int64_t v, uint8_t tag = T_INTEGER);       // also used for Counter/Gauge/TimeTicks (unsigned in practice)
Bytes ber_octets(const std::string& s);
Bytes ber_null();
Bytes ber_oid(const Oid& oid);
bool ber_read_tlv(ByteReader& r, uint8_t& tag, Bytes& value);
bool ber_decode_integer(const Bytes& v, int64_t& out);
bool ber_decode_oid(const Bytes& v, Oid& out);

Oid parse_oid(const std::string& dotted);                   // "1.3.6.1.2.1.1.1.0" (leading dot allowed)
std::string oid_string(const Oid& oid);

// ---- messages -----------------------------------------------------------------------------
struct Value {
    uint8_t tag = T_NULL;
    int64_t num = 0;        // INTEGER, Counter, Gauge, TimeTicks
    std::string text;       // OCTET STRING, IpAddress raw bytes
    Oid oid;                // OBJECT IDENTIFIER
};
Value make_int(int64_t v);
Value make_text(const std::string& s);
Value make_ticks(int64_t v);
std::string value_text(const Value& v);

struct VarBind {
    Oid oid;
    Value value;
};
struct Message {
    int version = 0;                 // 0 = SNMPv1
    std::string community = "public";
    uint8_t pdu_type = PDU_GET;
    int64_t request_id = 0;
    int error_status = 0;
    int error_index = 0;
    std::vector<VarBind> varbinds;
};

Bytes encode(const Message& m);
bool decode(const Bytes& wire, Message& out);

// ---- agent ----------------------------------------------------------------------------------
class Agent {
public:
    Agent();                                  // sysDescr, sysObjectID, sysUpTime, sysName, ifNumber
    // Processes a request datagram; returns the GetResponse, or an empty buffer to drop it
    // (undecodable message or wrong community: SNMPv1 agents stay silent).
    Bytes handle(const Bytes& request) const;
    void set_uptime_ticks(int64_t t) { uptime_ = t; }
    size_t size() const { return mib_.size(); }

private:
    std::map<Oid, Value> mib_;
    int64_t uptime_ = 123456;                 // fixed so output is reproducible
    std::string community_ = "public";
};

class AgentServer {
public:
    bool start(uint16_t port = 0);
    void stop() { thread_.reset(); }
    uint16_t port() const { return port_; }

private:
    Agent agent_;
    Socket sock_;
    uint16_t port_ = 0;
    std::unique_ptr<ServerThread> thread_;
};

// One request/response exchange over UDP. Returns false on timeout.
bool snmp_request(uint16_t port, const Message& req, Message& resp, Bytes* req_wire = nullptr, Bytes* resp_wire = nullptr,
                  int timeout_ms = 1000);

int run_snmp_demo(const Args& args);

} // namespace netproto::app::snmp
