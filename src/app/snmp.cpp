// ============================================================================
// snmp.cpp - SNMPv1 with BER encoding (RFC 1157), a simulated agent and a demo
// ============================================================================

#include "netproto/app/snmp.hpp"

#include "netproto/core/console.hpp"

#include <cstdlib>
#include <sstream>

namespace netproto::app::snmp {

Bytes ber_length(size_t n) {
    if (n < 128) return {uint8_t(n)};
    Bytes digits;
    for (size_t v = n; v; v >>= 8) digits.insert(digits.begin(), uint8_t(v));
    digits.insert(digits.begin(), uint8_t(0x80 | digits.size()));
    return digits;
}

Bytes ber_tlv(uint8_t tag, const Bytes& value) {
    ByteWriter w;
    w.u8(tag).bytes(ber_length(value.size())).bytes(value);
    return w.take();
}

Bytes ber_integer(int64_t v, uint8_t tag) {
    // Shortest two's-complement form: drop leading 0x00/0xff bytes that do not change the sign.
    Bytes b;
    for (int shift = 56; shift >= 0; shift -= 8) b.push_back(uint8_t(uint64_t(v) >> shift));
    while (b.size() > 1 && ((b[0] == 0x00 && !(b[1] & 0x80)) || (b[0] == 0xff && (b[1] & 0x80)))) b.erase(b.begin());
    return ber_tlv(tag, b);
}

Bytes ber_octets(const std::string& s) { return ber_tlv(T_OCTETS, to_bytes(s)); }
Bytes ber_null() { return ber_tlv(T_NULL, {}); }

Bytes ber_oid(const Oid& oid) {
    Bytes body;
    if (oid.size() >= 2) body.push_back(uint8_t(oid[0] * 40 + oid[1]));
    for (size_t i = 2; i < oid.size(); ++i) {
        Bytes arc;
        uint32_t v = oid[i];
        arc.push_back(uint8_t(v & 0x7f));
        for (v >>= 7; v; v >>= 7) arc.insert(arc.begin(), uint8_t(0x80 | (v & 0x7f)));
        body.insert(body.end(), arc.begin(), arc.end());
    }
    return ber_tlv(T_OID, body);
}

bool ber_read_tlv(ByteReader& r, uint8_t& tag, Bytes& value) {
    tag = r.u8();
    uint8_t l = r.u8();
    size_t n = l;
    if (l & 0x80) {
        size_t cnt = l & 0x7f;
        if (cnt == 0 || cnt > 4) return false;
        n = 0;
        for (size_t i = 0; i < cnt; ++i) n = n << 8 | r.u8();
    }
    if (!r.ok() || r.remaining() < n) return false;
    value = r.bytes(n);
    return r.ok();
}

bool ber_decode_integer(const Bytes& v, int64_t& out) {
    if (v.empty() || v.size() > 8) return false;
    int64_t x = (v[0] & 0x80) ? -1 : 0;
    for (uint8_t b : v) x = int64_t(uint64_t(x) << 8 | b);
    out = x;
    return true;
}

bool ber_decode_oid(const Bytes& v, Oid& out) {
    out.clear();
    if (v.empty()) return false;
    out = {v[0] / 40u, v[0] % 40u};
    uint32_t acc = 0;
    bool open = false;
    for (size_t i = 1; i < v.size(); ++i) {
        acc = acc << 7 | (v[i] & 0x7f);
        open = (v[i] & 0x80) != 0;
        if (!open) { out.push_back(acc); acc = 0; }
    }
    return !open;
}

Oid parse_oid(const std::string& s) {
    Oid o;
    std::string cur;
    for (char c : s + ".") {
        if (c == '.') { if (!cur.empty()) o.push_back(uint32_t(std::strtoul(cur.c_str(), nullptr, 10))); cur.clear(); }
        else cur += c;
    }
    return o;
}

std::string oid_string(const Oid& oid) {
    std::string s;
    for (size_t i = 0; i < oid.size(); ++i) s += (i ? "." : "") + std::to_string(oid[i]);
    return s;
}

Value make_int(int64_t v) { Value x; x.tag = T_INTEGER; x.num = v; return x; }
Value make_text(const std::string& s) { Value x; x.tag = T_OCTETS; x.text = s; return x; }
Value make_ticks(int64_t v) { Value x; x.tag = T_TIMETICKS; x.num = v; return x; }

std::string value_text(const Value& v) {
    switch (v.tag) {
    case T_INTEGER: return "INTEGER: " + std::to_string(v.num);
    case T_OCTETS: return "STRING: \"" + v.text + "\"";
    case T_NULL: return "NULL";
    case T_OID: return "OID: " + oid_string(v.oid);
    case T_COUNTER: return "Counter32: " + std::to_string(v.num);
    case T_GAUGE: return "Gauge32: " + std::to_string(v.num);
    case T_TIMETICKS: {
        int64_t t = v.num;
        char b[96];
        std::snprintf(b, sizeof(b), "Timeticks: (%lld) %lld:%02lld:%02lld.%02lld", (long long)t, (long long)(t / 360000),
                      (long long)(t / 6000 % 60), (long long)(t / 100 % 60), (long long)(t % 100));
        return b;
    }
    default: return "tag " + std::to_string(v.tag);
    }
}

namespace {
Bytes encode_value(const Value& v) {
    switch (v.tag) {
    case T_INTEGER: case T_COUNTER: case T_GAUGE: case T_TIMETICKS: {
        if (v.tag != T_INTEGER && v.num >= 0) {      // unsigned types: keep a leading 0 if the top bit is set
            Bytes b;
            uint64_t u = uint64_t(v.num);
            do { b.insert(b.begin(), uint8_t(u)); u >>= 8; } while (u);
            if (b[0] & 0x80) b.insert(b.begin(), 0);
            return ber_tlv(v.tag, b);
        }
        return ber_integer(v.num, v.tag);
    }
    case T_OCTETS: return ber_octets(v.text);
    case T_OID: return ber_oid(v.oid);
    case T_IPADDR: return ber_tlv(T_IPADDR, to_bytes(v.text));
    default: return ber_null();
    }
}
bool decode_value(uint8_t tag, const Bytes& body, Value& v) {
    v.tag = tag;
    switch (tag) {
    case T_INTEGER: case T_COUNTER: case T_GAUGE: case T_TIMETICKS: return ber_decode_integer(body, v.num);
    case T_OCTETS: case T_IPADDR: v.text = to_string(body); return true;
    case T_OID: return ber_decode_oid(body, v.oid);
    case T_NULL: return true;
    default: return false;
    }
}
} // namespace

Bytes encode(const Message& m) {
    Bytes binds;
    for (const VarBind& vb : m.varbinds) {
        Bytes one = ber_oid(vb.oid);
        Bytes val = encode_value(vb.value);
        one.insert(one.end(), val.begin(), val.end());
        Bytes t = ber_tlv(T_SEQUENCE, one);
        binds.insert(binds.end(), t.begin(), t.end());
    }
    Bytes pdu = ber_integer(m.request_id);
    for (const Bytes& part : {ber_integer(m.error_status), ber_integer(m.error_index), ber_tlv(T_SEQUENCE, binds)})
        pdu.insert(pdu.end(), part.begin(), part.end());
    Bytes body = ber_integer(m.version);
    for (const Bytes& part : {ber_octets(m.community), ber_tlv(m.pdu_type, pdu)}) body.insert(body.end(), part.begin(), part.end());
    return ber_tlv(T_SEQUENCE, body);
}

bool decode(const Bytes& wire, Message& out) {
    ByteReader top(wire);
    uint8_t tag;
    Bytes body;
    if (!ber_read_tlv(top, tag, body) || tag != T_SEQUENCE) return false;
    ByteReader r(body);
    Bytes v;
    int64_t n;
    if (!ber_read_tlv(r, tag, v) || tag != T_INTEGER || !ber_decode_integer(v, n)) return false;
    out = Message{};
    out.version = int(n);
    if (!ber_read_tlv(r, tag, v) || tag != T_OCTETS) return false;
    out.community = to_string(v);
    Bytes pdu;
    if (!ber_read_tlv(r, tag, pdu) || (tag != PDU_GET && tag != PDU_GETNEXT && tag != PDU_RESPONSE)) return false;
    out.pdu_type = tag;
    ByteReader p(pdu);
    int64_t fields[3];
    for (int i = 0; i < 3; ++i)
        if (!ber_read_tlv(p, tag, v) || tag != T_INTEGER || !ber_decode_integer(v, fields[i])) return false;
    out.request_id = fields[0];
    out.error_status = int(fields[1]);
    out.error_index = int(fields[2]);
    Bytes list;
    if (!ber_read_tlv(p, tag, list) || tag != T_SEQUENCE) return false;
    ByteReader lr(list);
    while (lr.remaining() > 0) {
        Bytes one;
        if (!ber_read_tlv(lr, tag, one) || tag != T_SEQUENCE) return false;
        ByteReader vr(one);
        Bytes oidb, valb;
        uint8_t vtag;
        VarBind vb;
        if (!ber_read_tlv(vr, tag, oidb) || tag != T_OID || !ber_decode_oid(oidb, vb.oid)) return false;
        if (!ber_read_tlv(vr, vtag, valb) || !decode_value(vtag, valb, vb.value)) return false;
        out.varbinds.push_back(vb);
    }
    return true;
}

// ---- agent --------------------------------------------------------------------------------
Agent::Agent() {
    mib_[parse_oid("1.3.6.1.2.1.1.1.0")] = make_text("netproto simulated agent, Linux x86_64");   // sysDescr
    Value id;
    id.tag = T_OID;
    id.oid = parse_oid("1.3.6.1.4.1.99999.1");
    mib_[parse_oid("1.3.6.1.2.1.1.2.0")] = id;                                                // sysObjectID
    mib_[parse_oid("1.3.6.1.2.1.1.5.0")] = make_text("netproto-host");                        // sysName
    mib_[parse_oid("1.3.6.1.2.1.2.1.0")] = make_int(2);                                       // ifNumber
}

Bytes Agent::handle(const Bytes& request) const {
    Message req;
    if (!decode(request, req) || req.version != 0 || req.community != community_) return {};
    if (req.pdu_type != PDU_GET && req.pdu_type != PDU_GETNEXT) return {};
    Message resp = req;
    resp.pdu_type = PDU_RESPONSE;
    resp.error_status = NO_ERROR;
    resp.error_index = 0;
    auto lookup = [&](const Oid& o, VarBind& out) {
        if (o == parse_oid("1.3.6.1.2.1.1.3.0")) { out = {o, make_ticks(uptime_)}; return true; }    // sysUpTime
        auto it = mib_.find(o);
        if (it == mib_.end()) return false;
        out = {it->first, it->second};
        return true;
    };
    std::map<Oid, Value> all = mib_;
    all[parse_oid("1.3.6.1.2.1.1.3.0")] = make_ticks(uptime_);
    for (size_t i = 0; i < req.varbinds.size(); ++i) {
        VarBind out;
        bool ok;
        if (req.pdu_type == PDU_GET) {
            ok = lookup(req.varbinds[i].oid, out);
        } else {
            auto it = all.upper_bound(req.varbinds[i].oid);      // next lexicographically greater OID
            ok = it != all.end();
            if (ok) out = {it->first, it->second};
        }
        if (!ok) {
            // v1: whole response carries noSuchName and the 1-based index of the failing binding.
            resp.error_status = NO_SUCH_NAME;
            resp.error_index = int(i + 1);
            resp.varbinds = req.varbinds;
            break;
        }
        resp.varbinds[i] = out;
    }
    return encode(resp);
}

bool AgentServer::start(uint16_t port) {
    port_ = port;
    sock_ = udp_bind(port_);
    if (!sock_.valid()) return false;
    thread_ = std::make_unique<ServerThread>([this](const std::atomic<bool>& stop) {
        while (!stop.load()) {
            Bytes in;
            std::string ip;
            uint16_t p;
            if (!udp_recv_from(sock_, in, ip, p, 100)) continue;
            Bytes out = agent_.handle(in);
            if (!out.empty()) udp_send_to(sock_, ip, p, out);
        }
    });
    return true;
}

bool snmp_request(uint16_t port, const Message& req, Message& resp, Bytes* req_wire, Bytes* resp_wire, int timeout_ms) {
    Socket s = udp_client();
    Bytes wire = encode(req);
    if (req_wire) *req_wire = wire;
    if (!s.valid() || !udp_send_to(s, "127.0.0.1", port, wire)) return false;
    Bytes in;
    std::string ip;
    uint16_t p;
    if (!udp_recv_from(s, in, ip, p, timeout_ms)) return false;
    if (resp_wire) *resp_wire = in;
    return decode(in, resp) && resp.request_id == req.request_id;
}

// ---- demo ---------------------------------------------------------------------------------------
namespace {
std::string pdu_name(uint8_t t) { return t == PDU_GET ? "GetRequest" : t == PDU_GETNEXT ? "GetNextRequest" : "GetResponse"; }
std::string err_name(int e) {
    static const char* n[] = {"noError", "tooBig", "noSuchName", "badValue", "readOnly", "genErr"};
    return e >= 0 && e < 6 ? n[e] : "?";
}
void show_msg(const char* who, const Message& m) {
    log_who(who, pdu_name(m.pdu_type) + " request-id=" + std::to_string(m.request_id) + " community=\"" + m.community +
                     "\" error-status=" + err_name(m.error_status) + " error-index=" + std::to_string(m.error_index));
    for (const VarBind& vb : m.varbinds) log_who(who, "    " + oid_string(vb.oid) + " = " + value_text(vb.value));
}
} // namespace

int run_snmp_demo(const Args& args) {
    heading("SNMPv1 (RFC 1157, BER)");
    AgentServer srv;
    if (!srv.start(uint16_t(args.get_int("port", 0)))) { sayln("cannot bind UDP port"); return 1; }
    log_note("simulated agent on 127.0.0.1:" + std::to_string(srv.port()) + ", community \"public\"");
    int64_t id = 1000;
    auto exchange = [&](uint8_t type, const std::string& oid, bool dump) -> Message {
        Message q;
        q.pdu_type = type;
        q.request_id = id++;
        q.varbinds.push_back({parse_oid(oid), Value{}});
        Message r;
        Bytes qw, rw;
        sayln();
        show_msg("C", q);
        if (!snmp_request(srv.port(), q, r, &qw, &rw)) { log_note("timeout"); return r; }
        if (dump) {
            log_note("request BER (" + std::to_string(qw.size()) + " bytes): 30=SEQUENCE a0=GetRequest 06=OID 05=NULL");
            sayln(color::DIM + hex_dump(qw) + color::RESET);
        }
        show_msg("S", r);
        if (dump) {
            log_note("response BER (" + std::to_string(rw.size()) + " bytes): a2=GetResponse 04=OCTET STRING");
            sayln(color::DIM + hex_dump(rw) + color::RESET);
        }
        return r;
    };
    exchange(PDU_GET, "1.3.6.1.2.1.1.1.0", true);     // sysDescr
    exchange(PDU_GET, "1.3.6.1.2.1.1.5.0", false);    // sysName
    exchange(PDU_GET, "1.3.6.1.2.1.1.3.0", false);    // sysUpTime
    exchange(PDU_GET, "1.3.6.1.2.1.2.1.0", false);    // ifNumber
    exchange(PDU_GET, "1.3.6.1.2.1.1.9.0", false);    // does not exist -> noSuchName
    sayln();
    log_note("walk the system group with GetNextRequest until noSuchName");
    std::string cur = "1.3.6.1.2.1";
    for (int i = 0; i < 10; ++i) {
        Message r = exchange(PDU_GETNEXT, cur, false);
        if (r.error_status != NO_ERROR || r.varbinds.empty()) break;
        cur = oid_string(r.varbinds[0].oid);
    }
    srv.stop();
    return 0;
}

} // namespace netproto::app::snmp
