// ============================================================================
// dns.cpp - DNS encode/decode (RFC 1035), mini authoritative server, client, demo
// ============================================================================

#include "netproto/app/dns.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cstring>
#include <fstream>
#include <map>
#include <poll.h>
#include <sstream>
#include <stdexcept>

namespace netproto::app::dns {

namespace {

std::string lower(std::string s) {
    for (char& c : s) c = char(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<std::string> split_labels(const std::string& name) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : name) {
        if (c == '.') { if (!cur.empty()) out.push_back(cur); cur.clear(); }
        else cur += c;
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

// Writes a name; with `table` non-null reuses earlier suffixes through pointers.
void write_name(ByteWriter& w, const std::string& name, std::map<std::string, uint16_t>* table) {
    std::vector<std::string> labels = split_labels(name);
    for (size_t i = 0; i < labels.size(); ++i) {
        std::string suffix;
        for (size_t j = i; j < labels.size(); ++j) suffix += lower(labels[j]) + (j + 1 < labels.size() ? "." : "");
        if (table) {
            auto it = table->find(suffix);
            if (it != table->end()) { w.u16(uint16_t(0xC000 | it->second)); return; }
            if (w.size() < 0x3FFF) (*table)[suffix] = uint16_t(w.size());
        }
        if (labels[i].size() > 63) throw std::invalid_argument("DNS label longer than 63 bytes");
        w.u8(uint8_t(labels[i].size())).str(labels[i]);
    }
    w.u8(0);
}

// Reads a (possibly compressed) name starting at pos; pos ends after the name's first
// representation. Pointer chains are limited so a malicious loop cannot hang the parser.
bool read_name(const Bytes& m, size_t& pos, std::string& out) {
    out.clear();
    size_t p = pos;
    bool jumped = false;
    int hops = 0;
    while (true) {
        if (p >= m.size()) return false;
        uint8_t len = m[p];
        if (len == 0) {
            if (!jumped) pos = p + 1;
            return true;
        }
        if ((len & 0xC0) == 0xC0) {
            if (p + 1 >= m.size()) return false;
            size_t off = size_t((len & 0x3F) << 8) | m[p + 1];
            if (!jumped) pos = p + 2;
            jumped = true;
            if (++hops > 32 || off >= m.size()) return false;
            p = off;
            continue;
        }
        if (len & 0xC0) return false;
        if (p + 1 + len > m.size()) return false;
        if (!out.empty()) out += '.';
        out.append(reinterpret_cast<const char*>(&m[p + 1]), len);
        if (out.size() > 255) return false;
        p += 1 + len;
    }
}

void write_record(ByteWriter& w, const Record& r, std::map<std::string, uint16_t>* table) {
    write_name(w, r.name, table);
    w.u16(r.type).u16(r.cls).u32(r.ttl);
    size_t len_at = w.size();
    w.u16(0);
    size_t start = w.size();
    switch (r.type) {
    case NS:
    case CNAME: write_name(w, r.target, table); break;
    case MX: w.u16(r.preference); write_name(w, r.target, table); break;
    default: w.bytes(r.addr); break;
    }
    w.patch_u16(len_at, uint16_t(w.size() - start));
}

bool read_record(const Bytes& m, size_t& pos, Record& r) {
    if (!read_name(m, pos, r.name)) return false;
    ByteReader rd(m);
    rd.seek(pos);
    r.type = rd.u16();
    r.cls = rd.u16();
    r.ttl = rd.u32();
    uint16_t rdlen = rd.u16();
    if (!rd.ok() || rd.remaining() < rdlen) return false;
    size_t start = rd.pos(), end = start + rdlen;
    size_t p = start;
    switch (r.type) {
    case NS:
    case CNAME:
        if (!read_name(m, p, r.target)) return false;
        break;
    case MX:
        if (rdlen < 3) return false;
        r.preference = uint16_t(m[p] << 8 | m[p + 1]);
        p += 2;
        if (!read_name(m, p, r.target)) return false;
        break;
    case A:
        if (rdlen != 4) return false;
        r.addr.assign(m.begin() + long(start), m.begin() + long(end));
        break;
    case AAAA:
        if (rdlen != 16) return false;
        r.addr.assign(m.begin() + long(start), m.begin() + long(end));
        break;
    default: r.addr.assign(m.begin() + long(start), m.begin() + long(end)); break;
    }
    pos = end;
    return true;
}

std::string rcode_name(uint8_t rc) {
    static const char* n[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"};
    return rc < 6 ? n[rc] : "RCODE" + std::to_string(rc);
}

std::string fqdn(const std::string& n) { return n.empty() ? "." : n + "."; }

} // namespace

std::string type_name(uint16_t t) {
    switch (t) {
    case A: return "A";
    case NS: return "NS";
    case CNAME: return "CNAME";
    case MX: return "MX";
    case AAAA: return "AAAA";
    default: return "TYPE" + std::to_string(t);
    }
}

bool parse_type(const std::string& s, uint16_t& out) {
    std::string u;
    for (char c : s) u += char(std::toupper(static_cast<unsigned char>(c)));
    for (uint16_t t : {uint16_t(A), uint16_t(NS), uint16_t(CNAME), uint16_t(MX), uint16_t(AAAA)})
        if (u == type_name(t)) { out = t; return true; }
    return false;
}

Record make_a(const std::string& name, const std::string& ip, uint32_t ttl) {
    Record r;
    r.name = name; r.type = A; r.ttl = ttl;
    r.addr.assign(4, 0);
    inet_pton(AF_INET, ip.c_str(), r.addr.data());
    return r;
}
Record make_aaaa(const std::string& name, const std::string& ip, uint32_t ttl) {
    Record r;
    r.name = name; r.type = AAAA; r.ttl = ttl;
    r.addr.assign(16, 0);
    inet_pton(AF_INET6, ip.c_str(), r.addr.data());
    return r;
}
Record make_name_record(const std::string& name, uint16_t type, const std::string& target, uint32_t ttl) {
    Record r;
    r.name = name; r.type = type; r.target = target; r.ttl = ttl;
    return r;
}
Record make_mx(const std::string& name, uint16_t pref, const std::string& exchange, uint32_t ttl) {
    Record r;
    r.name = name; r.type = MX; r.preference = pref; r.target = exchange; r.ttl = ttl;
    return r;
}

std::string rdata_text(const Record& r) {
    char buf[64] = {};
    switch (r.type) {
    case A:
        if (r.addr.size() == 4) inet_ntop(AF_INET, r.addr.data(), buf, sizeof(buf));
        return buf;
    case AAAA:
        if (r.addr.size() == 16) inet_ntop(AF_INET6, r.addr.data(), buf, sizeof(buf));
        return buf;
    case NS:
    case CNAME: return fqdn(r.target);
    case MX: return std::to_string(r.preference) + " " + fqdn(r.target);
    default: return "\\# " + std::to_string(r.addr.size());
    }
}

Bytes encode(const Message& m, bool compress) {
    ByteWriter w;
    std::map<std::string, uint16_t> table;
    auto* tp = compress ? &table : nullptr;
    uint16_t flags = uint16_t((m.qr ? 0x8000 : 0) | (m.opcode & 0xF) << 11 | (m.aa ? 0x0400 : 0) | (m.tc ? 0x0200 : 0) |
                              (m.rd ? 0x0100 : 0) | (m.ra ? 0x0080 : 0) | (m.rcode & 0xF));
    w.u16(m.id).u16(flags).u16(uint16_t(m.questions.size())).u16(uint16_t(m.answers.size()));
    w.u16(uint16_t(m.authority.size())).u16(uint16_t(m.additional.size()));
    for (const Question& q : m.questions) {
        write_name(w, q.name, tp);
        w.u16(q.type).u16(q.cls);
    }
    for (const Record& r : m.answers) write_record(w, r, tp);
    for (const Record& r : m.authority) write_record(w, r, tp);
    for (const Record& r : m.additional) write_record(w, r, tp);
    return w.take();
}

bool decode(const Bytes& wire, Message& out, std::string* error) {
    auto fail = [&](const char* why) { if (error) *error = why; return false; };
    if (wire.size() < 12) return fail("shorter than the 12-byte header");
    ByteReader r(wire);
    out = Message{};
    out.id = r.u16();
    uint16_t f = r.u16();
    out.qr = f & 0x8000; out.opcode = (f >> 11) & 0xF; out.aa = f & 0x0400; out.tc = f & 0x0200;
    out.rd = f & 0x0100; out.ra = f & 0x0080; out.rcode = f & 0xF;
    uint16_t qd = r.u16(), an = r.u16(), ns = r.u16(), ar = r.u16();
    size_t pos = 12;
    for (int i = 0; i < qd; ++i) {
        Question q;
        if (!read_name(wire, pos, q.name) || pos + 4 > wire.size()) return fail("bad question");
        q.type = uint16_t(wire[pos] << 8 | wire[pos + 1]);
        q.cls = uint16_t(wire[pos + 2] << 8 | wire[pos + 3]);
        pos += 4;
        out.questions.push_back(q);
    }
    auto section = [&](uint16_t n, std::vector<Record>& v) {
        for (int i = 0; i < n; ++i) {
            Record rec;
            if (!read_record(wire, pos, rec)) return false;
            v.push_back(rec);
        }
        return true;
    };
    if (!section(an, out.answers) || !section(ns, out.authority) || !section(ar, out.additional))
        return fail("bad resource record");
    return true;
}

std::string to_text(const Message& m) {
    std::ostringstream o;
    o << ";; opcode: " << (m.opcode == 0 ? "QUERY" : "OP" + std::to_string(m.opcode)) << ", status: " << rcode_name(m.rcode)
      << ", id: " << m.id << "\n";
    o << ";; flags:";
    if (m.qr) o << " qr";
    if (m.aa) o << " aa";
    if (m.tc) o << " tc";
    if (m.rd) o << " rd";
    if (m.ra) o << " ra";
    o << "; QUERY: " << m.questions.size() << ", ANSWER: " << m.answers.size() << ", AUTHORITY: " << m.authority.size()
      << ", ADDITIONAL: " << m.additional.size() << "\n";
    for (const Question& q : m.questions) o << ";" << fqdn(q.name) << "\tIN\t" << type_name(q.type) << "\n";
    auto sec = [&](const char* title, const std::vector<Record>& v) {
        if (v.empty()) return;
        o << ";; " << title << ":\n";
        for (const Record& r : v)
            o << fqdn(r.name) << "\t" << r.ttl << "\tIN\t" << type_name(r.type) << "\t" << rdata_text(r) << "\n";
    };
    sec("ANSWER", m.answers);
    sec("AUTHORITY", m.authority);
    sec("ADDITIONAL", m.additional);
    std::string s = o.str();
    if (!s.empty()) s.pop_back();
    return s;
}

// ---- zone ----------------------------------------------------------------------
Zone example_zone() {
    Zone z;
    z.origin = "example.test";
    z.records = {
        make_name_record("example.test", NS, "ns1.example.test"),
        make_a("example.test", "192.0.2.1"),
        make_mx("example.test", 10, "mail.example.test"),
        make_mx("example.test", 20, "mail2.example.test"),
        make_a("ns1.example.test", "192.0.2.53"),
        make_a("mail.example.test", "192.0.2.25"),
        make_a("mail2.example.test", "192.0.2.26"),
        make_name_record("www.example.test", CNAME, "example.test"),
        make_aaaa("ipv6.example.test", "2001:db8::1"),
    };
    // 40 addresses: the answer does not fit in 512 bytes, so UDP replies are truncated.
    for (int i = 1; i <= 40; ++i) z.records.push_back(make_a("big.example.test", "198.51.100." + std::to_string(i), 60));
    return z;
}

Message answer_query(const Zone& zone, const Message& q) {
    Message r;
    r.id = q.id; r.qr = true; r.aa = true; r.rd = q.rd; r.opcode = q.opcode;
    r.questions = q.questions;
    if (q.opcode != 0) { r.aa = false; r.rcode = NOTIMP; return r; }
    if (q.questions.size() != 1) { r.aa = false; r.rcode = FORMERR; return r; }
    std::string name = lower(q.questions[0].name);
    uint16_t type = q.questions[0].type;
    const std::string origin = lower(zone.origin);
    bool inside = name == origin || (name.size() > origin.size() && name.compare(name.size() - origin.size() - 1, std::string::npos, "." + origin) == 0);
    if (!inside) { r.aa = false; r.rcode = REFUSED; return r; }

    bool exists = false;
    for (int depth = 0; depth < 8; ++depth) {
        bool found = false;
        const Record* cname = nullptr;
        for (const Record& rec : zone.records) {
            if (lower(rec.name) != name) continue;
            exists = true;
            if (rec.type == type) { r.answers.push_back(rec); found = true; }
            else if (rec.type == CNAME) cname = &rec;
        }
        if (found || !cname) break;
        r.answers.push_back(*cname);
        name = lower(cname->target);
    }
    if (!exists) {
        r.rcode = NXDOMAIN;
        for (const Record& rec : zone.records)
            if (rec.type == NS && lower(rec.name) == origin) r.authority.push_back(rec);   // a real zone returns its SOA
        return r;
    }
    // Glue: addresses for the hosts named by MX / NS answers.
    for (const Record& a : r.answers) {
        if (a.type != MX && a.type != NS) continue;
        for (const Record& rec : zone.records)
            if ((rec.type == A || rec.type == AAAA) && lower(rec.name) == lower(a.target)) r.additional.push_back(rec);
    }
    return r;
}

Bytes encode_for_udp(Message m) {
    Bytes b = encode(m);
    if (b.size() > 512) {
        m.tc = true;
        m.answers.clear(); m.authority.clear(); m.additional.clear();
        b = encode(m);
    }
    return b;
}

// ---- client ----------------------------------------------------------------------
Message make_query(const std::string& name, uint16_t type, uint16_t id) {
    Message m;
    m.id = id; m.rd = true;
    m.questions.push_back({name, type, 1});
    return m;
}

bool query_udp(const std::string& ip, uint16_t port, const Message& q, Message& resp, Bytes* raw, int timeout_ms) {
    Socket s = udp_client();
    if (!s.valid() || !udp_send_to(s, ip, port, encode(q))) return false;
    for (int tries = 0; tries < 4; ++tries) {          // ignore stray datagrams with another id
        Bytes in;
        std::string from;
        uint16_t fp;
        if (!udp_recv_from(s, in, from, fp, timeout_ms)) return false;
        if (decode(in, resp) && resp.id == q.id) {
            if (raw) *raw = in;
            return true;
        }
    }
    return false;
}

bool query_tcp(const std::string& ip, uint16_t port, const Message& q, Message& resp, int timeout_ms) {
    Socket s = tcp_connect(ip, port, timeout_ms);
    if (!s.valid()) return false;
    Bytes wire = encode(q);
    ByteWriter w;
    w.u16(uint16_t(wire.size())).bytes(wire);
    if (!send_all(s, w.data())) return false;
    LineReader rd(s, timeout_ms);
    std::string lenb, body;
    if (!rd.read_exact(2, lenb)) return false;
    size_t n = size_t((uint8_t(lenb[0]) << 8) | uint8_t(lenb[1]));
    if (!rd.read_exact(n, body)) return false;
    return decode(to_bytes(body), resp);
}

// ---- server -----------------------------------------------------------------------
bool DnsServer::start(uint16_t port) {
    for (int attempt = 0; attempt < 20; ++attempt) {      // UDP and TCP should share a port number
        uint16_t p = port;
        udp_ = udp_bind(p);
        if (!udp_.valid()) return false;
        uint16_t tp = p;
        tcp_ = tcp_listen(tp);
        if (tcp_.valid()) { port_ = p; break; }
        udp_.close();
        if (port != 0) return false;
    }
    if (!udp_.valid() || !tcp_.valid()) return false;
    thread_ = std::make_unique<ServerThread>([this](const std::atomic<bool>& stop) {
        while (!stop.load()) {
            pollfd fds[2] = {{udp_.fd(), POLLIN, 0}, {tcp_.fd(), POLLIN, 0}};
            if (::poll(fds, 2, 100) <= 0) continue;
            if (fds[0].revents & POLLIN) {
                Bytes in;
                std::string ip;
                uint16_t p;
                if (!udp_recv_from(udp_, in, ip, p, 0)) continue;
                Message q;
                if (!decode(in, q)) continue;
                Message resp = answer_query(zone_, q);
                Bytes out = encode_for_udp(resp);
                Message sent;
                decode(out, sent);
                log_s("UDP reply id=" + std::to_string(q.id) + " " + rcode_name(sent.rcode) + ", " +
                      std::to_string(sent.answers.size()) + " answers, " + std::to_string(out.size()) + " bytes" +
                      (sent.tc ? ", TC bit set (answer too big for 512 bytes)" : ""));
                udp_send_to(udp_, ip, p, out);
            }
            if (fds[1].revents & POLLIN) {
                Socket c = tcp_accept(tcp_, 0);
                if (!c.valid()) continue;
                LineReader rd(c, 1000, &stop);
                std::string lenb, body;
                if (!rd.read_exact(2, lenb)) continue;
                if (!rd.read_exact(size_t((uint8_t(lenb[0]) << 8) | uint8_t(lenb[1])), body)) continue;
                Message q;
                if (!decode(to_bytes(body), q)) continue;
                Bytes out = encode(answer_query(zone_, q));
                ByteWriter w;
                w.u16(uint16_t(out.size())).bytes(out);
                log_s("TCP reply id=" + std::to_string(q.id) + ", " + std::to_string(out.size()) + " bytes (length-prefixed)");
                send_all(c, w.data());
            }
        }
    });
    return true;
}

// ---- demo ---------------------------------------------------------------------------
namespace {

std::string system_resolver() {
    std::ifstream f("/etc/resolv.conf");
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream is(line);
        std::string k, v;
        is >> k >> v;
        if (k == "nameserver" && v.find(':') == std::string::npos) return v;
    }
    return "";
}

void show_exchange(const std::string& ip, uint16_t port, const std::string& name, uint16_t type, uint16_t id, bool hex) {
    Message q = make_query(name, type, id);
    log_c("query " + name + " " + type_name(type) + " (id " + std::to_string(id) + ") over UDP");
    Message resp;
    Bytes raw;
    if (!query_udp(ip, port, q, resp, &raw)) { log_note("no answer (timeout)"); return; }
    if (hex) sayln(color::DIM + hex_dump(raw) + color::RESET);
    if (resp.tc) {
        log_c("TC bit set, retrying over TCP");
        Message tcp;
        if (query_tcp(ip, port, q, tcp, 1500)) resp = tcp;
    }
    std::string text = to_text(resp);
    if (resp.answers.size() > 4) {            // keep long RRsets short on screen
        size_t cut = 0;
        for (int i = 0; i < 2 + 1 + 4 + 1; ++i) cut = text.find('\n', cut) + 1;   // header(2) + question + 4 answers + ";; ANSWER:"
        text = text.substr(0, cut) + ";; ... " + std::to_string(resp.answers.size() - 4) + " more A records not shown";
    }
    sayln(text);
    sayln();
}

} // namespace

int run_dns_demo(const Args& args) {
    heading("DNS (RFC 1035)");
    std::string server = args.get_string("server", "");
    if (!server.empty()) {
        if (server == "system") server = system_resolver();
        std::string name = args.get_string("name", "example.com");
        uint16_t type = A;
        std::string tname = args.get_string("type", "A");
        if (!parse_type(tname, type)) { sayln("unsupported --type " + tname + " (A, AAAA, NS, CNAME, MX)"); return 0; }
        uint16_t port = uint16_t(args.get_int("port", 53));
        if (server.empty()) { sayln("could not find a resolver in /etc/resolv.conf; pass --server IP"); return 0; }
        log_note("real query to " + server + ":" + std::to_string(port));
        Message q = make_query(name, type, uint16_t(args.get_int("id", 0x1234)));
        Message resp;
        Bytes raw;
        if (!query_udp(server, port, q, resp, &raw, args.get_int("timeout", 2000))) {
            sayln("No answer from " + server + ":" + std::to_string(port) +
                  " (no network or the resolver is unreachable). Nothing to show; exiting normally.");
            return 0;
        }
        sayln(color::DIM + hex_dump(raw) + color::RESET);
        sayln(to_text(resp));
        return 0;
    }

    DnsServer srv(example_zone());
    if (!srv.start(uint16_t(args.get_int("port", 0)))) { sayln("cannot bind UDP/TCP port"); return 1; }
    log_note("mini authoritative server for example.test on 127.0.0.1:" + std::to_string(srv.port()) + " (UDP + TCP)");
    sayln();
    uint16_t id = 0x4a01;
    show_exchange("127.0.0.1", srv.port(), "www.example.test", A, id++, true);    // CNAME + A, compression pointers
    show_exchange("127.0.0.1", srv.port(), "example.test", MX, id++, false);      // MX + glue
    show_exchange("127.0.0.1", srv.port(), "ipv6.example.test", AAAA, id++, false);
    show_exchange("127.0.0.1", srv.port(), "nothing.example.test", A, id++, false);   // NXDOMAIN
    show_exchange("127.0.0.1", srv.port(), "big.example.test", A, id++, false);   // TC then TCP
    Message q = make_query("www.example.test", A, 1);
    log_note("name compression: reply to www.example.test is " + std::to_string(encode(answer_query(example_zone(), q), true).size()) +
             " bytes compressed vs " + std::to_string(encode(answer_query(example_zone(), q), false).size()) + " uncompressed");
    srv.stop();
    return 0;
}

} // namespace netproto::app::dns
