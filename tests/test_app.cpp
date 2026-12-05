// ============================================================================
// test_app.cpp - application-layer protocols: encoders/decoders and localhost runs
// ============================================================================

#include "test.hpp"

#include "netproto/app/dns.hpp"
#include "netproto/app/ftp.hpp"
#include "netproto/app/http.hpp"
#include "netproto/app/mail.hpp"
#include "netproto/app/net.hpp"
#include "netproto/app/snmp.hpp"
#include "netproto/app/ssh.hpp"
#include "netproto/app/telnet.hpp"

using namespace netproto;
using namespace netproto::app;

namespace {
struct QuietLogs {            // end-to-end tests print nothing
    QuietLogs() { set_quiet(true); }
    ~QuietLogs() { set_quiet(false); }
};
} // namespace

// ---- DNS ----------------------------------------------------------------------------------
TEST(dns_round_trip_with_compression) {
    dns::Message m;
    m.id = 0xBEEF; m.qr = true; m.aa = true;
    m.questions.push_back({"www.example.test", dns::A, 1});
    m.answers.push_back(dns::make_name_record("www.example.test", dns::CNAME, "example.test"));
    m.answers.push_back(dns::make_a("example.test", "192.0.2.1"));
    m.answers.push_back(dns::make_mx("example.test", 10, "mail.example.test"));
    m.additional.push_back(dns::make_aaaa("mail.example.test", "2001:db8::25"));
    m.authority.push_back(dns::make_name_record("example.test", dns::NS, "ns1.example.test"));

    Bytes packed = dns::encode(m, true), plain = dns::encode(m, false);
    CHECK(packed.size() < plain.size());
    // The second occurrence of "example.test" in the question section is a pointer to offset 16 (0xC010).
    bool has_pointer = false;
    for (size_t i = 12; i + 1 < packed.size(); ++i)
        if (packed[i] == 0xC0) has_pointer = true;
    CHECK(has_pointer);

    for (const Bytes* wire : {&packed, &plain}) {
        dns::Message d;
        CHECK(dns::decode(*wire, d));
        CHECK_EQ(d.id, uint16_t(0xBEEF));
        CHECK(d.qr && d.aa);
        CHECK_EQ(d.questions.size(), size_t(1));
        CHECK_EQ(d.questions[0].name, std::string("www.example.test"));
        CHECK_EQ(d.answers.size(), size_t(3));
        CHECK_EQ(d.answers[0].target, std::string("example.test"));
        CHECK_EQ(dns::rdata_text(d.answers[1]), std::string("192.0.2.1"));
        CHECK_EQ(d.answers[2].preference, uint16_t(10));
        CHECK_EQ(d.answers[2].target, std::string("mail.example.test"));
        CHECK_EQ(dns::rdata_text(d.additional[0]), std::string("2001:db8::25"));
        CHECK_EQ(d.authority[0].target, std::string("ns1.example.test"));
    }
}

TEST(dns_known_query_bytes) {
    // Query for "a.b" type A: header 12 bytes, 01 61 01 62 00, type 0001, class 0001.
    dns::Message q = dns::make_query("a.b", dns::A, 0x1234);
    Bytes w = dns::encode(q);
    Bytes expect{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 1, 'b', 0, 0, 1, 0, 1};
    CHECK(w == expect);
}

TEST(dns_rejects_bad_messages) {
    dns::Message d;
    CHECK(!dns::decode(Bytes{1, 2, 3}, d));
    // Question name that is a pointer to itself must not loop forever.
    Bytes loop{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1};
    CHECK(!dns::decode(loop, d));
    // Truncated record.
    dns::Message m = dns::make_query("x.test", dns::A, 1);
    m.qr = true;
    m.answers.push_back(dns::make_a("x.test", "10.0.0.1"));
    Bytes w = dns::encode(m);
    w.resize(w.size() - 2);
    CHECK(!dns::decode(w, d));
}

TEST(dns_zone_answers) {
    dns::Zone z = dns::example_zone();
    dns::Message r = dns::answer_query(z, dns::make_query("WWW.Example.Test", dns::A, 7));
    CHECK_EQ(r.rcode, 0);
    CHECK_EQ(r.answers.size(), size_t(2));                    // CNAME then A
    CHECK_EQ(r.answers[0].type, uint16_t(dns::CNAME));
    CHECK_EQ(r.answers[1].type, uint16_t(dns::A));
    CHECK_EQ(dns::answer_query(z, dns::make_query("nope.example.test", dns::A, 1)).rcode, int(dns::NXDOMAIN));
    CHECK_EQ(dns::answer_query(z, dns::make_query("example.com", dns::A, 1)).rcode, int(dns::REFUSED));
    // Big RRset is truncated for UDP.
    dns::Message big;
    CHECK(dns::decode(dns::encode_for_udp(dns::answer_query(z, dns::make_query("big.example.test", dns::A, 1))), big));
    CHECK(big.tc);
    CHECK(big.answers.empty());
}

TEST(dns_offline_query_end_to_end) {
    QuietLogs q;
    dns::DnsServer srv(dns::example_zone());
    CHECK(srv.start());
    dns::Message resp;
    CHECK(dns::query_udp("127.0.0.1", srv.port(), dns::make_query("example.test", dns::MX, 99), resp));
    CHECK_EQ(resp.id, uint16_t(99));
    CHECK_EQ(resp.answers.size(), size_t(2));
    CHECK_EQ(resp.additional.size(), size_t(2));
    // TC over UDP, full answer over TCP.
    dns::Message big_q = dns::make_query("big.example.test", dns::A, 100), udp, tcp;
    CHECK(dns::query_udp("127.0.0.1", srv.port(), big_q, udp));
    CHECK(udp.tc);
    CHECK(dns::query_tcp("127.0.0.1", srv.port(), big_q, tcp));
    CHECK_EQ(tcp.answers.size(), size_t(40));
    CHECK(!tcp.tc);
}

// ---- base64 / MIME -----------------------------------------------------------------------------
TEST(base64_known_answers) {
    CHECK_EQ(base64_encode(std::string("Man")), std::string("TWFu"));
    // RFC 4648 section 10
    const char* in[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
    const char* out[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
    for (int i = 0; i < 7; ++i) {
        CHECK_EQ(base64_encode(std::string(in[i])), std::string(out[i]));
        Bytes d;
        CHECK(base64_decode(out[i], d));
        CHECK_EQ(to_string(d), std::string(in[i]));
    }
    Bytes d;
    CHECK(!base64_decode("Zm9v!", d));
    CHECK(base64_decode("Zm9v\r\nYmFy", d));        // line breaks are ignored
    CHECK_EQ(to_string(d), std::string("foobar"));
}

TEST(mime_attachment_round_trip) {
    MailMessage m;
    m.from = "a@x.test"; m.to = {"b@x.test"}; m.subject = "s"; m.text = "body";
    m.attachment_name = "f.bin";
    for (int i = 0; i < 300; ++i) m.attachment.push_back(uint8_t(i * 7));
    std::string raw = build_mime(m);
    CHECK(raw.find("multipart/mixed") != std::string::npos);
    std::string name;
    Bytes data;
    CHECK(extract_attachment(raw, name, data));
    CHECK_EQ(name, std::string("f.bin"));
    CHECK(data == m.attachment);
    for (size_t pos = 0, nl; (nl = raw.find("\r\n", pos)) != std::string::npos; pos = nl + 2) CHECK(nl - pos <= 78);
}

// ---- SMTP ---------------------------------------------------------------------------------------------
TEST(smtp_dot_stuffing) {
    CHECK_EQ(dot_stuff("hello\n.hidden\n.\nend"), std::string("hello\r\n..hidden\r\n..\r\nend\r\n.\r\n"));
    CHECK_EQ(dot_stuff(""), std::string(".\r\n"));
    std::string body = "a\r\n.b\r\n..c\r\n.\r\nd\r\n";
    CHECK_EQ(dot_unstuff(dot_stuff(body)), body);
}

TEST(smtp_and_pop3_end_to_end) {
    QuietLogs q;
    Mailbox box;
    SmtpServer smtp(box);
    Pop3Server pop(box);
    CHECK(smtp.start());
    CHECK(pop.start());
    MailMessage m;
    m.from = "bob@example.test"; m.to = {"Alice@example.test"}; m.subject = "hi";
    m.text = "line one\n.leading dot line\nlast";
    m.attachment_name = "x.bin";
    m.attachment = {0, 1, 2, 250, 251, 252, 253};
    CHECK(smtp_send(smtp.port(), m, false));
    CHECK(smtp_send(smtp.port(), m, false));
    CHECK_EQ(box.messages("alice").size(), size_t(2));
    CHECK(box.messages("alice")[0].raw.find("\r\n.leading dot line\r\n") != std::string::npos);   // stuffing undone

    Pop3Result bad = pop3_fetch(pop.port(), "alice", "wrong", false, false, false);
    CHECK(!bad.ok);
    Pop3Result r = pop3_fetch(pop.port(), "alice", "secret", true, true, false);
    CHECK(r.ok);
    CHECK_EQ(r.count, 2);
    CHECK_EQ(r.messages.size(), size_t(2));
    CHECK(r.messages[0].find("Subject: hi") != std::string::npos);
    std::string name;
    Bytes data;
    CHECK(extract_attachment(r.messages[1], name, data));
    CHECK(data == m.attachment);
    CHECK_EQ(box.messages("alice").size(), size_t(0));          // DELE applied at QUIT
}

// ---- BER / SNMP ---------------------------------------------------------------------------------------
TEST(ber_known_bytes) {
    CHECK(snmp::ber_oid(snmp::parse_oid("1.3.6.1.2.1.1.1.0")) == (Bytes{0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00}));
    CHECK(snmp::ber_oid(snmp::parse_oid("1.3.6.1.4.1.311")) == (Bytes{0x06, 0x07, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37}));
    CHECK(snmp::ber_integer(0) == (Bytes{0x02, 0x01, 0x00}));
    CHECK(snmp::ber_integer(127) == (Bytes{0x02, 0x01, 0x7f}));
    CHECK(snmp::ber_integer(128) == (Bytes{0x02, 0x02, 0x00, 0x80}));
    CHECK(snmp::ber_integer(256) == (Bytes{0x02, 0x02, 0x01, 0x00}));
    CHECK(snmp::ber_integer(-1) == (Bytes{0x02, 0x01, 0xff}));
    CHECK(snmp::ber_integer(-129) == (Bytes{0x02, 0x02, 0xff, 0x7f}));
    CHECK(snmp::ber_octets("public") == (Bytes{0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c'}));
    CHECK(snmp::ber_null() == (Bytes{0x05, 0x00}));
    CHECK(snmp::ber_length(200) == (Bytes{0x81, 0xc8}));
    CHECK(snmp::ber_length(300) == (Bytes{0x82, 0x01, 0x2c}));
    Bytes v{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37};
    snmp::Oid o;
    CHECK(snmp::ber_decode_oid(v, o));
    CHECK_EQ(snmp::oid_string(o), std::string("1.3.6.1.4.1.311"));
    int64_t n;
    CHECK(snmp::ber_decode_integer(Bytes{0xff, 0x7f}, n));
    CHECK_EQ(n, int64_t(-129));
}

TEST(snmp_message_known_bytes_and_round_trip) {
    snmp::Message m;
    m.request_id = 1;
    m.varbinds.push_back({snmp::parse_oid("1.3.6.1.2.1.1.1.0"), snmp::Value{}});
    Bytes w = snmp::encode(m);
    // 30 len | 02 01 00 | 04 06 public | a0 len | 02 01 01 | 02 01 00 | 02 01 00 | 30 0e 30 0c 06 08 ... 05 00
    Bytes expect{0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c', 0xa0, 0x19, 0x02, 0x01, 0x01,
                 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02,
                 0x01, 0x01, 0x01, 0x00, 0x05, 0x00};
    CHECK(w == expect);
    snmp::Message d;
    CHECK(snmp::decode(w, d));
    CHECK_EQ(d.community, std::string("public"));
    CHECK_EQ(d.pdu_type, int(snmp::PDU_GET));
    CHECK_EQ(d.varbinds.size(), size_t(1));
    CHECK(!snmp::decode(Bytes(w.begin(), w.end() - 3), d));
}

TEST(snmp_agent_get_getnext) {
    snmp::Agent agent;
    auto ask = [&](uint8_t type, const std::string& oid, const std::string& community = "public") {
        snmp::Message q;
        q.pdu_type = type; q.request_id = 5; q.community = community;
        q.varbinds.push_back({snmp::parse_oid(oid), snmp::Value{}});
        snmp::Message r;
        Bytes out = agent.handle(snmp::encode(q));
        if (out.empty()) { r.request_id = -1; return r; }
        CHECK(snmp::decode(out, r));
        return r;
    };
    snmp::Message r = ask(snmp::PDU_GET, "1.3.6.1.2.1.1.5.0");
    CHECK_EQ(r.pdu_type, int(snmp::PDU_RESPONSE));
    CHECK_EQ(r.error_status, 0);
    CHECK_EQ(r.varbinds[0].value.text, std::string("netproto-host"));
    r = ask(snmp::PDU_GET, "1.3.6.1.2.1.2.1.0");
    CHECK_EQ(r.varbinds[0].value.num, int64_t(2));
    r = ask(snmp::PDU_GET, "1.3.6.1.2.1.1.3.0");
    CHECK_EQ(r.varbinds[0].value.tag, int(snmp::T_TIMETICKS));
    r = ask(snmp::PDU_GET, "1.3.6.1.2.1.1.99.0");
    CHECK_EQ(r.error_status, int(snmp::NO_SUCH_NAME));
    CHECK_EQ(r.error_index, 1);
    r = ask(snmp::PDU_GETNEXT, "1.3.6.1.2.1.1.1.0");
    CHECK_EQ(snmp::oid_string(r.varbinds[0].oid), std::string("1.3.6.1.2.1.1.2.0"));
    r = ask(snmp::PDU_GETNEXT, "1.3.6.1.2.1.2.1.0");
    CHECK_EQ(r.error_status, int(snmp::NO_SUCH_NAME));
    r = ask(snmp::PDU_GET, "1.3.6.1.2.1.1.5.0", "private");        // wrong community: no answer
    CHECK_EQ(r.request_id, int64_t(-1));
}

TEST(snmp_udp_end_to_end) {
    snmp::AgentServer srv;
    CHECK(srv.start());
    snmp::Message q, r;
    q.request_id = 77;
    q.varbinds.push_back({snmp::parse_oid("1.3.6.1.2.1.1.1.0"), snmp::Value{}});
    CHECK(snmp::snmp_request(srv.port(), q, r));
    CHECK_EQ(r.request_id, int64_t(77));
    CHECK(r.varbinds[0].value.text.find("netproto") != std::string::npos);
}

// ---- FTP ------------------------------------------------------------------------------------------------
TEST(ftp_pasv_parsing) {
    std::string ip;
    uint16_t port = 0;
    CHECK(ftp::parse_pasv("227 Entering Passive Mode (192,168,1,20,195,80)", ip, port));
    CHECK_EQ(ip, std::string("192.168.1.20"));
    CHECK_EQ(port, uint16_t(50000));
    CHECK(ftp::parse_pasv("227 =127,0,0,1,0,21)", ip, port) == false);
    CHECK(!ftp::parse_pasv("227 Entering Passive Mode (1,2,3,4,5)", ip, port));
    CHECK(!ftp::parse_pasv("227 Entering Passive Mode (1,2,3,400,5,6)", ip, port));
    CHECK(!ftp::parse_pasv("500 nope (1,2,3,4,5,6)", ip, port));
    CHECK_EQ(ftp::format_pasv("127.0.0.1", 50000), std::string("227 Entering Passive Mode (127,0,0,1,195,80)"));
}

TEST(ftp_path_sandbox) {
    std::string out;
    CHECK(ftp::resolve_path("/", "a/b", out));
    CHECK_EQ(out, std::string("/a/b"));
    CHECK(ftp::resolve_path("/a/b", "../c", out));
    CHECK_EQ(out, std::string("/a/c"));
    CHECK(!ftp::resolve_path("/a", "../../etc/passwd", out));
    CHECK(!ftp::resolve_path("/", "..", out));
    CHECK(ftp::resolve_path("/x", "/y/./z", out));
    CHECK_EQ(out, std::string("/y/z"));
}

TEST(ftp_end_to_end) {
    QuietLogs q;
    std::string dir = ftp::make_sandbox();
    CHECK(!dir.empty());
    {
        ftp::FtpServer srv(dir);
        CHECK(srv.start());
        ftp::FtpClient c(false);
        CHECK(c.connect(srv.port()));
        CHECK_EQ(c.command("PWD"), 530);                  // not logged in yet
        CHECK(c.login("u", "p"));
        CHECK_EQ(c.pwd(), std::string("/"));
        std::string text;
        CHECK(c.retr("hello.txt", text));
        CHECK_EQ(text, std::string("Hello from the FTP sandbox.\n"));
        std::string payload(10000, 'x');
        payload += "\r\nend";
        CHECK(c.stor("up.bin", payload));
        CHECK(c.retr("up.bin", text));
        CHECK(text == payload);
        CHECK(c.list(text));
        CHECK(text.find("up.bin") != std::string::npos);
        CHECK(text.find("readme.txt") != std::string::npos);
        CHECK(!c.retr("missing.txt", text));
        CHECK_EQ(c.command("CWD ../.."), 550);
        CHECK(c.quit());
    }
    ftp::remove_sandbox(dir);
}

// ---- Telnet ---------------------------------------------------------------------------------------------
TEST(telnet_iac_escaping_and_parsing) {
    std::string s = std::string("a") + char(255) + "b";
    CHECK_EQ(telnet::hex_bytes(telnet::escape_iac(s)), std::string("61 ff ff 62"));
    CHECK_EQ(telnet::hex_bytes(telnet::command_bytes(telnet::WILL, telnet::OPT_ECHO)), std::string("ff fb 01"));

    telnet::Parser p;
    std::string data;
    std::vector<telnet::Command> cmds;
    std::string wire = std::string("hi") + char(255) + char(251) + char(1) + "x" + char(255) + char(255) + "\r" + '\0' + "y" +
                       char(255) + char(250) + char(24) + char(1) + char(255) + char(240) + "z";
    // Feed in uneven chunks to exercise the state machine.
    for (size_t i = 0; i < wire.size(); i += 3) p.feed(wire.substr(i, 3), data, cmds);
    CHECK_EQ(data, std::string("hix") + char(255) + "\ryz");
    CHECK_EQ(cmds.size(), size_t(1));
    CHECK_EQ(int(cmds[0].verb), int(telnet::WILL));
    CHECK_EQ(int(cmds[0].option), int(telnet::OPT_ECHO));
    CHECK_EQ(telnet::describe(cmds[0]), std::string("IAC WILL ECHO"));
}

TEST(telnet_shell) {
    bool quit = true;
    CHECK_EQ(telnet::shell("echo hello world", quit), std::string("hello world\r\n"));
    CHECK(!quit);
    CHECK(telnet::shell("bogus", quit).find("not found") != std::string::npos);
    telnet::shell("quit", quit);
    CHECK(quit);
}

TEST(telnet_end_to_end) {
    QuietLogs q;
    telnet::TelnetServer srv;
    CHECK(srv.start());
    Socket s = tcp_connect("127.0.0.1", srv.port());
    CHECK(s.valid());
    telnet::Parser p;
    std::string text;
    std::vector<telnet::Command> cmds;
    auto read_until = [&](const std::string& end) {
        uint8_t buf[512];
        while (text.find(end) == std::string::npos) {
            long k = recv_some(s, buf, sizeof(buf), 1500);
            if (k <= 0) return false;
            p.feed(std::string(reinterpret_cast<char*>(buf), size_t(k)), text, cmds);
        }
        return true;
    };
    CHECK(read_until("nvt> "));
    bool will_echo = false, do_ttype = false;
    for (const auto& c : cmds) {
        if (c.verb == telnet::WILL && c.option == telnet::OPT_ECHO) will_echo = true;
        if (c.verb == telnet::DO && c.option == telnet::OPT_TTYPE) do_ttype = true;
    }
    CHECK(will_echo && do_ttype);
    CHECK(send_all(s, telnet::command_bytes(telnet::WONT, telnet::OPT_TTYPE)));
    text.clear();
    CHECK(send_all(s, std::string("echo ") + "a" + char(255) + char(255) + "b\r\n"));
    CHECK(read_until("nvt> "));
    CHECK(text.find(std::string("a") + char(255) + "b\r\n") != std::string::npos);
}

// ---- HTTP ------------------------------------------------------------------------------------------------
TEST(http_parse_and_handle) {
    http::Request r;
    CHECK(http::parse_request_head("GET /a?x=1 HTTP/1.1\r\nHost: h\r\nconnection:  close \r\n\r\n", r));
    CHECK_EQ(r.method, std::string("GET"));
    CHECK_EQ(http::header_value(r.headers, "Connection"), std::string("close"));
    CHECK(!http::parse_request_head("GET /a\r\n\r\n", r));
    http::Site site = http::default_site();
    r.target = "/hello.txt";
    CHECK_EQ(http::handle(site, r).status, 200);
    r.target = "/nope";
    CHECK_EQ(http::handle(site, r).status, 404);
    r.target = "/../etc/passwd";
    CHECK_EQ(http::handle(site, r).status, 400);
    r.method = "DELETE";
    http::Response m = http::handle(site, r);
    CHECK_EQ(m.status, 405);
    CHECK_EQ(http::header_value(m.headers, "Allow"), std::string("GET, HEAD"));
}

TEST(http_end_to_end_keep_alive) {
    QuietLogs q;
    http::HttpServer srv(http::default_site());
    CHECK(srv.start());
    http::HttpClient c("127.0.0.1", srv.port());
    CHECK(c.connected());
    http::Response r;
    CHECK(c.get("/hello.txt", r, false));
    CHECK_EQ(r.status, 200);
    CHECK_EQ(r.body, std::string("Hello, HTTP!\n"));
    CHECK_EQ(http::header_value(r.headers, "Connection"), std::string("keep-alive"));
    CHECK(c.request(c.make("HEAD", "/hello.txt"), r, false));        // same connection
    CHECK_EQ(r.status, 200);
    CHECK_EQ(http::header_value(r.headers, "Content-Length"), std::string("13"));
    CHECK(r.body.empty());
    CHECK(c.get("/missing", r, false));
    CHECK_EQ(r.status, 404);
    CHECK(c.request(c.make("POST", "/"), r, false));
    CHECK_EQ(r.status, 405);
    http::Request last = c.make("GET", "/");
    last.headers.emplace_back("Connection", "close");
    CHECK(c.request(last, r, false));
    CHECK_EQ(http::header_value(r.headers, "Connection"), std::string("close"));
    CHECK(r.body.find("Hello from netproto") != std::string::npos);
}

// ---- SSH ------------------------------------------------------------------------------------------------
TEST(ssh_banner_and_packet) {
    ssh::Banner b;
    CHECK(ssh::parse_banner("SSH-2.0-OpenSSH_9.6 Ubuntu-3\r\n", b));
    CHECK_EQ(b.proto, std::string("2.0"));
    CHECK_EQ(b.software, std::string("OpenSSH_9.6"));
    CHECK_EQ(b.comments, std::string("Ubuntu-3"));
    CHECK(!ssh::parse_banner("HTTP/1.1 200 OK", b));
    Bytes pkt = ssh::frame_packet(Bytes{21});
    CHECK_EQ(pkt.size() % 8, size_t(0));
    CHECK(pkt[4] >= 4);
    Bytes payload;
    CHECK(ssh::unframe_packet(pkt, payload));
    CHECK(payload == Bytes{21});
}

TEST(ssh_banner_grab_over_socket) {
    QuietLogs q;
    uint16_t port = 0;
    Socket l = tcp_listen(port);
    CHECK(l.valid());
    ServerThread t([&](const std::atomic<bool>& stop) {
        while (!stop.load()) {
            Socket c = tcp_accept(l, 100);
            if (c.valid()) { send_all(c, std::string("SSH-2.0-TestServer_1 hi\r\n")); break; }
        }
    });
    Socket s = tcp_connect("127.0.0.1", port);
    CHECK(s.valid());
    LineReader rd(s, 1500);
    std::string line;
    CHECK(rd.read_line(line));
    ssh::Banner b;
    CHECK(ssh::parse_banner(line, b));
    CHECK_EQ(b.software, std::string("TestServer_1"));
}

TEST_MAIN()
