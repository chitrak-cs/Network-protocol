// ============================================================================
// register.cpp - registers the application-layer demos
//
// All socket demos bind 127.0.0.1 (ephemeral port, or --port) and run server and
// client as two threads of this process, so one command shows the whole dialogue.
// ============================================================================

#include "netproto/app/dns.hpp"
#include "netproto/app/ftp.hpp"
#include "netproto/app/http.hpp"
#include "netproto/app/mail.hpp"
#include "netproto/app/snmp.hpp"
#include "netproto/app/ssh.hpp"
#include "netproto/app/telnet.hpp"
#include "netproto/core/registry.hpp"

namespace netproto {

void register_app_demos(Registry& r) {
    const std::string port_opt = "--port N        server port (default: ephemeral)";
    r.add({"dns", "app", "DNS messages with name compression; mini authoritative server, UDP + TCP fallback",
           port_opt + "\n--server IP      send a real query to this resolver instead (\"system\" = /etc/resolv.conf)\n"
                      "--name NAME      name to look up with --server (default example.com)\n"
                      "--type T         A, AAAA, NS, CNAME or MX (default A)",
           app::dns::run_dns_demo, false});
    r.add({"http", "app", "HTTP/1.1 server and client: keep-alive, HEAD, 404, 405", 
           port_opt + "\n--root DIR        also serve files from DIR (default: in-memory pages)\n"
                      "--serve S        run only the server for S seconds (try curl)",
           app::http::run_http_demo, false});
    r.add({"smtp", "app", "SMTP dialogue (RFC 5321) with a MIME multipart base64 attachment", port_opt,
           app::run_smtp_demo, false});
    r.add({"pop3", "app", "SMTP delivery then POP3 retrieval of the same mailbox; IMAP walkthrough", port_opt,
           app::run_pop3_demo, false});
    r.add({"ftp", "app", "FTP control connection + passive data connection (LIST/RETR/STOR)", port_opt,
           app::ftp::run_ftp_demo, false});
    r.add({"telnet", "app", "Telnet NVT with IAC option negotiation (ECHO, SGA), tiny shell", port_opt,
           app::telnet::run_telnet_demo, false});
    r.add({"snmp", "app", "SNMPv1 Get/GetNext with BER encoding against a simulated agent", port_opt,
           app::snmp::run_snmp_demo, false});
    r.add({"ssh", "app", "SSH-2 protocol phases explained; packet framing; optional banner grab",
           "--host H         read the SSH banner of host H\n--port N         its port (default 22)",
           app::ssh::run_ssh_demo, false});
}

} // namespace netproto
