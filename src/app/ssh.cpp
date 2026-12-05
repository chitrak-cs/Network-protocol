// ============================================================================
// ssh.cpp - SSH banner parsing, binary packet framing, annotated walkthrough demo
// ============================================================================

#include "netproto/app/ssh.hpp"

#include "netproto/app/net.hpp"
#include "netproto/core/console.hpp"

namespace netproto::app::ssh {

bool parse_banner(const std::string& line_in, Banner& out) {
    std::string line = line_in;
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
    if (line.rfind("SSH-", 0) != 0) return false;
    size_t dash = line.find('-', 4);
    if (dash == std::string::npos) return false;
    out.proto = line.substr(4, dash - 4);
    std::string rest = line.substr(dash + 1);
    size_t sp = rest.find(' ');
    out.software = rest.substr(0, sp);
    out.comments = sp == std::string::npos ? "" : rest.substr(sp + 1);
    return !out.proto.empty() && !out.software.empty();
}

Bytes frame_packet(const Bytes& payload, size_t block, uint8_t pad_byte) {
    // packet_length(4) + padding_length(1) + payload + padding must be a multiple of the block size.
    size_t pad = block - (5 + payload.size()) % block;
    if (pad < 4) pad += block;
    ByteWriter w;
    w.u32(uint32_t(1 + payload.size() + pad)).u8(uint8_t(pad)).bytes(payload);
    for (size_t i = 0; i < pad; ++i) w.u8(pad_byte);
    return w.take();
}

bool unframe_packet(const Bytes& packet, Bytes& payload) {
    ByteReader r(packet);
    uint32_t len = r.u32();
    uint8_t pad = r.u8();
    if (!r.ok() || len != packet.size() - 4 || pad < 4 || size_t(pad) + 1 > len) return false;
    payload = r.bytes(len - 1 - pad);
    return r.ok();
}

int run_ssh_demo(const Args& args) {
    heading("SSH-2 (RFC 4251-4254) - annotated walkthrough");
    sayln("SSH is explained, not implemented: its key exchange and ciphers need real cryptography.");
    sayln();
    struct Phase { const char* title; const char* line1; const char* line2; };
    const Phase phases[] = {
        {"1. Version exchange (plain text, RFC 4253 4.2)", "C: SSH-2.0-netproto_1.0\\r\\n", "S: SSH-2.0-OpenSSH_9.6 Ubuntu\\r\\n   both sides learn the peer's protocol version and software"},
        {"2. Algorithm negotiation: SSH_MSG_KEXINIT (20)", "C: KEXINIT cookie[16] kex=curve25519-sha256 hostkey=ssh-ed25519 enc=chacha20-poly1305 mac=- comp=none",
         "S: KEXINIT (same structure); first match in the client's list wins for each category"},
        {"3. Key exchange: SSH_MSG_KEX_ECDH_INIT (30) / REPLY (31)", "C: ephemeral public key Q_C",
         "S: host key K_S, ephemeral key Q_S, signature over the exchange hash H  -> client checks K_S against known_hosts"},
        {"4. SSH_MSG_NEWKEYS (21)", "C: NEWKEYS", "S: NEWKEYS   from here every packet is encrypted and authenticated (keys derived from K and H)"},
        {"5. Service + user authentication (RFC 4252)", "C: SERVICE_REQUEST ssh-userauth (5) ; USERAUTH_REQUEST (50) user, method publickey/password",
         "S: SERVICE_ACCEPT (6) ; USERAUTH_FAILURE (51) with the methods that may continue, or USERAUTH_SUCCESS (52)"},
        {"6. Connection protocol: channels (RFC 4254)", "C: CHANNEL_OPEN session (90) ; CHANNEL_REQUEST pty-req, exec/shell (98)",
         "S: CHANNEL_OPEN_CONFIRMATION (91) ; CHANNEL_DATA (94) both ways ; CHANNEL_EOF/CLOSE (96/97) with window flow control"},
    };
    for (const Phase& p : phases) {
        sayln(color::BOLD + std::string(p.title) + color::RESET);
        sayln("   " + color::YELLOW + p.line1 + color::RESET);
        sayln("   " + color::CYAN + p.line2 + color::RESET);
    }

    sayln();
    heading("Real part 1: the binary packet layout (before encryption)");
    Bytes payload{21};    // SSH_MSG_NEWKEYS has a one-byte payload
    Bytes pkt = frame_packet(payload);
    kv("payload", "0x15 = 21 (SSH_MSG_NEWKEYS)");
    kv("packet_length", std::to_string(pkt.size() - 4) + "  (padding_length + payload + padding)");
    kv("padding_length", std::to_string(pkt[4]) + "  (total " + std::to_string(pkt.size()) + " bytes, multiple of 8, >= 4 padding)");
    sayln(color::DIM + hex_dump(pkt) + color::RESET);

    std::string host = args.get_string("host", "");
    if (host.empty()) {
        sayln();
        sayln("Real part 2 skipped: give --host H --port P to read a server's version banner.");
        return 0;
    }
    heading("Real part 2: banner of " + host + ":" + std::to_string(args.get_int("port", 22)));
    Socket s = tcp_connect(host, uint16_t(args.get_int("port", 22)), args.get_int("timeout", 2000));
    if (!s.valid()) { sayln("could not connect (no server there or no network); nothing more to show."); return 0; }
    LineReader rd(s, args.get_int("timeout", 2000));
    std::string line;
    while (rd.read_line(line)) {                      // servers may send text lines before the banner
        if (line.rfind("SSH-", 0) == 0) break;
    }
    Banner b;
    if (!parse_banner(line, b)) { sayln("no SSH banner received (not an SSH server?)"); return 0; }
    log_s(line);
    send_all(s, std::string("SSH-2.0-netproto_1.0\r\n"));
    log_c("SSH-2.0-netproto_1.0");
    kv("protocol", b.proto);
    kv("software", b.software);
    kv("comments", b.comments.empty() ? "(none)" : b.comments);
    log_note("closing here: the next message would be KEXINIT, which needs the crypto we do not implement");
    return 0;
}

} // namespace netproto::app::ssh
