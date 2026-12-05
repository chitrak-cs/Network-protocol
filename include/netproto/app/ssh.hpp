#pragma once
// ============================================================================
// ssh.hpp - SSH-2 (RFC 4250-4254): protocol walkthrough and the parts that need no crypto
//
// SSH is not implemented from scratch: key exchange (Diffie-Hellman / curve25519),
// host-key signatures, AES/ChaCha20 and HMACs need a vetted crypto library, and
// writing your own would be unsafe and a distraction from the protocol. This module
// implements what is plain text or plain framing:
//   * the identification string "SSH-2.0-software [comments]" (RFC 4253 section 4.2)
//   * the binary packet layout before encryption: packet_length, padding_length,
//     payload, random padding (total multiple of the block size, at least 4 padding bytes)
//   * a connection that reads the server's banner.
// ============================================================================

#include "netproto/core/args.hpp"
#include "netproto/core/bytes.hpp"

#include <string>

namespace netproto::app::ssh {

struct Banner {
    std::string proto, software, comments;
};
// "SSH-2.0-OpenSSH_9.6 Ubuntu" -> proto "2.0", software "OpenSSH_9.6", comments "Ubuntu".
bool parse_banner(const std::string& line, Banner& out);

// Frames `payload` as an SSH binary packet (RFC 4253 section 6) with padding_len filled with `pad_byte`
// (a real implementation uses random bytes). `block` is 8 before encryption.
Bytes frame_packet(const Bytes& payload, size_t block = 8, uint8_t pad_byte = 0);
bool unframe_packet(const Bytes& packet, Bytes& payload);

int run_ssh_demo(const Args& args);

} // namespace netproto::app::ssh
