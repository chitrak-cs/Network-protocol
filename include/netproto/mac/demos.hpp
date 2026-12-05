#pragma once
// ============================================================================
// demos.hpp - command-line demos of the mac module (thin wrappers around the
// protocol code; each prints a heading, key/value lines and comparison tables)
// ============================================================================

#include "netproto/core/args.hpp"

namespace netproto::mac {

int demo_aloha(const Args& a);
int demo_csma(const Args& a);
int demo_csmacd(const Args& a);
int demo_csmaca(const Args& a);
int demo_token(const Args& a);
int demo_channelization(const Args& a);
int demo_wifi(const Args& a);
int demo_bluetooth(const Args& a);

} // namespace netproto::mac
