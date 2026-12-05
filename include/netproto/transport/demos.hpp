#pragma once
// ============================================================================
// demos.hpp - entry points of the transport demos (registered in register.cpp)
// ============================================================================

#include "netproto/core/args.hpp"

namespace netproto::transport {

int run_udp_demo(const Args& a);
int run_tcp_demo(const Args& a);
int run_sockets_demo(const Args& a);
int run_sctp_demo(const Args& a);

} // namespace netproto::transport
