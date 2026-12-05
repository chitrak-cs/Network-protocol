#pragma once
// ============================================================================
// demos.hpp - entry points of the network-layer demos (thin wrappers around the
// protocol code in this module); registered by register_network_demos().
// ============================================================================

#include "netproto/core/args.hpp"

namespace netproto::network {

int demo_ipv4(const Args& a);
int demo_subnet(const Args& a);
int demo_nat(const Args& a);
int demo_icmp(const Args& a);
int demo_igmp(const Args& a);
int demo_dhcp(const Args& a);
int demo_ipv6(const Args& a);
int demo_switching(const Args& a);

} // namespace netproto::network
