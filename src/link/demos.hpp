#pragma once
// ============================================================================
// demos.hpp - entry points of the link demos (internal to the module)
// ============================================================================

#include "netproto/core/args.hpp"

namespace netproto::link {

int demo_errordetect(const Args& a);
int demo_framing(const Args& a);
int demo_arq(const Args& a);
int demo_ethernet(const Args& a);
int demo_arp(const Args& a);
int demo_switch(const Args& a);
int demo_stp(const Args& a);

} // namespace netproto::link
