// ============================================================================
// register.cpp - registers the network-layer demos
// ============================================================================

#include "netproto/core/registry.hpp"
#include "netproto/network/demos.hpp"

namespace netproto {

void register_network_demos(Registry& r) {
    using namespace network;
    r.add({"ipv4", "network", "IPv4 header + checksum, fragmentation and out-of-order reassembly (RFC 791)",
           "--size N        payload bytes (default 4000)\n--mtu N         link MTU (default 1500)\n--df            set Don't Fragment\n--pcap PATH     capture file (default captures/ipv4.pcap)",
           demo_ipv4, true});
    r.add({"subnet", "network", "CIDR / subnetting / VLSM calculator and longest-prefix match",
           "--network C     base block (default 192.168.10.0/24)\n--hosts A,B,..  VLSM host counts (default 60,30,12,2)\n--split N       also split into N equal subnets\n--lookup IP     one longest-prefix lookup",
           demo_subnet, true});
    r.add({"nat", "network", "NAPT translation table with RFC 1624 incremental checksums (RFC 3022)",
           "--pcap PATH     capture file (default captures/nat.pcap)", demo_nat, true});
    r.add({"icmp", "network", "ICMP echo / unreachable / time exceeded; simulated ping + traceroute; --real ping (RFC 792)",
           "--mode M        all | ping | traceroute (default all)\n--hops N        routers in the chain, 1-6 (default 4)\n--dst IP        destination (default the server)\n--count N       ping probes (default 4)\n--loss P        per-link loss probability (default 0)\n--real HOST     real ping over an unprivileged ICMP socket\n--pcap PATH     capture file (default captures/icmp.pcap)",
           demo_icmp, true});
    r.add({"igmp", "network", "IGMPv2 query / report / suppression / leave on a simulated LAN (RFC 2236)",
           "--hosts N       hosts on the LAN (default 3)\n--pcap PATH     capture file (default captures/igmp.pcap)", demo_igmp, true});
    r.add({"dhcp", "network", "DHCP DORA, lease pool, release and renewal; BOOTP format (RFC 2131)",
           "--clients N     clients (default 4)\n--pool N        addresses in the pool (default 3)\n--lease S       lease seconds (default 60)\n--pcap PATH     capture file (default captures/dhcp.pcap)",
           demo_dhcp, true});
    r.add({"ipv6", "network", "IPv6 header, extension headers, RFC 5952 text form, EUI-64 (RFC 8200, 4291)",
           "--addr A        compress/expand one address\n--mac M         MAC for EUI-64 (default 00:1b:63:84:45:e6)\n--pcap PATH     capture file (default captures/ipv6.pcap)",
           demo_ipv6, true});
    r.add({"switching", "network", "Virtual-circuit vs datagram packet switching",
           "--packets N     packets to send (default 6)\n--fail-after N  fail link S2-S4 after packet N (default 3)", demo_switching, true});
}

} // namespace netproto
