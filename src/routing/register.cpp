// ============================================================================
// register.cpp - demos of the routing module: dv, ls, rip, ospf, bgp, eigrp, multicast
// ============================================================================

#include "netproto/core/registry.hpp"
#include "netproto/routing/bgp.hpp"
#include "netproto/routing/dv.hpp"
#include "netproto/routing/eigrp.hpp"
#include "netproto/routing/ls.hpp"
#include "netproto/routing/multicast.hpp"
#include "netproto/routing/ospf.hpp"
#include "netproto/routing/rip.hpp"

namespace netproto {

void register_routing_demos(Registry& r) {
    using namespace routing;
    const std::string topo_opt = "--topology T   default | line | FILE with lines \"A B cost\" (default: textbook 6-node graph)";
    r.add({"dv", "routing", "Distance vector (Bellman-Ford): convergence, count-to-infinity, split horizon, poison reverse",
           topo_opt + "\n--break A-B      fail a link after convergence\n--split-horizon  do not advertise a route back to its next hop\n"
                      "--poison-reverse advertise it back with cost infinity (16)\n--rounds N      round limit (default 40)",
           dv_demo, true});
    r.add({"ls", "routing", "Link state: LSA flooding with sequence numbers + Dijkstra step table",
           topo_opt + "\n--source X      router whose Dijkstra steps are shown (default first)\n--break A-B      fail a link and re-flood", ls_demo, true});
    r.add({"rip", "routing", "RIPv2 (RFC 2453): message format, simulated routers with timers; --real uses UDP on 127.0.0.1",
           topo_opt + "\n--router X      router whose table/log is shown (default first)\n--fail X        kill router X, watch timeout and garbage collection\n"
                      "--scale N       divide the 30/180/120 s timers by N (default 10)\n--real          threads exchanging real UDP datagrams\n"
                      "--seconds S     real-mode duration (default 3)\n--fail-at S    real-mode failure time (default 1.0)",
           rip_demo, true});
    r.add({"ospf", "routing", "OSPF-lite single area: Hello, neighbour states Down/Init/2-Way/Full, LSDB, SPF",
           topo_opt + "\n--router X      router whose log and tables are shown\n--fail-link A-B  cut a link: dead interval, new LSAs, SPF", ospf_demo, true});
    r.add({"bgp", "routing", "Toy BGP path vector: AS_PATH loop prevention, LOCAL_PREF policy, route selection",
           "--topology T   default (built-in 6-AS graph) or FILE; nodes named ASnnn\n--observer AS  AS whose RIB is shown (default first)\n--origin AS    AS that originates the prefix (default last)\n"
           "--prefer AS    neighbour given LOCAL_PREF 200 (default: the one with the longest path)\n--withdraw      origin withdraws the prefix at the end",
           bgp_demo, true});
    r.add({"eigrp", "routing", "EIGRP DUAL: feasible distance, reported distance, feasibility condition, successors",
           topo_opt + "\n--dest X        destination (default last router)\n--fail A-B      fail one link (default: run A-D and D-E)", eigrp_demo, true});
    r.add({"multicast", "routing", "Multicast: flooding with RPF check and pruning vs shared tree (PIM-SM/CBT)",
           topo_opt + "\n--source X      sending router (default first)\n--members B,F  group members\n--rp X          rendezvous point (default: best centre)", multicast_demo, true});
}

} // namespace netproto
