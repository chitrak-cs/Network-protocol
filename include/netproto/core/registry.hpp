#pragma once
// ============================================================================
// registry.hpp - the list of runnable demos behind "netproto <demo>"
//
// Each module adds its demos in register_<module>_demos(). The CLI uses the
// registry for "netproto list", "netproto help <demo>" and dispatch.
// ============================================================================

#include "netproto/core/args.hpp"

#include <functional>
#include <string>
#include <vector>

namespace netproto {

struct Demo {
    std::string name;      // command word, e.g. "csmacd"
    std::string layer;     // "mac", "link", "network", "routing", "transport", "app"
    std::string summary;   // one line for "netproto list"
    std::string usage;     // options, one per line: "--stations N   number of stations (default 5)"
    std::function<int(const Args&)> run;
    bool simulated = true; // false when it uses real sockets
};

class Registry {
public:
    void add(Demo d) { demos_.push_back(std::move(d)); }
    const Demo* find(const std::string& name) const;
    const std::vector<Demo>& all() const { return demos_; }

private:
    std::vector<Demo> demos_;
};

// One per module, defined in src/<module>/register.cpp.
void register_mac_demos(Registry& r);
void register_link_demos(Registry& r);
void register_network_demos(Registry& r);
void register_routing_demos(Registry& r);
void register_transport_demos(Registry& r);
void register_app_demos(Registry& r);

// All six, in layer order.
void register_all_demos(Registry& r);

} // namespace netproto
