// ============================================================================
// main.cpp - netproto command-line entry point
//
//   netproto list                 all demos grouped by layer
//   netproto help <demo>          options of one demo
//   netproto names                demo names, one per line (for scripts)
//   netproto <demo> [options]     run a demo
//
// Global options: --no-color, --seed N (read by each demo), --trace.
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/core/registry.hpp"

#include <cstring>
#include <iostream>

using namespace netproto;

namespace netproto {
void register_all_demos(Registry& r) {
    register_mac_demos(r);
    register_link_demos(r);
    register_network_demos(r);
    register_routing_demos(r);
    register_transport_demos(r);
    register_app_demos(r);
}
} // namespace netproto

namespace {

const char* LAYERS[] = {"mac", "link", "network", "routing", "transport", "app"};
const char* LAYER_TITLES[] = {"Medium access (simulated)", "Data link", "Network", "Routing", "Transport",
                              "Application"};

void print_list(const Registry& reg) {
    sayln(color::BOLD + "netproto" + color::RESET + " - the Internet protocol stack, one demo per protocol");
    for (size_t i = 0; i < sizeof(LAYERS) / sizeof(LAYERS[0]); ++i) {
        heading(LAYER_TITLES[i]);
        for (const Demo& d : reg.all()) {
            if (d.layer != LAYERS[i]) continue;
            std::string name = d.name;
            while (name.size() < 15) name += ' ';
            std::string tag = d.simulated ? color::DIM + "[sim] " + color::RESET : color::GREEN + "[real]" + color::RESET;
            sayln("  " + color::BOLD + name + color::RESET + tag + " " + d.summary);
        }
    }
    sayln("\nRun " + color::BOLD + "netproto help <demo>" + color::RESET + " for options.");
}

void print_help(const Demo& d) {
    sayln(color::BOLD + "netproto " + d.name + color::RESET + "  (" + d.layer + ")");
    sayln("  " + d.summary);
    sayln();
    sayln(color::BOLD + "Options" + color::RESET);
    if (d.usage.empty()) sayln("  (none)");
    size_t start = 0;
    while (start < d.usage.size()) {
        size_t nl = d.usage.find('\n', start);
        if (nl == std::string::npos) nl = d.usage.size();
        sayln("  " + d.usage.substr(start, nl - start));
        start = nl + 1;
    }
    sayln("  --seed N        random seed for simulations (default 1)");
    sayln("  --no-color      plain output");
}

} // namespace

int main(int argc, char** argv) {
    bool no_color = false;
    for (int i = 1; i < argc; ++i)
        if (std::strcmp(argv[i], "--no-color") == 0) no_color = true;
    color::auto_configure(no_color);

    Registry reg;
    register_all_demos(reg);

    if (argc < 2 || std::strcmp(argv[1], "list") == 0 || std::strcmp(argv[1], "--help") == 0 ||
        std::strcmp(argv[1], "-h") == 0) {
        print_list(reg);
        return 0;
    }
    if (std::strcmp(argv[1], "names") == 0) {   // one demo name per line, for scripts
        for (const Demo& d : reg.all()) std::cout << d.name << "\n";
        return 0;
    }
    if (std::strcmp(argv[1], "help") == 0) {
        if (argc < 3) {
            print_list(reg);
            return 0;
        }
        const Demo* d = reg.find(argv[2]);
        if (!d) {
            std::cerr << "unknown demo '" << argv[2] << "', see 'netproto list'\n";
            return 2;
        }
        print_help(*d);
        return 0;
    }

    const Demo* d = reg.find(argv[1]);
    if (!d) {
        std::cerr << "unknown demo '" << argv[1] << "', see 'netproto list'\n";
        return 2;
    }
    Args args(argc, argv, 2);
    int rc = d->run(args);
    for (const std::string& e : args.errors()) std::cerr << "warning: " << e << "\n";
    return rc;
}
