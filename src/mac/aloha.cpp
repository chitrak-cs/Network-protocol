// ============================================================================
// aloha.cpp - event-driven ALOHA simulation (see aloha.hpp)
// ============================================================================

#include "netproto/mac/aloha.hpp"

#include "netproto/core/rng.hpp"
#include "netproto/core/sim.hpp"

#include <cmath>
#include <functional>
#include <vector>

namespace netproto::mac {

double aloha_theory(bool slotted, double G) { return slotted ? G * std::exp(-G) : G * std::exp(-2 * G); }

AlohaResult run_aloha(const AlohaConfig& cfg) {
    Simulator sim;
    Rng rng(cfg.seed);
    struct Tx { bool collided; };
    std::vector<Tx> txs;
    std::vector<size_t> on_air;
    AlohaResult res;

    auto start_tx = [&] {
        size_t id = txs.size();
        txs.push_back({false});
        // Everything already on the medium overlaps this frame: both are destroyed.
        for (size_t other : on_air) txs[other].collided = txs[id].collided = true;
        on_air.push_back(id);
        ++res.attempts;
        sim.schedule(1.0, [&, id] {
            for (size_t i = 0; i < on_air.size(); ++i)
                if (on_air[i] == id) { on_air.erase(on_air.begin() + long(i)); break; }
            if (txs[id].collided) ++res.collided; else ++res.successes;
        });
    };

    std::function<void()> arrive = [&] {
        sim.schedule(rng.exponential(1.0 / cfg.G), arrive);
        if (cfg.slotted) sim.schedule_at(std::ceil(sim.now()), start_tx);  // wait for the slot boundary
        else start_tx();
    };
    sim.schedule(rng.exponential(1.0 / cfg.G), arrive);
    sim.run(cfg.duration);

    res.G = double(res.attempts) / cfg.duration;
    res.S = double(res.successes) / cfg.duration;
    return res;
}

} // namespace netproto::mac
