// ============================================================================
// demo_dhcp.cpp - "netproto dhcp": DORA, lease pool, release, renewal
// ============================================================================

#include "netproto/core/console.hpp"
#include "netproto/core/pcap.hpp"
#include "netproto/core/sim.hpp"
#include "netproto/network/demos.hpp"
#include "netproto/network/dhcp.hpp"
#include "netproto/network/nat.hpp"

#include <memory>
#include <algorithm>

namespace netproto::network {

namespace {

struct Lan {
    Simulator sim;
    DhcpServer server;
    std::vector<std::unique_ptr<DhcpClient>> clients;
    PcapWriter pcap;

    Lan(DhcpServerConfig cfg, const std::string& pcap_path) : server(cfg), pcap(pcap_path, LinkType::RAW_IP) {}

    std::string who(const DhcpClient& c) const {
        for (size_t i = 0; i < clients.size(); ++i)
            if (clients[i].get() == &c) return "client" + std::to_string(i + 1);
        return "client";
    }

    void capture(const DhcpMessage& m, bool from_client) {
        if (!pcap.ok()) return;
        // A client without an address sends from 0.0.0.0 to the broadcast; renewals and releases are unicast.
        Ipv4Addr src = from_client ? m.ciaddr : server.config().server_ip;
        Ipv4Addr dst = (from_client && m.ciaddr) ? server.config().server_ip : 0xffffffff;
        pcap.write(make_udp_packet(src, from_client ? 68 : 67, dst, from_client ? 67 : 68, encode_dhcp(m)), sim.now());
    }

    // Client -> server over the LAN (1 ms each way); replies go back through the same path.
    void send(DhcpClient& c, const DhcpMessage& m) {
        sim.trace(who(c), describe_dhcp(m));
        capture(m, true);
        Bytes wire = encode_dhcp(m);                       // really goes through the wire format
        sim.schedule(0.001, [this, &c, wire] {
            DhcpMessage req;
            if (!decode_dhcp(wire, req)) return;
            auto rep = server.handle(req, sim.now());
            if (!rep) {
                sim.trace("server", "no reply to " + std::string(req.type() ? dhcp_type_name(*req.type()) : "BOOTP"));
                return;
            }
            sim.trace("server", describe_dhcp(*rep));
            capture(*rep, false);
            Bytes rw = encode_dhcp(*rep);
            sim.schedule(0.001, [this, &c, rw] {
                DhcpMessage r;
                if (!decode_dhcp(rw, r)) return;
                auto next = c.on_message(r, sim.now());
                if (next) send(c, *next);
                if (c.state() == DhcpState::BOUND) {
                    sim.trace(who(c), "BOUND to " + ipv4_to_string(c.ip()) + ", lease " + std::to_string(c.lease_seconds()) + " s, T1 at t=" +
                                          fmt(c.t1_at(), 1) + ", T2 at t=" + fmt(c.t2_at(), 1));
                    for (double at : {c.t1_at(), c.t2_at(), c.expires_at()})
                        sim.schedule_at(at, [this, &c] { tick(c); });
                } else if (c.state() == DhcpState::INIT) {
                    sim.trace(who(c), "got a NAK, back to INIT");
                }
            });
        });
    }

    void tick(DhcpClient& c) {
        DhcpState before = c.state();
        auto m = c.on_timer(sim.now());
        if (c.state() != before) sim.trace(who(c), dhcp_state_name(before) + " -> " + dhcp_state_name(c.state()));
        if (m) send(c, *m);
    }

    // DISCOVER, and keep retrying every `retry` seconds until bound.
    void start(DhcpClient& c, double retry, int tries) {
        if (c.state() == DhcpState::BOUND || tries == 0) return;
        if (c.state() != DhcpState::REQUESTING) send(c, c.start(sim.now()));
        sim.schedule(retry, [this, &c, retry, tries] {
            if (c.state() != DhcpState::BOUND) {
                sim.trace(who(c), "no lease yet, retrying DISCOVER");
                start(c, retry, tries - 1);
            }
        });
    }
};

} // namespace

int demo_dhcp(const Args& a) {
    DhcpServerConfig cfg;
    cfg.server_ip = ipv4(192, 168, 1, 1);
    cfg.router = ipv4(192, 168, 1, 1);
    cfg.dns = ipv4(192, 168, 1, 53);
    cfg.mask = ipv4(255, 255, 255, 0);
    cfg.pool_first = ipv4(192, 168, 1, 100);
    cfg.pool_last = ipv4(192, 168, 1, 100) + uint32_t(std::max(1, a.get_int("pool", 3))) - 1;
    cfg.lease_seconds = uint32_t(std::max(10, a.get_int("lease", 60)));
    int nclients = std::min(8, std::max(2, a.get_int("clients", 4)));

    Lan lan(cfg, a.get_string("pcap", "captures/dhcp.pcap"));
    lan.sim.set_trace(true);
    for (int i = 0; i < nclients; ++i) lan.clients.push_back(std::make_unique<DhcpClient>(make_mac(uint32_t(i + 1)), 0x3903f300u + uint32_t(i) * 0x100));

    heading("DHCP server 192.168.1.1, pool " + ipv4_to_string(cfg.pool_first) + " - " + ipv4_to_string(cfg.pool_last) + ", lease " +
            std::to_string(cfg.lease_seconds) + " s, " + std::to_string(nclients) + " clients");
    sayln();
    for (int i = 0; i < nclients; ++i) lan.sim.schedule(0.1 * i, [&lan, i] { lan.start(*lan.clients[size_t(i)], 4.0, 6); });
    // Client 2 gives its address back; the client that found the pool empty can now get it.
    lan.sim.schedule(6.0, [&lan] {
        DhcpClient& c = *lan.clients[1];
        if (auto m = c.release()) {
            lan.sim.trace(lan.who(c), "releases " + ipv4_to_string(m->ciaddr));
            lan.send(c, *m);
        }
    });
    lan.sim.run(double(cfg.lease_seconds) + 20);

    heading("Server lease table at t=" + fmt(lan.sim.now(), 0) + " s");
    Table t({"client MAC", "address", "state", "expires"});
    for (const Lease& l : lan.server.leases(lan.sim.now()))
        t.row({mac_to_string(l.mac), ipv4_to_string(l.ip), l.bound ? "bound" : "offered", "t=" + fmt(l.expires, 1) + " s"});
    t.print();
    kv("free addresses", std::to_string(lan.server.free_addresses(lan.sim.now())) + " of " + std::to_string(lan.server.pool_size()));
    sayln();
    for (size_t i = 0; i < lan.clients.size(); ++i)
        kv("client" + std::to_string(i + 1), dhcp_state_name(lan.clients[i]->state()) + (lan.clients[i]->ip() ? "  " + ipv4_to_string(lan.clients[i]->ip()) : ""));
    sayln();
    sayln("  Relay note: for a server on another subnet the router's relay agent unicasts the");
    sayln("  broadcast to the server with giaddr = its own address; the server picks the pool from giaddr.");
    if (lan.pcap.ok()) kv("pcap", lan.pcap.path() + " (" + std::to_string(lan.pcap.count()) + " packets, UDP 68/67 in RAW_IP)");
    return 0;
}

} // namespace netproto::network
