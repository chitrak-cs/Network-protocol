// ============================================================================
// rip.cpp - RIPv2 codec (RFC 2453), router logic, simulated and real-UDP demos
// ============================================================================

#include "netproto/routing/rip.hpp"

#include "netproto/core/console.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace netproto::routing {

// ---- message codec ----------------------------------------------------------------

Bytes RipMessage::encode() const {
    ByteWriter w(4 + 20 * entries.size());
    w.u8(command).u8(version).u16(0);
    for (const RipEntry& e : entries) w.u16(e.afi).u16(e.tag).u32(e.addr).u32(e.mask).u32(e.next_hop).u32(e.metric);
    return w.take();
}

bool RipMessage::decode(const Bytes& wire, RipMessage& out, std::string& err) {
    if (wire.size() < 4 || (wire.size() - 4) % 20 != 0) {
        err = "length " + std::to_string(wire.size()) + " is not 4 + 20*n";
        return false;
    }
    ByteReader r(wire);
    RipMessage m;
    m.command = r.u8();
    m.version = r.u8();
    r.u16();   // must be zero (ignored on receipt, RFC 2453 3.6)
    if (m.command != RIP_REQUEST && m.command != RIP_RESPONSE) {
        err = "unknown command " + std::to_string(m.command);
        return false;
    }
    if (m.version != 2) {
        err = "unsupported version " + std::to_string(m.version);
        return false;
    }
    size_t n = (wire.size() - 4) / 20;
    if (n > RIP_MAX_ENTRIES) {
        err = "more than 25 entries";
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        RipEntry e;
        e.afi = r.u16();
        e.tag = r.u16();
        e.addr = r.u32();
        e.mask = r.u32();
        e.next_hop = r.u32();
        e.metric = r.u32();
        if (e.metric > RIP_INFINITY || (m.command == RIP_RESPONSE && e.metric == 0)) {
            err = "metric " + std::to_string(e.metric) + " outside 1..16";
            return false;
        }
        m.entries.push_back(e);
    }
    out = m;
    return true;
}

RipMessage RipMessage::whole_table_request() {
    RipMessage m;
    m.command = RIP_REQUEST;
    RipEntry e;
    e.afi = 0;
    e.metric = RIP_INFINITY;
    m.entries.push_back(e);
    return m;
}

bool RipMessage::is_whole_table_request() const {
    return command == RIP_REQUEST && entries.size() == 1 && entries[0].afi == 0 && entries[0].metric == RIP_INFINITY;
}

// ---- router logic -------------------------------------------------------------------

Ipv4Addr rip_network_of(int router) { return ipv4(10, uint8_t(router + 1), 0, 0); }
Ipv4Addr rip_address_of(int router) { return ipv4(192, 168, 0, uint8_t(router + 1)); }

static std::string net_str(const RipRoute& r) {
    int bits = 0;
    for (uint32_t m = r.mask; m & 0x80000000u; m <<= 1) ++bits;
    return ipv4_to_string(r.prefix) + "/" + std::to_string(bits);
}

std::vector<RipMessage> RipNode::make_response(int neighbor, bool changed_only) const {
    std::vector<RipMessage> out;
    RipMessage cur;
    for (const auto& [k, r] : routes_) {
        (void)k;
        if (changed_only && !r.changed) continue;
        RipEntry e;
        e.addr = r.prefix;
        e.mask = r.mask;
        e.metric = uint32_t(r.via == neighbor ? RIP_INFINITY : r.metric);   // poisoned reverse
        cur.entries.push_back(e);
        if (cur.entries.size() == RIP_MAX_ENTRIES) {
            out.push_back(cur);
            cur.entries.clear();
        }
    }
    if (!cur.entries.empty()) out.push_back(cur);
    return out;
}

bool RipNode::on_response(int from, Ipv4Addr from_addr, const RipMessage& msg, double now) {
    bool any = false;
    for (const RipEntry& e : msg.entries) {
        if (e.afi != RIP_AF_INET) continue;
        int metric = int(std::min<uint32_t>(e.metric + 1, RIP_INFINITY));   // + cost of the incoming link (1)
        uint64_t k = key(e.addr, e.mask);
        auto it = routes_.find(k);
        if (it == routes_.end()) {
            if (metric >= RIP_INFINITY) continue;
            RipRoute r;
            r.prefix = e.addr;
            r.mask = e.mask;
            r.metric = metric;
            r.via = from;
            r.next_hop = e.next_hop ? e.next_hop : from_addr;
            r.last_heard = now;
            r.changed = true;
            routes_[k] = r;
            log("new route " + net_str(r) + " metric " + std::to_string(metric) + " via " + ipv4_to_string(r.next_hop));
            any = true;
            continue;
        }
        RipRoute& r = it->second;
        if (r.via < 0) continue;   // directly connected: never replaced
        if (r.via == from) {
            if (metric < RIP_INFINITY) {
                r.last_heard = now;      // same router: refresh the timeout
                if (r.gc) {
                    r.gc = false;
                    r.metric = metric;
                    r.changed = true;
                    any = true;
                    log("route " + net_str(r) + " is back, metric " + std::to_string(metric));
                }
            }
            if (metric != r.metric) {
                r.metric = metric;
                r.changed = true;
                any = true;
                if (metric >= RIP_INFINITY && !r.gc) {
                    r.gc = true;
                    r.gc_start = now;
                    log("route " + net_str(r) + " poisoned by " + ipv4_to_string(from_addr) + ", metric 16, garbage-collection timer started");
                } else if (metric < RIP_INFINITY) {
                    r.gc = false;
                    log("route " + net_str(r) + " metric changed to " + std::to_string(metric));
                }
            }
        } else if (metric < r.metric) {
            r.metric = metric;
            r.via = from;
            r.next_hop = e.next_hop ? e.next_hop : from_addr;
            r.last_heard = now;
            r.gc = false;
            r.changed = true;
            any = true;
            log("better route " + net_str(r) + " metric " + std::to_string(metric) + " via " + ipv4_to_string(r.next_hop));
        }
    }
    return any;
}

bool RipNode::tick(double now) {
    bool any = false;
    for (auto it = routes_.begin(); it != routes_.end();) {
        RipRoute& r = it->second;
        if (r.via >= 0 && !r.gc && now - r.last_heard >= timers_.timeout) {
            r.metric = RIP_INFINITY;
            r.gc = true;
            r.gc_start = now;
            r.changed = true;
            any = true;
            log("route " + net_str(r) + " TIMED OUT (no update for " + fmt(timers_.timeout, 1) + " s): metric 16, garbage-collection timer started");
        }
        if (r.gc && now - r.gc_start >= timers_.gc) {
            log("route " + net_str(r) + " garbage-collected (deleted)");
            it = routes_.erase(it);
            any = true;
            continue;
        }
        ++it;
    }
    return any;
}

void RipNode::clear_changed() {
    for (auto& [k, r] : routes_) {
        (void)k;
        r.changed = false;
    }
}

bool RipNode::has_changed() const {
    for (const auto& [k, r] : routes_) {
        (void)k;
        if (r.changed) return true;
    }
    return false;
}

const RipRoute* RipNode::find(Ipv4Addr prefix, Ipv4Addr mask) const {
    auto it = routes_.find(key(prefix, mask));
    return it == routes_.end() ? nullptr : &it->second;
}

std::string RipNode::table_string(const Topology& topo) const {
    Table t({"network", "metric", "next hop", "state"});
    for (const auto& [k, r] : routes_) {
        (void)k;
        std::string nh = r.via < 0 ? "connected" : topo.name(r.via) + " (" + ipv4_to_string(r.next_hop) + ")";
        t.row({net_str(r), std::to_string(r.metric), nh, r.gc ? "garbage-collect" : "valid"});
    }
    return t.str();
}

// ---- simulated routers ---------------------------------------------------------------

RipSim::RipSim(const Topology& topo, RipTimers timers, uint64_t seed, int log_router)
    : topo_(topo), timers_(timers), rng_(seed), log_router_(log_router) {
    for (int i = 0; i < topo_.size(); ++i) {
        RipNode::Log lg = nullptr;
        if (log_router_ == -1 || log_router_ == i)
            lg = [this, i](const std::string& s) {
                sayln(color::DIM + "[t=" + fmt(sim_.now(), 1) + "s] " + color::RESET + color::BOLD + topo_.name(i) + color::RESET + ": " + s);
            };
        nodes_.push_back(std::make_unique<RipNode>(i, topo_.name(i), rip_network_of(i), RIP_MASK24, timers_, lg));
    }
    dead_.assign(size_t(topo_.size()), false);
    trig_pending_.assign(size_t(topo_.size()), false);
}

void RipSim::start() {
    for (int r = 0; r < topo_.size(); ++r) {
        // Routers boot at random moments, so their periodic updates are not synchronised.
        double offset = rng_.uniform() * timers_.update;
        struct Loop {
            RipSim* s;
            int r;
            void operator()() const {
                if (s->dead_[size_t(r)]) return;
                s->send_update(r, false);
                s->sim_.schedule(s->timers_.update, *this);
            }
        };
        sim_.schedule(offset, Loop{this, r});
        struct TickLoop {
            RipSim* s;
            int r;
            void operator()() const {
                if (s->dead_[size_t(r)]) return;
                if (s->nodes_[size_t(r)]->tick(s->sim_.now())) s->after_change(r);
                s->sim_.schedule(s->timers_.update / 10, *this);
            }
        };
        sim_.schedule(timers_.update / 10, TickLoop{this, r});
    }
}

void RipSim::kill_router(int r) {
    dead_[size_t(r)] = true;
    sayln(color::BOLD_RED + "[t=" + fmt(sim_.now(), 1) + "s] router " + topo_.name(r) + " dies (stops sending, ignores input)" + color::RESET);
}

void RipSim::send_update(int r, bool triggered) {
    for (auto [nb, c] : topo_.neighbors(r)) {
        (void)c;
        for (const RipMessage& m : nodes_[size_t(r)]->make_response(nb, triggered)) {
            Bytes wire = m.encode();
            ++datagrams_;
            sim_.schedule(0.01, [this, to = nb, r, wire] { deliver(to, r, wire); });
        }
    }
    nodes_[size_t(r)]->clear_changed();
}

void RipSim::deliver(int to, int from, const Bytes& wire) {
    if (dead_[size_t(to)]) return;
    RipMessage m;
    std::string err;
    if (!RipMessage::decode(wire, m, err)) return;
    if (nodes_[size_t(to)]->on_response(from, rip_address_of(from), m, sim_.now())) after_change(to);
}

void RipSim::after_change(int r) {
    if (trig_pending_[size_t(r)]) return;
    trig_pending_[size_t(r)] = true;
    // RFC 2453 3.10.1: triggered updates wait a random 1-5 s (scaled here) so they do not storm.
    double delay = (1 + 4 * rng_.uniform()) * timers_.update / 30;
    sim_.schedule(delay, [this, r] {
        trig_pending_[size_t(r)] = false;
        if (!dead_[size_t(r)]) send_update(r, true);
    });
}

// ---- real UDP mode ---------------------------------------------------------------------

namespace {

struct RealRouter {
    int fd = -1;
    uint16_t port = 0;
    std::unique_ptr<RipNode> node;
    std::vector<int> neighbors;
    double die_at = 1e9;
    uint64_t sent = 0, received = 0;
};

double since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

void real_router_loop(std::vector<RealRouter>& rs, int me, std::chrono::steady_clock::time_point t0, double total) {
    RealRouter& self = rs[size_t(me)];
    RipTimers tm = self.node->timers();
    double next_update = 0.02 * me;   // staggered start
    double last_trig = 0;
    while (since(t0) < total && since(t0) < self.die_at) {
        pollfd p{self.fd, POLLIN, 0};
        if (poll(&p, 1, 20) > 0 && (p.revents & POLLIN)) {
            uint8_t buf[2048];
            sockaddr_in from{};
            socklen_t fl = sizeof(from);
            ssize_t n = recvfrom(self.fd, buf, sizeof(buf), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&from), &fl);
            if (n > 0) {
                int sender = -1;
                for (size_t i = 0; i < rs.size(); ++i)
                    if (rs[i].port == ntohs(from.sin_port)) sender = int(i);
                RipMessage m;
                std::string err;
                if (sender >= 0 && RipMessage::decode(Bytes(buf, buf + n), m, err)) {
                    ++self.received;
                    self.node->on_response(sender, rip_address_of(sender), m, since(t0));
                }
            }
        }
        double now = since(t0);
        self.node->tick(now);
        bool full = now >= next_update;
        bool trig = !full && self.node->has_changed() && now - last_trig > 0.05;
        if (full || trig) {
            for (int nb : self.neighbors) {
                sockaddr_in to{};
                to.sin_family = AF_INET;
                to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                to.sin_port = htons(rs[size_t(nb)].port);
                for (const RipMessage& m : self.node->make_response(nb, trig)) {
                    Bytes wire = m.encode();
                    if (sendto(self.fd, wire.data(), wire.size(), 0, reinterpret_cast<sockaddr*>(&to), sizeof(to)) > 0) ++self.sent;
                }
            }
            self.node->clear_changed();
            if (full) next_update = now + tm.update;
            else last_trig = now;
        }
    }
    close(self.fd);
    self.fd = -1;
}

} // namespace

static int rip_real(const Topology& topo, double seconds, int fail, double fail_at) {
    RipTimers tm{0.2, 1.0, 0.6};
    std::vector<RealRouter> rs(size_t(topo.size()));
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < topo.size(); ++i) {
        RealRouter& r = rs[size_t(i)];
        r.fd = socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (r.fd < 0 || bind(r.fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) {
            sayln(color::RED + "cannot create a UDP socket on 127.0.0.1" + color::RESET);
            return 1;
        }
        socklen_t l = sizeof(a);
        getsockname(r.fd, reinterpret_cast<sockaddr*>(&a), &l);
        r.port = ntohs(a.sin_port);
        for (auto [nb, c] : topo.neighbors(i)) {
            (void)c;
            r.neighbors.push_back(nb);
        }
        r.node = std::make_unique<RipNode>(i, topo.name(i), rip_network_of(i), RIP_MASK24, tm);
        if (i == fail) r.die_at = fail_at;
    }
    for (int i = 0; i < topo.size(); ++i)
        kv("router " + topo.name(i), "UDP 127.0.0.1:" + std::to_string(rs[size_t(i)].port) + ", owns " + ipv4_to_string(rip_network_of(i)) + "/24");
    kv("timers (real seconds)", "update " + fmt(tm.update, 1) + ", timeout " + fmt(tm.timeout, 1) + ", gc " + fmt(tm.gc, 1));
    if (fail >= 0) kv("failure", "router " + topo.name(fail) + " stops at t=" + fmt(fail_at, 1) + " s");
    sayln("Running " + fmt(seconds, 1) + " s of real time with one thread per router ...");
    t0 = std::chrono::steady_clock::now();
    std::vector<std::thread> th;
    for (int i = 0; i < topo.size(); ++i) th.emplace_back(real_router_loop, std::ref(rs), i, t0, seconds);
    for (auto& t : th) t.join();
    uint64_t sent = 0, got = 0;
    for (auto& r : rs) {
        sent += r.sent;
        got += r.received;
    }
    kv("datagrams sent/received", std::to_string(sent) + " / " + std::to_string(got));
    int observer = (fail == 0) ? 1 : 0;
    sayln("\nRouting table of " + topo.name(observer) + " at the end:");
    sayln(rs[size_t(observer)].node->table_string(topo));
    return 0;
}

// ---- demo ---------------------------------------------------------------------------------

int rip_demo(const Args& args) {
    Topology topo;
    std::string err;
    if (!topology_from_args(args, topo, err)) {
        sayln(color::RED + err + color::RESET);
        return 1;
    }
    if (topo.size() > 250) return 1;
    int fail = -1;
    if (args.has("fail")) {
        fail = topo.id(args.get_string("fail"));
        if (fail < 0) {
            sayln(color::RED + "unknown --fail router" + color::RESET);
            return 1;
        }
    }

    heading("RIPv2 message (RFC 2453): response with 3 routes");
    RipMessage demo;
    for (int i = 0; i < 3; ++i) {
        RipEntry e;
        e.addr = rip_network_of(i);
        e.mask = RIP_MASK24;
        e.metric = uint32_t(i + 1);
        demo.entries.push_back(e);
    }
    demo.entries.back().metric = RIP_INFINITY;
    Bytes wire = demo.encode();
    sayln(hex_dump(wire));
    RipMessage back;
    std::string derr;
    bool ok = RipMessage::decode(wire, back, derr);
    sayln(std::string("command=") + (back.command == RIP_RESPONSE ? "response" : "request") + " version=" + std::to_string(back.version) +
          " entries=" + std::to_string(back.entries.size()) + (ok ? "" : "  decode error: " + derr));
    for (const RipEntry& e : back.entries)
        sayln("  " + ipv4_to_string(e.addr) + " mask " + ipv4_to_string(e.mask) + " metric " + std::to_string(e.metric) +
              (rip_is_infinity(e.metric) ? "  (16 = unreachable)" : ""));

    if (args.flag("real")) {
        heading("RIPv2 over real UDP datagrams on 127.0.0.1");
        return rip_real(topo, args.get_double("seconds", 3.0), fail, args.get_double("fail-at", 1.0));
    }

    double scale = args.get_double("scale", 10);
    if (scale <= 0) scale = 10;
    RipTimers tm = RipTimers::scaled(scale);
    int observer = topo.id(args.get_string("router", topo.name(0)));
    if (!args.has("router") && fail >= 0 && !topo.neighbors(fail).empty())
        observer = topo.neighbors(fail).front().first;   // a neighbour of the failed router sees the timers fire
    if (observer < 0) observer = 0;
    heading("Simulated RIP routers (timers divided by " + fmt(scale, 0) + ")");
    kv("update / timeout / gc", fmt(tm.update, 1) + " s / " + fmt(tm.timeout, 1) + " s / " + fmt(tm.gc, 1) + " s (RFC: 30 / 180 / 120)");
    kv("each link", "hop count 1; infinity = 16");
    RipSim sim(topo, tm, uint64_t(args.get_int("seed", 1)), observer);
    sim.start();
    double converge_at = tm.update * 4;
    sim.run(converge_at);
    sayln("\nTable of " + topo.name(observer) + " at t=" + fmt(converge_at, 1) + " s (converged):");
    sayln(sim.node(observer).table_string(topo));
    if (fail >= 0 && fail != observer) {
        double t_fail = converge_at;
        sim.kill_router(fail);
        sim.run(t_fail + tm.timeout + tm.gc + tm.update * 2);
        sayln("\nTable of " + topo.name(observer) + " at t=" + fmt(sim.now(), 1) + " s:");
        sayln(sim.node(observer).table_string(topo));
    } else {
        sayln("Add --fail X to kill a router and watch the timeout and garbage-collection timers; --real for real UDP.");
    }
    kv("datagrams exchanged", std::to_string(sim.datagrams()));
    return 0;
}

} // namespace netproto::routing
