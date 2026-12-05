<p align="center">
  <img src="docs/img/banner.svg" alt="netproto: the Internet protocol stack in C++17" width="100%">
</p>

<p align="center">
  <a href="https://github.com/chitrak-cs/Network-protocol/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/chitrak-cs/Network-protocol/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="C++17" src="https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus&logoColor=white">
  <img alt="CMake" src="https://img.shields.io/badge/build-CMake-064F8C?logo=cmake&logoColor=white">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-FCC624?logo=linux&logoColor=black">
  <img alt="Demos" src="https://img.shields.io/badge/demos-46-7ee787">
  <img alt="Dependencies" src="https://img.shields.io/badge/dependencies-none-success">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#protocols">Protocols</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#tests">Tests</a>
</p>

---

**netproto** is one command with a runnable demo for each protocol in a Computer Networks course, from
ALOHA on a shared medium up to HTTP. The code builds every protocol's real wire format byte by byte,
runs the protocol's state machine or algorithm on top of it, and shows what happens on the wire.

|  |  |
|---|---|
| 🧩 **46 demos, 6 layers** | MAC, data link, network, routing, transport and application |
| 🔌 **Real where possible** | UDP, TCP sockets, DNS, HTTP, SMTP, POP3, FTP, Telnet and SNMP talk over real sockets on localhost |
| 🧪 **Simulated where the real thing needs root or radio hardware** | Wi-Fi, Bluetooth, Ethernet, ARP, IPv4, TCP-from-scratch and routing run on a discrete-event simulator |
| 🦈 **Wireshark-ready** | Simulated traffic is written to `.pcap` files, so every byte can be checked |
| 📦 **Zero dependencies** | A C++17 compiler, CMake and POSIX sockets. Nothing needs root |
| ✅ **Tested** | 142 unit tests with RFC known-answer vectors, plus a smoke test that runs all 46 demos, on GCC and Clang, with and without sanitizers |

## Quick start

```bash
git clone https://github.com/chitrak-cs/Network-protocol.git
cd Network-protocol
cmake -S . -B build && cmake --build build -j
./build/netproto list
```

## Screenshots

<p align="center"><img src="docs/img/tcp.svg" alt="TCP from scratch: state machine, fast retransmit and the Reno congestion-window sawtooth" width="720"></p>
<p align="center"><sub><b>TCP from scratch</b>: handshake, state transitions, fast retransmit after 3 duplicate ACKs, and the Reno congestion-window sawtooth</sub></p>

<table>
<tr>
<td width="50%"><img src="docs/img/aloha.svg" alt="ALOHA throughput vs the textbook formula"><br><sub><b>ALOHA</b>: simulation vs G·e<sup>-2G</sup> and G·e<sup>-G</sup></sub></td>
<td width="50%"><img src="docs/img/csmaca.svg" alt="CSMA/CA with and without RTS/CTS"><br><sub><b>CSMA/CA</b>: RTS/CTS rescues hidden terminals</sub></td>
</tr>
<tr>
<td><img src="docs/img/stp.svg" alt="Spanning tree port roles"><br><sub><b>Spanning Tree</b>: root election and the blocked redundant link</sub></td>
<td><img src="docs/img/dns.svg" alt="DNS query and hex dump"><br><sub><b>DNS</b>: real UDP query to a mini authoritative server, with name compression in the hex dump</sub></td>
</tr>
</table>

<details>
<summary><b>More screenshots</b>: demo list, VLSM subnetting, HTTP/1.1, count-to-infinity</summary>

<p align="center"><img src="docs/img/list.svg" alt="netproto list" width="900"></p>
<p align="center"><img src="docs/img/subnet.svg" alt="VLSM subnetting" width="900"></p>
<p align="center"><img src="docs/img/http.svg" alt="HTTP/1.1 dialogue" width="760"></p>
<p align="center"><img src="docs/img/dv.svg" alt="Distance vector count-to-infinity" width="740"></p>

</details>

## Build

```bash
cmake -S . -B build
cmake --build build -j
```

Requirements: Linux (or WSL), g++ 9+ or clang++ 10+, and CMake 3.16+.

## Run

```bash
./build/netproto list              # every demo, grouped by layer
./build/netproto help tcp          # the options of one demo
./build/netproto tcp --loss 0.05   # run it
```

Every simulation takes `--seed N`, so a run can be repeated exactly. `--no-color` gives plain output, and `--trace` prints an event-by-event trace where a demo supports it.
Captures go to `captures/<demo>.pcap`:

```bash
./build/netproto tcp && wireshark captures/tcp.pcap
```

## Protocols

| Layer | Demo | What it shows | Standard | Mode |
|---|---|---|---|---|
| MAC | `aloha` | Pure and slotted ALOHA throughput vs G, against G·e^-2G and G·e^-G | | sim |
| MAC | `csma` | 1-persistent, non-persistent, p-persistent CSMA | | sim |
| MAC | `csmacd` | Collision detection and binary exponential backoff | IEEE 802.3 | sim |
| MAC | `csmaca` | DCF with DIFS/SIFS, contention window, RTS/CTS, hidden terminal | IEEE 802.11 | sim |
| MAC | `token` | Token ring and polling: throughput and per-station delay | IEEE 802.5 | sim |
| MAC | `channelization` | FDMA, TDMA schedules; CDMA with Walsh codes | | sim |
| MAC | `wifi` | 802.11 frames, To DS / From DS address rules, pcap | IEEE 802.11 | sim |
| MAC | `bluetooth` | Piconet, 1600 hops/s, TDD slots, L2CAP | IEEE 802.15.1 | sim |
| Link | `errordetect` | Parity, 2-D parity, checksum, CRC-8/16/32, Hamming(7,4) | RFC 1071 | sim |
| Link | `framing` | Byte and bit stuffing, HDLC I/S/U, PPP with FCS-16 | RFC 1662 | sim |
| Link | `arq` | Stop-and-Wait, Go-Back-N, Selective Repeat efficiency | | sim |
| Link | `ethernet` | Ethernet II / 802.3, CRC-32 FCS, padding | IEEE 802.3 | sim |
| Link | `arp` | ARP request/reply, cache ageing, gratuitous ARP, RARP | RFC 826, 903 | sim |
| Link | `switch` | Learning bridge: flood, forward, filter, age | IEEE 802.1D | sim |
| Link | `stp` | Spanning Tree: root election, port roles, failover | IEEE 802.1D | sim |
| Network | `ipv4` | Header, checksum, fragmentation, out-of-order reassembly | RFC 791 | sim |
| Network | `subnet` | CIDR, subnetting, VLSM, longest-prefix match | RFC 4632 | sim |
| Network | `nat` | NAPT table, incremental checksum update | RFC 3022, 1624 | sim |
| Network | `icmp` | Ping and traceroute over a router chain; `--real` ping | RFC 792 | sim / real |
| Network | `igmp` | Query, report suppression, leave | RFC 2236 | sim |
| Network | `dhcp` | DORA, lease pool, renewal, BOOTP format | RFC 2131, 951 | sim |
| Network | `ipv6` | Header, extension headers, text form, EUI-64 | RFC 8200, 5952 | sim |
| Network | `switching` | Virtual circuit vs datagram forwarding | | sim |
| Routing | `dv` | Bellman-Ford, count-to-infinity, split horizon, poison reverse | | sim |
| Routing | `ls` | LSA flooding + Dijkstra step table | | sim |
| Routing | `rip` | RIPv2 messages and timers; `--real` over UDP | RFC 2453 | sim / real |
| Routing | `ospf` | Hello, neighbour states, LSDB, SPF | RFC 2328 (lite) | sim |
| Routing | `bgp` | Path vector, AS_PATH loop prevention, LOCAL_PREF | RFC 4271 (toy) | sim |
| Routing | `eigrp` | DUAL, feasibility condition, feasible successor | RFC 7868 | sim |
| Routing | `multicast` | RPF flooding and pruning vs shared tree (PIM-SM/CBT) | RFC 7761 | sim |
| Transport | `udp` | Header, pseudo-header checksum, real echo | RFC 768 | real |
| Transport | `tcp` | TCP from scratch: handshake, states, window, RTO, Reno | RFC 9293, 6298, 5681 | sim |
| Transport | `sockets` | bind/listen/accept/connect echo, `select()` server | POSIX | real |
| Transport | `sctp` | Chunks, CRC32c, cookie handshake, multi-streaming | RFC 9260 | sim |
| App | `dns` | Name compression, mini authoritative server, TCP fallback | RFC 1035 | real |
| App | `http` | HTTP/1.1 server and client, keep-alive, HEAD, 404/405 | RFC 9112 | real |
| App | `smtp` | Mail dialogue, MIME multipart, base64 attachment | RFC 5321, 2045 | real |
| App | `pop3` | Retrieval of the SMTP mailbox; IMAP walkthrough | RFC 1939 | real |
| App | `ftp` | Control + passive data connection, LIST/RETR/STOR | RFC 959 | real |
| App | `telnet` | NVT, IAC option negotiation (ECHO, SGA) | RFC 854, 857, 858 | real |
| App | `snmp` | SNMPv1 Get/GetNext with BER encoding | RFC 1157 | real |
| App | `ssh` | Protocol phases explained, packet framing, banner grab | RFC 4253 | real |

Each module has detailed notes with sample output: [MAC](docs/mac.md), [link](docs/link.md),
[network](docs/network.md), [routing](docs/routing.md), [transport](docs/transport.md),
[application](docs/app.md).

## A few things worth trying

```bash
./build/netproto aloha                           # simulation vs the textbook curves
./build/netproto csmaca                          # with vs without RTS/CTS, incl. hidden terminals
./build/netproto stp --topo mesh --fail 0        # watch the tree reconverge after a link fails
./build/netproto dv --topology line --break B-C                   # count-to-infinity ...
./build/netproto dv --topology line --break B-C --poison-reverse  #   ... and the fix
./build/netproto subnet --network 192.168.10.0/24 --hosts 60,30,12,2
./build/netproto tcp --loss 0.05 --trace         # every segment, retransmissions and cwnd
./build/netproto pop3                            # SMTP delivers, POP3 retrieves the same mail
```

## Tests

```bash
ctest --test-dir build --output-on-failure      # unit tests + every demo
ctest --test-dir build -L unit                  # unit tests only
scripts/run_all_demos.sh build/netproto         # smoke-run all demos, logs in build/demo-logs/
```

The tests include known-answer vectors from the standards: CRC-32("123456789") = 0xCBF43926,
CRC32c = 0xE3069283, and the RFC 1071 checksum example. They also cover:

- IPv4 fragment offsets, RFC 5952 IPv6 text forms and BER encodings of OIDs.
- Byte-exact TCP transfers under loss.
- End-to-end localhost sessions for HTTP, SMTP+POP3, FTP, DNS and SNMP, each with a timeout.

Optional build flags: `-DNETPROTO_WERROR=ON` (warnings are errors) and `-DNETPROTO_SANITIZE=ON` (ASan + UBSan).

## Architecture

```
                 +------------------------------------------------------------+
  CLI            |  netproto list | netproto help <demo> | netproto <demo> ... |
                 +------------------------------------------------------------+
  modules        |  mac | link | network | routing | transport | app         |
                 |  (each is its own library and depends only on core)        |
                 +------------------------------------------------------------+
  core           |  ByteWriter/Reader  checksum  pcap  console  rng           |
                 |  discrete-event Simulator   args   demo registry           |
                 +------------------------------------------------------------+
```

- **Wire formats** are built with `ByteWriter` and parsed with `ByteReader` in explicit network byte
  order. Structs are never cast onto buffers, so there are no padding or endianness surprises.
- **The simulator** is a priority queue of timed events with a deterministic tie-break. Shared
  media, links, retransmission timers and routers are all `schedule()` calls, and `--seed` makes
  every run repeatable.
- **Each layer is a separate static library** that depends only on `core`. Demos register
  themselves with the CLI from `src/<layer>/register.cpp`.

### Layout

```
include/netproto/core/     byte buffers, checksum, pcap, console, rng, simulator, args, registry
include/netproto/<layer>/  protocol headers for mac, link, network, routing, transport, app
src/<layer>/               protocol code + demos (register.cpp lists the layer's demos)
src/main.cpp               the netproto CLI
tests/                     test.hpp (a small test framework) and test_<layer>.cpp
docs/                      notes per layer with sample output
scripts/run_all_demos.sh   smoke test
scripts/ansi2svg.py        renders coloured demo output to the SVG screenshots in docs/img/
plan.md                    the design plan and task checklist the project was built from
```

## Scope notes

- **SSH, TLS, IPsec** need real cryptography, which is out of scope. The `ssh` demo explains the
  protocol phases and frames packets, and it can grab a real server's version banner.
- **Raw IP on the wire** (Ethernet, ARP, IPv4, ICMP, TCP-from-scratch) would need root or a TUN/TAP
  device. These run on the simulator instead and produce byte-exact pcaps. `icmp --real` uses an
  unprivileged ICMP socket where the kernel allows it (`net.ipv4.ping_group_range`).

## License

MIT, see [LICENSE](LICENSE).
