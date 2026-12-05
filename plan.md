# netproto: plan

A C++17 project that demonstrates the protocols of the Internet stack, layer by layer, from
ALOHA up to HTTP. Everything runs as a normal user on Linux. Protocols that need real hardware
or root (Wi-Fi, Bluetooth, Ethernet on the wire, raw IP) are built as real packet encoders and
decoders that run inside a discrete-event simulator and are written to `.pcap` files, so the
bytes can be checked in Wireshark. Application protocols run over real sockets on localhost.

Source of truth for scope: `protocol-list.md` (CN syllabus CSE/PC/B/T/316, CSE_28 slides, Neso).

## How to use this file (for coding agents)

1. Read **Conventions** and **Core API** before writing code. Do not change anything under
   `include/netproto/core/`, `src/core/`, `src/main.cpp`, `tests/test.hpp` or any `CMakeLists.txt`.
   If you need a core change, stop and report it to the planner instead of editing.
2. Work only inside your module's folders: `include/netproto/<module>/`, `src/<module>/`,
   `tests/test_<module>.cpp`, `docs/<module>.md`.
3. Build in your own directory so parallel agents do not clash:
   `cmake -S . -B build-<module> -DCMAKE_BUILD_TYPE=Debug && cmake --build build-<module> -j`
   then `ctest --test-dir build-<module> --output-on-failure -R <module>`.
4. Tick a checkbox (`- [x]`) in this file as soon as the item builds, has a passing test and a
   working demo. Edit only the lines of your own module section.
5. Finish with zero warnings under `-Wall -Wextra -Wpedantic -Wshadow` (configure with
   `-DNETPROTO_WERROR=ON` to be sure).
6. A module depends only on core, never on another module (each module is its own static
   library). If you need e.g. an IPv4 header inside `transport`, write a small local one.
7. Other agents work in parallel on the other modules. Build your own targets:
   `cmake --build build-<module> -j --target netproto_<module> test_<module>`. Building the
   `netproto` executable links every module; if it fails because of another module's file,
   wait a minute and retry, never edit their files.
8. `CHECK_EQ` prints both values, so it needs `operator<<`; for enums, arrays and structs use
   `CHECK(a == b)`.
9. Socket demos bind to 127.0.0.1 only, use port 0 (ephemeral) or a `--port` option, put a
   timeout on every blocking call, and run server and client in two threads of one process
   by default so a single command shows the whole dialogue.
10. pcap files go to `captures/<demo>.pcap` (override with `--pcap PATH`).
11. Write `docs/<module>.md`: for each demo, a short protocol explanation (with the RFC/IEEE
    number), the command, and real sample output copied from a run.

## Conventions (taken from the author's lab code)

- C++17, `#pragma once`, everything in `namespace netproto::<module>`.
- File banner: a `// ====...` block naming the file and what it does, as in the lab projects.
  Section dividers use `// ----...`. Comments explain the protocol (why), not the C++.
- Functions and variables `snake_case`, types `PascalCase`, constants `UPPER_SNAKE`,
  private members with a trailing underscore (`cfg_`).
- Wire formats are built with `ByteWriter` / parsed with `ByteReader` (big-endian, network order),
  never by casting structs onto buffers.
- Console output goes through `netproto::say()` and the `color::` strings, so it stays readable
  when piped (`NO_COLOR`, non-tty).
- Simulations are deterministic: take a `--seed` option (default 1) and use `netproto::Rng`.
- Each RFC / IEEE standard the code follows is named in the header comment (e.g. "RFC 791").
- No external dependencies beyond the C++ standard library and POSIX sockets.

## Architecture

```
                 +------------------------------------------------------------+
  CLI            |  netproto list | netproto <demo> [--opt value ...]          |
                 +------------------------------------------------------------+
  modules        |  mac | link | network | routing | transport | app         |
                 |  (each registers its demos with the Registry)              |
                 +------------------------------------------------------------+
  core           |  bytes  checksum  pcap  console  rng  sim(event queue)     |
                 |  args   registry                                           |
                 +------------------------------------------------------------+
```

- **core** (static lib `netproto_core`): byte buffers, Internet checksum, pcap writer,
  console colours/hex dump, seeded RNG, discrete-event simulator, argument parser, demo registry.
- **modules**: one static library each (`netproto_mac`, ...), linked into one executable
  `netproto`. A module exposes `void register_<module>_demos(Registry&)`, defined in
  `src/<module>/register.cpp`. `main.cpp` calls all six.
- **tests**: one executable per module (`test_<module>`), built from `tests/test_<module>.cpp`
  using the tiny header-only framework in `tests/test.hpp`; registered with CTest.

### Folder layout

```
CMakeLists.txt               root: options, warnings, globs each module
include/netproto/core/*.hpp
include/netproto/<module>/*.hpp
src/core/*.cpp
src/<module>/*.cpp           includes register.cpp
src/main.cpp
tests/test.hpp
tests/test_<module>.cpp
docs/<module>.md             protocol notes + how to run each demo + sample output
scripts/run_all_demos.sh     runs every demo with small parameters (smoke test)
captures/                    pcap output (git-ignored)
```

CMake globs `src/<module>/*.cpp` with `CONFIGURE_DEPENDS`, so adding a file needs no CMake edit.

## Core API (already written, read the headers for details)

| Header | Gives you |
|---|---|
| `core/bytes.hpp` | `Bytes` (= `std::vector<uint8_t>`), `ByteWriter` (`u8/u16/u32/u64/bytes/str`, `patch_u16`), `ByteReader` (`u8/u16/u32/bytes/remaining/ok`), `hex_dump`, `MacAddr`, `Ipv4Addr` helpers |
| `core/checksum.hpp` | `internet_checksum(data, len)` (RFC 1071), `pseudo_header_checksum(src, dst, proto, segment)` for UDP/TCP |
| `core/pcap.hpp` | `PcapWriter(path, LinkType::ETHERNET / RAW_IP / IEEE802_11 / USER0)`, `write(bytes, time_s)` |
| `core/console.hpp` | `say`, `color::...`, `heading(title)`, `kv(key, value)`, `table` helper |
| `core/rng.hpp` | `Rng(seed)`: `uniform()`, `int_in(lo, hi)`, `chance(p)`, `exponential(mean)` |
| `core/sim.hpp` | `Simulator`: `now()`, `schedule(delay, fn)`, `schedule_at(t, fn)`, `run(until)`, `stop()`, `trace(who, text)` |
| `core/args.hpp` | `Args`: `get_int(key, def)`, `get_double`, `get_string`, `flag(key)` from `--key value` / `--flag` |
| `core/registry.hpp` | `Demo{name, layer, summary, usage, run}`, `Registry::add`, `find`, `all` |

Demo `run` signature: `int(const Args&)`, returns 0 on success.

## Demos and tasks

Each item = encoder/decoder or algorithm + unit test + demo command. Demo names are fixed so
the README can list them.

### Shared core (planner)
- [x] Byte buffers, checksum, pcap writer, console, RNG, event simulator, args, registry
- [x] CLI `netproto list` / `netproto help <demo>` / `netproto <demo> ...`
- [x] Test framework + `test_core`

### mac: shared-medium access (simulation) — `netproto::mac`
- [x] `aloha` Pure and slotted ALOHA; throughput vs offered load G, compared with G·e^-2G and G·e^-G
- [x] `csma` 1-persistent, non-persistent, p-persistent CSMA; throughput vs G
- [x] `csmacd` CSMA/CD with binary exponential backoff (IEEE 802.3), event trace + stats
- [x] `csmaca` CSMA/CA with DIFS/SIFS, contention window, RTS/CTS on/off; hidden-terminal scenario
- [x] `token` Token passing ring and polling (controlled access); per-station delay
- [x] `channelization` FDMA / TDMA slot schedule and CDMA with Walsh codes (encode, sum, decode)
- [x] `wifi` IEEE 802.11 frame builder/parser (frame control, To DS / From DS address rules), written to pcap (LinkType IEEE802_11)
- [x] `bluetooth` Piconet simulation: master + up to 7 active slaves, 1600 hops/s hop sequence, TDD slots, L2CAP basic frame

### link: data link layer — `netproto::link`
- [x] `errordetect` Parity (1D/2D), Internet checksum, CRC-8/16/32, Hamming(7,4) correct single error; detection matrix
- [x] `framing` Byte stuffing (flag/escape) and bit stuffing; HDLC frame (I/S/U) and PPP frame (RFC 1662) encode/decode
- [x] `arq` Stop-and-Wait, Go-Back-N, Selective Repeat over a lossy simulated channel; efficiency vs loss and window
- [x] `ethernet` Ethernet II / 802.3 frame with FCS (CRC-32), min/max size, pcap output
- [x] `arp` ARP request/reply + cache on a simulated LAN, gratuitous ARP; RARP message; pcap output
- [x] `switch` Learning bridge: MAC table, flooding, filtering, ageing
- [x] `stp` Spanning Tree (802.1D): BPDU exchange, root election, port roles, blocked ports on a looped topology

### network: network layer — `netproto::network`
- [x] `ipv4` IPv4 header encode/decode + checksum (RFC 791), fragmentation and out-of-order reassembly
- [x] `subnet` CIDR / subnetting / VLSM calculator, longest-prefix-match forwarding table
- [x] `nat` NAPT translation table (RFC 3022): outbound/inbound rewrite, checksum update, timeouts
- [x] `icmp` ICMP echo / dest-unreachable / time-exceeded (RFC 792); simulated ping and traceroute over a router chain; real `ping` with an unprivileged ICMP datagram socket when the kernel allows it
- [x] `igmp` IGMPv2 membership report / query / leave (RFC 2236) on a simulated LAN
- [x] `dhcp` DHCP DORA + BOOTP format (RFC 2131/2132, 951): client/server state machine, lease pool, relay note
- [x] `ipv6` IPv6 header + extension header chain, address compression/expansion (RFC 4291/5952), EUI-64
- [x] `switching` Virtual-circuit vs datagram forwarding simulation (setup, VC tables, per-packet paths)

### routing — `netproto::routing`
- [x] `dv` Distance vector (Bellman-Ford) with count-to-infinity, split horizon and poison reverse
- [x] `ls` Link state: LSA flooding with sequence numbers + Dijkstra, routing tables
- [x] `rip` RIPv2 message format (RFC 2453) + simulated routers with 30 s updates and timeouts; optional real UDP mode on 127.0.0.x ports
- [x] `ospf` OSPF-lite: Hello, neighbour states, LSA database, SPF per area (single area)
- [x] `bgp` Toy BGP path vector: ASes, AS_PATH loop prevention, local-pref policy
- [x] `eigrp` DUAL feasible-successor demo (feasibility condition)
- [x] `multicast` Flooding with reverse-path forwarding (DVMRP-style) and pruning; shared tree (PIM-SM/CBT) comparison

### transport — `netproto::transport`
- [x] `udp` UDP header + pseudo-header checksum; real UDP echo client/server over localhost
- [x] `tcp` TCP from scratch over the simulator: 3-way handshake, state machine (RFC 793/9293), sliding window, retransmission timer (RFC 6298), Reno slow start / congestion avoidance / fast retransmit; cwnd trace CSV; segments written to pcap
- [x] `sockets` Real TCP echo server/client with the sockets API (bind/listen/accept/connect), plus a select()-based multi-client server
- [x] `sctp` SCTP chunk format, 4-way handshake with cookie, multi-stream delivery (simulation)

### app: application layer — `netproto::app`
- [x] `dns` DNS message encode/decode with name compression (RFC 1035); real query to the system resolver (from /etc/resolv.conf) with `--server`; offline mode with a built-in mini authoritative server on localhost
- [x] `http` HTTP/1.1 server (static files, keep-alive, 404) and client (RFC 9112), on localhost
- [x] `smtp` Mini SMTP server + client dialogue (RFC 5321) on localhost; MIME multipart + base64 (RFC 2045/2046)
- [x] `pop3` Mini POP3 server (RFC 1939) serving the mailbox the SMTP server filled; IMAP command walkthrough (text)
- [x] `ftp` Mini FTP server/client: control connection + passive data connection (RFC 959), LIST/RETR/STOR
- [x] `telnet` NVT + option negotiation (RFC 854/855, ECHO, SGA) client/server on localhost
- [x] `snmp` SNMPv1 GetRequest/GetResponse encode/decode with BER (RFC 1157), simulated agent
- [x] `ssh` Not implemented from scratch (crypto); `docs/app.md` explains the handshake and the demo prints the protocol phases

### Finishing (planner)
- [x] `scripts/run_all_demos.sh` smoke test, wired to `ctest -L demo`
- [x] README: overview, protocol table (layer, demo, RFC, real/sim), build, run, sample output, tests
- [x] `.gitignore`, LICENSE (MIT), `git init` + first commit (no push)

## Testing

- Unit tests per module check encode→decode round-trips, known-answer vectors (e.g. CRC-32 of
  "123456789" = 0xCBF43926, RFC 1071 checksum example), and algorithm results on fixed seeds
  (e.g. slotted ALOHA throughput within 0.02 of G·e^-G at G=1).
- Socket demos are tested on localhost with ephemeral ports (bind to port 0) and a timeout, so
  the tests never hang and never need the network.
- `ctest -L demo` runs `scripts/run_all_demos.sh`, which runs every demo with short parameters.

## Decisions

- Simulation-first: things that need root or hardware are simulated byte-exact and dumped to pcap.
  Optional real modes (ICMP datagram socket ping, real DNS) degrade gracefully with a message.
- One executable with subcommands keeps the README and the demo script simple.
- No GoogleTest: a 60-line header keeps the build offline and dependency-free.
- SSH, TLS, IPsec: explained, not implemented (crypto is out of scope).
