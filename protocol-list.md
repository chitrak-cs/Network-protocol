# Every protocol you've met (CN syllabus + CSE_28 slides + Neso) — for the C++ project

Tags: **[SYL]** syllabus (CSE/PC/B/T/316) · **[T#]** CSE_28 slide topic · **[NESO]** Neso Academy CN playlist/course only (from its public chapter list; I could not see every lecture title, so treat NESO-only as "likely") · **[MENTION]** only named in passing.

## 1. Physical / Link (MAC) layer
| Protocol | Purpose | Seen |
|---|---|---|
| Pure / Slotted ALOHA | Random access, no sensing | SYL, T2.1 |
| CSMA (1/p/non-persistent) | Listen before sending | SYL, T2.2 |
| CSMA/CD | Collision detect + binary exponential backoff (wired) | SYL, T2.2, T2.3, T3.1 |
| CSMA/CA (+RTS/CTS) | Collision avoidance (wireless) | SYL, T2.3, T3.1 |
| Reservation / Polling / Token passing | Controlled access | T2.4 |
| FDMA / TDMA / CDMA | Channelization | T2.4 |
| Framing, CRC/checksum/Hamming | Error detection and correction | SYL, T1 (CRC), NESO |
| Stop-and-Wait, Go-Back-N, Selective Repeat | Flow and error control (ARQ) | SYL, NESO |
| HDLC / PPP | Point-to-point data link | SYL (PPP), NESO |
| Ethernet IEEE 802.3 (Std, Fast, Gigabit) | Wired LAN framing and MAC | SYL, T3.1 |
| IEEE 802.11 WLAN | Wi-Fi MAC, To DS/From DS | SYL, T3.1 (+CSE_27 slides) |
| Bluetooth IEEE 802.15.1 (L2CAP etc.) | PAN, piconet, hopping | SYL, T3.2 |
| Bridging / Learning switch | Frame forwarding by MAC table | SYL, T10 |
| Spanning Tree Protocol (IEEE 802.1D) | Loop-free bridged LAN | T10, NESO |
| ARP / RARP | IP to MAC (and reverse) | SYL, T14 |

## 2. Network layer
| Protocol | Purpose | Seen |
|---|---|---|
| IPv4 (+fragmentation, CIDR, subnetting, VLSM) | Datagram delivery, addressing | SYL, T11, T12 |
| IPv6 | 128-bit addressing, simpler header | SYL, T11, T12 |
| NAT | Private to public address translation | SYL, T11, NESO |
| ICMP (error + query) | Error reporting, ping/traceroute | SYL, T14 |
| IGMP | Group membership for multicast | T14 |
| BOOTP / DHCP | Auto-assign IP config | T14, NESO |
| Virtual circuit vs datagram forwarding | Switching models | SYL |

## 3. Routing
| Protocol | Purpose | Seen |
|---|---|---|
| Distance Vector (Bellman-Ford) | Algorithm, count-to-infinity | SYL, T15 |
| Link State (Dijkstra) | Algorithm | SYL, T15 |
| RIP | DV intra-domain protocol | SYL, T15, NESO |
| OSPF | LS intra-domain protocol | SYL, T15 |
| BGP | Inter-domain (AS to AS) path-vector | SYL, T15, NESO |
| EIGRP | Cisco hybrid DV | NESO only |
| Multicast routing: DVMRP-style flooding/RPF, PIM, CBT, MBONE | Multicast trees | SYL (broadcast/multicast), T15 (PIM, CBT, MBONE named) |

## 4. Transport
| Protocol | Purpose | Seen |
|---|---|---|
| UDP | Connectionless, checksum, ports | SYL, T16 |
| TCP | Handshake, seq/ack, flow control, congestion control (slow start, AIMD), retransmission | SYL, T16, NESO |
| SCTP | Multi-stream, multi-homed, message-oriented | SYL, T16 |
| Sockets API (bind/listen/accept/connect, sendto/recvfrom) | Programming interface | SYL, T1, T16 |

## 5. Application
| Protocol | Purpose | Seen |
|---|---|---|
| DNS | Name to IP, hierarchy, UDP/TCP 53 | SYL, T17 |
| SMTP | Send mail | SYL, T17, NESO |
| POP3 / IMAP | Fetch mail | SYL, T17 |
| MIME | Non-ASCII/attachments in mail | SYL, T17 |
| FTP | File transfer, control+data connections | SYL, T17, NESO |
| SSH | Secure remote login | SYL, T1 (mention) |
| TELNET / NVT | Remote login, network virtual terminal | T17 |
| HTTP / HTTPS | Web | T1 (mention), NESO |
| SNMP | Network management (UDP 161/162) | T16 (mention) |

## 6. Security (Neso chapter 6, not in your syllabus)
Public/private-key cryptography, OSI security architecture; TLS/IPsec are not named in your slides, so don't count them unless you want them.

---
# What is realistic in C++

**Easy, pure user space (no root needed):** sockets-based TCP/UDP echo servers, DNS client (hand-built UDP packets), HTTP/1.1 client+server, SMTP client (talk to a test server), FTP client/server, TELNET-like client, SSH is NOT realistic to implement (crypto), use libssh if needed.

**Medium, needs Linux raw sockets or TUN/TAP (root/CAP_NET_RAW, run in a VM or container):** Ethernet frame builder/parser, ARP request/reply, IPv4 header + checksum + fragmentation/reassembly, ICMP (ping, traceroute), your own UDP/TCP over raw IP or over a TUN device, DHCP client/server (on a virtual bridge), IGMP messages, a learning switch/bridge on virtual interfaces, STP as a simulation.

**Hard but doable as a TCP-from-scratch project:** TCP state machine, handshake/teardown, sliding window, retransmit timers, slow start/AIMD. Great showpiece; test it over a TUN device.

**Simulation only (no real hardware):** ALOHA, CSMA, CSMA/CD with backoff, CSMA/CA with RTS/CTS, token passing, CDMA/Walsh codes, Go-Back-N/Selective Repeat, CRC/Hamming, 802.11 frame handling, Bluetooth piconet hopping. Model the shared medium as an event-driven simulator in C++. 802.11 and Bluetooth over real air need hardware/drivers: simulate or just parse frames from pcap files.

**Routing protocols:** implement DV and Link State algorithms as simulated routers exchanging messages (easy), then RIP over UDP on virtual network namespaces (medium), OSPF (hard), BGP (very hard, do a toy path-vector only).

**Skip:** SCTP from scratch (use the kernel's), IPv6 only after IPv4 works, multicast routing (PIM/CBT), SNMP, TLS/IPsec.

# Suggested build order
1. Shared utilities: byte buffers, big-endian helpers, Internet checksum, pcap writer (so Wireshark can check your packets).
2. Simulator core: event queue + shared medium; ALOHA, CSMA/CD, CSMA/CA on it. (Maps to your exam MAC unit.)
3. Link tools: CRC, Hamming, Stop-and-Wait/GBN/SR.
4. Ethernet frame + ARP + learning switch over TAP.
5. IPv4 (header, fragmentation, subnetting/CIDR lookup, NAT) + ICMP/ping.
6. Routing: DV and Link State simulator, then RIP.
7. UDP over IP, then DNS client and DHCP.
8. TCP from scratch (handshake, windows, retransmit, congestion control).
9. Application protocols: HTTP, SMTP, FTP on top of your own or the real socket API.
10. Stretch: OSPF, IPv6, toy BGP.

Note: items marked NESO were taken from the public chapter summary of Neso's course (Intro, Data Link, Logical Addressing/Subnetting, Network Layer, Routing, NAT/IPv6, Transport, Application and Security); check the playlist for anything finer.
