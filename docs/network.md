# Network layer (`netproto::network`)

All demos are simulations and run as a normal user (the only real-network mode is `icmp --real`). Build: `cmake -S . -B build-network -DNETPROTO_WERROR=ON && cmake --build build-network -j`. Tests: `./build-network/test_network` (29 tests). Output below is copied from real runs with `--no-color`.

## ipv4: header, fragmentation, reassembly

RFC 791 (header checksum RFC 1071).

The IPv4 header is 20 bytes plus options. The checksum covers the header only. A packet larger than the link MTU is split into fragments whose data length is a multiple of 8 (the offset field counts 8-byte units); MF is set on every fragment except the last. The receiver groups fragments by (src, dst, protocol, id) and rebuilds the datagram in any arrival order. With DF set, a router drops the packet instead (ICMP type 3 code 4). Options are kept on the first fragment only, a simplification. Output goes to `captures/ipv4.pcap` (RAW_IP).

Run:

```
netproto ipv4 [--size 4000] [--mtu 1500] [--df] [--pcap PATH]
```

Sample output:

```

== IPv4 header (RFC 791) ==
  0000  45 00 0f b4 1c 46 00 00  40 11 65 05 c0 a8 01 0a  |E....F..@.e.....|
  0010  0a 14 1e 28                                       |...(|

  decode ............... ok, header checksum verifies
  fields ............... 192.168.1.10 -> 10.20.30.40 proto=UDP ttl=64 id=7238 len=4020 off=0
  header checksum ...... 0x6505
  after 1 flipped bit .. rejected: bad header checksum

== Fragmentation: 4000 byte payload, MTU 1500 ==
  frag  offset(8B units)  byte offset  MF  data  total len
  ----  ----------------  -----------  --  ----  ---------
  0     0                 0            1   1480  1500
  1     185               1480         1   1480  1500
  2     370               2960         0   1040  1060

== Reassembly with the fragments arriving shuffled ==
  arrives fragment 2 (offset 2960)  -> waiting, 1 incomplete
  arrives fragment 0 (offset 0)  -> waiting, 1 incomplete
  arrives fragment 1 (offset 1480)  -> datagram complete
  payload identical .... yes (4000 bytes)
  pcap ................. captures/ipv4.pcap (3 packets, RAW_IP)
```

## subnet: CIDR, VLSM, longest-prefix match

RFC 4632 (CIDR), RFC 1878 (subnet tables).

A CIDR block is an address plus a prefix length. VLSM sorts the host requests largest first and gives each the smallest aligned block that fits (usable = 2^k - 2), so blocks never overlap. The forwarding table returns, among all matching routes, the one with the longest prefix (ties: lower metric).

Run:

```
netproto subnet --network 192.168.10.0/24 --hosts 60,30,12,2 [--split N] [--lookup IP]
```

Sample output:

```

== CIDR block 192.168.10.0/24 ==
  network .............. 192.168.10.0/24
  netmask .............. 255.255.255.0  (wildcard 0.0.0.255)
  broadcast ............ 192.168.10.255
  usable range ......... 192.168.10.1 - 192.168.10.254
  usable hosts ......... 254
  class / kind ......... class C, private (RFC 1918)

== VLSM allocation inside 192.168.10.0/24 ==
  subnet  needed  block              mask             usable range                     broadcast       usable  wasted
  ------  ------  -----------------  ---------------  -------------------------------  --------------  ------  ------
  LAN1    60      192.168.10.0/26    255.255.255.192  192.168.10.1 - 192.168.10.62     192.168.10.63   62      3%
  LAN2    30      192.168.10.64/27   255.255.255.224  192.168.10.65 - 192.168.10.94    192.168.10.95   30      0%
  LAN3    12      192.168.10.96/28   255.255.255.240  192.168.10.97 - 192.168.10.110   192.168.10.111  14      14%
  LAN4    2       192.168.10.112/30  255.255.255.252  192.168.10.113 - 192.168.10.114  192.168.10.115  2       0%
  addresses used ....... 116 of 256 (45.3%)
  left over ............ 140 addresses, starting at 192.168.10.116

== Longest-prefix match ==
  destination      next hop   iface
  ---------------  ---------  -----
  0.0.0.0/0        10.0.0.1   eth0
  10.0.0.0/8       10.0.0.2   eth1
  10.1.0.0/16      10.1.0.1   eth2
  10.1.2.0/24      10.1.2.1   eth3
  192.168.10.0/24  connected  lan0

  10.1.2.77  ->  10.1.2.0/24 via eth3   (matches: 10.1.2.0/24, 10.1.0.0/16, 10.0.0.0/8, 0.0.0.0/0)
  10.1.9.9  ->  10.1.0.0/16 via eth2   (matches: 10.1.0.0/16, 10.0.0.0/8, 0.0.0.0/0)
  10.200.0.1  ->  10.0.0.0/8 via eth1   (matches: 10.0.0.0/8, 0.0.0.0/0)
  192.168.10.5  ->  192.168.10.0/24 via lan0   (matches: 192.168.10.0/24, 0.0.0.0/0)
  8.8.8.8  ->  0.0.0.0/0 via eth0   (matches: 0.0.0.0/0)

$ netproto subnet --network 10.0.0.0/22 --hosts 500,200,100,50,2 --lookup 10.1.2.3

== CIDR block 10.0.0.0/22 ==
  network .............. 10.0.0.0/22
  netmask .............. 255.255.252.0  (wildcard 0.0.3.255)
  broadcast ............ 10.0.3.255
  usable range ......... 10.0.0.1 - 10.0.3.254
  usable hosts ......... 1022
  class / kind ......... class A, private (RFC 1918)

== VLSM allocation inside 10.0.0.0/22 ==
  subnet  needed  block          mask             usable range             broadcast   usable  wasted
  ------  ------  -------------  ---------------  -----------------------  ----------  ------  ------
  LAN1    500     10.0.0.0/23    255.255.254.0    10.0.0.1 - 10.0.1.254    10.0.1.255  510     2%
  LAN2    200     10.0.2.0/24    255.255.255.0    10.0.2.1 - 10.0.2.254    10.0.2.255  254     21%
  LAN3    100     10.0.3.0/25    255.255.255.128  10.0.3.1 - 10.0.3.126    10.0.3.127  126     21%
  LAN4    50      10.0.3.128/26  255.255.255.192  10.0.3.129 - 10.0.3.190  10.0.3.191  62      19%
  LAN5    2       10.0.3.192/30  255.255.255.252  10.0.3.193 - 10.0.3.194  10.0.3.195  2       0%
  addresses used ....... 964 of 1024 (94.1%)
  left over ............ 60 addresses, starting at 10.0.3.196

== Longest-prefix match ==
  destination      next hop   iface
  ---------------  ---------  -----
  0.0.0.0/0        10.0.0.1   eth0
  10.0.0.0/8       10.0.0.2   eth1
  10.1.0.0/16      10.1.0.1   eth2
  10.1.2.0/24      10.1.2.1   eth3
  192.168.10.0/24  connected  lan0

  10.1.2.3  ->  10.1.2.0/24 via eth3   (matches: 10.1.2.0/24, 10.1.0.0/16, 10.0.0.0/8, 0.0.0.0/0)
```

## nat: NAPT with incremental checksums

RFC 3022 (NAPT), RFC 1624 (incremental checksum).

Inside hosts share one outside address. The table maps (protocol, inside ip, inside port) to an outside port. Outbound packets get the outside address and mapped port as source; inbound packets are matched on the outside port and get the inside address and port back. ICMP echo uses the identifier as the port. Checksums are patched with HC' = ~(~HC + ~m + m') instead of recomputed, for the IP header and the TCP/UDP pseudo-header. Idle entries expire (UDP 30 s, TCP 300 s, ICMP 10 s; flat TCP timeout is a simplification). Before/after packets are written to `captures/nat.pcap`.

Run:

```
netproto nat [--pcap PATH]
```

Sample output:

```

== NAPT (RFC 3022): inside 192.168.1.0/24 shares 203.0.113.5 ==
  H1 DNS query out  (t=0s)
      before  192.168.1.10 -> 8.8.8.8  5000 -> 53
      after   203.0.113.5 -> 8.8.8.8  40000 -> 53   checksums valid
  H2 DNS query out (same source port 5000)  (t=0s)
      before  192.168.1.11 -> 8.8.8.8  5000 -> 53
      after   203.0.113.5 -> 8.8.8.8  40001 -> 53   checksums valid
  H3 TCP SYN out  (t=0s)
      before  192.168.1.12 -> 93.184.216.34  51000 -> 80
      after   203.0.113.5 -> 93.184.216.34  40002 -> 80   checksums valid
  H1 ping out  (t=0s)
      before  192.168.1.10 -> 93.184.216.34  id 77
      after   203.0.113.5 -> 93.184.216.34  id 40003   checksums valid

== Replies come back to the outside address ==
  DNS reply in  (t=1s)
      before  8.8.8.8 -> 203.0.113.5  53 -> 40000
      after   8.8.8.8 -> 192.168.1.10  53 -> 5000   checksums valid
  echo reply in  (t=1s)
      before  93.184.216.34 -> 203.0.113.5  id 40003
      after   93.184.216.34 -> 192.168.1.10  id 77   checksums valid

== Unsolicited inbound traffic has no mapping ==
  port scan to :22 dropped: no mapping for outside port 22

== Translation table ==
  proto  inside              outside port  out pkts  in pkts  idle timeout
  -----  ------------------  ------------  --------  -------  ------------
  ICMP   192.168.1.10:77     40003         1         1        10 s
  TCP    192.168.1.12:51000  40002         1         0        300 s
  UDP    192.168.1.10:5000   40000         1         1        30 s
  UDP    192.168.1.11:5000   40001         1         0        30 s

== Idle mappings expire ==
  t=15s: removed 1, 3 left
  t=40s: removed 2, 1 left
  t=400s: removed 1, 0 left

== RFC 1624 incremental checksum update ==
  HC' = ~(~HC + ~m + m')  with HC=0x5a7e m=0x1234 m'=0xabcd  ->  0xc0e4
  pcap ................. captures/nat.pcap (12 packets: before/after pairs)
```

## icmp: ping, traceroute, error messages

RFC 792.

ICMP carries echo request/reply (type 8/0), destination unreachable (3) and time exceeded (11). Errors quote the offending IP header plus 8 bytes. The simulation runs real encoded packets through a chain of routers with link delays: each router decrements TTL and answers Time Exceeded at 0, which is how traceroute discovers the path; the destination answers port unreachable to the UDP probe. `--real HOST` opens an unprivileged `SOCK_DGRAM`/`IPPROTO_ICMP` socket (never needs root, but Linux requires your gid inside `net.ipv4.ping_group_range`) and prints how to enable it when refused.

Run:

```
netproto icmp [--mode all|ping|traceroute] [--hops 4] [--dst IP] [--count 4] [--loss P]
netproto icmp --real 127.0.0.1
```

Sample output:

```
Path: prober 10.0.0.2
      -> R1 10.0.1.1  (link delay 2 ms)
      -> R2 10.0.2.1  (link delay 5 ms)
      -> R3 10.0.3.1  (link delay 12 ms)
      -> R4 10.0.4.1  (link delay 8 ms)
      -> server 10.0.5.10  (link delay 3 ms)

== Simulated ping to 10.0.5.10 ==
  40 bytes from 10.0.5.10: icmp_seq=1 ttl=60 time=65.13 ms
  40 bytes from 10.0.5.10: icmp_seq=2 ttl=60 time=64.63 ms
  40 bytes from 10.0.5.10: icmp_seq=3 ttl=60 time=64.66 ms
  40 bytes from 10.0.5.10: icmp_seq=4 ttl=60 time=68.52 ms
  4 sent, 4 received, 0% loss
  rtt min/avg/max = 64.63/65.74/68.52 ms

== Simulated traceroute to 10.0.5.10 (UDP probes, TTL 1, 2, 3 ...) ==
   1  10.0.1.1  4.36 ms  4.31 ms  4.67 ms  
   2  10.0.2.1  15.20 ms  15.55 ms  15.34 ms  
   3  10.0.3.1  41.89 ms  42.39 ms  40.42 ms  
   4  10.0.4.1  59.16 ms  59.84 ms  57.53 ms  
   5  10.0.5.10  67.09 ms  63.64 ms  66.57 ms  
  destination answered ICMP port unreachable: the probe got all the way there.

== ICMP error messages ==
  TTL=2 toward the server (dies at R2)
      -> from 10.0.2.1: time exceeded (TTL expired in transit)
         quotes the original packet header: 10.0.0.2 -> 10.0.5.10 + 8 bytes of payload
  address in the server's subnet that nobody owns
      -> from 10.0.4.1: destination unreachable (host unreachable)
         quotes the original packet header: 10.0.0.2 -> 10.0.5.99 + 8 bytes of payload
  address no router knows (no route)
      -> from 10.0.1.1: destination unreachable (network unreachable)
         quotes the original packet header: 10.0.0.2 -> 172.16.5.5 + 8 bytes of payload
  UDP to the server's closed port
      -> from 10.0.5.10: destination unreachable (port unreachable)
         quotes the original packet header: 10.0.0.2 -> 10.0.5.10 + 8 bytes of payload
  pcap ................. captures/icmp.pcap (46 packets)

$ netproto icmp --real 127.0.0.1   (on a host where ping_group_range forbids it)
== Real ping (unprivileged ICMP datagram socket) ==
cannot open an ICMP datagram socket: Permission denied
  The kernel only allows unprivileged ping for groups inside net.ipv4.ping_group_range.
  Current range: 1 0   (your gid is 1000)
  To allow it for everyone (needs root, one time):
      sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
  The simulated ping and traceroute (no --real) work without any of this.
```

## igmp: group membership

RFC 2236 (IGMPv2), RFC 2113 (Router Alert).

The querier router sends a general query every 125 s. Each host answers per joined group after a random delay; hearing another host's report for the same group cancels its own (suppression), so one report per group per query. A host that was the last reporter sends Leave to 224.0.0.2; the router sends group-specific queries and removes the group if nobody answers. Messages are 8 bytes in IPv4 with TTL 1 and Router Alert, written to `captures/igmp.pcap`.

Run:

```
netproto igmp [--hosts 3]
```

Sample output:

```

== IGMPv2 on a LAN: router 192.168.1.1 and 3 hosts ==
  group 224.1.1.1 -> Ethernet 01:00:5e:01:01:01, group 239.10.0.5 -> 01:00:5e:0a:00:05

[  0.000000] router: sends general query (max resp 10.0 s) to 224.0.0.1
[  1.000000] host1: joins 224.1.1.1
[  1.000000] host1: sends v2 membership report 224.1.1.1
[  1.000500] router: new member of 224.1.1.1, forwarding enabled for it
[  2.000000] host2: joins 224.1.1.1
[  2.000000] host2: sends v2 membership report 224.1.1.1
[  2.000000] host1: sends v2 membership report 224.1.1.1
[  3.000000] host3: joins 239.10.0.5
[  3.000000] host3: sends v2 membership report 239.10.0.5
[  3.000000] host2: sends v2 membership report 224.1.1.1
[  3.000500] router: new member of 239.10.0.5, forwarding enabled for it
[  4.000000] host3: sends v2 membership report 239.10.0.5
[125.000000] router: sends general query (max resp 10.0 s) to 224.0.0.1
[126.339266] host1: sends v2 membership report 224.1.1.1
[126.339766] host2: heard a report for 224.1.1.1, suppresses its own
[129.512649] host3: sends v2 membership report 239.10.0.5
[140.000000] host3: leaves 239.10.0.5, was last reporter: sends leave group 239.10.0.5
[140.000500] router: got leave for 239.10.0.5, asking who is left
[140.000500] router: sends group-specific query for 239.10.0.5
[141.000500] router: sends group-specific query for 239.10.0.5
[142.100500] router: no answer, removes 239.10.0.5
[200.000000] host2: leaves 224.1.1.1 silently (someone else reported last)
[250.000000] router: sends general query (max resp 10.0 s) to 224.0.0.1
[250.210742] host1: sends v2 membership report 224.1.1.1
[260.000000] host1: leaves 224.1.1.1, was last reporter: sends leave group 224.1.1.1
[260.000500] router: got leave for 224.1.1.1, asking who is left
[260.000500] router: sends group-specific query for 224.1.1.1
[261.000500] router: sends group-specific query for 224.1.1.1
[262.100500] router: no answer, removes 224.1.1.1

== Summary at t=300 s ==
  reports sent ......... 9
  reports suppressed ... 1
  leave messages ....... 2
  router groups ........ (none)
  pcap ................. captures/igmp.pcap (18 packets)
```

## dhcp: DORA, lease pool, renewal

RFC 2131, RFC 2132, RFC 951 (BOOTP).

The message is the 236-byte BOOTP format plus the magic cookie 99.130.83.99 and type-length-value options (53 message type, 54 server id, 51 lease, 50 requested address, 58/59 T1/T2). Client: Discover (broadcast), Offer, Request, Ack. At T1 (50%) it renews by unicast; at T2 (87.5%) it rebinds by broadcast. The server keeps a lease pool, stays silent when the pool is empty, NAKs requests for taken addresses, and frees addresses on Release. Plain BOOTP requests are accepted. A relay agent (not modelled) would copy the broadcast to a remote server and set giaddr. Capture: `captures/dhcp.pcap`.

Run:

```
netproto dhcp [--clients 4] [--pool 3] [--lease 60]
```

Sample output:

```

== DHCP server 192.168.1.1, pool 192.168.1.100 - 192.168.1.102, lease 60 s, 4 clients ==

[  0.000000] client1: DHCPDISCOVER xid=0x3903f301
[  0.001000] server: DHCPOFFER xid=0x3903f301 yiaddr=192.168.1.100 server=192.168.1.1 lease=60s
[  0.002000] client1: DHCPREQUEST xid=0x3903f301 server=192.168.1.1 requested=192.168.1.100
[  0.003000] server: DHCPACK xid=0x3903f301 yiaddr=192.168.1.100 server=192.168.1.1 lease=60s
[  0.004000] client1: BOUND to 192.168.1.100, lease 60 s, T1 at t=30.0, T2 at t=52.0
[  0.100000] client2: DHCPDISCOVER xid=0x3903f401
[  0.101000] server: DHCPOFFER xid=0x3903f401 yiaddr=192.168.1.101 server=192.168.1.1 lease=60s
[  0.102000] client2: DHCPREQUEST xid=0x3903f401 server=192.168.1.1 requested=192.168.1.101
[  0.103000] server: DHCPACK xid=0x3903f401 yiaddr=192.168.1.101 server=192.168.1.1 lease=60s
[  0.104000] client2: BOUND to 192.168.1.101, lease 60 s, T1 at t=30.1, T2 at t=52.1
[  0.200000] client3: DHCPDISCOVER xid=0x3903f501
[  0.201000] server: DHCPOFFER xid=0x3903f501 yiaddr=192.168.1.102 server=192.168.1.1 lease=60s
[  0.202000] client3: DHCPREQUEST xid=0x3903f501 server=192.168.1.1 requested=192.168.1.102
[  0.203000] server: DHCPACK xid=0x3903f501 yiaddr=192.168.1.102 server=192.168.1.1 lease=60s
[  0.204000] client3: BOUND to 192.168.1.102, lease 60 s, T1 at t=30.2, T2 at t=52.2
[  0.300000] client4: DHCPDISCOVER xid=0x3903f601
[  0.301000] server: no reply to DHCPDISCOVER
[  4.300000] client4: no lease yet, retrying DISCOVER
[  4.300000] client4: DHCPDISCOVER xid=0x3903f602
[  4.301000] server: no reply to DHCPDISCOVER
[  6.000000] client2: releases 192.168.1.101
[  6.000000] client2: DHCPRELEASE xid=0x3903f402 ciaddr=192.168.1.101 server=192.168.1.1
[  6.001000] server: no reply to DHCPRELEASE
[  8.300000] client4: no lease yet, retrying DISCOVER
[  8.300000] client4: DHCPDISCOVER xid=0x3903f603
[  8.301000] server: DHCPOFFER xid=0x3903f603 yiaddr=192.168.1.101 server=192.168.1.1 lease=60s
[  8.302000] client4: DHCPREQUEST xid=0x3903f603 server=192.168.1.1 requested=192.168.1.101
[  8.303000] server: DHCPACK xid=0x3903f603 yiaddr=192.168.1.101 server=192.168.1.1 lease=60s
[  8.304000] client4: BOUND to 192.168.1.101, lease 60 s, T1 at t=38.3, T2 at t=60.3
[ 30.004000] client1: BOUND -> RENEWING
[ 30.004000] client1: DHCPREQUEST xid=0x3903f302 ciaddr=192.168.1.100
[ 30.005000] server: DHCPACK xid=0x3903f302 yiaddr=192.168.1.100 server=192.168.1.1 lease=60s
[ 30.006000] client1: BOUND to 192.168.1.100, lease 60 s, T1 at t=60.0, T2 at t=82.0
[ 30.204000] client3: BOUND -> RENEWING
[ 30.204000] client3: DHCPREQUEST xid=0x3903f502 ciaddr=192.168.1.102
[ 30.205000] server: DHCPACK xid=0x3903f502 yiaddr=192.168.1.102 server=192.168.1.1 lease=60s
[ 30.206000] client3: BOUND to 192.168.1.102, lease 60 s, T1 at t=60.2, T2 at t=82.2
  ...
[ 60.208000] client3: BOUND to 192.168.1.102, lease 60 s, T1 at t=90.2, T2 at t=112.2
[ 68.306000] client4: BOUND -> RENEWING
[ 68.306000] client4: DHCPREQUEST xid=0x3903f605 ciaddr=192.168.1.101
[ 68.307000] server: DHCPACK xid=0x3903f605 yiaddr=192.168.1.101 server=192.168.1.1 lease=60s
[ 68.308000] client4: BOUND to 192.168.1.101, lease 60 s, T1 at t=98.3, T2 at t=120.3

== Server lease table at t=80 s ==
  client MAC         address        state  expires
  -----------------  -------------  -----  ---------
  02:00:00:00:00:01  192.168.1.100  bound  t=120.0 s
  02:00:00:00:00:04  192.168.1.101  bound  t=128.3 s
  02:00:00:00:00:03  192.168.1.102  bound  t=120.2 s
  free addresses ....... 0 of 3

  client1 .............. BOUND  192.168.1.100
  client2 .............. INIT
  client3 .............. BOUND  192.168.1.102
  client4 .............. BOUND  192.168.1.101

  Relay note: for a server on another subnet the router's relay agent unicasts the
  broadcast to the server with giaddr = its own address; the server picks the pool from giaddr.
  pcap ................. captures/dhcp.pcap (31 packets, UDP 68/67 in RAW_IP)
```

## ipv6: addresses and extension headers

RFC 8200, RFC 4291, RFC 5952, RFC 4862.

The fixed 40-byte header is followed by an optional chain of extension headers linked by Next Header (Hop-by-Hop, Routing, Fragment, Destination Options). Text form: lower case, no leading zeros, the longest run of two or more zero groups becomes `::` (first on a tie). EUI-64 flips the universal/local bit of the MAC and inserts ff:fe. Capture: `captures/ipv6.pcap`.

Run:

```
netproto ipv6 [--addr ADDR] [--mac MAC]
```

Sample output:

```

== Address text (RFC 4291, RFC 5952) ==
  2001:0db8:0000:0000:0000:ff00:0042:8329
      compressed  2001:db8::ff00:42:8329
      expanded    2001:0db8:0000:0000:0000:ff00:0042:8329
      kind        documentation (2001:db8::/32)
  2001:db8:0:0:1:0:0:1
      compressed  2001:db8::1:0:0:1
      expanded    2001:0db8:0000:0000:0001:0000:0000:0001
      kind        documentation (2001:db8::/32)
  0:0:0:0:0:0:0:1
      compressed  ::1
      expanded    0000:0000:0000:0000:0000:0000:0000:0001
      kind        loopback (::1)
  fe80:0000:0000:0000:0202:b3ff:fe1e:8329
      compressed  fe80::202:b3ff:fe1e:8329
      expanded    fe80:0000:0000:0000:0202:b3ff:fe1e:8329
      kind        link-local unicast (fe80::/10)
  ff02::1
      compressed  ff02::1
      expanded    ff02:0000:0000:0000:0000:0000:0000:0001
      kind        multicast, scope link-local
  ::ffff:192.0.2.128
      compressed  ::ffff:c000:280
      expanded    0000:0000:0000:0000:0000:ffff:c000:0280
      kind        other
  2001:DB8::
      compressed  2001:db8::
      expanded    2001:0db8:0000:0000:0000:0000:0000:0000
      kind        documentation (2001:db8::/32)

== EUI-64 and SLAAC (RFC 4862) ==
  MAC .................. 00:1b:63:84:45:e6
  flip U/L bit ......... byte0 0x00 -> 0x02
  insert ff:fe ......... interface id 021b63fffe8445e6
  link-local ........... fe80::21b:63ff:fe84:45e6
  global (SLAAC) ....... 2001:db8:1:2:21b:63ff:fe84:45e6
  solicited-node ....... ff02::1:ff84:45e6

== Header and extension header chain (RFC 8200) ==
  0000  62 81 23 45 00 27 00 3f  20 01 0d b8 00 01 00 02  |b.#E.'.? .......|
  0010  00 00 00 00 00 00 00 10  20 01 0d b8 00 09 00 00  |........ .......|
  0020  00 00 00 00 00 00 00 20  2c 00 05 02 00 00 01 00  |....... ,.......|
  0030  11 00 00 01 de ad be ef  14 e9 14 e9 00 17 ba a5  |................|
  0040  68 65 6c 6c 6f 20 6f 76  65 72 20 49 50 76 36     |hello over IPv6|

  chain ................ IPv6 -> Hop-by-Hop -> Fragment -> UDP
  src -> dst ........... 2001:db8:1:2::10 -> 2001:db8:9::20
  fields ............... tc=0x28 flow=0x12345 hop limit=63 payload length=39
    Hop-by-Hop ......... 8 bytes: 050200000100
    Fragment ........... 8 bytes: 0001deadbeef
  UDP checksum ......... valid (IPv6 pseudo-header)
  pcap ................. captures/ipv6.pcap (1 packet, RAW_IP)
```

## switching: virtual circuits vs datagrams

Concept (X.25, Frame Relay, ATM, MPLS vs IP).

A virtual circuit does a SETUP round trip that installs (in port, in VCI) to (out port, out VCI) entries in every switch; data packets carry only the VCI, rewritten per hop. A datagram network routes each packet independently on its destination address. When a link fails the circuit is lost until a new SETUP, while datagrams reroute.

Run:

```
netproto switching [--packets 6] [--fail-after 3]
```

Sample output:

```

== Topology (link delay in ms) ==
  H1 -- S1  1 ms
  S1 -- S2  2 ms
  S1 -- S3  5 ms
  S2 -- S3  1 ms
  S2 -- S4  2 ms
  S3 -- S4  2 ms
  S4 -- H2  1 ms
  H3 -- S3  1 ms

== Virtual circuits: SETUP installs a table entry in every switch ==
  circuit 1: H1 > S1 > S2 > S4 > H2   VCIs per link: 15 18 5 21   setup 12 ms (round trip)
  circuit 2: H3 > S3 > S4 > H2   VCIs per link: 23 6 22   setup 8 ms
  S1  (in node, in VCI) -> (out node, out VCI)
      (H1, 15) -> (S2, 18)   circuit 1
  S2  (in node, in VCI) -> (out node, out VCI)
      (S1, 18) -> (S4, 5)   circuit 1
  S3  (in node, in VCI) -> (out node, out VCI)
      (H3, 23) -> (S4, 6)   circuit 2
  S4  (in node, in VCI) -> (out node, out VCI)
      (S2, 5) -> (H2, 21)   circuit 1
      (S3, 6) -> (H2, 22)   circuit 2

== Sending 6 packets H1 -> H2; link S2-S4 fails after packet 3 ==
  pkt  mode      path                                  VCIs on the links      latency  result
  ---  --------  ------------------------------------  ---------------------  -------  -------------------------------------------------------------------
  1    VC        H1 > S1 > S2 > S4 > H2                15 18 5 21             6 ms     delivered
       datagram  H1 > S1 > S2 > S4 > H2                (dest addr in header)  6 ms     delivered
  2    VC        H1 > S1 > S2 > S4 > H2                15 18 5 21             6 ms     delivered
       datagram  H1 > S1 > S2 > S4 > H2                (dest addr in header)  6 ms     delivered
  3    VC        H1 > S1 > S2 > S4 > H2                15 18 5 21             6 ms     delivered
       datagram  H1 > S1 > S2 > S4 > H2                (dest addr in header)  6 ms     delivered
       --        link S2-S4 goes down
  4    VC        H1 > S1 > S2                          15 18                  -        LOST: circuit broken at link S2-S4: dropped (a new SETUP is needed)
       datagram  H1 > S1 > S2 > S3 > S4 > H2           (dest addr in header)  7 ms     delivered, rerouted
       VC        re-SETUP H1 > S1 > S2 > S3 > S4 > H2  16 19 22 7 23          14 ms    new circuit 3
  5    VC        H1 > S1 > S2 > S3 > S4 > H2           16 19 22 7 23          7 ms     delivered
       datagram  H1 > S1 > S2 > S3 > S4 > H2           (dest addr in header)  7 ms     delivered, rerouted
  6    VC        H1 > S1 > S2 > S3 > S4 > H2           16 19 22 7 23          7 ms     delivered
       datagram  H1 > S1 > S2 > S3 > S4 > H2           (dest addr in header)  7 ms     delivered, rerouted

== Comparison ==
  per-packet header   VC: 2 bytes (VCI)       datagram: 4+ bytes (destination address)
  per-switch state    VC: one entry per circuit datagram: routing table only
  setup delay         VC: 1 round trip        datagram: none
  link failure        VC: circuit lost, re-setup   datagram: routed around it
  packet order        VC: always in order     datagram: may reorder when paths change
```
