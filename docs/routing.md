# Routing module (`netproto::routing`)

Seven demos of the routing protocols, all simulated on the core discrete-event `Simulator`
(plus an optional real-UDP mode for RIP). Code: `include/netproto/routing/*.hpp`,
`src/routing/*.cpp`; tests: `tests/test_routing.cpp` (16 tests).

**Topologies.** Every demo accepts `--topology default|line|FILE`. `default` is the classic
6-node textbook graph (A..F = Kurose & Ross u v w x y z):

```
A-B 2   A-D 1   A-C 5   B-D 2   B-C 3   D-C 3   D-E 1   C-E 1   C-F 5   E-F 2
```

`line` is A-B-C with unit costs. A file has one link per line, `A B cost` (`#` comments):

```
# my.topo
R1 R2 4
R2 R3 1
```

All runs are deterministic (`--seed`, default 1); times printed are simulated seconds, so every
default demo finishes in milliseconds (only `rip --real` takes 3 s of real time).

## dv: distance vector (Bellman-Ford)

Each router holds `cost, next hop` per destination and sends its vector to its neighbours;
on receipt of neighbour n's vector over a link of cost c it applies
`cost(d) = min(cost(d), c + n.cost(d))`, and always trusts n for routes whose next hop is n.
That last rule is why bad news travels slowly: **count-to-infinity** (infinity = 16, as in RIP,
RFC 2453). **Split horizon** omits a route from the update sent to its own next hop;
**poison reverse** sends it back with cost 16. Options: `--break A-B`, `--split-horizon`,
`--poison-reverse`, `--rounds N`. Each round routers send in id order, so the textbook
2-per-round climb appears.

Convergence on the default graph (the tables after round 2 equal Dijkstra's answer, which the demo checks):


```
$ netproto dv

After round 2:
  router  to A     to B     to C     to D     to E     to F
  ------  -------  -------  -------  -------  -------  -------
  A       -        2 via B  3 via D  1 via D  2 via D  4 via D
  B       2 via A  -        3 via C  2 via D  3 via D  5 via D
  C       3 via E  3 via B  -        2 via E  1 via E  3 via E
  D       1 via A  2 via B  2 via E  -        1 via E  3 via E
  E       2 via D  3 via D  1 via C  1 via D  -        2 via F
  F       4 via E  5 via E  3 via E  3 via E  2 via E  -

Converged after 2 rounds with changes.
Costs agree with Dijkstra on every pair: yes
Add --break A-B to fail a link (try --topology line --break B-C).
```

Count-to-infinity: line A-B-C, link B-C fails (plain DV). A still believes it reaches C through B, and B
believes it reaches C through A, so the cost climbs by 2 per round until it hits 16:

```
$ netproto dv --topology line --break B-C
  router  to A     to B     to C
  ------  -------  -------  -------
  A       -        1 via B  2 via B
  B       1 via A  -        inf
  C       inf      inf      -

After round 1:
  router  to A     to B     to C
  ------  -------  -------  -------
  A       -        1 via B  4 via B
  B       1 via A  -        3 via A
  C       inf      inf      -

After round 2:
  router  to A     to B     to C
  ------  -------  -------  -------
  A       -        1 via B  6 via B
  B       1 via A  -        5 via A
  C       inf      inf      -

After round 3:
  router  to A     to B     to C
  ------  -------  -------  -------
  A       -        1 via B  8 via B
  B       1 via A  -        7 via A
  C       inf      inf      -

After round 4:
  router  to A     to B     to C
  ------  -------  -------  --------
  A       -        1 via B  10 via B
  B       1 via A  -        9 via A
  C       inf      inf      -

After round 5:
  router  to A     to B     to C
  ------  -------  -------  --------
  A       -        1 via B  12 via B
  ...
Count-to-infinity: took 8 rounds; costs for unreachable destinations climbed up to 16.
```

With `--poison-reverse` (or `--split-horizon`) A tells B that C is unreachable through B, so the news travels in one round:

```
$ netproto dv --topology line --break B-C --poison-reverse
  A       -        1 via B  2 via B
  B       1 via A  -        1 via C
  C       2 via B  1 via B  -

Converged after 1 rounds with changes.
Costs agree with Dijkstra on every pair: yes

== Link B-C fails ==
  router  to A     to B     to C
  ------  -------  -------  -------
  A       -        1 via B  2 via B
  B       1 via A  -        inf
  C       inf      inf      -

After round 1:
  router  to A     to B     to C
  ------  -------  -------  ----
  A       -        1 via B  inf
  B       1 via A  -        inf
  C       inf      inf      -

Bad news travelled fast: settled in 1 rounds with changes.
```

## ls: link state (flooding + Dijkstra)

Each router originates an LSA (its links and costs) with a sequence number and floods it. A receiver
installs an LSA only if the sequence number is newer, then forwards it on every other interface; stale
or duplicate copies are dropped, which ends the flood. Every router then runs Dijkstra on its own
database; the demo prints the textbook step table (`*` = settled, `p` = predecessor) for `--source X`.
`--break A-B` re-originates both end LSAs with seq 2 and re-floods.


```
$ netproto ls --break A-D

== Link-state routing: LSA flooding + Dijkstra ==
Phase 1: every router originates an LSA (sequence number 1) and floods it.
  A originates LSA seq 1
  B originates LSA seq 1
  C originates LSA seq 1
  D originates LSA seq 1
  E originates LSA seq 1
  F originates LSA seq 1
  LSA copies sent ...... 90
  dropped as duplicate . 60 (old or equal sequence number)
  LSDB entries per router  6 of 6
  all databases identical  yes

== Dijkstra at router A (step by step; * = settled, p = predecessor) ==
  step  N'      D(B),p(B)  D(C),p(C)  D(D),p(D)  D(E),p(E)  D(F),p(F)
  ----  ------  ---------  ---------  ---------  ---------  ---------
  0     A       2,A        5,A        1,A        inf        inf
  1     AD      2,A        4,D        1*         2,D        inf
  2     ADB     2*         4,D        1*         2,D        inf
  3     ADBE    2*         3,E        1*         2*         4,E
  4     ADBEC   2*         3*         1*         2*         4,E
  5     ADBECF  2*         3*         1*         2*         4*

  ...
  D       C            2     E
  D       E            1     E
  D       F            3     E
  E       A            2     D
  E       B            3     D
  E       C            1     C
  E       D            1     D
  E       F            2     F
  F       A            4     E
  F       B            5     E
  F       C            3     E
  F       D            3     E
  F       E            2     E

== Link A-D fails: both ends re-originate with a higher sequence number ==
  A originates LSA seq 2
  D originates LSA seq 2
  LSA copies sent ...... 26
  all databases identical  yes
New Dijkstra at router A:
  step  N'      D(B),p(B)  D(C),p(C)  D(D),p(D)  D(E),p(E)  D(F),p(F)
  ----  ------  ---------  ---------  ---------  ---------  ---------
  0     A       2,A        5,A        inf        inf        inf
  1     AB      2*         5,A        4,B        inf        inf
  2     ABD     2*         5,A        4*         5,D        inf
  3     ABDC    2*         5*         4*         5,D        10,C
  4     ABDCE   2*         5*         4*         5*         7,E
  5     ABDCEF  2*         5*         4*         5*         7*
```

## rip: RIPv2 (RFC 2453)

Wire format: 4-byte header (command 1 request / 2 response, version 2, zero) followed by up to 25
entries of 20 bytes (AFI=2, route tag, IP address, subnet mask, next hop, metric 1..16; 16 = infinity).
The codec (`RipMessage::encode/decode`) rejects bad lengths, versions and metrics outside 1..16.
Router logic (`RipNode`): metric = hop count (+1 per link, directly connected = 1), routes refreshed by
their next-hop router, split horizon with poisoned reverse, triggered updates, a **timeout** after which
the metric becomes 16 and a **garbage-collection** timer starts, then deletion. The simulation divides
the RFC timers (30/180/120 s) by `--scale` (default 10). `--fail X` kills router X and the table of one of its
neighbours is shown (`--router` picks another). Router i owns 10.(i+1).0.0/24.

```
$ netproto rip --fail E

== RIPv2 message (RFC 2453): response with 3 routes ==
  0000  02 02 00 00 00 02 00 00  0a 01 00 00 ff ff ff 00  |................|
  0010  00 00 00 00 00 00 00 01  00 02 00 00 0a 02 00 00  |................|
  0020  ff ff ff 00 00 00 00 00  00 00 00 02 00 02 00 00  |................|
  0030  0a 03 00 00 ff ff ff 00  00 00 00 00 00 00 00 10  |................|

command=response version=2 entries=3
  10.1.0.0 mask 255.255.255.0 metric 1
  10.2.0.0 mask 255.255.255.0 metric 2
  10.3.0.0 mask 255.255.255.0 metric 16  (16 = unreachable)

== Simulated RIP routers (timers divided by 10) ==
  update / timeout / gc  3.0 s / 18.0 s / 12.0 s (RFC: 30 / 180 / 120)
  each link ............ hop count 1; infinity = 16
[t=0.4s] D: new route 10.1.0.0/24 metric 2 via 192.168.0.1
[t=0.4s] D: new route 10.2.0.0/24 metric 2 via 192.168.0.2
[t=1.1s] D: new route 10.5.0.0/24 metric 2 via 192.168.0.5
[t=1.4s] D: new route 10.3.0.0/24 metric 2 via 192.168.0.3
[t=2.9s] D: new route 10.6.0.0/24 metric 3 via 192.168.0.5

Table of D at t=12.0 s (converged):
  network      metric  next hop         state
  -----------  ------  ---------------  -----
  10.1.0.0/24  2       A (192.168.0.1)  valid
  10.2.0.0/24  2       B (192.168.0.2)  valid
  10.3.0.0/24  2       C (192.168.0.3)  valid
  10.4.0.0/24  1       connected        valid
  10.5.0.0/24  2       E (192.168.0.5)  valid
  10.6.0.0/24  3       E (192.168.0.5)  valid

[t=12.0s] router E dies (stops sending, ignores input)
[t=28.2s] D: route 10.5.0.0/24 TIMED OUT (no update for 18.0 s): metric 16, garbage-collection timer started
[t=28.2s] D: route 10.6.0.0/24 TIMED OUT (no update for 18.0 s): metric 16, garbage-collection timer started
[t=28.4s] D: better route 10.6.0.0/24 metric 3 via 192.168.0.3
[t=40.5s] D: route 10.5.0.0/24 garbage-collected (deleted)

Table of D at t=48.0 s:
  network      metric  next hop         state
  -----------  ------  ---------------  -----
  10.1.0.0/24  2       A (192.168.0.1)  valid
  10.2.0.0/24  2       B (192.168.0.2)  valid
  10.3.0.0/24  2       C (192.168.0.3)  valid
  10.4.0.0/24  1       connected        valid
  10.6.0.0/24  3       C (192.168.0.3)  valid

  datagrams exchanged .. 372
```

**Real mode.** `--real` runs one thread per router, each with a UDP socket on 127.0.0.1 (ephemeral ports, not 520),
exchanging the same encoded datagrams for `--seconds` (default 3) with timers 0.2/1.0/0.6 s; `--fail X --fail-at S` stops one:

```
$ netproto rip --real --fail E

== RIPv2 over real UDP datagrams on 127.0.0.1 ==
  router A ............. UDP 127.0.0.1:51884, owns 10.1.0.0/24
  router B ............. UDP 127.0.0.1:57743, owns 10.2.0.0/24
  router C ............. UDP 127.0.0.1:42010, owns 10.3.0.0/24
  router D ............. UDP 127.0.0.1:54781, owns 10.4.0.0/24
  router E ............. UDP 127.0.0.1:38475, owns 10.5.0.0/24
  router F ............. UDP 127.0.0.1:48034, owns 10.6.0.0/24
  timers (real seconds)  update 0.2, timeout 1.0, gc 0.6
  failure .............. router E stops at t=1.0 s
Running 3.0 s of real time with one thread per router ...
  datagrams sent/received  331 / 298

Routing table of A at the end:
  network      metric  next hop         state
  -----------  ------  ---------------  -----
  10.1.0.0/24  1       connected        valid
  10.2.0.0/24  2       B (192.168.0.2)  valid
  10.3.0.0/24  2       C (192.168.0.3)  valid
  10.4.0.0/24  2       D (192.168.0.4)  valid
  10.6.0.0/24  3       C (192.168.0.3)  valid
```
(the port numbers differ on every run.)

## ospf: OSPF-lite (RFC 2328, single area)

Hello packets every 10 s list the neighbours heard; 40 s of silence is the dead interval. Neighbour states
Down -> Init (I hear you) -> 2-Way (your Hello lists me) -> Full (the ExStart/Exchange/Loading steps are folded into
one "send my whole LSDB"). Router-LSAs with sequence numbers are flooded, and after every LSDB change SPF
(Dijkstra, with the two-way check) rebuilds the routing table. No DR/BDR, areas, aging or acks. The log shown
is that of `--router X` (default A); `--fail-link A-D` silences a link.


```
$ netproto ospf --fail-link A-D

== OSPF-lite, single area: log of router A ==
[t=0.0s] A: boots, sends Hello every 10 s (dead interval 40 s)
[t=0.0s] A: originates Router-LSA seq 1 with 0 link(s)
[t=0.5s] A: SPF run #1: 0 destinations reachable, LSDB has 1 LSAs
[t=1.3s] A: neighbour B: Down -> Init
[t=2.6s] A: neighbour C: Down -> Init
[t=3.9s] A: neighbour D: Down -> Init
[t=10.5s] A: SPF run #2: 0 destinations reachable, LSDB has 4 LSAs
[t=11.3s] A: neighbour B: Init -> 2-Way
[t=11.3s] A: neighbour B: 2-Way -> Full
[t=11.3s] A: originates Router-LSA seq 2 with 1 link(s)
[t=11.8s] A: SPF run #3: 1 destinations reachable, LSDB has 4 LSAs
[t=12.6s] A: neighbour C: Init -> 2-Way
[t=12.6s] A: neighbour C: 2-Way -> Full
[t=12.6s] A: originates Router-LSA seq 3 with 2 link(s)
[t=13.1s] A: SPF run #4: 2 destinations reachable, LSDB has 6 LSAs
[t=13.9s] A: neighbour D: Init -> 2-Way
[t=13.9s] A: neighbour D: 2-Way -> Full
[t=13.9s] A: originates Router-LSA seq 4 with 3 link(s)
[t=14.4s] A: SPF run #5: 3 destinations reachable, LSDB has 6 LSAs
[t=15.7s] A: SPF run #6: 4 destinations reachable, LSDB has 6 LSAs
[t=17.0s] A: SPF run #7: 5 destinations reachable, LSDB has 6 LSAs

  all adjacencies Full . yes

```

Later part of the same run (link A-D silent; the dead interval fires, new LSAs, new SPF):

```
  A       4    B:2 C:5 D:1
  B       4    A:2 C:3 D:2
  C       6    A:5 B:3 D:3 E:1 F:5
  D       5    A:1 B:2 C:3 E:1
  E       4    C:1 D:1 F:2
  F       3    C:5 E:2

== Routing table of A (SPF result) ==
  destination  cost  next hop
  -----------  ----  --------
  B            2     B
  C            3     D
  D            1     D
  E            2     D
  F            4     D
[t=40.0s] link A-D goes silent
[t=74.0s] A: no Hello from D for 40 s: dead interval expired
[t=74.0s] A: neighbour D: Full -> Down
[t=74.0s] A: originates Router-LSA seq 5 with 2 link(s)
[t=74.5s] A: SPF run #8: 5 destinations reachable, LSDB has 6 LSAs
[t=81.4s] A: SPF run #9: 5 destinations reachable, LSDB has 6 LSAs

== LSDB of A (Router-LSAs) ==
  origin  seq  links (neighbour:cost)
  ------  ---  ----------------------
  A       5    B:2 C:5
  B       4    A:2 C:3 D:2
  C       6    A:5 B:3 D:3 E:1 F:5
  D       6    B:2 C:3 E:1
  E       4    C:1 D:1 F:2
  F       3    C:5 E:2

== Routing table of A (SPF result) ==
  destination  cost  next hop
  -----------  ----  --------
  B            2     B
  C            5     C
  D            4     B
  E            5     B
  F            7     B
```

## bgp: toy path vector (RFC 4271)

Speakers advertise whole AS_PATHs. An update whose path contains the receiver's own AS is rejected (loop
prevention, so no count-to-infinity). The decision process: highest LOCAL_PREF, then shortest AS_PATH, then lowest neighbour AS.
The demo runs the same network twice: without policy and with LOCAL_PREF 200 on a neighbour (`--prefer AS200`; default: the neighbour
with the longest path), so policy overrides path length. Built-in topology of 6 ASes; `--observer`, `--origin`, `--withdraw`.


```
$ netproto bgp --withdraw

== Toy BGP: AS600 originates 203.0.113.0/24 ==
Links (eBGP sessions): 7

== 1. No policy: shortest AS_PATH wins ==
AS100 Adj-RIB-In for 203.0.113.0/24:
  learned from  AS_PATH          LOCAL_PREF  best?
  ------------  ---------------  ----------  ---------------------
  AS200         200 300 500 600  100         lost: shorter AS_PATH
  AS300         300 500 600      100         * best
Best path: 300 500 600 (next hop AS300)
  UPDATE messages ...... 9
  loops rejected ....... 0

== 2. Policy: LOCAL_PREF 200 for routes from AS200 (beats path length) ==
AS100 Adj-RIB-In for 203.0.113.0/24:
  learned from  AS_PATH          LOCAL_PREF  best?
  ------------  ---------------  ----------  -----------------------
  AS200         200 300 500 600  200         * best
  AS300         300 500 600      100         lost: higher LOCAL_PREF
Best path: 200 300 500 600 (next hop AS200)
  UPDATE messages ...... 11
  loops rejected ....... 1
    AS300 from AS100: AS_PATH [100 200 300 500 600] contains my own AS 300: loop, rejected
After AS600 withdraws the prefix: AS100 has no route; total UPDATEs 36
```

## eigrp: DUAL (RFC 7868)

For a destination, each router has per neighbour the reported distance RD and total = link + RD; FD is the best
distance since the router was last Passive. A neighbour with **RD < FD** satisfies the *feasibility condition*
(its path cannot run through me), so it is a feasible successor. If the successor is lost and a feasible successor still
gives the minimum distance, the router switches locally and stays Passive; otherwise it goes Active, queries all
neighbours and waits for every reply (diffusing computation). This follows the DUAL paper; real EIGRP is
somewhat more permissive. Default run: link B-D (feasible successors, no queries) then D-E (active); `--fail A-B`, `--dest X`.


```
$ netproto eigrp

== DUAL feasibility condition for destination F ==
FD = best distance; RD = distance reported by the neighbour; a neighbour is a feasible successor when RD < FD.
  router  FD  via  link  RD  total  role
  ------  --  ---  ----  --  -----  ----------------------------
  A       4   B    2     5   7      not feasible (RD >= FD)
              D    1     3   4      SUCCESSOR
              C    5     3   8      feasible successor (RD < FD)
  B       5   A    2     4   6      feasible successor (RD < FD)
              D    2     3   5      SUCCESSOR
              C    3     3   6      feasible successor (RD < FD)
  C       3   A    5     4   9      not feasible (RD >= FD)
              B    3     5   8      not feasible (RD >= FD)
              D    3     3   6      not feasible (RD >= FD)
              E    1     2   3      SUCCESSOR
              F    5     0   5      feasible successor (RD < FD)
  D       3   A    1     4   5      not feasible (RD >= FD)
              B    2     5   7      not feasible (RD >= FD)
              C    3     3   6      not feasible (RD >= FD)
              E    1     2   3      SUCCESSOR
  E       2   D    1     3   4      not feasible (RD >= FD)
              C    1     3   4      not feasible (RD >= FD)
              F    2     0   2      SUCCESSOR

== Link B-D fails (destination F) ==
link B-D fails
[t=0.04] B: Passive: successor A, distance 6 (feasible successor A: RD 4 < FD 5, local computation, stays Passive)
  local computations ... 1 (new successor chosen without querying anyone)
  active episodes ...... 0 (diffusing computations)
  QUERY / REPLY sent ... 0 / 0
  result equals Dijkstra  yes

== Link D-E fails (destination F) ==
link D-E fails
[t=0.04] D: ACTIVE: best path via A (total 5) has RD 4 >= FD 3, fails the feasibility condition; sends QUERY to 3 neighbour(s)
[t=0.05] A: ACTIVE: best path via B (total 7) has RD 5 >= FD 4, fails the feasibility condition; sends QUERY to 3 neighbour(s)
[t=0.05] B: Passive: successor A, distance 6 (feasible successor A: RD 4 < FD 5, local computation, stays Passive)
[t=0.06] B: Passive: successor C, distance 6 (feasible successor C: RD 3 < FD 5, local computation, stays Passive)
[t=0.07] A: all replies in, back to Passive: successor B, distance 8
[t=0.08] D: all replies in, back to Passive: successor C, distance 6
[t=0.09] A: Passive: successor D, distance 7 (feasible successor D: RD 6 < FD 8, local computation, stays Passive)
  local computations ... 3 (new successor chosen without querying anyone)
  active episodes ...... 2 (diffusing computations)
  QUERY / REPLY sent ... 6 / 6
  result equals Dijkstra  yes

Try --fail X-Y with any link, --dest R for another destination.
```

## multicast: RPF flooding and pruning vs shared tree

Flood-and-prune (DVMRP, RFC 1075): the first packet is flooded; a router accepts it only from the neighbour on its
shortest path back to the **source** (Reverse Path Forwarding), copies on any other link are dropped. Routers with
no member below them then send prunes upstream, leaving the shortest-path tree. A shared tree (CBT RFC 2201, PIM-SM RFC 7761)
joins members towards a rendezvous point (RP): fewer routers hold state and nothing floods, but paths through the RP are longer.
Options: `--source X`, `--members B,F`, `--rp X` (default: the router minimising the total distance to the members).


```
$ netproto multicast

== Multicast group: source A, members {B,F}, RP B ==

1. First packet, flooded with the RPF check (accept only from the neighbour towards the source):
  copies sent .......... 15
  dropped by RPF check . 10 (copies that arrived on a non-RPF link)
  members reached ...... B,F
2. Prune: routers with no member below them prune themselves; 11 prune messages in total.
   Steady-state source tree: A->B A->D D->E E->F 
3. Shared tree through the RP: A->B B->D D->E E->F 

== Comparison ==
  scheme                    first packet  later packets  control msgs  routers with state   avg delay to members
  ------------------------  ------------  -------------  ------------  -------------------  --------------------
  flood + RPF (DVMRP)       15                           11            6 (prune state too)  3.00
  pruned source tree                      4                            5 per source         3.00
  shared tree (PIM-SM/CBT)  4             4              3 joins       4 for all sources    4.50
The flood costs 15 copies once, then the source tree costs 4 per packet; the shared tree costs 4 per packet but its delay is 4.50 vs 3.00.
```

## Build and test

```
cmake -S . -B build-routing -DNETPROTO_WERROR=ON
cmake --build build-routing -j --target netproto_routing test_routing netproto
./build-routing/test_routing
```

Design notes: the module never touches core. DV, LS, OSPF, EIGRP and BGP run on the core `Simulator`; the
RIP node logic takes the time as an argument so the same class runs under the simulator and in real threads.
