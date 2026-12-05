# link: data link layer (`netproto::link`)

Code: `include/netproto/link/*.hpp`, `src/link/*.cpp`. Tests: `tests/test_link.cpp` (29 tests).
Run a demo with `./build/netproto <demo> [options]`; `netproto help <demo>` lists the options.
All demos are simulations and deterministic (`--seed N`, default 1). pcap files go to `captures/`.

## errordetect: error detection and correction

Receivers need to know that a frame was damaged. The sender adds redundancy:

* **Parity bit**: one bit makes the number of 1s even (or odd). Catches every odd number of flipped bits, misses every even number.
* **2-D parity**: a parity bit per row and a parity byte per column. A single flipped bit gives one bad row and one bad column, so it can be located and corrected.
* **Internet checksum** (RFC 1071): 16-bit one's complement sum, used by IP, ICMP, UDP, TCP.
* **CRC** (cyclic redundancy check): the message is divided by a generator polynomial over GF(2); the remainder is sent. CRC-8, CRC-16 (CCITT, ARC and X-25, the HDLC/PPP FCS) and CRC-32 (IEEE 802.3, the Ethernet FCS) come from one bitwise engine described by the Rocksoft parameters (poly, init, reflection, xorout).
* **Hamming(7,4)**: 4 data bits + 3 parity bits at positions 1, 2 and 4. The XOR of the positions of all 1 bits is the syndrome: 0 when intact, otherwise the position of the flipped bit.

Command: `netproto errordetect [--trials N] [--text STR]`

```
$ netproto errordetect

== Check values of the message "HELLO" ==
  bytes ................ 48454c4c4f
  even parity bit ...... 0
  odd parity bit ....... 1
  2-D parity ........... rows=0001010101 column byte=0x42
  Internet checksum .... 0x1C6E  (RFC 1071)
  CRC-8 ................ 0x35
  CRC-16/CCITT-FALSE ... 0x49D6
  CRC-16/ARC ........... 0xE141
  CRC-16/X-25 .......... 0xDA75
  CRC-32 ............... 0xC1446436

== CRC catalogue: check value over "123456789" ==
  algorithm           width  poly        computed    expected    ok
  ------------------  -----  ----------  ----------  ----------  ---
  CRC-8               8      0x07        0xF4        0xF4        yes
  CRC-16/CCITT-FALSE  16     0x1021      0x29B1      0x29B1      yes
  CRC-16/ARC          16     0x8005      0xBB3D      0xBB3D      yes
  CRC-16/X-25         16     0x1021      0x906E      0x906E      yes
  CRC-32              32     0x04C11DB7  0xCBF43926  0xCBF43926  yes

== 2-D parity: locate and correct one flipped bit ==
  sent ................. 01001110 01000101 01010100 00100001
  received ............. 01001110 00000101 01010100 00100001
  result ............... single-bit error located (row 1, column 1) and corrected
  repaired ............. 01001110 01000101 01010100 00100001   (matches the original)

== Hamming(7,4): single-error correction ==
  data  codeword  flipped pos  received  syndrome  decoded
  ----  --------  -----------  --------  --------  --------
  0100  0101010   1            0101011   1         0100  ok
  1010  1010010   1            1010011   1         1010  ok
  1111  1111111   4            1110111   4         1111  ok
  exhaustive test ...... 112 of 112 single-bit errors corrected
  code rate ............ 4/7 = 57%  (3 of every 7 bits are redundancy)

== Detection matrix: % of damaged 16-byte messages whose check value changes ==
  error           parity  2-D parity  checksum  CRC-8   CRC-16  CRC-32
  --------------  ------  ----------  --------  ------  ------  ------
  1 bit           100.00  100.00      100.00    100.00  100.00  100.00
  2 bits          0.00    100.00      97.30     99.95   100.00  100.00
  3 bits          100.00  100.00      99.70     100.00  100.00  100.00
  5 bits          100.00  100.00      100.00    100.00  100.00  100.00
  burst of 8      50.10   100.00      100.00    100.00  100.00  100.00
  burst of 16     49.85   100.00      100.00    99.55   100.00  100.00
  burst of 17     51.35   99.85       100.00    99.80   100.00  100.00
  burst of 32     49.95   99.95       100.00    99.50   100.00  100.00
  random garbage  48.90   100.00      100.00    99.60   100.00  100.00
  2000 random messages per row. A CRC with r check bits catches every burst up to r bits,
  every odd number of errors if (x+1) divides the polynomial, and all but 2^-r of longer bursts.
```

## framing: finding frame boundaries

* **Byte stuffing** (PPP, RFC 1662): FLAG `0x7E` and ESC `0x7D` inside the data become `0x7D, byte^0x20`. The asynchronous control-character map (ACCM) also escapes bytes below 0x20.
* **Bit stuffing** (HDLC, ISO 13239): the sender inserts a 0 after five consecutive 1s, so the flag `01111110` cannot occur in data; eight 1s abort a frame.
* **HDLC frame**: Address, Control, Information, FCS-16 (CRC-16/X-25, low byte first). Control field, modulo 8: `I` = 0 N(S) P/F N(R); `S` = 01 type P/F N(R) (RR, RNR, REJ, SREJ); `U` = 11 ... (SABM, UA, DISC, DM, UI, FRMR).
* **PPP frame** (RFC 1662): `7E FF 03 Protocol Information FCS 7E`, byte-stuffed. The FCS covers address, control, protocol and information.

Command: `netproto framing [--seed N]`

```
$ netproto framing

== Byte stuffing (flag 0x7E, escape 0x7D) ==
  data ................. 417e427d437e7e   (contains flags and an escape)
  stuffed .............. 417d5e427d5d437d5e7d5e
  on the wire .......... 7e417d5e427d5d437d5e7d5e7e
  unstuffed ............ 417e427d437e7e   round trip ok
  two frames in a stream  2 found: "one", "two"
  overhead ............. 2 flags + 1 byte per FLAG/ESC in the data (worst case 2x)

== Bit stuffing (HDLC): a 0 after every five 1s ==
  data bits ............ 01111110 11111111 00011111 11100000
  stuffed .............. 01111101 01111101 11000111 11011100 000   (+3 bits)
  framed ............... 01111110 01111101 01111101 11000111 11011100 00001111 110
  deframed ............. 01111110 11111111 00011111 11100000   round trip ok
  abort sequence ....... 8 ones in a row: receiver drops the frame in progress

== HDLC link set-up and data transfer (modulo-8 control field) ==
  dir  frame              address control info... FCS-16 (low byte first)
  A->B  SABM(P/F)          033f5bec
  B->A  UA(P/F)            03733364
  A->B  I(ns=0,nr=0)       010048690496
  A->B  I(ns=1,nr=0)       010274686572650394
  B->A  RR(nr=2)           0341a276
  B->A  REJ(nr=1,P/F)      03396d89
  A->B  DISC(P/F)          03533145
  B->A  UA(P/F)            03733364
  decode I frame ....... I(ns=1,nr=0) info="there" fcs ok
  after one bit flip ... fcs BAD, frame is discarded
  I frame as sent ...... 88 bits incl. flags: 01111110 10000000 01000000 00101110 00010110 10100110 010011...

== PPP in HDLC-like framing (RFC 1662) ==
  LCP Configure-Request (MRU, Magic-Number)
    before stuffing .... ff 03 c021 ... fcs  (20 bytes)
    on the wire ........ 33 bytes, 7e ... 7e; ACCM 0xFFFFFFFF escapes all bytes < 0x20
    decoded ............ LCP (0xC021), 14 info bytes, fcs ok
  IPv4 payload with 0x7E and 0x7D inside
    before stuffing .... ff 03 0021 ... fcs  (58 bytes)
    on the wire ........ 64 bytes, 7e ... 7e; ACCM 0xFFFFFFFF escapes all bytes < 0x20
    decoded ............ IPv4 (0x0021), 52 info bytes, fcs ok
  full dump of a small frame:
    0000  7e ff 7d 23 7d 20 21 61  62 63 a9 c5 7e           |~.}#} !abc..~|
```

## arq: reliable delivery over a lossy link

Frames and ACKs are lost with probability `--loss`. Time is simulated on the core `Simulator`; frame time `tx`, one-way delay `prop`, `a = prop/tx`.

* **Stop-and-Wait**: send one frame, wait for its ACK; efficiency is at most 1/(1+2a).
* **Go-Back-N**: window W, cumulative ACKs, one timer; a timeout resends the whole window. The receiver accepts only the next expected frame.
* **Selective Repeat**: window W, individual ACKs, one timer per frame; the receiver buffers out-of-order frames, so only the lost frame is resent.

Sequence numbers do not wrap in this simulation. The `theory` columns are the textbook approximations (Stallings) and ignore timer effects, so simulated Go-Back-N and Selective Repeat sit below them at high loss and large windows.

Command: `netproto arq [--proto sw|gbn|sr|all] [--frames N] [--loss P] [--window W] [--prop S] [--tx S] [--runs N] [--trace]`

```
$ netproto arq

== Channel ==
  frame time tx ........ 10.0 ms
  one-way propagation .. 50.0 ms   (a = prop/tx = 5.0)
  frames ............... 100
  loss ................. 30% of data frames and of ACKs
  window (GBN, SR) ..... 4   (needed to fill the pipe: 1+2a = 11.0)

== One run per protocol ==
  protocol          delivered  in order  data sent  retx  time (s)  efficiency  theory
  ----------------  ---------  --------  ---------  ----  --------  ----------  ------
  Stop-and-Wait     100/100    yes       197        97    23.61     0.042       0.043
  Go-Back-N         100/100    yes       248        148   8.49      0.118       0.134
  Selective Repeat  100/100    yes       198        98    9.79      0.102       0.178

== Efficiency vs loss probability (mean of 5 runs, window 4) ==
  loss  S&W sim  theory  GBN sim  theory  SR sim  theory
  ----  -------  ------  -------  ------  ------  ------
  0.00  0.091    0.091   0.360    0.364   0.360   0.364
  0.05  0.079    0.081   0.235    0.300   0.252   0.328
  0.10  0.067    0.072   0.195    0.252   0.202   0.295
  0.20  0.054    0.056   0.136    0.182   0.143   0.233
  0.30  0.041    0.043   0.099    0.134   0.103   0.178
  0.40  0.030    0.031   0.077    0.099   0.074   0.131
  0.50  0.020    0.021   0.056    0.073   0.048   0.091

== Efficiency vs window size (loss 0.30) ==
  window  GBN sim  theory  SR sim  theory
  ------  -------  ------  ------  ------
  1       0.041    0.064   0.041   0.045
  2       0.075    0.098   0.067   0.089
  4       0.099    0.134   0.103   0.178
  8       0.114    0.164   0.173   0.356
  16      0.109    0.175   0.258   0.490
  32      0.082    0.175   0.340   0.490
  Stop-and-Wait wastes 2a frame times per frame; a window of 1+2a keeps the link busy.
  With loss, Go-Back-N resends the whole window, Selective Repeat only the lost frame.
```

Event trace (`--trace`, first lines):

```
$ netproto arq --trace --proto gbn

== Go-Back-N: event trace, 10 frames, loss 0.30 ==
[  0.000000] sender: send   DATA 0   ... lost on the link
[  0.010000] sender: send   DATA 1   ... lost on the link
[  0.020000] sender: send   DATA 2
[  0.030000] sender: send   DATA 3   ... lost on the link
[  0.080000] receiver: DATA 2 is not the expected 0, discarded
[  0.130000] sender: TIMEOUT, go back to 0 (resend 4 frames)
[  0.130000] sender: RESEND DATA 0
[  0.140000] sender: RESEND DATA 1
[  0.150000] sender: RESEND DATA 2
[  0.160000] sender: RESEND DATA 3   ... lost on the link
[  0.190000] receiver: deliver 0 to the network layer
[  0.190000] receiver: ACK 1
[  0.200000] receiver: deliver 1 to the network layer
[  0.200000] receiver: ACK 2
[  0.210000] receiver: deliver 2 to the network layer
[  0.210000] receiver: ACK 3   ... lost on the link
[  0.240000] sender: ACK 1 -> window base is now 1
[  0.240000] sender: send   DATA 4
[  0.250000] sender: ACK 2 -> window base is now 2
[  0.250000] sender: send   DATA 5
[  0.300000] receiver: DATA 4 is not the expected 3, discarded
[  0.300000] receiver: ACK 3   ... lost on the link
[  0.310000] receiver: DATA 5 is not the expected 3, discarded
[  0.310000] receiver: ACK 3
[  0.360000] sender: ACK 3 -> window base is now 3
[  0.360000] sender: send   DATA 6   ... lost on the link
[  0.480000] sender: TIMEOUT, go back to 3 (resend 4 frames)
[  0.480000] sender: RESEND DATA 3   ... lost on the link
```

## ethernet: Ethernet II and IEEE 802.3

`dst(6) src(6) type/length(2) payload(46..1500) FCS(4)`. A value >= 0x0600 is an EtherType (Ethernet II); <= 1500 is a length followed by an LLC header (802.3). Short payloads are padded to 46 bytes so the frame is at least 64 bytes (the CSMA/CD slot time). The FCS is the CRC-32 of the frame, least significant byte first. pcap files use LinkType ETHERNET, which stores frames without the FCS.

Command: `netproto ethernet [--payload N] [--pcap PATH]`

```
$ netproto ethernet

== Ethernet II frame (IEEE 802.3, EtherType >= 0x0600) ==
  destination .......... 02:00:00:00:00:0b
  source ............... 02:00:00:00:00:0a
  EtherType ............ 0x88B5 (local experimental)
  payload .............. 16 bytes, padded with 30 zero bytes to 46
  frame size ........... 64 bytes (14 header + payload/pad + 4 FCS)
  0000  02 00 00 00 00 0b 02 00  00 00 00 0a 88 b5 48 65  |..............He|
  0010  6c 6c 6f 2c 20 45 74 68  65 72 6e 65 74 21 00 00  |llo, Ethernet!..|
  0020  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
  0030  00 00 00 00 00 00 00 00  00 00 00 00 a5 bd 1b f9  |................|
  FCS .................. 0xF91BBDA5 = CRC-32 of the first 60 bytes, sent least significant byte first
  CRC over whole frame . 0x2144DF1C   (a good frame always leaves the residue 0x2144DF1C)
  decoded .............. Ethernet II type 0x88B5, fcs ok
  one bit flipped ...... fcs BAD: the NIC silently discards the frame

== IEEE 802.3 frame with LLC (the field is a length <= 1500) ==
  length field ......... 17 = 3 (LLC) + 14 data
  LLC .................. DSAP 0xAA SSAP 0xAA control 0x03
  padding removed ...... 29 bytes (the length field says where the data ends)
  0000  02 00 00 00 00 0b 02 00  00 00 00 0a 00 11 aa aa  |................|
  0010  03 4c 4c 43 20 74 65 73  74 20 66 72 61 6d 65 00  |.LLC test frame.|
  0020  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|
  0030  00 00 00 00 00 00 00 00  00 00 00 00 a6 c7 b1 7b  |...............{|

== Size limits ==
  payload  result                      frame
  -------  --------------------------  ----------
  0        ok                          64 bytes
  45       ok                          64 bytes
  46       ok                          64 bytes
  1500     ok                          1518 bytes
  1501     rejected (> 1500, the MTU)  -
  Minimum frame 64 bytes = 512 bits = the slot time at 10 Mb/s: a sender is still transmitting when
  a collision from the far end of a 2.5 km segment returns, so CSMA/CD can detect it.

== Efficiency on the wire (8 B preamble+SFD, 12 B inter-frame gap) ==
  payload  frame  wire bytes  efficiency  frames/s @10M  frames/s @100M
  -------  -----  ----------  ----------  -------------  --------------
  1        64     84          1.2%        14880          148809
  46       64     84          54.8%       14880          148809
  100      118    138         72.5%       9057           90579
  512      530    550         93.1%       2272           22727
  1000     1018   1038        96.3%       1204           12042
  1500     1518   1538        97.5%       812            8127

== pcap ==
  written .............. captures/ethernet.pcap (4 frames, LinkType ETHERNET, no FCS)
```

## arp: ARP (RFC 826) and RARP (RFC 903)

ARP resolves an IPv4 address to a MAC address: a broadcast request, a unicast reply, a cache whose entries age out. A gratuitous ARP (sender IP = target IP) announces an address or a changed MAC and refreshes existing cache entries; it does not create new ones. RARP asks "which IP belongs to my MAC?" and is answered from a server table. All frames travel as real Ethernet frames over a simulated shared LAN and are written to the pcap (ARP, RARP and an IPv4/ICMP echo).

Command: `netproto arp [--ttl S] [--pcap PATH]`

```
$ netproto arp

== LAN: A=10.0.0.1 B=10.0.0.2 C=10.0.0.3, RARP server .4, diskless host (no IP) ==
  cache lifetime 30 s; every frame is also written to captures/arp.pcap

-- 1. A pings B: the MAC is unknown, so ARP runs first
[  0.000000] A: ARP request (try 1): Who has 10.0.0.2? Tell 10.0.0.1
[  0.000500] B: cache add: 10.0.0.1 -> 02:00:00:00:00:01
[  0.000500] B: ARP reply: 10.0.0.2 is at 02:00:00:00:00:02
[  0.001000] A: cache add: 10.0.0.2 -> 02:00:00:00:00:02
[  0.001500] B: IPv4 packet from 02:00:00:00:00:01 (46 bytes)
-- 2. A pings B again: cache hit, no ARP traffic
[  1.000500] B: IPv4 packet from 02:00:00:00:00:01 (46 bytes)
-- 3. A pings 10.0.0.99: nobody owns it, 3 requests then give up
[  2.000000] A: ARP request (try 1): Who has 10.0.0.99? Tell 10.0.0.1
[  3.000000] A: ARP request (try 2): Who has 10.0.0.99? Tell 10.0.0.1
[  4.000000] A: ARP request (try 3): Who has 10.0.0.99? Tell 10.0.0.1
[  5.000000] A: no ARP reply for 10.0.0.99: host unreachable, dropping 1 queued packet(s)
-- 4. B's network card is replaced; it announces itself with a gratuitous ARP
[  6.000000] B: Gratuitous ARP: 10.0.0.2 is at 02:00:00:00:00:22
[  6.000500] A: cache update: 10.0.0.2 moved from 02:00:00:00:00:02 to 02:00:00:00:00:22
-- 5. A pings B: the cache was refreshed, the frame goes to the new MAC
[  7.000500] B: IPv4 packet from 02:00:00:00:00:01 (46 bytes)
  ARP cache of A (10.0.0.1)
  IP address  MAC address        expires in
  ----------  -----------------  ----------
  10.0.0.2    02:00:00:00:00:22  28.0 s
  ARP cache of C (10.0.0.3)
    (empty)
-- 6. 30 s later the entry has aged out: A must ask again
[ 39.000000] A: ARP cache entry for 10.0.0.2 expired
[ 39.000000] A: ARP request (try 1): Who has 10.0.0.2? Tell 10.0.0.1
[ 39.000500] B: ARP reply: 10.0.0.2 is at 02:00:00:00:00:22
[ 39.001000] A: cache add: 10.0.0.2 -> 02:00:00:00:00:22
[ 39.001500] B: IPv4 packet from 02:00:00:00:00:01 (46 bytes)
-- 7. RARP: a diskless host knows only its MAC and asks for an IP address
[ 41.000000] diskless: RARP: who is 02:00:00:00:00:05? Tell 02:00:00:00:00:05
[ 41.000500] RARP-server: RARP: 02:00:00:00:00:05 is 10.0.0.55
[ 41.001000] diskless: RARP reply received: my IP address is 10.0.0.55

== Result ==
  ARP cache of A (10.0.0.1)
  IP address  MAC address        expires in
  ----------  -----------------  ----------
  10.0.0.2    02:00:00:00:00:22  28.0 s
  host         requests sent  replies sent  IPv4 received
  -----------  -------------  ------------  -------------
  A            5              0             0
  B            0              2             4
  C            0              0             0
  RARP-server  0              1             0
  diskless host IP ..... 10.0.0.55 (learned by RARP)
  frames on the LAN .... 14
  pcap ................. captures/arp.pcap (14 frames)
```

## switch: transparent learning bridge

For each frame: learn the source MAC and its port; then flood (unknown unicast, broadcast), forward (known on another port) or filter (destination is on the arrival port). Entries not refreshed within the ageing time (default 300 s, 60 s in the demo) are removed; a host seen on a new port is moved.

Command: `netproto switch [--ageing S]`

```
$ netproto switch

== 4-port learning bridge: A, B, C on ports 0-2, a hub with D and E on port 3 ==
  t=    0  A   -> B         in port 0: flood    port 1, 2, 3   # B is unknown: flood. The bridge learns A.
  t=    0  B   -> A         in port 1: forward  port 0   # A is known: forward to port 0 only. Learns B.
  t=    0  A   -> B         in port 0: forward  port 1   # both known now
  MAC table at t=0 (ageing time 60 s)
  MAC                host  port  idle (s)
  -----------------  ----  ----  --------
  02:00:00:00:00:0a  A     0     0
  02:00:00:00:00:0b  B     1     0
  t=    1  D   -> E         in port 3: flood    port 0, 1, 2   # E unknown: flood. Learns D on port 3.
  t=    1  E   -> D         in port 3: filter   -   # D is on the arrival port: the hub already delivered it, FILTER
  t=    1  C   -> broadcast in port 2: flood    port 0, 1, 3   # broadcasts are always flooded
  MAC table at t=2 (ageing time 60 s)
  MAC                host  port  idle (s)
  -----------------  ----  ----  --------
  02:00:00:00:00:0a  A     0     2
  02:00:00:00:00:0b  B     1     2
  02:00:00:00:00:0c  C     2     1
  02:00:00:00:00:0d  D     3     1
  02:00:00:00:00:0e  E     3     1
-- B is unplugged from port 1 and plugged into port 2
  t=   10  B   -> C         in port 2: filter   -   # source seen on a new port: the entry for B moves
  t=   10  A   -> B         in port 0: forward  port 2   # frames to B now go to port 2
  MAC table at t=10 (ageing time 60 s)
  MAC                host  port  idle (s)
  -----------------  ----  ----  --------
  02:00:00:00:00:0a  A     0     0
  02:00:00:00:00:0b  B     2     0
  02:00:00:00:00:0c  C     2     9
  02:00:00:00:00:0d  D     3     9
  02:00:00:00:00:0e  E     3     9
-- 61 s of silence: entries not refreshed within 60 s are forgotten
  MAC table at t=71 (ageing time 60 s)
    (empty)
  t=   71  A   -> B         in port 0: flood    port 1, 2, 3   # table is empty again: flood

== Counters ==
  learned .............. 6
  station moves ........ 1
  aged out ............. 5
  flooded .............. 4
  forwarded ............ 3
  filtered ............. 2
  Each switch port is its own collision domain; the hub on port 3 is one shared domain,
  which is why D <-> E traffic is filtered instead of copied to the other ports.
```

## stp: Spanning Tree Protocol (IEEE 802.1D)

Loops in a bridged LAN make broadcasts circulate forever. Bridges exchange Configuration BPDUs (35 bytes, 802.3 + LLC 42/42/03 to 01:80:C2:00:00:00) carrying (root ID, root path cost, sender ID, sender port). The lowest Bridge ID becomes root; every other bridge picks the root port with the cheapest path; on each link the better side is designated and the other side blocks. Ports pass Listening and Learning (15 s each) before Forwarding. A failed link makes the blocked port take over after BPDU timeout and the forward delay. Topology-change notification is not simulated.

Command: `netproto stp [--topo triangle|square|mesh|ladder] [--root N] [--fail L] [--fail-at S] [--run S] [--verbose] [--quiet] [--pcap PATH]`

```
$ netproto stp

== Topology 'triangle': 3 bridges, 3 links of cost 19 (100 Mb/s) ==
  link 0: B0 - B1
  link 1: B1 - B2
  link 2: B0 - B2
  hello 2 s, max age 20 s, forward delay 15 s; every bridge starts out believing it is the root

[  0.000000] B0: port 1 (B0-B1) disabled -> designated
[  0.000000] B0: port 1 is now listening
[  0.000000] B0: port 2 (B0-B2) disabled -> designated
[  0.000000] B0: port 2 is now listening
[  0.000000] B1: port 1 (B0-B1) disabled -> designated
[  0.000000] B1: port 1 is now listening
[  0.000000] B1: port 2 (B1-B2) disabled -> designated
[  0.000000] B1: port 2 is now listening
[  0.000000] B2: port 1 (B1-B2) disabled -> designated
[  0.000000] B2: port 1 is now listening
[  0.000000] B2: port 2 (B0-B2) disabled -> designated
[  0.000000] B2: port 2 is now listening

== Convergence trace ==
[  0.001000] B1: port 1 (B0-B1) designated -> root
[  0.001000] B2: port 2 (B0-B2) designated -> root
[  0.002000] B2: port 1 (B1-B2) designated -> alternate
[ 15.000000] B0: port 1 is now learning
[ 15.000000] B0: port 2 is now learning
[ 15.000000] B1: port 1 is now learning
[ 15.000000] B1: port 2 is now learning
[ 15.000000] B2: port 2 is now learning
[ 20.002000] B0: port 1: BPDU info aged out (max age)
[ 20.003000] B1: port 2: BPDU info aged out (max age)
[ 30.000000] B0: port 1 is now forwarding
[ 30.000000] B0: port 2 is now forwarding
[ 30.000000] B1: port 1 is now forwarding
[ 30.000000] B1: port 2 is now forwarding
[ 30.000000] B2: port 2 is now forwarding

== Spanning tree   (t = 120.0 s) ==
  bridge     bridge ID               port  link   cost  role        state
  ---------  ----------------------  ----  -----  ----  ----------  ----------
  B0 (ROOT)  8000.02:00:00:00:01:00  1     B0-B1  19    designated  forwarding
                                     2     B0-B2  19    designated  forwarding
  B1         8000.02:00:00:00:01:01  1     B0-B1  19    root        forwarding
                                     2     B1-B2  19    designated  forwarding
  B2         8000.02:00:00:00:01:02  1     B1-B2  19    alternate   blocking
```

Failure of link 0 at t = 60 s (`netproto stp --fail 0 --quiet`):

```
$ netproto stp --fail 0 --quiet
  B1         8000.02:00:00:00:01:01  1     B0-B1  19    root        forwarding
                                     2     B1-B2  19    designated  forwarding
  B2         8000.02:00:00:00:01:02  1     B1-B2  19    alternate   blocking
                                     2     B0-B2  19    root        forwarding
  root bridge .......... B0  8000.02:00:00:00:01:00
  blocked links ........ B1-B2 [1]
  forwarding links ..... 2: B0-B1, B0-B2
  BPDUs sent so far .... 100


== Failing link 0 (B0-B1) ==

== Spanning tree after the failure   (t = 120.0 s) ==
  bridge     bridge ID               port  link   cost  role        state
  ---------  ----------------------  ----  -----  ----  ----------  ----------
  B0 (ROOT)  8000.02:00:00:00:01:00  1     B0-B1  19    disabled    disabled
                                     2     B0-B2  19    designated  forwarding
  B1         8000.02:00:00:00:01:01  1     B0-B1  19    disabled    disabled
                                     2     B1-B2  19    root        forwarding
  B2         8000.02:00:00:00:01:02  1     B1-B2  19    designated  forwarding
                                     2     B0-B2  19    root        forwarding
  root bridge .......... B0  8000.02:00:00:00:01:00
  blocked links ........ none
  forwarding links ..... 2: B1-B2, B0-B2
  BPDUs sent in total .. 161
  pcap ................. captures/stp.pcap (161 BPDUs, destination 01:80:c2:00:00:00)
```

A larger topology (`netproto stp --topo ladder --quiet`): 6 bridges, 7 links, so 2 links are blocked.

```
$ netproto stp --topo ladder --quiet
                                     3     B1-B4  19    root        forwarding
  B5         8000.02:00:00:00:01:05  1     B4-B5  19    alternate   blocking
                                     2     B2-B5  19    root        forwarding
  root bridge .......... B0  8000.02:00:00:00:01:00
  blocked links ........ B3-B4 [2], B4-B5 [3]
  forwarding links ..... 5: B0-B1, B1-B2, B0-B3, B1-B4, B2-B5
  BPDUs sent so far .... 446
  pcap ................. captures/stp.pcap (446 BPDUs, destination 01:80:c2:00:00:00)
```

