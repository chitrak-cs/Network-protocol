# mac: medium access (`netproto::mac`)

All eight demos are simulations: no sockets, no root. Time comes from the core `Simulator`, randomness from `Rng`
(`--seed N`, default 1, so every run is repeatable). Code lives in `include/netproto/mac/*.hpp` and `src/mac/*.cpp`;
the demos in `src/mac/demos.cpp` are thin wrappers that print tables. Tests: `./build-mac/test_mac` (23 tests).

```
cmake -S . -B build-mac -DNETPROTO_WERROR=ON && cmake --build build-mac -j --target netproto_mac test_mac netproto
./build-mac/test_mac
./build-mac/netproto list
```

## aloha: pure and slotted ALOHA

Stations transmit whenever they have a frame (pure) or only at slot boundaries (slotted). Two frames that overlap are both lost. With a Poisson load of G attempts per frame time, a pure-ALOHA frame is vulnerable for 2 frame times (S = G e^-2G, peak 0.184 at G = 0.5); slotting cuts that to 1 (S = G e^-G, peak 0.368 at G = 1). Beyond the peak extra load only adds collisions.

Standard: Abramson 1970 (no RFC)

```
$ netproto aloha [--duration N] [--gmax X] [--seed N]

== ALOHA: throughput S vs offered load G ==
  frame time ........... 1 (unit of time)
  duration ............. 20000 frame times per run
  pure ALOHA ........... S = G e^-2G, vulnerable period 2 frames, max 0.184 at G = 0.5
  slotted ALOHA ........ S = G e^-G, vulnerable period 1 frame, max 0.368 at G = 1

  G     pure sim  pure G e^-2G  slotted sim  slotted G e^-G
  ----  --------  ------------  -----------  --------------
  0.10  0.079     0.082         0.086        0.090
  0.25  0.154     0.152         0.194        0.195
  0.50  0.187     0.184         0.306        0.303
  0.75  0.166     0.167         0.357        0.354
  1.00  0.131     0.135         0.366        0.368
  1.50  0.074     0.075         0.332        0.335
  2.00  0.037     0.037         0.270        0.271
  3.00  0.007     0.007         0.148        0.149

  best pure ............ 0.187 at G = 0.50
  best slotted ......... 0.366 at G = 1.00
Past the peak, more offered load means more collisions and LESS throughput.
```

## csma: 1-persistent, non-persistent, p-persistent

Listen before sending. 1-persistent senders transmit the instant the channel frees (waiting stations always collide), non-persistent senders back off a random time when it is busy, p-persistent senders send with probability p per idle slot. Propagation delay a = 0.01 frame times is what still lets collisions happen. The theory columns are the Kleinrock-Tobagi formulas evaluated at the *measured* G of each run (for non-persistent CSMA every look at the channel counts as an attempt, as in the model); there is no closed form for p-persistent. The 1-persistent column departs from theory at high load because the simulation has a finite number of stations (20), whose backlog is limited, where the model assumes an infinite Poisson population.

Standard: Kleinrock and Tobagi 1975 (no RFC)

```
$ netproto csma [--stations N] [--a X] [--p X] [--duration N]

== CSMA: 1-persistent, non-persistent, p-persistent ==
  stations ............. 20
  a = tprop / tframe ... 0.010
  p (p-persistent) ..... 0.10
  theory ............... Kleinrock-Tobagi, evaluated at the measured G of each run

  load  1-pers S  theory  non-pers S  theory  p-pers S
  ----  --------  ------  ----------  ------  --------
  0.10  0.106     0.105   0.102       0.105   0.097
  0.25  0.248     0.253   0.245       0.263   0.252
  0.50  0.270     0.290   0.500       0.545   0.512
  0.75  0.158     0.166   0.740       0.774   0.702
  1.00  0.143     0.166   0.797       0.787   0.493
  1.50  0.149     0.162   0.790       0.782   0.491
  2.00  0.154     0.163   0.777       0.782   0.493
  4.00  0.148     0.168   0.791       0.781   0.481

Carrier sensing keeps the channel far busier than ALOHA (max 0.37). 1-persistent
collapses at high load because every waiting station sends the instant the channel frees;
non-persistent stays high by backing off randomly, at the cost of idle time and delay.
```

## csmacd: CSMA/CD with binary exponential backoff

A station listens, waits the 96-bit inter-frame gap, and transmits while listening. If it hears another signal it stops, sends a 32-bit jam, and after the n-th collision of the frame waits r slots (51.2 us each), r uniform in [0, 2^min(n,10) - 1]; after 16 attempts the frame is dropped. Stations sit evenly spaced on a bus whose ends are tau apart, so only stations that start within the propagation delay of each other collide. The simulated utilization beats the worst-case formula because most station pairs are closer than tau. A few stations capture the channel (the Ethernet capture effect), visible in the fairness table.

Standard: IEEE 802.3 (classic 10 Mb/s Ethernet)

```
$ netproto csmacd [--stations N] [--frame BYTES] [--tau US] [--load X] [--duration S] [--trace]

== CSMA/CD (IEEE 802.3) with binary exponential backoff ==
  stations ............. 5  (always have a frame)
  bit rate ............. 10 Mb/s
  frame ................ 512 bytes = 409.6 us
  slot time ............ 51.2 us (512 bit times), tau = 25.6 us

  frames delivered ..... 1166
  collision events ..... 166  (355 aborted transmissions)
  frames dropped ....... 8  (16 failed attempts)
  attempts / frame ..... 1.16
  mean delay ........... 0.516 ms
  utilization .......... 95.5%
  theory (approx.) ..... 76.6%   T / (T + 2 tau / A), worst case: every pair of stations tau apart

Backoff after the n-th collision: r in [0, 2^min(n,10) - 1] slots
  collision n  choices  r range  max wait (us)
  -----------  -------  -------  -------------
  1            2        0..1     51.2
  2            4        0..3     153.6
  3            8        0..7     358.4
  4            16       0..15    768.0
  5            32       0..31    1587.2
  8            256      0..255   13056.0
  10           1024     0..1023  52377.6
  11           1024     0..1023  52377.6
  15           1024     0..1023  52377.6

Attempts needed by delivered frames
  attempt  frames
  -------  ------
  1        1015
  2        136
  3        10
  4        3
  7        1
  13       1

Frames per station (fairness)
  station  frames
  -------  ------
  S0       322
  S1       455
  S2       1
  S3       119
  S4       269

Saturated utilization vs number of stations
  stations  simulated  theory  attempts/frame
  --------  ---------  ------  --------------
  2         96.5%      80.0%   1.06
  5         95.0%      76.6%   1.22
  10        93.6%      75.6%   1.48
  20        90.5%      75.1%   1.91
  50        86.2%      74.8%   3.42
```

Event trace (`netproto csmacd --trace --duration 0.002 --stations 3`):

```
  slot time ............ 51.2 us (512 bit times), tau = 25.6 us

[  0.000000] S0: starts frame (attempt 1)
[  0.000000] S1: starts frame (attempt 1)
[  0.000000] bus: COLLISION between S1 and 1 other station(s)
[  0.000000] S2: starts frame (attempt 1)
[  0.000000] bus: COLLISION between S2 and 2 other station(s)
[  0.000013] S1: detects collision, sends jam
[  0.000013] S0: detects collision, sends jam
[  0.000013] S2: detects collision, sends jam
[  0.000016] S1: collision #1: backoff r=0 of 0..1 slots
[  0.000016] S0: collision #1: backoff r=0 of 0..1 slots
[  0.000016] S2: collision #1: backoff r=1 of 0..1 slots
[  0.000016] S0: starts frame (attempt 2)
[  0.000426] S0: frame delivered after 2 attempt(s)
[  0.000435] S0: starts frame (attempt 1)
[  0.000448] S1: starts frame (attempt 2)
[  0.000448] bus: COLLISION between S1 and 1 other station(s)
[  0.000448] S1: detects collision, sends jam
[  0.000451] S1: collision #2: backoff r=1 of 0..3 slots
[  0.000461] S0: detects collision, sends jam
[  0.000461] S2: starts frame (attempt 2)
[  0.000461] bus: COLLISION between S2 and 1 other station(s)
[  0.000461] S2: detects collision, sends jam
[  0.000464] S0: collision #1: backoff r=0 of 0..1 slots
```

## csmaca: CSMA/CA (802.11 DCF), RTS/CTS and the hidden terminal

Radios cannot detect collisions, so 802.11 avoids them: wait DIFS (50 us) of idle, count down a random backoff of slots (frozen while busy), send DATA, expect an ACK after SIFS (10 us). No ACK doubles the contention window (31 to 1023, 7 retries). With RTS/CTS a short RTS/CTS pair reserves the medium; every station that hears either frame sets its NAV from the duration field. In the hidden-terminal scenario the senders are in two groups that cannot hear each other: without RTS/CTS their long DATA frames collide at the receiver; with it only the short RTS can, and the CTS silences the other group.

Standard: IEEE 802.11 (DCF, section 10.3), 802.11b timing

```
$ netproto csmaca [--senders N] [--payload B] [--duration S] [--rts] [--hidden] [--trace]

== CSMA/CA - IEEE 802.11 DCF ==
  slot / SIFS / DIFS ... 20 / 10 / 50 us (802.11b)
  contention window .... CWmin 31 .. CWmax 1023, doubles after each failure, 7 retries
  DATA frame ........... 1000 B payload = 940 us at 11 Mb/s
  RTS / CTS / ACK ...... 352 / 304 / 304 us at 1 Mb/s

Fully connected: 4 saturated senders, one receiver
  scenario      delivered  DATA lost  RTS lost  dropped  Mb/s  wasted
  ------------  ---------  ---------  --------  -------  ----  ------
  basic access  1324       231        0         0        5.30  10.9%
  RTS/CTS       937        0          164       0        3.75  2.9%

Hidden terminals: 4 senders in two groups that cannot hear each other
  scenario      delivered  DATA lost  RTS lost  dropped  Mb/s  wasted
  ------------  ---------  ---------  --------  -------  ----  ------
  basic access  732        897        0         52       2.93  42.2%
  RTS/CTS       767        11         451       15       3.07  8.5%

Without RTS/CTS a hidden sender cannot hear the other group, so long DATA frames collide at the
receiver. With RTS/CTS only the short RTS can collide, and the receiver's CTS sets the NAV of
every station in range, which silences the hidden ones for the whole exchange.
```

Frame trace (`netproto csmaca --trace --duration 0.01 --senders 2 --rts`): an RTS collision, the doubled window, then clean RTS/CTS/DATA/ACK exchanges.

```

  scenario ............. fully connected, RTS/CTS on
[  0.000130] STA1: sends RTS to AP (352 us, NAV 1578 us)
[  0.000130] STA2: sends RTS to AP (352 us, NAV 1578 us)
[  0.000482] medium: RTS from STA1 corrupted at AP
[  0.000482] medium: RTS from STA2 corrupted at AP
[  0.000836] STA1: no response, CW=63 retry 1
[  0.000836] STA2: no response, CW=63 retry 1
[  0.000906] STA2: sends RTS to AP (352 us, NAV 1578 us)
[  0.001268] AP: sends CTS to STA2 (304 us, NAV 1264 us)
[  0.001582] STA2: sends DATA to AP (940 us, NAV 314 us)
[  0.002532] AP: sends ACK to STA2 (304 us, NAV 0 us)
[  0.003106] STA2: sends RTS to AP (352 us, NAV 1578 us)
[  0.003468] AP: sends CTS to STA2 (304 us, NAV 1264 us)
[  0.003782] STA2: sends DATA to AP (940 us, NAV 314 us)
[  0.004732] AP: sends ACK to STA2 (304 us, NAV 0 us)
[  0.005407] STA1: sends RTS to AP (352 us, NAV 1578 us)
[  0.005769] AP: sends CTS to STA1 (304 us, NAV 1264 us)
[  0.006083] STA1: sends DATA to AP (940 us, NAV 314 us)
[  0.007033] AP: sends ACK to STA1 (304 us, NAV 0 us)
[  0.007648] STA2: sends RTS to AP (352 us, NAV 1578 us)
[  0.008010] AP: sends CTS to STA2 (304 us, NAV 1264 us)
[  0.008324] STA2: sends DATA to AP (940 us, NAV 314 us)
[  0.009274] AP: sends ACK to STA2 (304 us, NAV 0 us)
```

## token: token ring and polling

Controlled access: only the token holder (or the station just polled) may send, so there are no collisions and delay is bounded. The ring pays a token walk per cycle; polling pays a poll plus a reply for stations with nothing to say. For exhaustive service the mean delay follows the M/G/1-with-vacations formula (ring theory column, matched by the simulation); the polling column is an upper bound that charges two hops per station.

Standard: IEEE 802.5 / FDDI (token), polling as in HDLC NRM / 802.11 PCF

```
$ netproto token [--stations N] [--hop X] [--frames K] [--load X] [--hot X] [--duration N]

== Controlled access: token ring and polling ==
  stations ............. 8
  hop time ............. 0.050 frame times (token pass, or one poll / reply)
  service .............. exhaustive (until the queue is empty)
  theory ............... M/G/1 with vacations (exhaustive, equal load); polling bound uses 2 hops per station

  load  ring S  ring delay  ring theory  poll S  poll delay  poll bound
  ----  ------  ----------  -----------  ------  ----------  ----------
  0.10  0.096   1.28        1.27         0.096   1.49        1.49
  0.30  0.295   1.48        1.49         0.295   1.72        1.76
  0.50  0.497   1.85        1.88         0.497   2.15        2.25
  0.70  0.697   2.77        2.77         0.697   3.12        3.38
  0.80  0.796   3.83        3.90         0.796   4.24        4.80
  0.90  0.894   6.50        7.28         0.894   7.01        9.05

Per-station delay at load 0.70  (frame times)
  station  ring frames  ring delay  poll frames  poll delay
  -------  -----------  ----------  -----------  ----------
  S0       1757         2.76        1757         3.23
  S1       1779         2.73        1779         3.11
  S2       1765         2.74        1765         3.10
  S3       1781         2.71        1781         3.05
  S4       1698         2.77        1698         3.12
  S5       1738         2.78        1738         3.13
  S6       1676         2.80        1676         3.08
  S7       1743         2.85        1743         3.16
  max delay ............ ring 24.1, polling 22.5
  mean cycle ........... ring 1.32, polling 2.42 frame times
No collisions at all and every station gets its turn; polling pays an extra message per station.
```

## channelization: FDMA, TDMA, CDMA

FDMA gives each station a frequency band with guard bands, TDMA a recurring time slot with guard times. CDMA lets everyone talk at once: each bit is multiplied by the station's Walsh chip sequence (rows of a Hadamard matrix, mutually orthogonal), the channel adds the signals, and correlating with one code recovers exactly that station's data (a silent station decodes as 0). Noise shows the cost: the decoder fails once sigma approaches the per-chip signal amplitude.

Standard: Forouzan ch. 12 (Walsh codes, Hadamard matrices); no RFC

```
$ netproto channelization [--stations N] [--bits N] [--noise S] [--silent K]

== Channelization: FDMA, TDMA, CDMA ==
FDMA: 1 MHz split among 4 stations, 10 kHz guard bands
  station  from (kHz)  to (kHz)  width (kHz)
  -------  ----------  --------  -----------
  S0       0.0         242.5     242.5
  S1       252.5       495.0     242.5
  S2       505.0       747.5     242.5
  S3       757.5       1000.0    242.5

TDMA: 2 frames of 4 slots, 1 ms slot + 50 us guard
  frame  station  start (ms)  end (ms)
  -----  -------  ----------  --------
  0      S0       0.00        1.00
  0      S1       1.05        2.05
  0      S2       2.10        3.10
  0      S3       3.15        4.15
  1      S0       4.20        5.20
  1      S1       5.25        6.25
  1      S2       6.30        7.30
  1      S3       7.35        8.35

CDMA with Walsh codes (order 4)
  S0 code .............. ++++   bits 00000100
  S1 code .............. +-+-   bits 11011000
  S2 code .............. ++--   bits 01000100
  S3 code .............. +--+   bits 00001110

  channel (first 16 chips)  -2 -2 2 -2 0 0 0 -4 -4 0 0 0 -2 -2 2 -2

  station  sent      decoded   match
  -------  --------  --------  -----
  S0       00000100  00000100  yes
  S1       11011000  11011000  yes
  S2       01000100  01000100  yes
  S3       00001110  00001110  yes
  symbol errors ........ 0 of 32

Error rate vs channel noise (Gaussian sigma on the summed signal, 2000 bits per station)
  sigma  symbol error rate
  -----  -----------------
  0.0    0.0%
  0.5    2.6%
  1.0    16.4%
  2.0    28.7%
  3.0    37.5%
```

## wifi: IEEE 802.11 frames

Builder and parser for management (beacon, probe, auth, association), control (RTS, CTS, ACK) and data frames, with the FCS (CRC-32). The ToDS/FromDS bits decide what Addr1..Addr4 mean: 00 DA,SA,BSSID; 01 (from AP) DA,BSSID,SA; 10 (to AP) BSSID,SA,DA; 11 (WDS) RA,TA,DA,SA. The demo walks a station through joining a BSS and sending data via the AP, decodes every frame back, and writes `captures/wifi.pcap` (link type 105, frames include the FCS) for Wireshark.

Standard: IEEE 802.11-2020 section 9 (fields are little-endian)

```
$ netproto wifi [--pcap PATH]

== IEEE 802.11 frames: join a BSS, then talk through the AP ==
  AP (BSSID) ........... 02:00:00:00:00:a0
  STA .................. 02:00:00:00:00:11
  peer STA ............. 02:00:00:00:00:22
  SSID ................. netproto-lab

1. Discovery, authentication, association (management frames)
[0.000 ms] 67B  Beacon  A1=ff:ff:ff:ff:ff:ff A2=02:00:00:00:00:a0 A3=02:00:00:00:00:a0  seq 0
[2.100 ms] 52B  Probe Request  A1=ff:ff:ff:ff:ff:ff A2=02:00:00:00:00:11 A3=ff:ff:ff:ff:ff:ff  seq 1
[2.110 ms] 14B  ACK  A1=02:00:00:00:00:11
[2.410 ms] 67B  Probe Response  A1=02:00:00:00:00:11 A2=02:00:00:00:00:a0 A3=02:00:00:00:00:a0  seq 2
[2.420 ms] 14B  ACK  A1=02:00:00:00:00:a0
[3.420 ms] 34B  Authentication  A1=02:00:00:00:00:a0 A2=02:00:00:00:00:11 A3=02:00:00:00:00:a0  seq 3
[3.430 ms] 14B  ACK  A1=02:00:00:00:00:a0
[3.730 ms] 34B  Authentication  A1=02:00:00:00:00:11 A2=02:00:00:00:00:a0 A3=02:00:00:00:00:a0  seq 4
[3.740 ms] 14B  ACK  A1=02:00:00:00:00:11
[4.740 ms] 56B  Association Request  A1=02:00:00:00:00:a0 A2=02:00:00:00:00:11 A3=02:00:00:00:00:a0  seq 5
[4.750 ms] 14B  ACK  A1=02:00:00:00:00:a0
[5.150 ms] 44B  Association Response  A1=02:00:00:00:00:11 A2=02:00:00:00:00:a0 A3=02:00:00:00:00:a0  seq 6
[5.160 ms] 14B  ACK  A1=02:00:00:00:00:11

2. Data from STA to peer through the AP (the two ToDS/FromDS cases)
[7.160 ms] 20B  RTS  A1=02:00:00:00:00:a0 A2=02:00:00:00:00:11  dur 1200us
[7.170 ms] 14B  CTS  A1=02:00:00:00:00:11  dur 1000us
[7.180 ms] 53B  Data  A1=02:00:00:00:00:a0 A2=02:00:00:00:00:11 A3=02:00:00:00:00:22  [ToDS=1 FromDS=0]  seq 7
[7.190 ms] 14B  ACK  A1=02:00:00:00:00:11
[7.690 ms] 53B  Data  A1=02:00:00:00:00:22 A2=02:00:00:00:00:a0 A3=02:00:00:00:00:11  [ToDS=0 FromDS=1]  seq 8
[7.700 ms] 14B  ACK  A1=02:00:00:00:00:a0

3. Address field roles for the same data (SA = STA, DA = peer)
  direction       ToDS  FromDS  Addr1     Addr2     Addr3     Addr4
  --------------  ----  ------  --------  --------  --------  -----
  ad hoc          0     0       peer      STA       AP/BSSID  -
  AP -> STA       0     1       peer      AP/BSSID  STA       -
  STA -> AP       1     0       AP/BSSID  STA       peer      -
  AP -> AP (WDS)  1     1       AP2 (RA)  AP (TA)   peer      STA
(Addr1 is always the receiver of this hop; the original source and final destination move between fields.)

Hex dump of the STA -> AP data frame
  0000  08 01 00 00 02 00 00 00  00 a0 02 00 00 00 00 11  |................|
  0010  02 00 00 00 00 22 70 00  aa aa 03 00 00 00 88 b5  |....."p.........|
  0020  68 65 6c 6c 6f 20 6f 76  65 72 20 38 30 32 2e 31  |hello over 802.1|
  0030  31 50 fc 64 14                                    |1P.d.|

  frames written ....... 19 to captures/wifi.pcap
  decode + FCS check ... all frames OK
  Wireshark ............ open the file; link type 105 (IEEE 802.11), frames include the FCS
```

## bluetooth: piconet

One master and up to 7 active slaves (AM_ADDR 1..7) hop over 79 channels, one hop per 625 us slot (1600 hops/s). TDD: the master sends in even slots and polls one slave round robin; that slave answers in the next odd slot. DH1/DH3/DH5 packets span 1/3/5 slots and keep one frequency. The 18-bit baseband header (AM_ADDR, TYPE, FLOW, ARQN, SEQN, HEC) is shown with its 1/3 FEC, a lost packet is NAKed and resent, and L2CAP basic frames (length, CID, payload) are fragmented over the baseband packets and reassembled bit-exact. Goodput (633.6 kb/s down) is below the 723.2 kb/s link rate because a 600-byte SDU plus the 4-byte L2CAP header needs two DH5 fragments (339 + 265 bytes), and the second one is not full. Simplification: the hop sequence is a keyed hash of the master address and slot, not the spec's selection kernel (same properties: uniform over 79 channels, known to all piconet members).

Standard: Bluetooth Core Specification, Baseband and L2CAP

```
$ netproto bluetooth [--slaves N] [--down TYPE] [--up TYPE] [--sdu BYTES] [--loss P] [--wifi] [--duration S] [--trace]

== Bluetooth piconet ==
  master BD_ADDR (LAP) . 9e8b33
  active slaves ........ 3 (AM_ADDR 1..3, maximum 7)
  slot ................. 625 us = 1600 hops/s; master transmits in even slots, slaves in odd slots
  packets .............. down DH5 (5 slots, 339 B), up DH1 (1 slot, 27 B)

  hop sequence (slots 0..15)  22 23 66 77 4 17 11 47 11 29 71 55 44 54 14 23
     as MHz ............ 2402 + channel, e.g. channel 22 = 2424 MHz
  baseband header ...... AM_ADDR 2, DH5, ARQN: 18 bits 0x0191fa, HEC 0x64, decode ok
     with 1/3 FEC ...... 54 bits on the air
  L2CAP basic frame .... 0500400068656c6c6f  (length 5, CID 0x0040, payload "hello")

  slave  SDUs down  SDUs up
  -----  ---------  -------
  1      44         3
  2      44         3
  3      44         3

  L2CAP SDU size ....... 600 bytes (2 fragments down, 23 up)
  baseband packets ..... 534, retransmissions 0
  slots busy ........... 100.0%
  goodput down / up .... 633.6 / 43.2 kb/s (all slaves together)
  link rate (1 slave) .. 723.2 kb/s down, 57.6 kb/s up
  SDUs delivered ....... 141, every one reassembled bit-exact
  hop spread ........... each of 79 channels used 2..12 times
```

Packet trace (`netproto bluetooth --trace --duration 0.008`):

```
[  0.000000] master: DH5 -> slave 1, slot 0, ch 22
[  0.000000] slave1: DH1 -> master 1, slot 5, ch 17
[  0.003750] master: DH5 -> slave 2, slot 6, ch 11
[  0.003750] slave2: DH1 -> master 2, slot 11, ch 55
[  0.007500] master: DH5 -> slave 3, slot 12, ch 44
[  0.007500] slave3: DH1 -> master 3, slot 17, ch 64
```
