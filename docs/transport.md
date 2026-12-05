# transport: UDP, TCP, sockets, SCTP

Namespace `netproto::transport`. Code: `include/netproto/transport/`, `src/transport/`. Tests: `tests/test_transport.cpp`.
Demos marked [sim] run on the core event simulator, [real] use real sockets on 127.0.0.1.

Design notes: TCP and SCTP packets are wrapped in a small local IPv4 header (`ipv4_local.hpp`) and written to
pcap with LinkType RAW_IP, so Wireshark decodes IP, then TCP or SCTP. The pcap is taken at the sender's
interface: lost segments and retransmissions are both visible. The TCP checksum is verified by the
receiver on every segment, and SCTP uses CRC32c (written little-endian, as Linux does).

## udp [real]  (RFC 768)

UDP is a connectionless 8-byte header (ports, length, checksum). The checksum covers a pseudo-header
(source IP, destination IP, protocol 17, UDP length), the header and the data, so a datagram delivered to the
wrong host fails verification. A computed 0 is sent as 0xFFFF. The demo prints a sample datagram, verifies it,
shows a flipped bit and a wrong source IP being rejected, then runs a real echo (server and client threads, every
`recvfrom` has a timeout) and writes `captures/udp.pcap`.

`netproto udp [--count N] [--msg TEXT] [--port P] [--timeout-ms N] [--pcap PATH]`

```

== UDP datagram (RFC 768) ==
  17 bytes on the wire: 8-byte header + 9 bytes of data
  0000  9c 40 1b 5f 00 11 20 d3  68 65 6c 6c 6f 20 75 64  |.@._.. .hello ud|
  0010  70                                                |p|
  src port / dst port .. 40000 / 7007
  length ............... 17
  checksum ............. 0x20d3  (pseudo-header + header + data)
  receiver verifies .... ok
  one flipped bit ...... rejected: checksum mismatch
  wrong source IP ...... rejected: checksum mismatch

== Real UDP echo on 127.0.0.1 ==
  server bound 127.0.0.1:49904 (recvfrom/sendto, no connection)
  client -> server  "hello udp"
  server -> client  "hello udp"
  client -> server  "datagram number 2"
  server -> client  "datagram number 2"
  client -> server  "datagram number 3"
  server -> client  "datagram number 3"
  result ............... all 3 datagrams echoed
  pcap ................. captures/udp.pcap (6 packets, re-encoded with our codec)
```

## tcp [sim]  (RFC 9293, RFC 6298, RFC 5681, RFC 7323)

TCP from scratch on the simulator: segment codec with MSS and window-scale options, all 11 states, 3-way
handshake and 4-way close with TIME_WAIT, a sliding window limited by min(cwnd, receiver window), cumulative
ACKs with duplicate ACKs for out-of-order data, the RFC 6298 timer (SRTT, RTTVAR, Karn's rule, exponential
backoff, 1 s minimum), and Reno (slow start, congestion avoidance, fast retransmit on 3 duplicate ACKs, fast
recovery, timeout back to 1 segment). The link has bandwidth, delay, random loss in both directions and a
drop-tail queue. Simplifications: no SACK, no delayed ACKs, no RST, receiver application reads instantly,
and cwnd does not grow while the receiver window is the limit (RFC 7661).

`netproto tcp [--bytes N] [--loss P] [--delay-ms N] [--bw-mbps N] [--queue N] [--iw N] [--rcv-buf N] [--wscale N] [--mss N] [--simultaneous-close] [--trace] [--seed N] [--pcap PATH] [--csv PATH]`

Outputs: `captures/tcp.pcap` (open in Wireshark), `captures/tcp_cwnd.csv` (time, cwnd, ssthresh, flight, event).

Default run (2% loss):

```

== TCP over a simulated link ==
  transfer ............. 300000 bytes client -> server
  link ................. 10.0 Mbit/s, 20.0 ms one way, loss 2.0%, queue 40 packets
  window ............... receiver 65535 bytes, initial cwnd 1 segment(s), MSS 1460

== Timeline (use --trace for every segment) ==
[0.000000] server: state CLOSED -> LISTEN
[0.000000] client: state CLOSED -> SYN_SENT
[0.020035] server: state LISTEN -> SYN_RCVD
[0.040070] client: state SYN_SENT -> ESTABLISHED
[0.060102] server: state SYN_RCVD -> ESTABLISHED
[0.261862] client: 3 duplicate ACKs: fast retransmit seq=33581
[0.595318] client: 3 duplicate ACKs: fast retransmit seq=186881
[0.820678] client: state ESTABLISHED -> FIN_WAIT_1
[0.861910] client: 3 duplicate ACKs: fast retransmit seq=292001
[1.903142] client: timeout, rto now 2.000s, cwnd=1460 ssthresh=2920
[1.923174] server: state ESTABLISHED -> CLOSE_WAIT
[1.923174] server: state CLOSE_WAIT -> LAST_ACK
[1.943206] client: state FIN_WAIT_1 -> FIN_WAIT_2
[1.943238] client: state FIN_WAIT_2 -> TIME_WAIT
[1.963270] server: state LAST_ACK -> CLOSED
[3.943238] client: state TIME_WAIT -> CLOSED

== Summary ==
  data intact .......... yes, byte-exact
  final states ......... client CLOSED, server CLOSED
  transfer time ........ 0.843 s (after the handshake), whole run 3.94 s
  goodput .............. 2.85 Mbit/s of 10.0
  segments sent ........ 214 by client, 210 by server
  retransmissions ...... 4 (3 fast retransmits, 1 timeouts)
  link drops ........... forward 3 of 214, reverse 6 of 210
  final cwnd ........... 1461 bytes (1.0 segments), ssthresh 2920
  peak cwnd ............ 44530 bytes
  srtt / rto ........... 41.1 ms / 2000 ms

== Congestion window ==
  cwnd in segments (peak 30.5), time 0.04 .. 0.88 s
    30 |                   ###                                          
       |                   ###                                          
       |                #  ###                     ##                   
       |                #  ###                    ###                   
       |               ## ####                 ######                   
       |            ##########       ################                   
       |            #################################       ############
       |         #######################################################
       |         #######################################################
       |   #############################################################
       +----------------------------------------------------------------
  cwnd csv ............. captures/tcp_cwnd.csv (198 samples)
  pcap ................. captures/tcp.pcap (424 packets, open in Wireshark)
```

Segment trace of a small lossless transfer (`--bytes 6000 --loss 0 --trace`, sequence numbers are relative):

```

== Segment trace ==
[0.000000] server: state CLOSED -> LISTEN
[0.000000] client: state CLOSED -> SYN_SENT
[0.000000] client -> server  SYN seq=0 win=65535 len=0 mss=1460
[0.020035] server: state LISTEN -> SYN_RCVD
[0.020035] server -> client  SYN,ACK seq=0 ack=1 win=65535 len=0 mss=1460
[0.040070] client: state SYN_SENT -> ESTABLISHED
[0.040070] client -> server  ACK seq=1 ack=1 win=65535 len=0
[0.040070] client -> server  ACK seq=1 ack=1 win=65535 len=1460
[0.060102] server: state SYN_RCVD -> ESTABLISHED
[0.061302] server -> client  ACK seq=1 ack=1461 win=65535 len=0
[0.081334] client -> server  ACK seq=1461 ack=1 win=65535 len=1460
[0.081334] client -> server  ACK seq=2921 ack=1 win=65535 len=1460
[0.102534] server -> client  ACK seq=1 ack=2921 win=65535 len=0
[0.103734] server -> client  ACK seq=1 ack=4381 win=65535 len=0
[0.122566] client -> server  ACK seq=4381 ack=1 win=65535 len=1460
[0.122566] client -> server  PSH,ACK seq=5841 ack=1 win=65535 len=160
[0.122566] client -> server  FIN,ACK seq=6001 ack=1 win=65535 len=0
[0.122566] client: state ESTABLISHED -> FIN_WAIT_1
[0.143766] server -> client  ACK seq=1 ack=5841 win=65535 len=0
[0.143926] server -> client  ACK seq=1 ack=6001 win=65535 len=0
[0.143958] server -> client  ACK seq=1 ack=6002 win=65535 len=0
[0.143958] server: state ESTABLISHED -> CLOSE_WAIT
[0.143958] server -> client  FIN,ACK seq=1 ack=6002 win=65535 len=0
[0.143958] server: state CLOSE_WAIT -> LAST_ACK
[0.163990] client: state FIN_WAIT_1 -> FIN_WAIT_2
[0.164022] client -> server  ACK seq=6002 ack=2 win=65535 len=0
[0.164022] client: state FIN_WAIT_2 -> TIME_WAIT
[0.184054] server: state LAST_ACK -> CLOSED
[2.164022] client: state TIME_WAIT -> CLOSED

== Summary ==
  data intact .......... yes, byte-exact
  final states ......... client CLOSED, server CLOSED
```

`--simultaneous-close` makes both ends send FIN at once and shows the FIN_WAIT_1, CLOSING, TIME_WAIT path.

## sockets [real]  (Berkeley sockets API)

A TCP echo server (`socket`, `bind`, `listen`, `accept`, `recv`/`send`) and client (`connect`) on 127.0.0.1, then a
single-threaded `select()` server: the listening socket and all client sockets share one `fd_set`, so one thread
serves several clients at once. TCP is a byte stream, so the client reads exactly as many bytes as it wrote.
All blocking calls have timeouts.

`netproto sockets [--clients N] [--messages N] [--port P] [--timeout-ms N]`

```

== TCP echo: socket, bind, listen, accept / connect ==
  server: socket(), bind(127.0.0.1:35837), listen()
  server: accept() -> connection from 127.0.0.1:50912
  server: recv() 9 bytes, echoing
  server: recv() 34 bytes, echoing
  server: recv() 3 bytes, echoing
  server: recv() = 0: client closed, server closes too
  client: sent "hello tcp", got back "hello tcp"
  client: sent "TCP is a byte stream, not messages", got back "TCP is a byte stream, not messages"
  client: sent "bye", got back "bye"
  result ............... echo correct

== select(): one thread, 4 clients at once ==
  server: listening on 127.0.0.1:44515, one select() loop for all sockets
  server: select: listener readable, accept() fd 5 from 127.0.0.1:37110 (1 open)
  server: select: listener readable, accept() fd 9 from 127.0.0.1:37134 (2 open)
  server: select: listener readable, accept() fd 10 from 127.0.0.1:37126 (3 open)
  server: select: listener readable, accept() fd 11 from 127.0.0.1:37138 (4 open)
  server: select: fd 11 readable, echoed 18 bytes
  server: select: fd 5 readable, echoed 18 bytes
  server: select: fd 9 readable, echoed 18 bytes
  server: select: fd 10 readable, echoed 18 bytes
  server: select: fd 11 readable, echoed 18 bytes
  server: select: fd 5 readable, echoed 18 bytes
  server: select: fd 9 readable, echoed 18 bytes
  server: select: fd 10 readable, echoed 18 bytes
  server: select: fd 11 readable, echoed 18 bytes
  server: select: fd 5 readable, echoed 18 bytes
  server: select: fd 9 readable, echoed 18 bytes
  ... (5 more server events)
  client 0: 3/3 messages echoed correctly
  client 1: 3/3 messages echoed correctly
  client 2: 3/3 messages echoed correctly
  client 3: 3/3 messages echoed correctly
  connections served ... 4 of 4
  open at the same time  4
  bytes echoed ......... 216
  result ............... all clients served by one select() loop
```

## sctp [sim]  (RFC 9260)

SCTP common header (ports, verification tag, CRC32c) followed by chunks: INIT, INIT-ACK (with a State Cookie),
COOKIE-ECHO, COOKIE-ACK, DATA (TSN, stream id, SSN), SACK (cumulative TSN, gap blocks), and SHUTDOWN,
SHUTDOWN-ACK, SHUTDOWN-COMPLETE. The server keeps no state until the cookie comes back with a valid MAC. DATA from
different streams is ordered per stream, so a lost chunk delays only its own stream; the table compares with a single
ordered byte stream (TCP) where everything behind the loss waits. Control chunks are never lost in the
simulation, there is no congestion control (only SACK fast retransmit and a T3 timer), and `captures/sctp.pcap` is IP protocol 132.

`netproto sctp [--streams N] [--messages N] [--drop LIST|none] [--loss P] [--delay-ms N] [--trace] [--pcap PATH]`

```

== SCTP association (RFC 9260) ==
  streams / messages ... 3 / 12
  first DATA lost for .. message 1
[0.00 ms] client: sending INIT (verification tag 0 in the common header)
[20.04 ms] server: INIT received, replying INIT-ACK with a signed cookie, no state kept
[40.10 ms] client: INIT-ACK received (peer tag 0x5e6f7081, cookie 20 bytes), echoing the cookie
[60.15 ms] server: cookie MAC verified, association created, ESTABLISHED
[80.18 ms] client: COOKIE-ACK received, association ESTABLISHED
[128.28 ms] client: 3 SACK reports miss tsn 1001, fast retransmit
[168.37 ms] client: all DATA acknowledged, sending SHUTDOWN
[188.40 ms] server: SHUTDOWN received, replying SHUTDOWN-ACK
[208.43 ms] client: SHUTDOWN-ACK received, sending SHUTDOWN-COMPLETE, association closed
[228.46 ms] server: SHUTDOWN-COMPLETE received, association closed

== Delivery to the application (times in ms after the association came up) ==
  msg  stream  ssn  tsn   arrived  SCTP delivers  one TCP stream  SCTP gain
  ---  ------  ---  ----  -------  -------------  --------------  ---------
  0    0       0    1000  20.1     20.1           20.1            -
  1*   1       0    1001  68.2     68.2           68.2            -
  2    2       0    1002  24.1     24.1           68.2            44.1
  3    0       1    1003  26.1     26.1           68.2            42.1
  4    1       1    1004  28.1     68.2           68.2            -
  5    2       1    1005  30.1     30.1           68.2            38.1
  6    0       2    1006  32.1     32.1           68.2            36.1
  7    1       2    1007  34.1     68.2           68.2            -
  8    2       2    1008  36.1     36.1           68.2            32.1
  9    0       3    1009  38.1     38.1           68.2            30.1
  10   1       3    1010  40.1     68.2           68.2            -
  11   2       3    1011  42.1     42.1           68.2            26.1
  * = needed a retransmission. Within one stream order is kept (a later message waits for the
    lost one); other streams are delivered on arrival. One ordered stream makes everyone wait.

== Summary ==
  handshake ............ 4-way, cookie verified
  shutdown ............. 3-way, clean
  packets / lost ....... 32 / 1
  retransmissions ...... 1 (1 fast, 0 by timer)
  hol delay avoided .... 248.7 ms avoided by SCTP across all messages
  pcap ................. captures/sctp.pcap (32 packets, IP proto 132)
```
