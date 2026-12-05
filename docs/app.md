# Application layer (`netproto::app`)

Eight demos over real sockets on `127.0.0.1`. Every server binds an ephemeral port (or `--port N`),
every blocking call has a timeout, and by default server and client are two threads of one process, so one
command shows the whole dialogue. Lines starting with `C:` come from the client, `S:` from the server
(green and yellow on a terminal); `   # text` lines are commentary. For the line-based protocols the server
thread prints both directions, because it sees every command it receives and every reply it sends.

Build and run:

```
cmake -S . -B build -DNETPROTO_WERROR=ON && cmake --build build -j
./build/netproto list
./build/netproto dns            # or http, smtp, pop3, ftp, telnet, snmp, ssh
./build/test_app                # 23 unit and localhost end-to-end tests, about 1 s
```

Code layout: protocol code in `include/netproto/app/*.hpp` and `src/app/*.cpp`
(`net` = socket helpers and logging, `dns`, `http`, `mail` = base64/MIME/SMTP/POP3, `ftp`, `telnet`, `snmp`, `ssh`);
the demos are thin functions at the bottom of each file, registered in `src/app/register.cpp`.
Sample outputs below are copied from real runs (ports, dates and timestamps vary).

## dns - RFC 1035 (+ RFC 3596 for AAAA)

A DNS message is a 12-byte header (id, flags, four section counts) followed by question, answer, authority and
additional sections. Names are length-prefixed labels ending in a zero byte; a two-byte pointer (`11` + 14-bit
offset, e.g. `c0 0c`) lets a name reuse an earlier suffix, which is why the CNAME target `example.test` in the
sample costs 2 bytes. UDP messages are limited to 512 bytes; when an answer does not fit, the server sets the TC
bit and the client repeats the query over TCP, where each message has a 2-byte length prefix. Implemented
records: A, AAAA, NS, CNAME, MX.

Offline mode (default) starts a mini authoritative server for `example.test` on UDP and TCP (same port) and asks it
five questions: CNAME chasing with compression, MX with glue in the additional section, AAAA, NXDOMAIN, and a
40-address RRset that forces TC and the TCP retry.

```
./build/netproto dns
./build/netproto dns --server 1.1.1.1 --name example.com --type MX     # real query, UDP port 53
./build/netproto dns --server system --name example.com                 # first nameserver of /etc/resolv.conf
```

If the resolver cannot be reached the demo prints a message and exits 0. Tests never use the network.

```
== DNS (RFC 1035) ==
   # mini authoritative server for example.test on 127.0.0.1:49739 (UDP + TCP)

C: query www.example.test A (id 18945) over UDP
S: UDP reply id=18945 NOERROR, 2 answers, 64 bytes
  0000  4a 01 85 00 00 01 00 02  00 00 00 00 03 77 77 77  |J............www|
  0010  07 65 78 61 6d 70 6c 65  04 74 65 73 74 00 00 01  |.example.test...|
  0020  00 01 c0 0c 00 05 00 01  00 00 01 2c 00 02 c0 10  |...........,....|
  0030  c0 10 00 01 00 01 00 00  01 2c 00 04 c0 00 02 01  |.........,......|

;; opcode: QUERY, status: NOERROR, id: 18945
;; flags: qr aa rd; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
;www.example.test.	IN	A
;; ANSWER:
www.example.test.	300	IN	CNAME	example.test.
example.test.	300	IN	A	192.0.2.1

C: query example.test MX (id 18946) over UDP
S: UDP reply id=18946 NOERROR, 2 answers, 105 bytes
;; opcode: QUERY, status: NOERROR, id: 18946
;; flags: qr aa rd; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 2
;example.test.	IN	MX
;; ANSWER:
example.test.	300	IN	MX	10 mail.example.test.
example.test.	300	IN	MX	20 mail2.example.test.
;; ADDITIONAL:
mail.example.test.	300	IN	A	192.0.2.25
mail2.example.test.	300	IN	A	192.0.2.26
...
;big.example.test.	IN	A
;; ANSWER:
big.example.test.	60	IN	A	198.51.100.1
big.example.test.	60	IN	A	198.51.100.2
big.example.test.	60	IN	A	198.51.100.3
big.example.test.	60	IN	A	198.51.100.4
;; ... 36 more A records not shown

   # name compression: reply to www.example.test is 64 bytes compressed vs 104 uncompressed
```

Real mode with an unreachable resolver:

```
== DNS (RFC 1035) ==
   # real query to 127.0.0.1:9
No answer from 127.0.0.1:9 (no network or the resolver is unreachable). Nothing to show; exiting normally.
```

## http - RFC 9112 / RFC 9110

Request line, header lines, blank line, optional body (Content-Length). HTTP/1.1 connections persist, so the demo
sends five requests on one TCP connection; the last one carries `Connection: close`. HEAD returns the GET headers
without the body, an unknown path gives 404, a method other than GET/HEAD gives 405 with an `Allow` header, a path
containing `..` gives 400. By default the pages are in memory; `--root DIR` also serves files from a folder
(for example `--root docs`), and `--serve 30` runs only the server so you can use `curl -i`.

```
./build/netproto http
```

```
== HTTP/1.1 (RFC 9112) ==
   # server on 127.0.0.1:37839 (in-memory pages)

   # GET a page (one persistent connection for all requests)
C: GET / HTTP/1.1
C: Host: 127.0.0.1:37839
C: User-Agent: netproto-client/1.0
C: Accept: */*
   # server: GET / -> 200, 153-byte body, connection kept open
S: HTTP/1.1 200 OK
S: Date: Sat, 05 Dec 2026 12:20:30 GMT
S: Server: netproto/1.0
S: Content-Type: text/html; charset=utf-8
S: Content-Length: 153
S: Connection: keep-alive
   [body] <!doctype html>

   # HEAD: same headers, no body
C: HEAD /hello.txt HTTP/1.1
C: Host: 127.0.0.1:37839
C: User-Agent: netproto-client/1.0
C: Accept: */*
   # server: HEAD /hello.txt -> 200, 13-byte body (not sent for HEAD), connection kept open
S: HTTP/1.1 200 OK
S: Date: Sat, 05 Dec 2026 12:20:30 GMT
S: Server: netproto/1.0
S: Content-Type: text/plain; charset=utf-8
S: Content-Length: 13
S: Connection: keep-alive

   # GET a missing resource
C: GET /missing.html HTTP/1.1
C: Host: 127.0.0.1:37839
C: User-Agent: netproto-client/1.0
C: Accept: */*
   # server: GET /missing.html -> 404, 14-byte body, connection kept open
S: HTTP/1.1 404 Not Found
S: Date: Sat, 05 Dec 2026 12:20:30 GMT
S: Server: netproto/1.0
S: Content-Type: text/plain; charset=utf-8
...
```

## smtp - RFC 5321, MIME RFC 2045/2046, base64 RFC 4648

SMTP is a lock-step dialogue: commands (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`, `QUIT`) and numeric replies;
`250-` means more reply lines follow, `250 ` is the last. After `354` the message is sent as lines ending with
`.` alone; a content line that begins with `.` gets a second `.` (dot-stuffing), visible below as `..`. The client
builds a `multipart/mixed` message with a text part and a base64 attachment (76-character lines). The mail is stored in
an in-memory `Mailbox` that the POP3 server reads.

```
./build/netproto smtp
```

```
== SMTP (RFC 5321) + MIME (RFC 2045/2046) ==
   # server on 127.0.0.1:32835 (the server prints both sides of the dialogue)

S: 220 mail.example.test ESMTP netproto ready
C: EHLO client.example.test
S: 250-mail.example.test greets you
S: 250-SIZE 10485760
S: 250-8BITMIME
S: 250 HELP
C: MAIL FROM:<bob@example.test>
S: 250 2.1.0 sender ok
C: RCPT TO:<alice@example.test>
S: 250 2.1.5 recipient ok
C: DATA
S: 354 end data with <CRLF>.<CRLF>
C: From: bob@example.test
C: To: alice@example.test
C: Subject: Lab report with attachment
C: Date: Sat, 05 Dec 2026 12:20:30 +0000
C: MIME-Version: 1.0
C: Content-Type: multipart/mixed; boundary="=_netproto_boundary_01"
C: 
C: This is a multi-part message in MIME format.
C: --=_netproto_boundary_01
C: Content-Type: text/plain; charset=us-ascii
C: Content-Transfer-Encoding: 7bit
C: 
C: Hi Alice,
C: the report is attached.
C: ..
C: (That lone dot above is dot-stuffed on the wire.)
C: 
C: --=_netproto_boundary_01
C: Content-Type: application/octet-stream; name="report.bin"
C: Content-Transfer-Encoding: base64
C: Content-Disposition: attachment; filename="report.bin"
C: 
C: AAMGCQwPEhUYGx4hJCcqLTAzNjk8P0JFSEtOUVRXWl1gY2ZpbG9ydXh7foGEh4qNkJOWmZyfoqWo
C: q66xtLe6vcDDxsnMz9LV2Nve4eTn6u3w8/b5/P8CBQgL
C: --=_netproto_boundary_01--
S: 250 2.0.0 queued, 784 bytes
C: QUIT
S: 221 2.0.0 bye

  mailbox of alice ..... 1 message(s), 784 bytes
  attachment decoded ... report.bin, 90 bytes (base64 round trip ok)
```

## pop3 - RFC 1939 (plus an IMAP walkthrough, RFC 3501)

The demo first delivers two messages with the SMTP server (its dialogue is hidden here; run `smtp` to see it), then
opens a POP3 session: `USER`/`PASS` (the demo password is `secret`), `STAT`, `LIST`, `RETR` (a multi-line response ending in `.`,
also dot-stuffed), `DELE`. Deletions are applied at `QUIT` (update state), which the second session proves. The demo ends with an
annotated IMAP4rev1 command walkthrough as text; no IMAP server is implemented.

```
./build/netproto pop3
```

```
== POP3 (RFC 1939) fed by SMTP ==
   # step 1: SMTP delivery of two messages to alice@example.test (SMTP server on port 44667)
  alice's mailbox ...... 2 messages stored by the SMTP server

   # step 2: POP3 session (the server prints both sides); the password is 'secret'

S: +OK POP3 server ready
C: USER alice
S: +OK alice is a valid mailbox
C: PASS ******
S: +OK maildrop has 2 messages
C: STAT
S: +OK 2 993
C: LIST
S: +OK scan listing follows
S: 1 209
S: 2 784
S: .
C: RETR 1
S: +OK 209 octets
S: From: bob@example.test
S: To: alice@example.test
...
C: DELE 2
S: +OK message 2 marked for deletion
C: QUIT
S: +OK bye

   # step 3: second session after DELE + QUIT
S: +OK POP3 server ready
C: USER alice
S: +OK alice is a valid mailbox
C: PASS ******
S: +OK maildrop has 0 messages
C: STAT
S: +OK 0 0
C: LIST
S: +OK scan listing follows
S: .
C: QUIT
S: +OK bye
  first session ........ 2 messages retrieved and deleted
  second session ....... 0 messages left

== IMAP4rev1 (RFC 3501) walkthrough, text only ==
S: * OK IMAP4rev1 server ready
C: a1 LOGIN alice secret                 (a1 is the client-chosen tag; every reply to it carries a1)
S: a1 OK LOGIN completed
C: a2 SELECT INBOX                       (mailbox stays on the server, unlike POP3 download-and-delete)
S: * 2 EXISTS
S: * 0 RECENT
S: * FLAGS (\Seen \Answered \Flagged \Deleted \Draft)
S: a2 OK [READ-WRITE] SELECT completed
C: a3 FETCH 1 (FLAGS BODY[HEADER.FIELDS (FROM SUBJECT)])   (fetch only the parts you need)
S: * 1 FETCH (FLAGS () BODY[HEADER.FIELDS (FROM SUBJECT)] {58} ...)
S: a3 OK FETCH completed
C: a4 STORE 1 +FLAGS (\Seen)               (state such as read/unread is kept on the server)
S: * 1 FETCH (FLAGS (\Seen))
S: a4 OK STORE completed
C: a5 SEARCH UNSEEN
S: * SEARCH 2
S: a5 OK SEARCH completed
C: a6 LOGOUT
S: * BYE IMAP4rev1 server logging out
S: a6 OK LOGOUT completed
```

## ftp - RFC 959

Two connections: a control connection with text commands and three-digit replies, and a new data connection for each
transfer. In passive mode the client sends `PASV`, the server opens a listening port and answers
`227 Entering Passive Mode (127,0,0,1,p1,p2)` (port = p1 x 256 + p2), the client connects there and then sends
`LIST`, `RETR` or `STOR`. The server serves a temporary sandbox directory created for the run (`/tmp/netproto-ftp-XXXXXX`, removed
afterwards) and refuses paths that leave it.

```
./build/netproto ftp
```

```
== FTP (RFC 959) ==
   # server on 127.0.0.1:36891, sandbox /tmp/netproto-ftp-CSFpPu
S: 220 netproto FTP ready
C: USER student
S: 331 password required for student
C: PASS ******
S: 230 logged in
C: PWD
S: 257 "/" is the current directory

   # passive-mode directory listing (PASV, new data connection, LIST)
C: PASV
S: 227 Entering Passive Mode (127,0,0,1,152,135)
C: LIST
S: 150 opening data connection for listing
S: 226 transfer complete
-rw-r--r-- 1 ftp ftp       28 Dec 05 17:50 hello.txt
-rw-r--r-- 1 ftp ftp       55 Dec 05 17:50 readme.txt

   # download hello.txt (RETR)
C: PASV
S: 227 Entering Passive Mode (127,0,0,1,182,145)
C: RETR hello.txt
S: 150 sending 28 bytes
S: 226 transfer complete
   [data] Hello from the FTP sandbox.

   # upload upload.txt (STOR) and list again
C: PASV
S: 227 Entering Passive Mode (127,0,0,1,147,97)
C: STOR upload.txt
S: 150 ready to receive
S: 226 stored 28 bytes
C: PASV
S: 227 Entering Passive Mode (127,0,0,1,161,183)
C: LIST
S: 150 opening data connection for listing
S: 226 transfer complete
-rw-r--r-- 1 ftp ftp       28 Dec 05 17:50 hello.txt
-rw-r--r-- 1 ftp ftp       28 Dec 05 17:50 upload.txt
-rw-r--r-- 1 ftp ftp       55 Dec 05 17:50 readme.txt

   # missing file and a path that tries to leave the sandbox
C: RETR missing.txt
S: 550 file not found
C: CWD ../..
S: 550 no such directory
C: QUIT
S: 221 goodbye
```

## telnet - RFC 854, 855, 857, 858

Telnet is a Network Virtual Terminal: ASCII text with CR LF line ends plus in-band commands introduced by `IAC` (255).
`WILL x` / `WONT x` announce what the sender will do, `DO x` / `DONT x` ask the peer; anything not understood is refused,
so old and new implementations interoperate. Here the server offers `ECHO` and `SUPPRESS-GO-AHEAD` and probes
`TERMINAL-TYPE`; the scripted client accepts the first two and refuses the third. A data byte 255 is escaped as `ff ff`.
The tiny shell understands `help`, `echo`, `date`, `whoami` and `quit`.

```
./build/netproto telnet
```

```
== Telnet / NVT (RFC 854-858) ==
   # server on 127.0.0.1:42179; lines show raw option bytes in hex

   # negotiation: the server offers ECHO and SGA, probes TERMINAL-TYPE; the client accepts what it understands
S: ff fb 01   IAC WILL ECHO
S: ff fb 03   IAC WILL SUPPRESS-GO-AHEAD
S: ff fd 18   IAC DO TERMINAL-TYPE
S: "netproto telnet server\r\nnvt> "
C: ff fd 01   IAC DO ECHO
C: ff fd 03   IAC DO SUPPRESS-GO-AHEAD
C: ff fc 18   IAC WONT TERMINAL-TYPE

   # data phase: client types lines, the server echoes each character and runs the command
C: "help"
S: "\r\ncommands: echo TEXT, date, whoami, help, quit\r\nnvt> "
   # the data byte 0xff is sent as ff ff (IAC IAC) on the wire: 65 63 68 6f 20 63 61 66 ff ff 20 6f 6b 0d ...
C: "echo caf\xff ok"
S: "\r\ncaf\xff ok\r\nnvt> "
C: "date"
S: "\r\nSat Dec 05 12:20:31 UTC 2026\r\nnvt> "
C: "frobnicate"
S: "\r\nfrobnicate: command not found\r\nnvt> "
C: "quit"
S: "\r\nbye"
```

## snmp - RFC 1157 (SNMPv1), ASN.1 BER

Every SNMP value is a BER TLV (tag, length, value). A message is `SEQUENCE { version, community, PDU }`; the PDU tag selects the operation
(`a0` GetRequest, `a1` GetNextRequest, `a2` GetResponse). OIDs pack the first two arcs as `40*a+b`
(`1.3` -> `2b`) and later arcs in base 128, so `1.3.6.1.2.1.1.1.0` is `06 08 2b 06 01 02 01 01 01 00`. The simulated agent
(community `public`) holds sysDescr, sysObjectID, sysUpTime (fixed value so output is reproducible), sysName and ifNumber.
Unknown OIDs give `noSuchName` with the 1-based index of the failing binding, and a GetNext past the last object does too;
a wrong community gets no answer, as SNMPv1 requires.

```
./build/netproto snmp
```

```
== SNMPv1 (RFC 1157, BER) ==
   # simulated agent on 127.0.0.1:42531, community "public"

C: GetRequest request-id=1000 community="public" error-status=noError error-index=0
C:     1.3.6.1.2.1.1.1.0 = NULL
   # request BER (41 bytes): 30=SEQUENCE a0=GetRequest 06=OID 05=NULL
  0000  30 27 02 01 00 04 06 70  75 62 6c 69 63 a0 1a 02  |0'.....public...|
  0010  02 03 e8 02 01 00 02 01  00 30 0e 30 0c 06 08 2b  |.........0.0...+|
  0020  06 01 02 01 01 01 00 05  00                       |.........|

S: GetResponse request-id=1000 community="public" error-status=noError error-index=0
S:     1.3.6.1.2.1.1.1.0 = STRING: "netproto simulated agent, Linux x86_64"
   # response BER (79 bytes): a2=GetResponse 04=OCTET STRING
  0000  30 4d 02 01 00 04 06 70  75 62 6c 69 63 a2 40 02  |0M.....public.@.|
  0010  02 03 e8 02 01 00 02 01  00 30 34 30 32 06 08 2b  |.........0402..+|
  0020  06 01 02 01 01 01 00 04  26 6e 65 74 70 72 6f 74  |........&netprot|
  0030  6f 20 73 69 6d 75 6c 61  74 65 64 20 61 67 65 6e  |o simulated agen|
  0040  74 2c 20 4c 69 6e 75 78  20 78 38 36 5f 36 34     |t, Linux x86_64|


C: GetRequest request-id=1001 community="public" error-status=noError error-index=0
C:     1.3.6.1.2.1.1.5.0 = NULL
S: GetResponse request-id=1001 community="public" error-status=noError error-index=0
S:     1.3.6.1.2.1.1.5.0 = STRING: "netproto-host"

C: GetRequest request-id=1002 community="public" error-status=noError error-index=0
C:     1.3.6.1.2.1.1.3.0 = NULL
S: GetResponse request-id=1002 community="public" error-status=noError error-index=0
S:     1.3.6.1.2.1.1.3.0 = Timeticks: (123456) 0:20:34.56

C: GetRequest request-id=1003 community="public" error-status=noError error-index=0
C:     1.3.6.1.2.1.2.1.0 = NULL
S: GetResponse request-id=1003 community="public" error-status=noError error-index=0
S:     1.3.6.1.2.1.2.1.0 = INTEGER: 2

C: GetRequest request-id=1004 community="public" error-status=noError error-index=0
...
```

## ssh - RFC 4250-4254 (not implemented from scratch)

SSH is explained rather than implemented. Its security rests on a key exchange (Diffie-Hellman or curve25519),
host-key signatures, symmetric ciphers and MACs. Hand-written cryptography is easy to get subtly wrong and
would hide the protocol under number theory, so a real implementation should use a vetted library (OpenSSH, libssh,
libsodium). What is plain and therefore implemented here:

* the version exchange line `SSH-2.0-software comments` (parser in `ssh.cpp`),
* the binary packet layout before encryption (`packet_length`, `padding_length`, payload, padding of at least 4 bytes, total a
  multiple of the block size),
* a banner grab: with `--host H --port P` the demo connects (2 s timeout), prints the server's banner, sends its own and closes.

The phases the demo prints: (1) version exchange, (2) `KEXINIT` algorithm negotiation (message 20), (3) key exchange
(`KEX_ECDH_INIT` 30 / `REPLY` 31, host key and signature over the exchange hash), (4) `NEWKEYS` (21), after which everything is encrypted, (5) `ssh-userauth`
service request and user authentication (messages 50-52, RFC 4252), (6) the connection protocol (RFC 4254): channels
opened with `CHANNEL_OPEN` (90), requests such as `pty-req` and `shell` (98), data in `CHANNEL_DATA` (94) under window flow control.

```
./build/netproto ssh
./build/netproto ssh --host 127.0.0.1 --port 22
```

```
== SSH-2 (RFC 4251-4254) - annotated walkthrough ==
SSH is explained, not implemented: its key exchange and ciphers need real cryptography.

1. Version exchange (plain text, RFC 4253 4.2)
   C: SSH-2.0-netproto_1.0\r\n
   S: SSH-2.0-OpenSSH_9.6 Ubuntu\r\n   both sides learn the peer's protocol version and software
2. Algorithm negotiation: SSH_MSG_KEXINIT (20)
   C: KEXINIT cookie[16] kex=curve25519-sha256 hostkey=ssh-ed25519 enc=chacha20-poly1305 mac=- comp=none
   S: KEXINIT (same structure); first match in the client's list wins for each category
3. Key exchange: SSH_MSG_KEX_ECDH_INIT (30) / REPLY (31)
   C: ephemeral public key Q_C
   S: host key K_S, ephemeral key Q_S, signature over the exchange hash H  -> client checks K_S against known_hosts
4. SSH_MSG_NEWKEYS (21)
   C: NEWKEYS
   S: NEWKEYS   from here every packet is encrypted and authenticated (keys derived from K and H)
5. Service + user authentication (RFC 4252)
   C: SERVICE_REQUEST ssh-userauth (5) ; USERAUTH_REQUEST (50) user, method publickey/password
   S: SERVICE_ACCEPT (6) ; USERAUTH_FAILURE (51) with the methods that may continue, or USERAUTH_SUCCESS (52)
6. Connection protocol: channels (RFC 4254)
   C: CHANNEL_OPEN session (90) ; CHANNEL_REQUEST pty-req, exec/shell (98)
   S: CHANNEL_OPEN_CONFIRMATION (91) ; CHANNEL_DATA (94) both ways ; CHANNEL_EOF/CLOSE (96/97) with window flow control


== Real part 1: the binary packet layout (before encryption) ==
  payload .............. 0x15 = 21 (SSH_MSG_NEWKEYS)
  packet_length ........ 12  (padding_length + payload + padding)
  padding_length ....... 10  (total 16 bytes, multiple of 8, >= 4 padding)
  0000  00 00 00 0c 0a 15 00 00  00 00 00 00 00 00 00 00  |................|


Real part 2 skipped: give --host H --port P to read a server's version banner.
```
