# DNS gateway encrypted transports

Scope: DoT, DoH and DoQ of the Go connectivity layer (`go/pfb_core/dns`, issue #3513), the certificate they serve,
how a client address is decided on each, and what a front end such as HAProxy can and cannot do for them. Load when:
changing `tlsconfig.go`, `dot.go`, `doh.go`, `doq.go`, `pfb_doq_probe`, or putting a front end in front of the gateway.

Since issue #4303 the gateway runs inside `pfb-core` and has no command line: where this page names a flag (`--dot-listen`,
`--dns-name`, `--ddr`, ...), read the field of Core's configuration it became (`dnsConfigOf()`, `go/pfb_core/pfb_dns_config.go`), set from
Core's settings and the platform data. Core's API serves the applied status (`GetDNSStatus`, issue #4459); the gateway has no
control socket, and Core applies a changed configuration in its own process.

Every query is attributed to the accepted listener as TCP, UDP, DoT, DoH or DoQ, independently of the upstream
UDP exchange or TCP fallback. DoH client attribution still follows the trusted-proxy rules below; a proxy header
does not change the listener transport. Only UDP clients have the decider's UDP answer-size limit.

## Certificate

DoT, DoH and DoQ serve the certificate selected on **DNS > General** (`dns/pfb_dns_sslcertref`): the certificate, the CAs after it nearest first, then its private key,
as one PEM text. The gateway reads neither `config.xml` nor the certificate file: with the Outpost, as on pfSense, the Outpost hands it
the file's content. Where Core starts without `--jobs-fd` (issues #4740, #4759) it binds the sockets and reads the file that `--dns-tls-pem` names itself
([core-api-protocol.md](core-api-protocol.md)), and the two items below do not apply.

- **The file** is `/var/etc/pfb_dns/tls.pem` (the Outpost's `--tls-pem` in Core's rc script). pfBlockerNG writes it
  (`pfb_dns_proxy_certificate_export()`, see `architecture-notes.md`): mode 0600 in a directory of mode 0700, both root's, outside
  the Unbound chroot, with the `dns/pfb_dns_sslcertref` certificate, the chain its `caref` leads to (a missing CA or a loop ends it), and a
  key that is neither encrypted nor another certificate's; it replaces the file by rename, when the certificate changed, at every
  apply, at every cron tick (15 minutes) and at a start that finds no file. The DoT port is `--dot-port`, from
  `dns_shared/pfb_dns_dot_port` (853 by default). PKCS#8, PKCS#1 and SEC1 keys load; an encrypted key is refused (a daemon cannot be
  asked for a passphrase).
- **The handover, with the Outpost.** The Outpost runs as root and reads the file whenever it hands Core pfB-DNS's sockets (`listeners`,
  `listeners-up`; `go/pfb_outpost/listeners.go`) while DoT, DoH or DoQ is wanted, bound or refused (a refused port is not
  reported as a missing certificate): at Core's start and at every reconcile, which
  the apply's `SettingsChanged` and the cron tick's `PlatformChanged` make. The content (at most 64 KiB) goes in the reply's `cert`;
  a file that cannot be read goes as `certErr`, the reason, which the Outpost logs once per reason
  (`TLS certificate not handed over: <reason>`). Core does not open the file then, so the key is not readable by the user of
  a network-facing daemon (nor by Unbound's user, which is why the file is no longer in the chroot). A reconcile whose content is
  the one served changes nothing.

When a TLS transport is requested and no usable certificate is handed over at start, the reason is logged once
(`TLS certificate not loaded: <reason>; DoT, DoH and DoQ handshakes fail until a usable one is handed over`), the TLS listeners are
bound with no certificate (a handshake fails with `no TLS certificate is loaded`), plain UDP and TCP keep serving (a broken
certificate must not crash-loop the only :53 listener), and the first usable certificate handed over is served by the listeners that
were there all along, with no restart: the next apply or cron tick hands it over (the start has PHP write a missing file first).
Until then the status lists `tls_certificate` in `degraded`. A renewal that does not parse, or whose key is not the certificate's,
changes nothing and logs `TLS certificate not replaced: <reason>; keeping the previous one`; one that does logs
`TLS certificate replaced` and is served from the next handshake on.

### Applied status

- **Applied status** (issues #3845, #4459). Core's `GetDNSStatus` carries it as `status` while pfB-DNS serves, `null` otherwise
  ([core-api-protocol.md](core-api-protocol.md), "GetDNSStatus"). Version 1 includes:
  - `version`, `pid` (Core's) and `ready`: runtime identity and frontend readiness.
  - Optional `upstream`: the canonical numeric applied endpoint. Supported forms are package-generated loopback endpoints
    and the prior readiness check's unscoped numeric IP forms (including bracketed IPv4), with a raw port of one to five
    ASCII digits in the range 1–65535. Leading zeros normalize. Hostnames, scoped IPv6 and unsupported port spellings omit
    this field without invalidating the rest of the snapshot. PHP upstream readiness is then false; no name resolution,
    text passthrough or configuration fallback is attempted.
  - `dns_name` and `name_answers`: the applied name and each local address's `a`/`aaaa` arrays. An owned empty pair means
    NODATA; an address missing from the map is forwarded.
  - `listeners`: each `kind`, `address`, `state` (`listening` or `refused`) and `reason`.
  - `ddr` and `advertisements`: applied DDR enablement and each local address's `records` and `additional` addresses.
    Records carry `priority`, `target`, `alpn`, `port`, `hint` and `path`, converted from the same designation builder
    that answers DNS queries, including its certificate and actual-listener checks.
  - `degraded` (issue #3848): always present, `[]` when nothing is lost (a gateway older than the field sends none). A row is
    `part` and `reason` (one line, no control characters, at most 300 bytes), with `reasonCode` and `reasonParams` when the
    reason has a code (issue #6462, [core-api-protocol.md](core-api-protocol.md#the-code-of-a-reason)). The parts, in the order the rows come, each at
    most once:
    - `dnsbl`: the DNSBL is not the one the last Update built. No snapshot was written yet, so every query is forwarded
      (`No DNSBL snapshot -- DNSBL not loaded: …`); the current one does not load and the one before it is served
      (`The previous DNSBL snapshot is served until the next Update: …`); neither loads, or Core's settings could not be read, and clients
      get SERVFAIL (`No DNSBL snapshot -- clients get SERVFAIL until the next Update: …`, `No DNSBL settings from Core -- clients get …`;
      issue #4986). The next Update's snapshot ends each without a restart. A reload that fails after a good load keeps the last good lists and
      lists nothing.
    - `dnsbl_settings`: Core's settings could not be read: at a start clients get SERVFAIL, at a later change the settings served stay.
    - `dns_name`: the DNS name or its answers cannot be used: no DNS name answers, and no DDR (see DNS name).
    - `ddr`: DDR is off although it was asked for (see DDR).
    - `tls_certificate`: no usable certificate; DoT, DoH and DoQ handshakes fail until one is handed over.
    - `statistics`: a statistics database (`pfb_py_resolver.sqlite` or `pfb_py_dnsbl.sqlite`) could not be opened; nothing is counted in it.

  The existing serial control handler builds the snapshot between mutations, off the DNS query path. No certificate,
  private key or configuration blob is returned. The same root peer credential and filesystem permissions apply.
  PHP validates the version, complete response and runtime identity against the live gateway's ready marker.
  Unknown, malformed, oversized or unavailable status is unavailable, never a saved-setting fallback.
  One response supplies the page or widget refresh; readiness still independently requires the live Unbound PID to
  own TCP and UDP sockets on the reported upstream. Advertised state does not prove client reachability or TLS trust.
  The update pass and cron tick confirm their own starts/restarts. An existing gateway stays running when status
  reads fail or the Resolver backend is down; existing startup diagnostics still run, and no pass gives the Resolver back
  (owner decisions, 2026-11-11). A dead Unbound makes **Service** say `Resolver backend not answering: <why>` and is a problem
  of the startup notice ([#3848](https://github.com/pfBlockerNG/pfBlockerNG/issues/3848)).
  Another process on Unbound's loopback port pair is moved off by moving the pair to a free one, and when no move is possible the gateway
  is stopped instead of forwarding to it: see "Unbound's backend ports" in `architecture-notes.md`. An actual start/restart still waits for serving
  readiness, also under a package operation, and reports a start that does not serve without restoring the Resolver.
  Rare IPv4-compatible (`::/96`), mapped and equivalent-spelling normalization is deferred to
  [#3849](https://github.com/pfBlockerNG/pfBlockerNG/issues/3849). Existing exact-spelling acceptance/refusal is retained;
  this status change does not introduce a new address codec.

A renewal needs no restart. Every TLS config of the three transports takes its certificate from `GetCertificate`, an atomic
pointer the reconcile replaces: no handshake fails and no connection is touched: an open DoT, DoH or DoQ connection keeps the
certificate it was set up with and goes on answering, and a gateway that nobody connects to does nothing at all.

pfBlockerNG's side (`pfb_dns_proxy_certificate_refresh()`, called by every `pfb_core_service()` and by the cron tick) only writes
the file; a certificate that cannot be written is one notice per distinct reason (`pfBlockerNG DNS Proxy certificate`), and the
file keeps the certificate it has.

Pinned by `ctl_status_test.go` (the applied status), `go/pfb_core/dns_status_api_test.go` (`GetDNSStatus`),
`starting_pid_test.go` (`starting pid` first), `tls_reload_test.go` (a gateway serving all three transports through a rotation the
reconcile hands over, a refused renewal and a rotation under load: no failed handshake, no unanswered query), `tlsconfig_test.go`,
`go/pfb_outpost/listeners_cert_test.go` (what the Outpost hands over: the content, an unreadable or oversized file, no TLS socket),
`tests/dns_proxy/test_gateway_e2e.py` (the real binary over every TLS transport) and, for the PHP side, `DnsProxyCertificateExportTest`.

**Not done, tracked as follow-up #3525: the chroot.** The gateway does not `chroot(2)` after the privilege drop. What keeps the
key from the unprivileged gateway here is that the file is root's alone and the Outpost reads it; confining the daemon to a
directory is a separate hardening and is not part of this change.

## Listeners

| Transport | Flags (fields of Core's configuration) | Socket | TLS | Cap |
|---|---|---|---|---|
| DoT | `--dot-listen`, `--dot-listen-853` (repeatable), `--dot-port` (853) | TCP | 1.2+ | 128 connections, shared with plain TCP, checked at accept before the handshake; handshake 10 s; 32 queries in flight per connection; 512 queries in flight, shared with plain TCP (over it: the query waits) |
| DoH | `--doh-listen` (repeatable), `--doh-listen-443` (repeatable), `--doh-port` (4443), `--doh-trusted` (repeatable) | TCP, HTTP/1.1 and HTTP/2 (ALPN `h2`, `http/1.1`) | 1.2+ | 128 connections of their own, closed at accept; read-header 10 s, idle 30 s, 32 streams per connection, 16 KiB of request headers (over it: 431); 512 queries in flight, shared with DoQ and apart from UDP's (over it: the query waits) |
| DoQ | `--doq-listen`, `--doq-listen-853` (repeatable), `--doq-port` (853) | UDP, ALPN `doq` | 1.3 | 128 connections of their own, admitted before the handshake (the 129th, and an address the ACL denies, are refused with `CONNECTION_REFUSED`); 32 streams, idle `max(30 s, 2*timeout+grace)` (the query budget, so an in-flight query is not cut off, unless the client asked for a shorter timeout) and no keepalive, and closed after 30 s with no stream open, however many PINGs its client sends; receive window one message (65535 bytes) per stream and 32 messages per connection; 512 queries in flight, shared with DoH (over it: the query waits) |

A listener that cannot be bound is logged and skipped. Every start logs `starting pid <pid>` first (before any bind error), so
that a reader of the log finds where a start begins; then, before `ready upstream`, the readiness lines in the order udp+tcp,
dot, doh, doq: `listening dot|doh|doq <host>:<port>`; an IPv6 address is bracketed (`[::1]:853`).
These lines are for people reading the log: nothing parses them for listener state, which applied status answers.

The repeatable fixed-port lists `--listen-53 ADDR`, `--dot-listen-853 ADDR`, `--doh-listen-443 ADDR` and
`--doq-listen-853 ADDR` bind only their named kind on the named standard port (#3699). ADDR is an IP address without a zone;
mapped IPv4 forms follow existing normalization. A fixed list may be the only list enabling its transport. Ordinary and fixed
lists that resolve to the same endpoint bind it once. Bind failures retain the existing per-kind refusal reporting.
pfBlockerNG uses these lists for automatically created Resolver VIPs and excludes those VIPs from ordinary configured-port lists:
they do not also serve custom ports. Administrator-managed VIPs remain ordinary configured-port addresses. DDR follows actual
bound listeners, so a managed DoH VIP advertises 443 without an explicit advertisement override.

Core always adds `127.0.0.1` and `::1` to the
DoT, DoH and DoQ listen lists, next to the interfaces' addresses, so a local HAProxy has a stable backend; the DoT,
DoH and DoQ ports are their own, so nothing collides with the plain DNS listeners there.

## Configurable limits

The caps below and in the table above are defaults. DNS > General, Advanced Settings, changes these (#5728):

| Setting (stored under `dns/`) | Limits | Default | Range |
|---|---|---|---|
| `pfb_dns_max_udp_queries` | UDP queries in flight | 512 | 16 to 4096 |
| `pfb_dns_max_tcp_queries` | TCP and DoT queries in flight, together | 512 | 16 to 4096 |
| `pfb_dns_max_doh_doq_queries` | DoH and DoQ queries in flight, together | 512 | 16 to 4096 |
| `pfb_dns_max_tcp_conns` | TCP and DoT connections, together | 128 | 8 to 1024 |
| `pfb_dns_max_doh_conns` | DoH connections | 128 | 8 to 1024 |
| `pfb_dns_max_doq_conns` | DoQ connections | 128 | 8 to 1024 |
| `pfb_dns_max_conn_queries` | queries in flight on one TCP or DoT connection; streams of one DoH or DoQ connection | 32 | 1 to 100 |
| `pfb_dns_idle_timeout` | seconds an idle connection is kept, and a client may take to take a reply (for DoH see "DoH details"); a new DoH connection that sends no request over HTTP/1.1 is closed after 10 s whatever the setting; the least is longer than a TLS handshake (10 s) or a query (11 s) may take | 30 | 15 to 300 |

They are node-local. Core clamps nothing: the page refuses a value out of range, and the settings adapter clamps a hand edit of
config.xml. A changed limit restarts pfB-DNS, as a changed listener does. The handshake limits, the DoH header cap, the
message size and the wait for an upstream are fixed. The rest of this document uses the defaults.

With pfB-ZTA (#5744), a UDP reply that waits for its pinhole, 250 ms at most, counts as a query in flight too.

## One address and the caps

The caps in the table are global, and one client address may hold the whole of each (#5245). No budget has a share per
address. A share refused many devices behind one NAT address, a DoH proxy not in `--doh-trusted`, or one busy host while
the gateway still had room; and against a client that rotates its source address (many /128s of one /64, spoofed UDP
sources) it bounded nothing, because each address had a share of its own.

What bounds one client is the limit per connection (32 queries in flight on a TCP or DoT connection, 32 streams on a DoH
or DoQ connection) and the global caps. Over a cap, a UDP query that needs the decider is dropped (one the ACL refuses
still gets its REFUSED), a new connection is refused (TCP, DoT and DoH: closed at accept; DoQ: refused before the
handshake, with `CONNECTION_REFUSED` unless quic-go's queue of refusals is full, when the packet is dropped), and a query
on an accepted connection waits (see "Waiting for a slot"). Nothing already accepted is evicted to make room: a newcomer
is refused, and the queries already admitted keep their slots.

Known limit: one address can hold a whole cap for as long as it keeps it in use: all 128 TCP and DoT connections (plain
TCP and DoT count together), all 128 DoH or all 128 DoQ connections, or all 512 UDP queries in flight. Other clients' new
connections are then refused, or their UDP queries dropped, until it lets go. Connections it leaves idle close on their
own (30 s on TCP, DoT and DoH; DoQ 30 s after it connected or its last stream ended, whatever packets its client sends,
or sooner when a client that asked for a shorter QUIC idle timeout goes silent), but one that sends a query now and then
is kept.

## Waiting for a slot

TCP, DoT, DoH and DoQ queries that find their transport's budget of 512 in flight used up wait for a slot; UDP queries
are dropped, because a UDP client retries on its own and a dropped datagram costs nothing. TCP and DoT share one budget
of 512, DoH and DoQ another. Nothing in RFC 7766, 7858, 8484 or 9250 asks a server to refuse a query it cannot run yet;
Knot Resolver, BIND and PowerDNS Recursor stop reading a connection at their limit, which is waiting by another name.

A query waits within its own whole-query limit (`2*timeout+grace`, 11 s by default), and the wait counts against it:
a query that waited 4 s has 7 s left to be decided and forwarded. One that is still waiting when its limit ends gets a
SERVFAIL (TCP, DoT, DoQ) or 503 with `Retry-After: 1` (DoH; RFC 8484 4.2.1 has a client treat a non-2xx status like any
HTTP client, so an overloaded gateway is not a SERVFAIL body). A DoH or DoQ query whose client goes away while it
waits stops waiting at once; it held no slot. A TCP or DoT connection is not read while its query waits, so it learns
that its client went away only when the wait ends: the query then runs, or gets its SERVFAIL, for nobody, and so do
the queries the client sent before it left, one after another, until a reply cannot be written. For the same reason a
live client's next query on that connection is read, and starts its own limit, only when the wait ends: two queries
sent together can take two whole limits (about 22 s) before the second is answered. This happens only while the
budget is full. The first wait of a burst is logged (`512 <what> in flight: new ones wait for a
slot`) and the log re-arms once nothing is in flight.

The stream and pipelining limits per connection stay: they bound what one connection can make the gateway read and
hold, while the budget bounds what all of them run at once.

## Memory

The limits aim at about 1 GB for queries in flight under load with ordinary queries, and about 1.5 GB at the hostile
worst case, below CoreDNS's defaults (DoH 250 streams, DoQ
256 streams, 200 connections, quic-go's 6 MB stream and 15 MB connection windows).

Measured on Linux loopback (Go 1.27.5), 64 queries held at the decider, client side included, bytes per query:

| Query size | TCP | DoT | DoH | DoQ |
|---|---|---|---|---|
| 64 bytes | 9,600 | 25,728 | 71,552 | 16,640 |
| 65,000 bytes | 74,496 | 78,848 | 162,560 | 88,960 |

A running query costs about 230 to 290 KB at worst once its reply and the upstream buffer are added. A TCP or DoT
connection waits for a slot before it reads its next query, so it holds at most one waiting query and leaves the rest
unread in the kernel: the 128 connections hold 512 running queries (about 0.15 GB) and 128 waiting ones (about 0.01 GB).
A DoH or DoQ stream is read before it waits, so a waiting query holds what its transport read: at most one message,
about 90 KB on DoQ, and on DoH also up to 16 KiB of headers, about 180 KB. DoH and DoQ have 128 connections each at 32
streams, so they hold 512 running (about 0.15 GB) and up to 7,680 waiting (at most about 1.06 GB, with 4,096 of them on
DoH). UDP's 512 running queries add about 0.15 GB. Every budget full at once, with every query of the largest size and
every DoH request at the header cap, comes to about 1.5 GB; with queries of an ordinary size (under 1 KB, about 72 KB
per waiting DoH query and 17 KB per DoQ one) the waiting ones hold about 0.35 GB and the whole stays under 1 GB.

A DoH or DoQ query gives its slot back once its answer is ready, before the reply is written, so a reply waiting for a
client that reads it slowly holds no slot. This is deliberate: a client that does not read its replies does not keep
other clients' queries waiting for a slot. Its waiting replies still hold their streams, so the clients that a front
end multiplexes onto one HTTP/2 connection share that connection's 32. Such replies are bounded by the stream caps instead: 8,192 streams, each reply at most
64 KiB, about 0.5 GB, held by streams that would otherwise hold waiting queries. Replies are larger than ordinary
queries, so slow readers can take the gateway over the ordinary figures above for as long as their writes wait: at most
the DoH write timeout (see "DoH details"), or DoQ's write deadline, the 30 s idle timeout. The 4.0 gateway takes the
other side of this trade: there a reply keeps its slot until it is written.

HTTP/2 recommends a stream limit of at least 100 (RFC 9113 6.5.2, "so as to not unnecessarily limit parallelism"). DoH
takes 32 instead, as DoT and DoQ do, so that the three transports hold the same and the memory bound above holds; a
client that needs more opens another connection.

The 16 KiB header cap bounds what a waiting DoH request holds; Go's default is 1 MiB, which would let 7,680 waiting
requests hold several GB. A GET carries its query in the URL, so a GET of a query over about 12 KB (HTTP/2) or 15 KB
(HTTP/1.1) is refused with 431; POST carries up to 65535 bytes. Real queries are under 1 KB.

The figures above are for the default limits. They grow with the settings: running queries with the three query limits, and
waiting DoH and DoQ queries with connections times queries per connection. With every setting at the top of its range, the
hostile worst case is tens of GB (up to 204,800 DoH and DoQ streams), more than a firewall has; nothing else bounds it.

## TCP and DoT connections

One connection carries up to 32 queries at once (RFC 7766 6.2.1.1: a server SHOULD process them concurrently and MAY
answer out of order). Each is decided and forwarded on its own and its reply is written when it is ready, so replies
can come in another order than the queries. At 32 the connection is not read until one query is answered: TCP's flow
control pushes back, and nothing already accepted is dropped.

Each query also takes a slot of the 512 that all TCP and DoT connections share; over it, the query waits (see "Waiting
for a slot"). A client that sends everything on one connection, as a DoT stub resolver does, therefore needs 32 slow
names at once, not 4, to hold up its other queries (issue #5174).

Unbound is asked over UDP first, as for a DoH or DoQ client: a PROXYv2 header for UDP naming the client, one datagram
exchange. Unbound counts every TCP connection against its few TCP slots (`incoming-num-tcp`, 10 per thread by default
in pfSense), so clients that ask small names open none. Only a reply with TC set is asked again over TCP, on one of the
connection's own Unbound TCP connections, at most 4 of them (further retries wait for one): opened behind a TCP PROXYv2
header naming the same client, kept for that client's next truncated answer, used for one exchange at a time; a connection that fails or times out is closed and
never reused. The client gets the whole TCP answer. The one consequence: a client that a custom `allow_cookie` ACL
covers (the pfSense GUI does not offer it) is refused over UDP, where a native Unbound would answer it over TCP. DoH and
DoQ clients already behave this way.

A client that closes its sending side between two frames (a FIN, or a TLS close_notify) is still owed every answer: the
queries it sent are decided and answered, then the connection is closed. A read that hits the idle timeout does the same:
a query still in flight runs to its own budget and is answered, then the connection is closed; with nothing in flight the
connection is closed at once. Any other end of the client's stream (a reset, an end inside a frame) and a reply that
cannot be written abandon what is in flight and free the slot. A connection at its limit is not read, so it learns of
such an end when one of them finishes (at most one whole-query limit).

A DoT connection ends with a TLS close_notify (RFC 8446 6.1) whatever ends it: the idle timeout, a failed write, the
gateway stopping, or an ACL deny. A client that does not take it is cut off at the TCP level after 250 ms.

## Stopping

SIGTERM, SIGINT and SIGHUP stop the gateway the same way: the listeners are closed and what is in flight is
cancelled. A stop the settings ask for is reported by `GetDNSStatus` as the outcome `stopped`. A query still being decided is answered SERVFAIL, built by the gateway; the reply Unbound
sends later is never relayed, because the decider did not approve it. TCP and DoT clients get that answer and then the
close; a DoH connection is closed by its own serving goroutine once its listener is closed, and one whose client holds
that close up by not reading its TLS close alert is cut at the TCP level with the other client connections still open
after 500 ms. DoQ connections, accepted or still handshaking, are ended on the
wire before the UDP socket goes: an accepted one with a CONNECTION_CLOSE and `DOQ_NO_ERROR`, one still handshaking with
`CONNECTION_REFUSED` (quic-go's `Transport.Close` and `Listener.Close` send neither for an accepted connection, which
would stay open at the client until its 30 s idle timeout); that wait is bounded by 500 ms. The gateway waits for its
goroutines, DoH requests being served included, for 500 ms; the client connections still open then are closed, and
after another 500 ms the gateway stops waiting. The decider is then closed, in the time left of the shutdown's 4 s budget, also
when a query is still running in it (Close stops its watchers and removes its observer socket, and that query writes no row
after it; this is logged), and one that does not close in time is
left to the exit (each is logged), so the gateway exits at the end of the budget whatever the decider does, inside the 5 s the
rc stop allows before its KILL.

Every transport goes through the same path as plain DNS: the Resolver ACL, then the decider, then PROXYv2 to Unbound
with the client in the header. The ACL is Unbound's own: the Outpost walks it from its `--unbound-conf` (`/var/unbound/unbound.conf`) and
every file it includes, globs too: the `access-control` rows of `access_lists.conf`, of pfBlockerNG's marked clause and
of the admin's Custom Options. It sends the rows to Core in the platform document (issue #4448). The most specific prefix matches and, of identical prefixes, the row read last wins; deny:
nothing is answered; refuse, and a client no row names (Unbound's default): REFUSED built by the gateway. Supported
rows accept a netblock immediately after the colon, as Unbound 1.26.1 does: `access-control:10.0.0.0/8 deny` counts.
The config and its includes are read only as regular files (a link to one is followed, `/dev/null` is an empty file), at
most 256 MiB in one walk; a file that is something else, or that passes the limit, fails the load and is never read in
part. Include-loading failures (these two, a missing or unreadable include, a glob directory it cannot list, an include cycle, a brace
pattern) are logged once and retried when a file or glob match changes (a chmod counts, and so does a glob directory
that can be listed again). A glob whose directory is absent, is not a directory, is a symlink loop or has no match is an
empty include, as in glob(3), and so is an entry a wildcard directory component matches that is a plain file or a symlink
loop; a wildcard in a directory component is expanded and each directory it names is listed, so an unreadable one (a
permission or I/O error) fails the load like any other glob directory. Any other error opening a file, which can be
transient (a socket gives one too), is retried and logged every second. Such a failure fails the document's `acls` section: after a good load
Core keeps its last good rows, and before the first one pfB-DNS takes nothing over, so Unbound keeps port 53. Any file or glob match that changes is picked up within a
second.

New rows that make a client deny also end its open connections: each open TCP, DoT, DoH and DoQ connection is listed
while it is open, and once new rows serve the gateway closes those whose peer now resolves to deny, an HTTP/2 DoH
connection and a DoQ connection that opens no stream included; one denied during its handshake is ended once it is
served. A trusted DoH front end's connection is not ended: its clients are judged per request. A denied client is also
hung up on whatever it sends, before its frame is checked. Either way a TCP or DoT connection's queries in flight are
given up (what they forward fails at once) and nothing more is written to it; a DoT session ends with close_notify. A
refused client keeps its connection and gets REFUSED per query. DoH judges a request on its headers before it reads the body: a denied client is aborted, a wrong path gets 404,
a POST of another media type 415 and a POST whose Content-Length is over a DNS message 413. A GET's body is ignored: the answer does not wait for it, and over HTTP/2 it does not hold back the other requests on the connection; over HTTP/1.x the next request is served once the body has arrived. HTTP/2 flow-control
windows are one DNS message. A refusal over HTTP/1.x of a request with a body left unread, other than the 400 to a GET whose query is a runt or a response, is answered, the write side is
half-closed, what still arrives is dropped for at most 500 ms, and then the connection is closed; a refused request with
no body (a GET, or a Content-Length of 0) keeps its connection for the next request.

Two Unbound rules the gateway follows too. A netblock named only by `access-control-view`, `access-control-tag`,
`access-control-tag-action` or `access-control-tag-data` is allowed, unless an identical `access-control` row names it.
The gateway forwards `deny_non_local`, `refuse_non_local` and `allow_cookie` clients, so the decider can still answer a
listed name for them; Unbound's own refusal or drop for a non-local name is not reproduced. Unbound refuses a UDP query
without a valid DNS cookie, and the client retries over TCP. Known divergence: two statements on one line (`access-control:
… allow access-control: …`) and a `server:` on a row's line are not split. The gateway ignores that row where Unbound
applies it. Splitting them needs a tokenizer rewrite; pfSense and pfBlockerNG never write them.
Scoped netblocks (`fe80::1%em0`) and prefixes with trailing text (`10.1.0.0/16x`) are also ignored locally even though
Unbound accepts them. This reader is not a configuration validator: an implicit row missing its required view/tag
argument can match locally although Unbound refuses to load that configuration.

## Who is the client

| Transport | Client address |
|---|---|
| DoT | the TCP peer |
| DoQ | the QUIC peer, whose address a Retry has validated |
| DoH, peer not in `--doh-trusted` | the TCP peer. PROXY bytes are not parsed (the TLS handshake fails) and `X-Forwarded-For` is ignored |
| DoH, peer in `--doh-trusted` | the source of its PROXY header when that header names one (a non-LOCAL header with an IP address; a source at the peer's own IP counts); otherwise the TCP peer, and then, if the request has `X-Forwarded-For`, the rightmost entry of the **last** such header when it parses as an IP address, else unchanged |

A loopback address is the firewall itself only over plain DNS (`fromFirewall()` in the decider). Over DoT, DoH or DoQ it is a client of
a proxy on the firewall that did not pass on the client's address: its replies are logged and counted as a client's, and the legacy
control transport takes no command from it. A relay on the firewall that sends plain DNS from a loopback address cannot be told from the
firewall.

A `--doh-trusted` value is a prefix (host bits masked) or a bare address (/32, /128). One that is neither is logged and
ignored; it never stops the gateway.

PROXY header library behaviour (go-proxyproto v0.16.0), pinned by tests: version 1 and version 2 headers from a trusted
peer are accepted; a LOCAL command and an AF_UNIX source leave the client as the TCP peer; a malformed header, or a
PROXY command with an unspecified address family, ends the connection. The header sent on to Unbound names the
resolved client; a cross-family destination is normalized for PROXYv2 independently of the actual receiving IP
carried to the decider. Neither a proxy header nor HTTP Host can supply the receiving endpoint or its interface.

## Padding

The length of an encrypted message can tell which name it is about, so DNS messages are padded with the EDNS Padding option
(issue #6303), to the sizes of RFC 8467:

- A reply over DoT, DoH or DoQ is padded to a multiple of 468 bytes, or to 65535 bytes, the largest message, when that is less. This
  happens when the client's query has an OPT record, whether or not the client padded it: RFC 9250 5.4 asks for it on DoQ,
  and RFC 7830 section 4 allows it on the others. (Unbound's `pad-responses` pads only for a query with the Padding option.) A client without EDNS gets the reply as it is, and so does any client when a record follows the
  reply's OPT record; Unbound and pfB-DNS put it last.
- A DoQ reply to a query without EDNS is not padded, although RFC 9250 5.4 requires it: RFC 6891 section 7 forbids an OPT record in that
  reply, and quic-go (checked at v0.66.0) has no option to pad the QUIC packets instead (issue #6543).
- A query that pfB-DNS sends itself (Standalone, a domain override, the fallback) to a DoT, DoH or DoQ server is always padded, to a
  multiple of 128 bytes. The padding of the server's reply is taken out before the reply is cached or sent on.

Plain UDP and TCP messages are never padded.

## EDNS towards the servers

EDNS is between two neighbours (RFC 6891 section 6.1.1), so pfB-DNS has an OPT record of its own on each side of a query that it forwards itself
(Standalone, a domain override, the fallback; issues #6223, #6544 and #6551):

- **A server** gets a record with the UDP size 1232 for every query, also when the client sent none. Only the client's DO bit goes on, none of its
  options and other flags. So clients with and without EDNS share a cached reply.
- **A client** that sent a record gets one with the UDP size 1232, its own DO bit, and the server's error code and options. A client that sent none
  gets none (RFC 6891 section 7), and over UDP a reply over 512 bytes is cut, with TC set.
- **A plain server that does not know EDNS** answers FORMERR or NOTIMP without an OPT record. It is asked again without the record. An encrypted
  server is not, because the padding is in the record. A server that does not answer the query with
  the record, or the second one, has failed: the next server is asked.

Unbound gets the client's query as it is.

The reply to a blocked name says so to a client with EDNS, in an extended DNS error (RFC 8914, issue #6550): 4 (Forged Answer) when the
reply has the null address, and 15 (Blocked) when it has no address, which includes the servers of **Block DNS over HTTPS Servers**. It has
no text, because the client's software would learn the list or the policy from it. Codes 16 to 18 are not used: the administrator, who
runs the resolver, chooses the lists, and a client that may not ask is a matter of the access lists. **No AAAA** and SafeSearch give an answer for a name that is not blocked,
so they have no code. The extended error of a server that pfB-DNS asks goes on to the client when the server's reply does.

## Hostile messages and fuzzing

The same messages get the same result on every listener (`hostile_transports_test.go`, UDP, TCP, DoT, DoH and DoQ). The
gateway itself judges only a runt (under 12 bytes) and a message that is already a response: neither is answered or sent to
Unbound (DoH: 400, and a denied client's is aborted, the deny judged first; DoQ: the stream is reset with `DOQ_PROTOCOL_ERROR`). Everything else goes through the decider. It answers a
query it cannot read (QDCOUNT 0 or 2, cut short) with FORMERR; one it can read but does not decide (another opcode, TC set, a bad OPT)
goes to Unbound as the client sent it, and Unbound owns the answer; the client gets it back unchanged,
except for the padding on DoT, DoH and DoQ. On a route that is not Unbound (Standalone, a domain override, the
fallback), pfB-DNS refuses what the decider did not decide. A DoQ message differs only in the Message ID the gateway picks (RFC 9250
4.2.1). The parsers of what comes from outside have fuzz targets with a committed seed corpus (`testdata/fuzz/`): Unbound
config rows (`FuzzACLRow`) and the DoH GET parameter and POST body
(`FuzzDoHGet`, `FuzzDoHPost`). `go test` runs the corpus as ordinary tests, as the Go step of `scripts/agent/run-gates.sh`
does; `go test -fuzz=FuzzACLRow -fuzztime=30s` (and the others) explores from it, and what it finds is minimised into the
same directory. Every fuzz target of the module, these and the
readers of DNS messages, feeds, SPOE frames and netlink messages, is explored for 90 seconds each week by `.github/workflows/fuzz.yml` (`scripts/fuzz.sh`).

## DoQ details (RFC 9250)

- ALPN `doq`; any other ALPN is refused in the handshake. No 0-RTT. The server grants no unidirectional streams.
- One query per bidirectional stream: a 2-byte length, the message, the client's FIN. The reply is a 2-byte length and
  the message, then the server's FIN. The buffer grows with the data that arrives, not with the length claimed.
- Message ID. RFC 9250 4.2.1: "When forwarding a DNS message from DoQ over another transport, a DNS Message ID MUST
  be generated according to the rules of the protocol that is in use." The decider and Unbound see a non-zero ID the
  gateway picked; the client gets its reply with ID 0.
- A query with a non-zero Message ID: RFC 9250 4.3.3 lists it as a protocol error ("It SHOULD forcibly abort the
  connection using QUIC's CONNECTION_CLOSE mechanism and SHOULD use the DoQ error code DOQ_PROTOCOL_ERROR"). The
  connection is closed with `DOQ_PROTOCOL_ERROR`. A denied current address gets `DOQ_REQUEST_CANCELLED` instead: see the
  deny bullet below.
- A query that carries the edns-tcp-keepalive option (code 11, RFC 7828): RFC 9250 4.3.3 lists receiving it as a
  protocol error and 5.5.2 forbids sending it on DoQ ("because it is specific to the use of TCP/TLS as a transport").
  The connection is closed with `DOQ_PROTOCOL_ERROR`, as for a non-zero Message ID, and a denied current address gets
  `DOQ_REQUEST_CANCELLED` instead. The check reads the first OPT record only. Other options, padding for one, pass.
- Other malformed streams (FIN before the announced length, more bytes than announced, a second query, no FIN after
  a complete message, fewer bytes than a DNS header, a response instead of a query) are reset with `DOQ_PROTOCOL_ERROR`
  and the connection goes on. RFC 9250 4.3.3 lists most of these as connection-fatal with the same SHOULD; the gateway
  resets the stream only, so one bad stream cannot cancel the other queries of the connection. A denied current address
  is different: its connection closes on any stream (see the deny bullet below).
  A stream whose length or body is not complete within the query timeout is reset with `DOQ_REQUEST_CANCELLED`, not
  `DOQ_PROTOCOL_ERROR`: the client was slow, the message was not wrong. A complete message that never gets its FIN
  stays `DOQ_PROTOCOL_ERROR`.
- A stream is read for at most the query timeout (5 s), not the 30 s TCP idle timeout: a client sends its query and the
  FIN at once, and a stream has no idle wait between queries as a TCP connection has.
- The gateway closes a connection with no stream open with `DOQ_NO_ERROR` after the 30 s TCP idle timeout, counted from
  the connect or the end of its last stream, whatever packets its client sends: QUIC PINGs reset QUIC's own idle timer,
  and a connection that only sends them would otherwise keep its slot. A deny of its address ends the connection at once. This limit
  never closes a connection while it serves a stream, and the last reply has the whole 30 s to be delivered. QUIC's own
  idle timeout ends the connection of a client that goes silent, without that close, and sooner if the client asked for
  a shorter one.
- Admission happens before the handshake (quic-go `ConnContext`). An address the ACL denies, and a connection over the
  cap of 128, are refused with the QUIC transport error `CONNECTION_REFUSED`; the cap log line appears once per burst.
  The slot is freed when the connection ends or its handshake fails. Because a slot is taken at the first Initial
  packet, every new client first proves its address with a Retry (one extra round trip), so a spoofed source cannot
  hold slots. ACL refuse still needs the handshake: REFUSED is a DNS answer on a stream.
- An ACL deny of a connection's current address closes the connection with `DOQ_REQUEST_CANCELLED`, whatever the stream
  holds (a query, a non-zero Message ID, edns-tcp-keepalive, a malformed or partial frame, a response), and frees its
  admission slot. The address is checked before a stream's read and again when the read ends, before the stream is
  parsed. A deny served while the connection is open closes it at once, whatever its streams do. The check at the end of
  the read remains for an address the path moved onto, which the read deadline bounds (the shorter of the query timeout
  and the handshake budget). A decider DROP cancels only its stream, with the same code.
- Over the 512 queries in flight that DoQ shares with DoH, a stream waits for a slot (see "Waiting for a slot"); one
  still waiting at its whole-query limit is answered with a SERVFAIL (Message ID 0) built by the gateway, without asking
  the decider or Unbound. DoQ has no status code to use instead.
- A query is resolved on a context that ends with its connection or its stream (the client's STOP_SENDING), so a
  connection that drops, or a stream the client abandons, while the query waits for the decider or
  Unbound frees its in-flight slot at once instead of holding it for the whole wait.

## DoH details (RFC 8484)

`/dns-query` only (else 404). GET: `dns` is base64url, padding tolerated, the standard alphabet is a 400. POST:
`Content-Type: application/dns-message` (else 415). 405 for other methods, 431 for more than 16 KiB of request headers (a GET's URL included), 413 above 65535 bytes (a POST from its
Content-Length, before the body is read), 400 for a query that cannot be decoded or is shorter than a DNS header or is
a response. Answers are 200 `application/dns-message` with `Content-Length` and `Cache-Control: max-age=0`. RFC 8484 5.1 does not require
it: it says that a server that "customizes a response based on the client's identity" "would not want to allow global
reuse of that response" and names a `max-age` of 0 as one way; the DNSBL answer does depend on the client.
ACL deny, and a decider DROP, abort the request (the client sees a reset). A reply with TC set by Unbound's UDP
answer is asked for again over TCP. Over the 512 queries in flight that DoH shares with DoQ, a request waits for a
slot (see "Waiting for a slot"); one still waiting at its whole-query limit gets 503 with `Retry-After: 1`. RFC 8484
4.2.1 has 2xx for any valid DNS response, SERVFAIL included, and has a client treat other statuses like any HTTP client
(retry later, or ask another server); an overloaded gateway is that second case, so it is not a SERVFAIL body.

Without `Content-Length`, an answer over 2 KiB would go out chunked over HTTP/1.1, and one over 4 KiB without a
length over HTTP/2 (the sizes of net/http's response buffers). Over HTTP/1.1 the write timeout (`2*timeout+grace+30 s`) bounds the connection.
Over HTTP/2 it runs per stream: a stream whose client withholds its flow-control window, while still reading the
connection, is reset at that timeout, and the connection stays open. A stream reset waits behind a connection write
already in progress, so an HTTP/2 connection to which nothing can be written for the 30 s idle timeout
(`WriteByteTimeout`) is closed with all its streams, as TCP and DoT give up on a client that stops reading; its TLS
close then waits at most 5 s. A client that reads, but so slowly that one write to its connection takes longer than
30 s, is closed too: Go's TLS layer makes a write timeout permanent.

## Front ends: what HAProxy can do (verified against the HAProxy 3.4.7 manual, 2026-10-17)

The same statements are in the 3.2 and 3.3 manuals.

| Claim | Source |
|---|---|
| `send-proxy-v2` is a server option usable in `tcp` and `http` mode: HAProxy then puts a PROXYv2 header at the start of every connection to the server, carrying the client's addresses (and ALPN when negotiated). | [Configuration manual, `send-proxy-v2`](https://docs.haproxy.org/3.4/configuration.html#5.2-send-proxy-v2) |
| The PROXY header is "the block of connection information the connection initiator prepends at the beginning of a connection", and "the receiver MUST NOT start processing the connection before it receives a complete and valid PROXY protocol header". On a re-encrypting server line the header therefore comes first and the TLS handshake follows, which is the order the gateway expects (PROXY, then TLS, then HTTP). | [PROXY protocol specification](https://www.haproxy.org/download/3.4/doc/proxy-protocol.txt), section 2 |
| A receiver "MUST not try to guess whether the protocol header is present or not" and "SHOULD ensure proper access filtering so that only trusted proxies are allowed to use this protocol": hence `--doh-trusted`. | PROXY protocol specification, section 2 |
| For HTTP, a proxy that "do have a complete understanding of the transported protocol" "MUST use the facilities provided by this protocol to present the client's address" (here HTTP, so `X-Forwarded-For`) and "MUST NOT implement [the PROXY] protocol on multiplexed connections". HAProxy reuses an idle backend connection only for requests with the same source and destination addresses and proxy protocol, so the connection-level PROXY source stays one client's. The gateway takes the per-request header only where that source is absent. | PROXY protocol specification, section 2; [`http-reuse`](https://docs.haproxy.org/3.4/configuration.html#4.2-http-reuse) |
| `option forwardfor` appends `X-Forwarded-For` "at the end of the existing header list" as its own header line, and "the server must be configured to always use the last occurrence of this header only", because the client may have sent one. This is why the gateway takes the last header, and its rightmost entry (a proxy such as nginx that appends to one list is read the same way). | [`option forwardfor`](https://docs.haproxy.org/3.4/configuration.html#4.2-option%20forwardfor) |
| `option forwardfor if-none` states that "the header will only be added if it is not present", and the manual warns that it "should only be used in perfectly trusted environment, as this might cause a security issue if headers reaching HAProxy are under the control of the end-user". `option forwardfor except <network>` adds nothing for sources in that network ("any source IP matching the network will not cause an addition of this header"). With either, the last `X-Forwarded-For` line that reaches the gateway can be the end user's own; where the connection's PROXY header named no client, the gateway takes it from HAProxy's trusted address and believes it, so the user chooses the client address that the ACL, the decider and the logs see. | [`option forwardfor`](https://docs.haproxy.org/3.4/configuration.html#4.2-option%20forwardfor) |
| DoQ cannot go through HAProxy. HAProxy is not "a packet-based load balancer : it will not see IP packets nor UDP datagrams"; its QUIC listeners and servers speak HTTP/3 only ("QUIC supports only h3 and hq-interop as ALPN"), and connection migration is unsupported. DoQ (`doq`, UDP 853) is reached directly, or through a layer 3/4 forwarder that keeps the client's source address: the gateway has no PROXY support on QUIC. | [Introduction, "What HAProxy is and is not"](https://docs.haproxy.org/3.4/intro.html), [`alpn`](https://docs.haproxy.org/3.4/configuration.html#5.1-alpn), [Configuration manual, HTTP/3](https://docs.haproxy.org/3.4/configuration.html) |
| An HAProxy HTTP/3 frontend can serve DoH clients and reach this gateway over HTTP/2 or HTTP/1.1; the gateway itself serves no HTTP/3. [INFERENCE] from the QUIC frontend being an HTTP frontend; not run. | same |

A gateway behind HAProxy, TLS terminated on the gateway (client sees the pfB-DNS certificate):

```text
frontend doh
    mode tcp
    bind :443
    default_backend gateway_doh
backend gateway_doh
    mode tcp
    server gw 192.0.2.10:4443 send-proxy-v2
```

HAProxy terminating TLS itself and re-encrypting to the gateway:

```text
backend gateway_doh
    mode http
    option forwardfor
    server gw 192.0.2.10:4443 ssl verify required ca-file /etc/haproxy/resolver-ca.pem send-proxy-v2
```

with `--doh-trusted 192.0.2.1/32` (HAProxy's address) on the gateway.

Keep `option forwardfor` plain on a backend that points at the gateway: no `if-none`, no `except` (see the table).

Not verified by a run: the interplay with a live HAProxy. The PROXY-before-TLS order on an `ssl` server line rests on
the specification text above, and the gateway's side of it (PROXY header, then TLS, then HTTP, per request) is
exercised with hand-built headers in `doh_test.go`.

## DDR

Discovery of Designated Resolvers ([RFC 9462](https://www.rfc-editor.org/rfc/rfc9462.html), issue #3583), off unless asked for.
Its target name is the DNS name (below): there is no predefined name, and DDR with no DNS name answers nothing.

| Flag (field of Core's configuration) | Meaning |
|---|---|
| `--ddr` | DDR on; every record names the DNS name. Needs a usable `--dns-name`: without one the gateway still starts, with DDR off, and lists `ddr` in `degraded` (`--ddr needs --dns-name`, or `--ddr needs a --dns-name that can be served`). |
| `--ddr-doh-443 ADDR` | Repeatable (issue #3694). On the address ADDR the DoH record carries no `port` parameter, whatever port DoH listens on there, so clients reach DoH on 443 (a reverse proxy in front). ADDR is a valid IP address with no zone (an IPv4-mapped one is unmapped; a duplicate is harmless). Needs `--ddr`, and a value that is not valid has no use: either way the gateway still starts, with DDR off, and lists `ddr` in `degraded` (`--ddr-doh-443 needs --ddr`, or the bad value). |

With `--ddr`, after the Resolver ACL (a refused client still gets REFUSED, a denied one nothing) and before the decider, the
gateway answers every query for a name at or under `resolver.arpa.` itself, on every transport, but for the queries it leaves to the others
(below); the decider decides none of them, and the DNS Reply log has each reply with the type `local`. Names match case-insensitively (ASCII) and the question is echoed as received.

- `_dns.resolver.arpa. SVCB` over plain UDP or TCP, received on address L: one ServiceMode record (TTL 300) per transport
  listening on L, while a certificate is loaded: DoH priority 1 (`alpn=h2`, `dohpath=/dns-query{?dns}`), DoT priority 2
  (`alpn=dot`), DoQ priority 3 (`alpn=doq`). `port` only when the listener's port is not 443 (DoH) or 853 (DoT, DoQ), and
  never on the DoH record of an address that has a DoH listener on port 443 or is among the `--ddr-doh-443` addresses (so exactly one DoH
  record per address, with the port of its DoH listener otherwise). Each record has `TargetName` = the DNS name and an `ipv4hint` or `ipv6hint` = L;
  the Additional section has the A or AAAA record for the DNS name = L.
- `resolver.arpa.` SOA and NS: `resolver.arpa. 300 IN SOA localhost. nobody.invalid. 1 3600 1200 604800 300` and
  `resolver.arpa. 300 IN NS localhost.`.
- Everything else at or under the zone, the SVCB query over DoT, DoH or DoQ, and a plain query on an address no
  qualifying transport listens on: NOERROR, no data, that SOA in Authority.
- Over UDP a reply over 512 bytes (the client's OPT size, clamped to 512 to 1232, when it sent one) is replaced by
  header and question with TC set, and the OPT of a client that sent one; a reply to a query with an OPT carries an OPT advertising 1232, with the query's DO bit.
- A query that no other name would get an answer to is not answered here: one with another opcode, another EDNS version,
  another class than IN or ANY, TC set, records in Answer or Authority, an Additional section that holds anything but a single OPT, an EDNS option cut short, or a zone transfer
  (AXFR, IXFR). It takes the way of every other query: DNSBL, then the forwarder, which refuses it (`forward.Refuse`), or Unbound. The same holds for the DNS name and the local records.

L is the address a client queried, which only an explicit listener address gives. A DoT, DoH or DoQ listener bound to a
wildcard address is never matched to L. A plain socket bound to a wildcard address gives L over TCP (the connection's own
address) but not over UDP (the socket's address is the wildcard), so over UDP that query gets no data, and no record ever
carries `0.0.0.0` or `::` as a hint. Without `--ddr`, or with pfB-DNS off, the gateway does not touch `resolver.arpa.` and
the client gets Unbound's own answer unchanged.

The listeners DDR designates are the ones the gateway serves now: those its start was handed. A listener change restarts the
gateway, which then designates the new set.

DDR designates on plain DNS only: a query that reaches a DoT, DoH or DoQ listener is never a DDR query (see DNS name for what those
transports do answer).

## DNS name

The DNS name (issue #3694) is entered on **DNS > General** beside the certificate (`dns/pfb_dns_name`, per node like the certificate, which
must list it as a DNS SAN) and is both DDR's target name and the one name pfB-DNS answers `A` and `AAAA` for itself.
An active pfB-DNS configuration requires this name for any of DoT, DoH, DoQ or DDR, even when DDR is off.
Save validation rejects a missing name; runtime command generation also leaves unnamed/invalid-name encrypted groups out with
a diagnostic, preserving plain DNS. Plain-only operation and disabling pfB-DNS may leave the name empty. This is pfBlockerNG's
configuration policy, not a new restriction on the standalone gateway's generic CLI.

| Flag (field of Core's configuration) | Meaning |
|---|---|
| `--dns-name NAME` | The DNS name, with or without one trailing dot: labels of 1 to 63 characters, at most 253 in all. Empty or absent: no name, so no DDR and no name answers. A NAME that is not valid leaves the gateway starting without the name, and so without DDR, with `dns_name` in `degraded`. The Save DNS Settings save also refuses an IP literal, a wildcard, a single label and `resolver.arpa.` or a name under it. |
| `--dns-name-answer LOCAL=ADDR[,ADDR]` | Repeatable. A query for the name that arrives on LOCAL is answered with the ADDR of the family it asked for, or local NOERROR/NODATA when that family is absent. `LOCAL=` owns the Name without any addresses. LOCAL and every ADDR are IP addresses without a zone (an IPv4-mapped one is read as its IPv4 address); at most one ADDR per family. A LOCAL named twice, a value that is not valid, and any of these flags without `--dns-name` (`--dns-name-answer needs --dns-name`) are not usage errors: the gateway starts, serves plain DNS, answers no name and no DDR, and lists `dns_name` in `degraded`. LOCAL need not be one of its ADDRs. |

After the Resolver ACL (a refused client still gets REFUSED, a denied one nothing) and after DDR, before the decider, the gateway
answers a query for exactly the DNS name itself, on every transport, when LOCAL is in the table: the question is one `IN` `QUERY` of type `A` or
`AAAA`, its name equals the DNS name (ASCII case-insensitive; `sub.<name>` and every other type, MX, TXT and HTTPS included, go on to
Unbound). When the requested family is available, the reply is NOERROR with AA, RA and the query's RD, one
record of TTL 300 owned by the name as asked (its case kept), and an EDNS OPT echoed as DDR's replies do.
When that family is absent, the local reply is NOERROR/NODATA with an SOA for negative caching, not a public/upstream answer.
In either case the decider does not decide the query, and the DNS Reply log has the reply with the type `local`.
An address without a table entry still delegates to the decider and Unbound. On DoT, DoH and DoQ LOCAL is the address the connection reached
(after any PROXY header); DDR still sees only plain DNS.

The table is what PHP derives for each address the gateway listens on (`dnsConfigOf()`): an active Resolver VIP is
answered with the VIP and the other family's active VIP, if any; any other address with the IPv4 and IPv6 addresses of the interface that
carries it, never a VIP, so a client that queries `10.0.0.1` is sent to `10.0.0.1` whether or not a VIP is active; an address no interface
carries, and loopback, get no entry. Core applies a changed table in its own process, so an interface that gains or loses an address changes the answers with no restart.

The explicit VIP-only policy (`gen/pfb_dns_listen_vip_only`, off by default) instead gives the selected active VIP pair to every
served address, including internal loopback. Missing VIP families never fall back to an interface or public address: they return
local NODATA. If every VIP becomes unavailable, explicit owned-empty loopback entries preserve that behavior for both families.
The policy applies only while pfB-DNS is enabled; standalone Unbound restoration is unchanged.
Enabling it does not enable DNS redirect or delete leases: clients with old resolver addresses need DHCP renewal, RA DNS refresh
or manual reconfiguration.
This is a listener policy, not a guarantee that every DHCP/RA configuration advertises only VIPs. Existing Resolver VIP
advertisement handling remains; administrators must configure native defaults, overrides and static clients for the VIPs.
Custom DHCP/RA lists do not block activation.

## RFCs read for this step

- [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html) sections 4.1, 4.2, 5.1.
- [RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html) sections 4.1 to 4.3.
- [RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html) sections 4.3.3 and 5.5.2 for the keepalive option, 5.4 for padding.
- [RFC 7830](https://www.rfc-editor.org/rfc/rfc7830.html) and [RFC 8467](https://www.rfc-editor.org/rfc/rfc8467.html) section 4.1 (padding).
- [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html) section 6.2.1.1 (query pipelining over TCP) and
  [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html) section 6.1 (close_notify).
