# Core API protocol

Scope: the HTTP+JSON API of the pfBlockerNG Core daemon (`go/pfb_core`, binary `pfb-core`, issue #3841; map #3813), the
conventions every Core method follows, the settings methods and backends (issues #3842, #3913, #3924), the singleton Update,
its scheduler and `--update-cmd` (issue #3941), the resource store, `GetResources` and `GetResourceBody` (issues #4032, #4049), pfB-DNS hosted in Core's process (issue #4303), who may call it, and how the package runs it. Load when: adding a Core
method or settings projection, calling Core from PHP or another local process, or changing `go/pfb_core`,
`pfb_core_service()` or `pfb_core_call()`.

Core is its own process and binary, and hosts pfB-DNS in that process since #4303: it derives what pfB-DNS serves from its settings
(the `pfbdns` projection and the others) and the platform document its driver answers (issue #4448), and applies it in its own process. It runs
whether pfB-DNS is enabled or not.

## Transport

- HTTP/1.1 over a Unix socket. pfSense: `/var/run/pfb_core/api.sock`.
- One path per method: `POST /v1/<Method>`, for example `/v1/GetVersion`. The version is in the path. An incompatible change
  is `/v2`; within `v1` only compatible additions are made (a new method, a new optional parameter, a new reply field).
  Amendment (owner, 2026-12-14, issue #1508): this rule does not bind `devel`, whose Core and Outpost ship together. There a
  `v1` method may change incompatibly: `SetTemporaryUnlocks` requires `expires`.
- The request body is one JSON object: the method's parameters. An empty body is the empty object `{}`. Anything else, a
  second value after the object included, is `invalid_argument`. An unknown parameter is `invalid_argument` with a field
  error naming it.
- Every reply to a request that reached a method's routing is one JSON object, `Content-Type: application/json`,
  `Cache-Control: no-store`, with three exceptions: a successful `GetResourceBody` ([Resources](#resources)), a
  successful `ReadLog` with `tail` 0 ([Logs](#logs)) and a successful `GetMetrics` ([GetMetrics](#getmetrics)) are plain text. A client ignores reply fields it does not know.
  *Amendment 2026-11-20 (issue #4049): `GetResourceBody` is the protocol's first reply that is not JSON. Its errors keep
  the JSON envelope.* *Amendment 2026-12-08 (issue #4453): `ReadLog` streams a whole file the same way.* A request that is not valid HTTP (a malformed
  or oversized header) gets Go's own plain-text `400` or `431` before any routing.
- Any HTTP method but `POST` is `method_not_allowed` (`Allow: POST`). A path that is not `/v1/<a method Core has>` is
  `not_found`, an unknown version included. On pfSense the Outpost answers [SimulateFirewall](#simulatefirewall) itself.
- A Core started with `--dns-only` (issue #4986: the Outpost's crash-loop safe mode) serves the settings and resource reads,
  `SettingsChanged`, `LookupListed`, `SimulateTraffic` and pfB-DNS's own methods; `FilterReloaded` does what `PlatformChanged` does. Any other mutating method is `unavailable`, and the methods of the parts it
  leaves out (the logs, the DNS statistics, the metrics, CrowdSec, the list scripts, the feeds catalog) are `not_found`.

The method names and shapes are transport-neutral (map #3813, accepted proposal): a gRPC adapter can serve the same methods.

### Outpost jobs

On pfSense Core starts none of its package programs itself (issue #4303; the feed phase's rsync and list scripts and the [Starlark hooks](#starlark-hooks) are no jobs: Core starts them; and Core runs no `pfctl`: the CrowdSec bouncer reaches its pf tables through the Outpost's `tables` request, `go/internal/link/tables.go` and `go/pfb_outpost/tables.go`). Each program flag names one of the Outpost's jobs as
`outpost:<job>`: `--settings-backend-cmd outpost:settings`, `--update-cmd outpost:apply`, `--maintenance-cmd
outpost:maintenance`, `--metrics-cmd outpost:metrics` and `--counters-cmd outpost:counters`. A shell or Python hook runs as the `hook`
job, by its name; a Starlark one is no job (#5107): Core runs it itself ([Starlark hooks](#starlark-hooks)).

- **The stand-in.** Where Core, an Update worker or the apply's holder would run the program, it runs `pfb-core --outpost-job <job>
  [data]`. The stand-in sends its own descriptors 0, 1, 2, 3... over a copy of the job link, and the job's name and data
  (`PFB_*` environment entries for a hook only) on the job's control channel, then
  ends as the job did: its exit status, or killed by the job's signal (without a core dump). TERM to the stand-in TERMs the job's own process, except a `settings` job's.
- **The Outpost** runs, as root, the program compiled into it (`go/pfb_outpost/jobs.go`), never a path from Core; the `localfeed` job's reader alone runs as Core (below). The
  `counters` job takes only `clearip` and `cleardnsbl`. The `iphole` job takes exactly `punch` or `restore`, a pfBlockerNG table (`pfB_<name>_v4` or `_v6`) and an address of the table's family ([SetTemporaryIPUnlocks](#settemporaryipunlocks)). The `hook` job takes the fire point (`pre` or `post`) and one hook name, run from the Outpost's
  own hook folder (`/usr/local/pkg/pfblockerng/hooks`), and only `PFB_*` environment entries,
  over the Outpost's own environment. The `localfeed` job (#4454) takes one `file://` URL, a local feed's source as configured,
  and writes the file's bytes to the job's stdout: the Outpost holds the folders a local feed may sit directly in
  (`--feed-local-dir`, repeatable) and looks at no path itself. Its own program, `pfb-outpost --read-local-feed URL DIR...`, run
  with Core's credential (`--core-user`) and an empty environment, resolves the path's symlinks, refuses anything that is not a
  regular file directly in one of the folders (exit 1, one reason for every refusal on its stderr), and copies the file it
  checked: resolving and reading with Core's rights, it tells Core nothing about a file Core could not see itself. The reader is
  KILLed when the stand-in dies. Core holds no such folder: it reads a
  `file://` feed through this job unless the file sits in one of Core's own folders (the country lists, a Blacklist
  provider's). The probe and the ingest read it under the feed's size ceiling and timeout, the probe for its digest alone: it
  keeps no body, so the ingest publishes what the file holds then; `CheckFeedURL` stops at its first
  bytes. The Outpost alone judges the file and the `#!` interpreter of such a hook, and answers a `.star` one as skipped (#4452,
  `go/internal/hookfile`): a hook whose file it refuses gets exit 126 and the reason in the outcome's `skipped`, which the stand-in
  passes to the hook runner on the descriptor after the link and Core logs. The other jobs take no data. A request outside the table gets
  exit 126 and the reason on the stand-in's stderr.
- **When the stand-in dies** before the job ends: a hook's or a `localfeed` reader's own process is KILLed. `settings`, `apply`, `maintenance`,
  `metrics`, `counters` and `iphole` are never signalled: a settings call Core gave up on at its deadline still finishes its
  config.xml write or service reload, and what it started lives on. Settings jobs therefore run one at a time, in
  arrival order, across every link: one Core gave up on never overlaps the next or finishes after it. So do `iphole`
  jobs, in a queue of their own: a restore never runs before the punch it undoes. Every job runs in a session of its own.
- **The job link** is a socketpair of its own, Core's fd 4 (`--jobs-fd 4`), apart from the API link: Core, its workers,
  holders and stand-ins share it, and only Core holds its end of the API link. The link message is the byte `J` and the
  descriptors, and the request's JSON follows on the control channel, length first: FreeBSD caps a `SOCK_SEQPACKET`
  message at 8 KiB. A worker that outlives Core keeps its copy, which the Outpost serves until every copy is closed.

**Over a socket** (issue #4759): where the Outpost is not Core's parent, Core starts with `--jobs-socket PATH` instead of `--jobs-fd`
and connects to the Unix `SOCK_SEQPACKET` socket at the absolute `PATH`, on which the Outpost listens. pfSense does not use it. The
messages, the jobs and their rules are the same, except for the [listeners](#listeners), which Core then binds itself. On a Linux
platform with nftables the Outpost is `go/pfb_nft_outpost`, which serves the CrowdSec `tables` operations,
the `set-counters` operation for the counters of pfBlockerNG's sets, the `kill-listed` operation of an Update's Kill States, the `iphole` job, the [`pinholes`](#pinholes) job, the `localfeed` job, whose file it reads itself, with its own rights and only when everyone may read it ([Local feeds](nft-outpost.md#local-feeds)), and the `apply` job, which it carries out on its set files with this API's `GetResources`,
`GetResourceBody` and `SaveDNSBLStats` ([its flags, the requests it serves and the set-file contract](nft-outpost.md)).

- **Connections:** Core makes one for each request, closes it as soon as the request is sent or answered, and leaves what the request
  started running: the Outpost takes the end of a connection as no reason to stop a job. A stand-in gets a connection of its own. An
  Update or maintenance worker gets one too, and keeps it for its life: it asks for its settings, its hooks and its apply on it, so the
  Outpost reads requests from a connection until its end.
- **An Outpost that starts after Core, or restarts,** is found by the next request. A worker does not move to it: it ends when the
  Outpost it was connected to goes away, and its Update failed.
- **While the Outpost is away,** or its backlog is full, a request fails at once with a reason that names the socket, and changes nothing.
  Core, its API and pfB-DNS go on serving. What Core does on a schedule it tries again at the next time. A
  [temporary IP unlock](#settemporaryipunlocks) is queued and carried out once the Outpost can be reached, unless it has ended by then. An Update a caller asked for
  fails, with the reason in its log, which `GetUpdate` answers, and is the caller's to ask for again: a platform that asked for an
  `apply` Update and sees it end as failed has to ask again, unless its [settings file](#settings-backends) carries the
  `pendingToken` of the change, for which Core asks again itself, but only on its schedule: at a quarter hour, and
  not while scheduled work is off. With `--settings-backend-cmd outpost:settings` Core does not start without the Outpost.
- **Who may reach the socket:** the platform must give access to the socket's folder to nobody but the Outpost's and Core's users. Whoever can
  listen at `PATH` receives the jobs with their data (settings with their secrets, and the descriptors that go with them), and
  decides what Core is told of them. Whoever can connect there can ask for every job. Core checks neither the folder nor who listens, and
  the Outpost should accept only Core's user (the kernel's credential of the connection).

Without the link a flag names the program itself: on other platforms, in tests, and for the lifecycle hooks PHP runs as root
through `pfb-core --run-hooks` ("Hooks outside an Update"). An Update without the link runs no hook.

#### Listeners

On pfSense, and wherever Core starts with `--jobs-fd`, Core binds no listener of its own (issue #4303): the Outpost binds pfB-DNS's (plain DNS on its port and on 53, DoT, DoH, DoQ)
and the one SPOA listener, as root, and hands Core the sockets (`go/pfb_outpost/listeners.go`, `go/internal/link/listeners.go`).
Core asks with a request that carries no data, on the job link: `listeners-up` when pfB-DNS's gateway starts serving,
`listeners-down` when it stops, and `listeners` at start and after `SettingsChanged`. The Outpost answers on the control
channel with `{"sockets": [{"kind", "addr"}, ...], "refused": {"<kind> <addr>": "<reason>"}, "err"}`, length first, then
one-byte `F` messages that carry the sockets' descriptors in their order, at most 200 to a message. A kind is `tcp` or `udp`
(plain DNS, bound as a pair on one port), `dot`, `doh`, `doq` or `spoa`; a request with data is refused.

- **What it binds** comes from the settings job's `listeners` op ("Settings backends"), never from Core: pfB-DNS's sockets
  (`dnslisten.PlanOf`, the plan Core derives too) only while pfB-DNS serves, from `listeners-up` until `listeners-down`; the
  SPOA address, loopback TCP, while HAProxy SPOA is on.
- **Each request reconciles** before the answer: a socket still wanted is kept (the same socket, so clients queued on it are
  served), one no longer wanted is closed, a new one is bound. Only `listeners-up` decides pfB-DNS's sockets: the gateway
  restarts for a change it serves, and asks again; `listeners` follows the SPOA address and keeps pfB-DNS's as they are. A bind
  that fails is refused with the system's reason, which Core logs and pfB-DNS's status lists. Requests that arrive while a
  reconcile runs share one more run. Settings that cannot be read keep what is held (`err`).
- **Unbound:** at `listeners-up`, the Outpost binds what plain DNS it can, stops Unbound (Standalone) or moves the Resolver to loopback
  at runtime (Unbound mode, issue #4303: config.xml keeps it on its port), through the settings job's `unbound` op, and binds the
  rest. A move the op
  refuses keeps Unbound on its port, and every DNS listener is refused with the op's reason. Once pfB-DNS no longer serves (at
  `listeners-down`, and when the Outpost stops) it asks for Unbound's return (`start`), which needs no listener settings.
  While pfB-DNS is on the op keeps Unbound off port 53 and answers `held` (issue #4672): nothing answers there until pfB-DNS serves
  again. A start that fails, or that answers `held`, is asked again at the next request, so turning pfB-DNS off gives Unbound port 53 back.
  `unbound.taken` beside the API socket, or the hook's clause in `unbound.conf`, tells an Outpost that starts that Unbound is aside. A
  `listeners-up` whose answer Core never received stands: a Core whose gateway then does not start sends `listeners-down`.
- **A Core that exits while pfB-DNS serves** (issue #4986) leaves pfB-DNS's sockets open in the Outpost and Unbound aside: queries wait
  on them, as many as their buffers hold, and the next Core's `listeners-up` gets the same ones, but for a listener that the settings or
  the interfaces no longer give. They all close at its `listeners-down`, when the Outpost stops, or once a reconcile reads settings with
  which pfB-DNS does not serve (off, or Unbound mode with the Resolver disabled).
- Core's SPOA listener swaps to the socket of a new address in place, without a restart; pfB-DNS's gateway restarts when the
  Outpost hands it other sockets than its start was handed. When the Outpost is refused the address Core's SPOA listener
  serves, because Core itself still holds it, Core keeps that listener and logs nothing (issue #4804); the
  Outpost logs the refusal.
- **A SPOA listener Core did not get** (the address is refused or its socket cannot be handed over, the Outpost's settings cannot be read, or the request fails) is asked for
  again after 1 second, then after twice the last delay, at most a minute, until Core has it or the settings change (issue #4391). Core
  logs the cause once while it repeats, and so does the Outpost for a refused address and unreadable settings.

Without `--jobs-fd`, and so with `--jobs-socket` too, a Core started with `--dns-host` binds pfB-DNS's listeners itself (issue #4740, `go/pfb_core/own_listeners.go`),
so it needs the right to bind their ports. It binds the same plan, from the settings and from the platform document
([PlatformChanged](#platformchanged)), whatever the settings backend is. Core leaves the platform's own resolver alone.
It asks no Outpost for the platform document.

- **`--dns-platform-file PATH`** names the document's file, an absolute path (issue #6527). The platform writes it and Core only reads it.
  Without the flag it is `dns_platform.json` in the state directory. A platform replaces the file by a rename, so that Core never
  reads half of it, and then sends `PlatformChanged`.
- **A missing platform document** is a document that cannot be read, as one that is malformed. pfB-DNS serves nothing until the first
  good document, keeps the last good one after that, and reads again every 30 seconds. Core logs the reason once, and again when it
  changes or comes back after a good read (issue #6559). A platform that has nothing to say writes
  `{"version": 1}`.
- **The platform writes the `acls` section:** left out or `absent`, it allows every client that reaches the listeners. Its `openListeners` allow, on
  some addresses only, every client that no row names ([PlatformChanged](#platformchanged)).
- **Sockets:** Core keeps the sockets while the gateway runs. A restart of the gateway closes them and binds them again.
- **A refused listener** is listed with its reason while the others serve. Core tries it again whenever pfB-DNS is configured again: at
  `SettingsChanged`, at `PlatformChanged`, when the settings Core holds change (as `SaveSettings` does), after an Update and after a
  maintenance run. None of these follows an address, so a platform whose Core binds its own sockets sends `PlatformChanged` when one becomes usable,
  for example once IPv6 duplicate address detection has ended.
- **With every plain DNS address refused** pfB-DNS does not start, its encrypted listeners included. Core tries again every 30
  seconds.
- **The certificate:** `--dns-tls-pem PATH` names the file (the chain, then the key, as PEM, at most 64 KiB) for DoT, DoH and DoQ,
  read again whenever pfB-DNS is configured again, as above. Without the flag, or with a file that is empty or cannot be read when the
  gateway starts or restarts, the encrypted listeners refuse every handshake until Core has a certificate. When the file is empty or
  cannot be read while the gateway runs on, the previous certificate stays. Core logs the reason in each case. With `--jobs-fd` the
  Outpost binds, and the flag is ignored.

##### The SPOA socket

Without `--jobs-fd`, Core also listens for HAProxy's SPOE requests itself (issue #5093), on a Unix socket and no TCP port (owner,
2026-12-20). pfSense keeps the Outpost's loopback TCP socket, because its HAProxy runs in a chroot that a Unix socket cannot be put into.

- **`--spoa-socket PATH`** names the socket, an absolute path. Its folder follows the rules of `--socket`'s: Core makes it with mode 0700,
  or takes one that is Core's user's and has exactly mode 0700 or 0750. The folder belongs to this socket alone, so that it can be mounted into
  HAProxy's container: it may not be, hold or be inside the folder of `--socket` or `--state-dir`. A restarted Core replaces the
  socket, so the folder is what to mount.
- **`--spoa-socket-group GROUP`** is `--socket-group` for this socket: the socket becomes 0660 and its folder 0750, both the group's. Without it
  only Core's user can connect. There is no check of the caller's uid: whoever can connect is answered.
- **When it is there:** while SPOA is on in the settings, which is `spoa.enabled`, or `crowdsec.enabled` with `crowdsec.spoa`. Turning
  it on or off takes effect before `SettingsChanged` answers, without a restart. Core removes the socket when SPOA is turned
  off and when Core stops.
- **When Core cannot listen**, or its listener ends for good, it runs on without a listener, logs the reason once, and gives it as `listenError` in `GetSPOAStatus`. It
  tries again at each `SettingsChanged`, and whenever the settings it holds change. SPOA on without `--spoa-socket` is reported the same way.
- **Refused as a usage error:** `--spoa-socket` with `--jobs-fd`, a folder that is not its own, `--spoa-socket-group` without `--spoa-socket`, and a
  group the host does not know. With `--dns-only` a valid pair is ignored, as SPOA does not run.

#### Pinholes

While pfB-ZTA protects an interface (`ztaInterfaces` of the `pfbdns` projection, with its `ztaMode` or that of a Group Policy on; issue #5744), Core sends the `pinholes` job on the job link.
When it protects none, Core sends one `replace` without interfaces, which turns it off, also after a start. The
arguments are the operation, `replace`, `patch` or `list`, and the length of the change; descriptor 0 holds the change as JSON,
`{"interfaces", "monitor", "enforce", "internal", "exemptTo", "exemptFrom", "exempt": [{"from", "to"}], "open": [{"client", "destination", "seconds"}], "close": [...]}`
(`go/internal/link/pinholes.go`). `monitor` and `enforce`, which count in a `replace` only, are the networks of the clients of that mode: the firewall logs each new
connection of the first that it tags as denied, and rejects and logs those of the second. All clients are `0.0.0.0/0` and `::/0`; one in neither is only tagged. `exempt`, in a `replace` too, has
the destinations that are never denied to some clients only.
Only a `replace` takes what is never tagged as denied: connections to the networks of the interfaces `internal`, to the networks
`exemptTo`, and from the networks `exemptFrom`. Any change of these is another `replace`. The Outpost
answers `{"pinholes": [...], "err"}` on the control channel. It carries out one such request at a time, in a queue of their own,
since a DNS reply waits for them. [Architecture notes](architecture-notes.md) say what each Outpost does with them. Each interface of
the platform document has for this its `device`, the name the firewall's rules know it by, `internal`, whether it has no gateway, and
`bridged`, whether it is a bridge or a member of one.

### Starlark hooks

A `.star` hook runs in Core on every platform, never on the Outpost and never as root (issue #5107).

- **Where the files are.** In the folder `--hook-dir` names, which needs `--update-loop`. Core's user must be able to read the folder and the
  files. Core checks each file as the Outpost checks the others (`go/internal/hookfile`): a regular file of a valid name, directly in the
  folder. Without `--hook-dir` each `.star` hook is logged as skipped. On pfSense the folder is the one the Outpost uses.
- **How it runs.** The Update's worker starts `pfb-core --star-script --hook PATH` as its own child, as Core's user and in the worker's
  process group. The hook has no way to start a program. One that names `run()`, which a Starlark hook had until issue #5715, fails
  before any of it runs, and one that loads such a file fails at the `load()`; the log says that `run()` was removed.
- **How it ends.** At the hook's timeout, or when `--run-hooks` is told to stop, the child gets TERM, and KILL after 5 seconds. When the process that started it dies, for any
  reason, the kernel KILLs the child (Linux and FreeBSD). That covers the Outpost going away, for which the worker kills its whole process
  group. A stop of Core alone ends no hook, because the Update's worker runs on.
- **A child that does not start** is logged with the reason and status 126 or 127.
- **Credential Sets** (issue #5490). A row's [`credentialSets`](#projection-hooks) name the sets of the
  [`credentials`](#projection-credentials) projection the hook gets, in `ctx["secrets"][set][field]`, strings; `ctx["secrets"]` is `{}`
  without one, and holds no set the row does not name. The child reads them as one JSON object on its stdin, a pipe only it holds, before
  the hook runs: never in its arguments or environment. The child itself writes each value as `[redacted]` in all it writes, print()
  and errors alike, in the forms Core hides in [the service's output](#logs-in-the-services-output) (as it is, without the spaces around it,
  percent-encoded and as a URL's path and a URL's user print it, as the Basic authorization of an empty user, and as a Starlark string's `repr()` holds it),
  which one function gives both, so that the main log, the Update's transcript and Core's output get none of
  them; each write is a whole line or error, so no value is cut between two. The limits of that section stand: a value under six bytes
  stands alone, and a changed one is not found. A set the node does not have, or a field of one without a value, does not start the hook:
  one line names the set, and the field when it is one without a value, never a value, and the next hook runs. The Update and [`--run-hooks`](#hooks-outside-an-update)
  do the same. A secret written into the script is the administrator's own: Core does not know it.

## Methods

| Method | Parameters | Reply |
|---|---|---|
| `GetVersion` | none | `{"service": "pfblockerng-core", "apiVersion": "v1", "version": "v4.0.0", "status": "serving"}` |
| `GetSettingsSchema` | none | the native schema: `{"schemaVersion", "projections": [{"id", "fields": [...]}]}` |
| `GetSettings` | `projectionIds` (optional; none: all) | `{"initialized", "revision", "projections": [{"resourceId", "generation", "value"}]}` |
| `InitializeSettings` | `requestId`, `settings` | `{"revision": 1, "projections": [...]}`: every projection |
| `SaveSettings` | `requestId`, `changes` | `{"revision", "projections": [...]}`: the projections whose value changed, and the revision, as Core read the backend again after the write (a failed read keeps what was written) |
| `ValidateSettings` | `changes` | `{}`, or the errors `SaveSettings` would give (bar the rules for an added IP group, for a reference a change adds to an alias or a Schedule the platform does not have, and for a change of the action of a group or a continent; what is new is told by the settings Core read last, see below); changes nothing |
| `SettingsChanged` | optional `pendingApply` (issue #4599) | what `GetSettings` answers: Core read its backend again, and pfB-DNS and the CrowdSec bouncer are configured again |
| `PlatformChanged` | none | `{}`: Core reads the platform document again, configures pfB-DNS with it and names the [event log](#the-event-log)'s interfaces and clients by it |
| `ClearDNSCache` | `requestId` | `{"cleared": bool}`: pfB-DNS's reply cache is emptied; `false` while pfB-DNS serves nothing |
| `GetDNSStatus` | none | `{"instance", "generation", "outcome": {"state", "generation", "error"}, "status", "dnsbl", "snapshot"}`: pfB-DNS's state, its applied status, what the decider loaded and whether that is the last Update's snapshot ([GetDNSStatus](#getdnsstatus)) |
| `GetDNSBLStats` | `detail` (optional boolean) | `{"groups", "totals", "owners", "detail", "clientEpoch"}`: the DNSBL statistics; `totals`, `owners` and `detail` only with `detail` ([DNS statistics](#dns-statistics)) |
| `GetResolverStats` | `detail` (optional boolean) | `{"resolver", "detail", "lastClear": {"ip", "dnsbl"}, "clientEpoch"}`: the Resolver's query counts and the last clears; `detail` only with `detail` |
| `ValidateClientEpochs` | `epochs`: `{"dnsbl" \| "resolver": epoch}` | `{"valid": bool}`: whether every named database still grants client addresses under that epoch |
| `ClearDNSCounters` | `requestId`, `ip`, `dnsbl` (booleans, at least one `true`) | `{}`: the DNS statistics are cleared and the clear is stamped |
| `ClearFeedData` | `requestId` | `{}`: the lists in the database folder are removed (`original`, `dnsbl`, `dnsblorig`, `deny`, `permit`, `match`, `native`, `ET`, `snapshot`, `masterfile`, `mastercat`), a link as a link, and their copies in `lists` of the state folder; `conflict` while an Update or Core's maintenance holds Core's admission, and `unavailable` when Core is stopping or cannot take the admission, both with nothing removed; `unavailable` also when a list could not be removed (the others still are). The wizard reset uses it (issue #4450) |
| `SaveDNSBLStats` | `requestId`, `groups`: `[{"name", "timestamp", "entries"}]`, `active`, `configured` (a list, or `null`) | `{}`: the DNSBL groups' rows and owners are saved ([DNS statistics](#dns-statistics)) |
| `MetricsClientReconcile` | `requestId`, `on` (boolean), `waitMs` (optional) | `{}`: every statistics database grants client addresses (`on`), or forgets and revokes them |
| `GetMetrics` | none | pfBlockerNG's metrics as Prometheus text, `text/plain; version=0.0.4; charset=utf-8` ([GetMetrics](#getmetrics)); read-only |
| `DNSBLDisable` | `requestId`, `seconds` (optional, 1 to 3600) | `{"applied": true, "live", "message"}`: pfB-DNS stops blocking ([DNSBL Control](#dnsbl-control)) |
| `DNSBLEnable` | `requestId` | `{"applied": true, "live", "message"}`: pfB-DNS blocks again |
| `AddBypass` | `requestId`, `ip`, `seconds` (optional, 1 to 3600) | `{"applied": true, "live", "message"}`: pfB-DNS no longer blocks for the client `ip` |
| `RemoveBypass` | `requestId`, `ip` | `{"applied": true, "live", "message"}`: pfB-DNS blocks for the client `ip` again |
| `FilterReloaded` | none | `{}`: the Outpost reads pf's rules again, and pfB-DNS the platform document |
| `FirewallEvents` | `requestId`, `lost`, `events`: at least one | `{}`: Core took what pfBlockerNG's firewall rules logged ([FirewallEvents](#firewallevents)); `unavailable` in a Core started without `--firewall-events` |
| `SimulateFirewall` | a `fwsim.Packet` | a `fwsim.Result`: what pf would do with a new connection ([SimulateFirewall](#simulatefirewall)); the pfSense Outpost's own, read-only |
| `CrowdSecStatus` | none | `{"running": bool, "status": {...} \| null}`: the CrowdSec bouncer's status, `null` while none runs |
| `StartUpdate` | `requestId`, `trigger`: `manual` (`scope`, `forceParse`, `forceDownload`), `apply` or `retry`; optional `lifecycle`, `pkgOp` | `{}` once the Update is admitted; `conflict` while one runs (`reasonCode` `update_running`), or while Core is still finishing work of its own (`core_busy`) |
| `GetUpdate` | `after` (optional cursor, a decimal string; default: the start) | `{"running", "update", "log", "next"}`: the current or last Update and a chunk of its log; `next` is a string; `pendingApply` too while a settings file's change waits for an apply |
| `GetSchedule` | none | `{"scheduled", "feeds", "extras", "lastSuccessfulCheck"}`: when the feeds and the Extras were last checked or run and are next due, and each item's last successful check |
| `GetUpdateFailures` | none | `{"failures": [{"resource", "stage", "code", "params", "message", "since", "feed", "group", "provider"}]}`: what Updates left failed, such as feeds that do not download, and country data that is old ([GetUpdateFailures](#getupdatefailures)) |
| `ResetFeedFailures` | `requestId` | `{}`: every feed's failed-download count for the day is reset ([ResetFeedFailures](#resetfeedfailures)); `unavailable` when the Updater's state cannot be read or written |
| `SetTemporaryUnlocks` | `requestId`, `unlocks`: `[{"domain", "type", "expires", "lock"}]`, at most 4096 | `{}`: `dnsbl/manifest` republished with them as its `unlock` and `lock` rows ([SetTemporaryUnlocks](#settemporaryunlocks)); `conflict` while an Update runs (`reasonCode` `update_running`), while Core is still finishing work of its own (`core_busy`), or for a non-empty set with no manifest (`no_dnsbl_build`); `unavailable` without `--resource-dir` |
| `GetTemporaryUnlocks` | none | `{"unlocks": [{"domain", "type", "expires", "lock"}]}` (`lock` only on a lock): the manifest's unexpired `unlock` and `lock` rows, `[]` without a manifest; `unavailable` without `--resource-dir` |
| `SetTemporaryIPUnlocks` | `requestId`, `unlocks`: `[{"address", "table", "expires"}]`, at most 4096; `exempt` (optional): `[address]` | `{}` once Core holds them, `{"queued": true}` while an Update runs, the Outpost is busy or cannot be reached, or its jobs outlast 3 s ([SetTemporaryIPUnlocks](#settemporaryipunlocks)); `conflict` for a new unlock of an address neither the table's set nor a Deny set holds, or for a new or longer one of an address `table` holds through GeoIP or a Custom List, and nothing changes; `conflict` also, with the rest carried out, for a longer one that Core ends meanwhile; `unavailable` when the Outpost could not punch or restore an address, or without `--resource-dir` |
| `GetTemporaryIPUnlocks` | none | `{"unlocks": [{"address", "table", "expires"}], "queued", "denyTables": [table]}` (`queued` only while a Set waits): the unexpired temporary IP unlocks and the Deny tables each of them covers; `unavailable` without `--resource-dir` |
| `GetUpstreamState` | none | `{"serving", "unbound", "fallbackActive", "secondServerDelayMs", "routes": [{"route", "servers": [{"server", "addresses", "transport", "up", "downUntil", "lastError", "lastErrorAt"}]}]}`: pfB-DNS's upstreams as its forwarder holds them (`go/pfb_core/dns/forward`); `serving` `false`, `routes` `null`, while pfB-DNS serves nothing. No `fallback` route with `unboundFallback` off. `secondServerDelayMs` is omitted when off |
| `CheckUpstreamServers` | `row` (optional): `{"transport", "host", "address", "relay"}`. `relay` is required for `odoh`. | `{"servers": [{"server", "host", "addresses": [{"address", "works", "transport", "rcode", "reason"}], "reason", "reasonCode", "reasonParams"}]}`: each server asked the root's NS as the forwarder asks it, within 8 s; without `row` the servers DNS > Status checks (issue #4410), with it that one server; a server that no address was found for has a `reason` with its [`reasonCode`](#the-code-of-a-reason), the `reason` of an address is that of the network or the server and has none; a `row` that cannot be checked is `invalid_argument` (`row.<field>`, with a [code](#codes-of-the-settings-checks)), platform data that cannot be read is `internal` |
| `GetSPOAStatus` | none | `{"enabled", "listen", "generation", "loadedAt", "entriesV4", "entriesV6", "aliases", "lookups", "blocked", "errors", "byAlias", "byFeed"}`: the SPOA listener's lists and counters (`go/pfb_core/spoa.go`); `enabled` is whether it answers from pfBlockerNG's lists, the counters cover CrowdSec's answers too. `listen` is the address or the socket's path it listens on, `""` for none. Without `--jobs-fd`, `listenError` says why Core does not listen although SPOA is on ([the SPOA socket](#the-spoa-socket)); it is left out otherwise |
| `ReloadSPOA` | `requestId` | what `GetSPOAStatus` answers, after the SPOA lists were read again from the database folder; with the lists off nothing is read. When a list cannot be read, the lists served stay, `generation` with them, and Core logs why |
| `GetResources` | `resources` (optional; none: nothing is read): resource id to cursor | `{"resources": {id: item}}`: per resource unchanged, a delta from the cursor, or the full body, described without its members; read-only |
| `GetResourceBody` | `id`, `generation`, `part` (`members`, `add` or `remove`), `from` (with `add` and `remove`) | the part's lines as `text/plain`, streamed from the store; read-only |
| `ListLogs` | `type`, `folder` (type `category` only) | `{"files": [...]}`: the files of a Logs page type in Core's folders, sorted ([Logs](#logs)); read-only |
| `ReadLog` | `type`, `folder`, `name`, `tail` (0 to 100000) | `{"data", "lines"}`: the last `tail` whole lines that fit in 8 MiB (base64) and the file's line count; with `tail` 0 the whole file as `text/plain`, up to its length when opened; read-only |
| `ClearLog` | `requestId`, `type`, `folder`, `name` | `{"cleared": true}`: the file emptied (a log Core keeps open) or removed; `invalid_argument` for a type that is never cleared |
| `SearchASN` | `term` | `{"asns": [...]}`: the first 20 lines of the ASN table (`--asn-table`) that hold `term`, ignoring case; `[]` without a table. Read-only (issue #4453) |
| `GetGeoISOs` | none | `{"isos"}`: the GeoIP country folder's ISO list (`.geoip_isos`), as one comma-separated string; `""` before a conversion published one. Read-only (issue #4453) |
| `CheckListed` | `rows`: `[{"action" (block, permit or match), "list", "feed", "entry", "address"}]`, as rows of the block, permit and match logs name them | `{"rows": [{"listed", "feed", "entry", "alias", "reputation", "custom"}]}`, in the order asked: `listed`, with `feed`, `entry` and `alias` empty, when that entry is still in that feed's published list; otherwise the feed that holds the address now and its entry, `""` when none does, the feeds of the group of `list` first, as [the event log](#the-event-log) looks for it. A row of an ET IQRisk category (`feed` holds a `:`) is compared with the categories alone. `alias` is the alias the last Update of scope `ip` or `both` (for DNSBLIP's list, also `dnsbl`) published that list in: its group's; for a country's, the continent that holds the entry; for a category, that of a feed the row names. Of two, it is `list` itself. It is `""` for a listed row, for no feed, and for a list published in no alias. `reputation` is the /24 that Reputation blocks as a whole and that holds the address now, also of a listed row, else `""` (issue #5134); for the rule of a GeoIP continent, on which Reputation never acts, it is `""` (issue #6049). Then `entry` of a row that is not listed is the feed's own entry, as the last Update read it, or `feed` is the fixed word `Reputation` and `entry` the /24 when no feed of the group has the address itself. `custom`, `false` without a /24, is whether the group's Custom List, as published, holds the address: no unlock opens that list, and an Exempt group only one with a domain name ([Exempt groups](#exempt-groups)). It follows the published lists, so until the host has applied them the firewall may still hold the address in another table. Read-only; `unavailable` in a Core without the event log (issue #4725) |
| `GeoLookup` | `address` | `{"country", "asn"}`: the ISO code the GeoIP database holds for the address, and the record of the ASN database as one text (`ASN:  AS64500 \| domain:  example.com \| name:  Example Inc. \|`); `""` for what they do not hold, and for a database that is not there. Read-only; only in a Core with `--db-dir` (issue #4724) |
| `LookupListed` | `addresses`, `domains` (at least one, at most 1024 together); `client`, `time` (optional, for the domains) | `{"addresses": [{"address", "sets", "country", "asn", "as", "unknown"}], "domains": [{"domain", "result", "generation"}], "client"}`: every set that holds each address, with its feeds, and what the DNSBL and the client's policies say of each domain ([LookupListed](#lookuplisted)). Nothing is resolved. Read-only (issue #4300) |
| `SimulateTraffic` | `target`; `client`, `direction`, `time`, `qtype`, `transport`, `listener`, `resolveUpstream` (optional) | `{"input", "segments", "diagnosis", "changes"}`: why a client does not reach a URL, a domain or an address, as far as Core decides it, and which changes of the settings turn that around ([SimulateTraffic](#simulatetraffic)). Read-only (issue #4300) |
| `ListListScripts` | none | `{"scripts": [{"name", "builtin"}]}`: the list scripts Core keeps, the built-ins (`builtin` true) first, then the admin's, each sorted by name; an admin script a built-in shadows is not listed. Read-only (issue #4454) |
| `ReadListScript` | `name` | `{"name", "builtin", "content"}`: the script a feed's bare `name` finds; `not_found` for none. Read-only |
| `SaveListScript` | `requestId`, `name`, `content`, `create` (optional, default false) | `{}`: the admin's script `name` holds `content` (a shell or Python script executable, a Starlark one only read), written whole; `invalid_argument` for a [reserved name](#list-scripts), and with `create` true `conflict` for a name the admin already has, which keeps its content |
| `DeleteListScript` | `requestId`, `name` | `{}`: the admin's script is gone; `not_found` for none, `conflict` for a built-in |
| `GetFeedCatalog` | `locale` (optional, such as `pt_BR`) | `{"version", "catalog", "categories", "texts": {key: text}, "waiting"}`: [the feeds bundle](#the-feeds-bundle) Core uses: its version, its catalog, the categories of its feeds (not there for a release without them), and every text that both name, in `locale` or else in its base language or English. The texts are plain text and the links come from a file, so a page escapes both. `waiting`, only when there is one, is the version of a newer bundle that waits for `AcceptFeedCatalog`. `unavailable` without a valid bundle. Read-only (issue #5692) |
| `AcceptFeedCatalog` | `requestId`, `version` | `{"version"}`: Core uses the feeds bundle `version`, which waited. One already in use is accepted too; any other is a `conflict` (`reasonCode` `catalog_not_waiting`). When its list scripts cannot be written, the call fails and it waits on (issue #5692) |
| `CheckFeedURL` | `url`, `rsync` (optional boolean: the feed's format is rsync) | `{"allowed": bool, "reason", "reasonCode", "reasonParams"}`: whether a feed download would accept `url`, by the download's own gate (`feedfetch.Policy.Check`) over the `ingest` and `schedule` projections' feed-host policy; `reason`, only on a refusal, says why, and [`reasonCode`](#the-code-of-a-reason) is its code. Literal hosts are vetted as written, names are resolved by Core, for at most 4 seconds. Read-only; only in a Core started with `--update-loop` (issue #4510) |

`GetVersion` is also the health check: a `200` with `status` `serving` means Core takes requests. `version` (issue #4978) is the
version of the package Core ships in, with `v` before it, linked in when the package is built; a build without one answers
what Go recorded (the module's version, else the first 12 digits of the commit, with `+dirty` after them when the checkout
was modified), else `v??`.

pfB-DNS's methods (`PlatformChanged`, `ClearDNSCache`, `GetDNSStatus`, `DNSBLDisable`, `DNSBLEnable`, `AddBypass`,
`RemoveBypass`, `GetUpstreamState` and `CheckUpstreamServers`) exist only in a Core
that hosts pfB-DNS: one started with `--dns-host` (`go/pfb_core/main.go`). Any other Core answers them `not_found`.

The DNS statistics methods (`GetDNSBLStats`, `GetResolverStats`, `ValidateClientEpochs`, `ClearDNSCounters`, `SaveDNSBLStats`
and `MetricsClientReconcile`) and `ClearFeedData` exist only in a Core started with `--db-dir`, whose folder holds the two databases
(`pfb_py_dnsbl.sqlite` and `pfb_py_resolver.sqlite`) as Core-private files. With `--dns-stats-from`, Core first moves a 4.0
install's databases, with their counters, from that folder into its own (#4449).

Only the admitted uids are served ([Local authentication](#local-authentication)).

## Settings

Core's native settings (issue #3842). Core holds them in memory, loaded from a [settings backend](#settings-backends)
(issue #3924), and serves `GetSettings`, `GetSettingsSchema` and `ValidateSettings` from memory.

- **Schema.** A projection is a group of fields, published as the resource `settings/<id>`. A field has a `name`, a
  `type` (`bool`, `int`, `enum`, `string`, `list`) and a `default`. It may also have:
  - `enum`: the allowed values;
  - `min` / `max`;
  - `pattern`: a regular expression (RE2) a string matches whole; `reserved`: values a string may not take;
  - `secret: true`;
  - `requires`: a bool field of the same projection; while that one is false, this bool is held false;
  - for a `list`: `items`, the fields of each item (a JSON object), and `key`, the item field that identifies it,
    required and unique in the list. A list is set whole: an item missing from it goes, and an item's missing fields
    keep the values of the item with the same key (a secret the client cannot read survives), else take their defaults.

  A projection may carry `readOnly: true` (issue #3975): Core only reads it, from its backend. `InitializeSettings`,
  `SaveSettings` and `ValidateSettings` refuse a change set that names it, with any content (also `{}` and `null`):
  `invalid_argument`, one field error naming the projection (`changes.ingest`, or `settings.ingest` for `InitializeSettings`, whose argument is
  `settings`), and nothing of the change set is applied.
  `InitializeSettings` gives it its defaults. [`ingest`](#projection-ingest), [`maintenance`](#projection-maintenance) and
  [`hooks`](#projection-hooks) are read-only.
- **Revision and generations.** The configuration *revision* names the state Core read last. It comes from the backend and is
  compared only for equality. A client sends none with a save (issue #5330): pfSense writes `config.xml` whole, and the last
  writer wins whatever pfBlockerNG checks, so `SaveSettings` reads the backend, applies its changes to that configuration and writes it, as a pfSense page reads
  `config.xml` when its request starts. What a page stored before the save started is kept, though Core had not read it yet;
  of two saves that overlap, the last one to write wins. A request that
  still holds `expectedRevision` is `invalid_argument` (an unknown parameter). Core passes the revision it read to its backend
  with the write, and a backend may refuse the write when its configuration moved since (`settings.json` does). A projection's *generation* is derived from its value as a read shows it (53 bits of the
  SHA-256 of its JSON, secrets as their presence): it is never stored, stays equal across Core restarts while the value
  is unchanged, and moves when what a read shows changes.
- **`settings` / `changes`.** An object of projection id → field → value. JSON `null` resets a field to its default.
  `InitializeSettings` fills every field it is not given with its default.
- **Validation.** The whole resulting configuration is checked before anything is written. Any error rejects it all:
  `invalid_argument`, with one field error per fault (`changes.dns.decisionCacheMax`, `changes.<unknown projection>`).
- **Conflicts** (`conflict`):
  - `InitializeSettings` on an initialized Core (always, on the adapter backend), or whose write the backend refuses as a
    conflict (Core then reads the backend again);
  - `InitializeSettings` and `SaveSettings` with `--settings-file`, for any well-formed request, whatever its
    values: the platform owns the settings;
  - `SaveSettings` before initialization;
  - `SaveSettings` whose write the backend refuses as a conflict, without a field error: its configuration moved since
    Core read it (Core then reads the backend again, and once that read succeeds `GetSettings` shows the revision that moved). The
    client reads again and reapplies its change. The pfSense adapter never refuses one (issue #5330).
- **Backend failure** (`unavailable`): the backend could not be read or written. Core keeps the values it last read. A
  call that the method's 25 s deadline cut off answers `internal` (logged) instead.
- **No run.** A save starts no run.
- **Secrets are write-only.** A read shows a secret field as `{"present": true|false}`, never its value, in list items too.
  Code inside Core's process (the feed phase) reads a projection with its secrets in clear through `Store.GetClear`
  (`go/pfb_core/settings`); no API method answers it, and a test pins that `GetSettings` still shows presence only.
- **One Core per state directory.** Core holds an exclusive `flock` on `core.lock` in `--state-dir` while it runs, with
  either backend. A second `pfb-core` on the same directory does not start. With `--update-cmd` the directory also holds
  `schedule_state.json` and `update.log` ([Update command](#update-command)).
- **Schema growth.** A projection or field the backend does not hold yet reads as its default. A projection or field
  the schema no longer has stops the start (file backend) or fails the read (adapter): removing one needs a migration.
  *Amendment 2026-11-18 (issue #4055): a field the schema retires is listed as retired in its projection, and a load
  drops it instead of refusing (`dns.logViaWebserver`, `dns.hstsNullBlocking`, `ingest.sinkholeV4`,
  `ingest.sinkholeV6`, `ingest.dnsblLenient`, `extras.maxmindCsvDisabled`); the next save stores the settings without it. The API still refuses the name. Any other
  unknown field still stops the start. Likewise a field may map a legacy stored token to its current value, as
  `PfbConfig`'s read adapters do (#4060), or a field of before may become other fields
  (#6583: `logging` of `policy/dnsbl` loads as `blockResponse` and `logBlocks`). A feed's `state` `flex` loads as `enabled` with `skipCertificateCheck` and `allowOldTls`, or without them when it has a credential set (#6582). A `geoip` feed with `state` `hold` loads as `enabled` in the same way (#5907).*
- **Replay and restarts.** The `requestId` memory is the process's own. After a restart, a repeated
  `InitializeSettings` gets `conflict` (the settings are initialized) instead of the first result, and a repeated
  `SaveSettings` is applied again, over whatever was stored since. A client that does not know whether its save ran reads
  `GetSettings` first.

### Settings backends

`settings.Backend` (`go/pfb_core/settings/backend.go`) reads the projections with a revision and writes a whole new
configuration against an expected revision. Core reads it at start (a failed read stops the start; the Outpost starts
Core again), on `SettingsChanged` and at the start of every `SaveSettings`, and writes through it on `InitializeSettings` and `SaveSettings`, except
through the platform file, which Core never writes: it refuses both. Values flow only from the backend into Core's memory.

| Deployment | Flag | Backend |
|---|---|---|
| Standalone Core | none | **File** (`FileBackend`): `settings.json` in `--state-dir` |
| Outpost-authoritative (pfSense) | `--settings-backend-cmd outpost:settings` (a `PATH` elsewhere) | **Adapter** (`AdapterBackend`): the platform configuration, through the Outpost's [settings job](#outpost-jobs) |
| A platform that owns the settings and renders them (Andaru) | `--settings-file PATH` | **Platform file** (`PlatformFile`): the file at `PATH`, which Core only reads |

**File backend.** One document, `settings.json` (0600, in the 0700 state directory): `{"format": 1, "revision": N,
"projections": {"<id>": {"values": {...}}}}`. The revision is 1 after `InitializeSettings` and advances on every accepted
`SaveSettings`. A save writes `settings.json.tmp`, syncs it, renames it into place and syncs the directory, so a crash
leaves the previous revision readable. A store file Core cannot read stops the start; Core never comes up uninitialized
over it.

**Platform file** (issue #4752). The document is the file backend's, and the platform writes it, at a revision (1 or more) of
its own choosing: a rollback may lower it. The path is absolute and may be outside the state directory, so that Core need not
be able to write it; the platform replaces the file by a rename, so that a read never sees half of one, and then sends
[`SettingsChanged`](#settingschanged). Core never writes it: `InitializeSettings` and `SaveSettings` are refused, and a value a
load sanitises is used clean and stays as it is in the file, its faults in Core's log. A file that is missing, does not parse
or holds a value Core refuses is a failed read, never an uninitialized Core: it stops the start, and later Core keeps the
settings it read last. The Update loop and `--run-hooks` read the same file, and nothing falls back to `settings.json`. The
flag excludes `--settings-backend-cmd` (exit status 2).

The document may carry one member more, `pendingToken` (issue #5713), so that a change that waits for an apply survives a
restart of Core and of the platform: a string of 1 to 64 printable ASCII characters (`0x21` to `0x7e`), which the platform makes
new for each change that needs an apply and otherwise leaves as it was. Core records the token it applied last (`appliedToken` in
`updater.json`), and the change waits for an apply while the file holds another one. It then counts as `platform.pendingApply`
does for the adapter: with scheduled work on, the one Update of the next quarter hour applies the change, a `scheduled` one when something
is due and else an `apply` ([a waiting change](#a-waiting-change)); or Core starts the `apply` Update
at once on a [`SettingsChanged`](#settingschanged) with `pendingApply` ([when it ends](#update-and-schedule), if an Update runs).

- **What settles it:** any Update of scope `both` (every one but a `manual` Update of one scope) whose apply succeeded, and only the token that
  Update read at its start: one placed while it runs still waits. An Update whose apply fails, or that is skipped or ends before its record,
  leaves the change waiting, and so does a one-scope Update (as issue #4621).
- **What does not wait:** a file without the member, or with `null`, and a file placed again with the token applied last, as after
  a rollback before any Update took up the change. Once an Update began to build the lists of another file, or an
  `apply` Update began to take the package down for one that switches it off, the earlier file waits when it is placed again,
  whatever became of that Update.
- **A token outside the rule** does not refuse the file or lose the change (as issue #4263): Core logs it, and uses a mark
  derived from the value's bytes in its place, so that the change waits until an apply succeeds.
- **An `updater.json` that is missing or cannot be read** records no token, so a file that holds one is applied once more.

The token is not a setting and not part of the revision, the apply request does not carry it, and [`GetUpdate`](#getupdate)
answers whether the change waits. It asks for no download: a feed whose source changed is checked when it is next due.
Core refuses to read a `settings.json` of its own that holds one.

**Adapter backend.** Core holds no platform path or name: the command comes only from the flag. Each call runs the
command once, writes one JSON request to its stdin and reads one JSON reply from its stdout (exit status 0). A read may
take 10 s, a write 20 s, and neither outlasts the 25 s of the method that asked: past either, the command's whole process
group is killed, and the group is killed when any call ends, so nothing the command started outlives the call. Calls run
one at a time. The method's 25 s starts with the method, so the wait for a turn counts against it: a call whose deadline
has passed when its turn comes never starts the command, and a save's first read and its write share the 25 s. The wait itself is not cut short by the deadline. A write that
timed out may still have been applied: the Outpost's next quarter-hour maintenance finds the revision moved and Core reads it. A reply over
32 MiB (the feed projections carry custom lists), a non-zero exit, a reply that is not exactly one JSON object of
version 1, a revision of 0, or read values the schema refuses fail the call. The configuration always exists, so
`InitializeSettings` is refused, and Core never writes `settings.json`.

Protocol, version 1:

| Request | Reply |
|---|---|
| `{"version": 1, "op": "read"}` | `{"version": 1, "revision": N, "settings": {"dns": {...}, "feeds/ipv4": {...}, "feeds/ipv6": {...}, "feeds/dnsbl": {...}, "schedule": {...}, "ingest": {...}, "policy/ip": {...}, "feeds/geoip": {...}, "policy/dnsbl": {...}, "extras": {...}, "hooks": {...}, "maintenance": {...}, "pfbdns": {...}, "crowdsec": {...}, "events": {...}, "spoa": {...}, "credentials": {...}, "policy/clients": {...}}, "platform": {"pendingToken": "...", "pendingApply": false, "applySettings": "..."}}` |
| `{"version": 1, "op": "write", "expectedRevision": N, "settings": {...every projection, every field}, "renamed": {...}}` (`renamed` optional) | `{"version": 1, "revision": M}` |

A write's `expectedRevision` is the revision of Core's last read. The pfSense adapter checks only that it is a non-negative
integer and does not compare it (issue #5330): it stores the write over `config.xml` as it is then, as pfSense's own pages
do, and a write that changes nothing answers the revision `config.xml` is at.

A write may hold `renamed` (issue #3977): for each value Core's read sanitised, the value stored, as
`{"<feeds projection>": {"name": {"<stored>": "<sanitised>"}}}`. Core sanitises a group name
on every read as the PHP update pass did in config.xml (`preg_replace('/\W/', '', ...)`: every character that is not an
ASCII letter, digit or underscore goes), validates the sanitised value, and writes the settings back once with `renamed`
when the read changed one. The adapter matches a group under its sanitised key to the stored one `renamed`
names, so the stored row takes the clean name and keeps its own keys; the adapter itself knows no sanitising rule. A
write-back the adapter refuses changes nothing; Core keeps the map and sends it with every write until a read finds
nothing to sanitise. A value that is empty or another's once stripped is no setting: Core leaves that group
out of its settings, keeps running, maps the stored value to `""`, and the adapter leaves the stored group, its entries
included, as it is. Core tells the user through its platform's notification driver (below).

| `{"version": 1, "op": "notify", "faults": ["...", ...]}` | `{"version": 1}` |
| `{"version": 1, "op": "dns"}` | `{"version": 1, "dns": {...}, "firewall": {...}, "aliases": {...}, "schedules": {...}}`: the Outpost's own op, which its platform document is made from |
| `{"version": 1, "op": "unbound", "action": "stop"}` (or `"move"`, `"start"`) | `{"version": 1}`, with `"held": true` for a `start` that kept Unbound off port 53 |
| `{"version": 1, "op": "dns_notice", "text": "..."}` | `{"version": 1}` |
| `{"version": 1, "op": "zta_notice", "text": "..."}` | `{"version": 1}` |
| `{"version": 1, "op": "dnsbl_notice", "text": "..."}` | `{"version": 1}` |
| `{"version": 1, "op": "core_notice", "text": "..."}` | `{"version": 1}` |
| `{"version": 1, "op": "listeners"}` | `{"version": 1, "listeners": {"pfbdns", "pfbDns", "enabled", "spoa", "dns"}}` |

`notify` is the pfSense notification driver (issue #3977): the faults are every stored value Core leaves out, one line
each. The adapter files them as one pfSense notice (`pfBlockerNG Core settings`), files nothing while the same text
stands, and closes the notice when `faults` is empty. Core sends a list only when it differs from the last one a call took
(none at start); a failed call is made again by the next read. The Core Updater's own read of the settings notifies no one:
the daemon's does. A build selects its drivers together (`settings.Platform`): `--settings-backend-cmd` is pfSense's settings
adapter and notices; without it, the settings file (`--settings-file`, else the state directory's) and Core's log.

The same adapter is pfB-DNS's pfSense DNS platform driver (issues #4303, #4298; `settings.AdapterDNS`):

- `dns` answers the platform data raw as pfSense holds it (`pfb_core_dns_platform()`): what each interface-list token resolves to
  (its state and addresses), the interfaces and VIPs with their descriptions and devices, the Resolver VIPs, the Resolver (whether it is enabled,
  its port and Unbound's PROXYv2 backend port), the System > General Setup servers and the learned ones (only
  when the list may be overridden), whether the system's domain is the network's own (`domainLocal`, issue #4357), host and domain overrides, static DHCP mappings, and Kea's control sockets and lease files. Core
  owns every rule it applies to them (`dnsConfigOf()`).
- `unbound` stops Unbound (`stop`) for Standalone mode; moves the Resolver to loopback in Unbound mode (`move`: regenerates Unbound
  from the moved section built in memory, never written to config.xml; not repeated while the same move is in place; refused with
  its reason, as an `unavailable` error, when it cannot be made safely); or asks for Unbound's return (`start`): kept aside (`held`)
  while pfB-DNS is on and the Resolver can be moved, else given back as config.xml has it, started when stopped and regenerated when it
  runs moved, never while the Resolver is disabled (`pfb_core_unbound()`). The Outpost sends it ("Listeners").
- `listeners` answers what the Outpost binds for Core ("Listeners") without the whole settings read: the `pfbdns` projection,
  pfB-DNS's switch (`pfbDns`) and pfBlockerNG's (`enabled`), the SPOA address (`pfb_spoa_listen_address()`, `""` for none) and the
  `dns` op's platform data.
- `dns_notice` files pfB-DNS's own notice (`pfBlockerNG pfB-DNS`, the Unbound-mode forwarding fallback), or closes it when `text` is
  `""` (`pfb_core_dns_notice()`).
- `zta_notice` does the same for the notice `pfBlockerNG Zero Trust` (issue #5744): the firewall refuses pfB-ZTA's rules.
- `dnsbl_notice` does the same for the notice `pfBlockerNG DNSBL snapshot` (issue #4986): pfB-DNS serves the previous DNSBL snapshot, or SERVFAIL.
- `core_notice` is the Outpost's, not Core's (issue #4451): it files the crash-loop safe-mode notice (`pfBlockerNG Core safe mode`), or
  closes it when `text` is `""`.

A read also answers `platform.applySettings` (issue #5990): what the Outpost apply uses of these settings, as base64. Core keeps
it in memory, never looks inside and hands it back in the apply's request (`settings`); it holds no secret, no API method answers
it, and it is not part of the revision. Its first 32 bytes are an HMAC-SHA-256 of the rest, made with the Outpost's revision key: the
apply runs as root and refuses settings that Core made or changed.

A read may answer `platform.feedIds` (issue #6119): the feeds and Custom Lists that have another ID than before, by `ipv4`, `ipv6` and
`dnsbl`, each as `["before", "after"]` in the order in which they got it. `before` is the header that an earlier version had, without
`_v4` or `_v6`, or the ID before a sync. Core gives the saved download, the lists, the times and the open failures of the one to the other,
following a feed that moved twice, so the platform may keep every pair. Without a pair the object is empty or absent, never a list, as PHP
writes an empty array: a list fails the read. Core does nothing for a pair whose last ID is no feed of the settings,
or whose `before` still is one.

A read also answers `platform.pendingToken` (issue #4031): the Outpost's pending-changes token (`pfb_pending_changes_token()`), a
string, or `null` when nothing is marked. The adapter takes it before it reads the configuration, so a change
marked meanwhile stays pending. It is not a setting and not part of the revision. Core keeps its JSON value as the adapter wrote
it (`Store.PendingToken`, in-process only), hands it back to the platform in the apply request and never parses, compares or logs
it; no API method answers it. A token outside the request's `pendingToken` rule (below), such as bytes that are not UTF-8
or a token over 64 characters, is answered as `null`, never substituted or cut, while `pendingApply` still counts the
marker as pending; the apply replaces the marker's token (issue #4263). A write's reply holds no `platform`.

A read also answers `platform.pendingApply` (issue #4038): a JSON bool, whether the Outpost holds a change that waits for an
apply (`pfb_core_update_pending_apply()`: the pending marker not yet applied, or the due ledger's `pending_apply`), or
(issue #4599) a recorded install lifecycle, which the read then also answers as `platform.lifecycle` (`{"lifecycle":
"install", "pkgOp": ...}`; a record that cannot be read is discarded and logged). Like the
token, it is not a setting and not part of the revision. Core keeps it from its last read (`Store.PendingApply`, `false` when the
member is absent), and the Core Updater reads it at the start of an Update instead of interpreting the token. A value that is
not a JSON bool fails the read.

A read carries secrets (feed credentials, the proxy password, the Blacklist providers' passwords) to Core; only Core's API hides them. A write carries `ingest`
as Core read it; the adapter never writes it, and refuses (`invalid_argument`, field errors `ingest.<field>`) a write whose
`ingest` differs from what config.xml and the platform project. Core reads both when a save starts, so only a value
that changes during the save is refused so, and the next save reads it.

A refusal is `{"version": 1, "error": {"code", "message", "fieldErrors"}}`: `conflict` (another adapter's refusal of a
configuration that moved; the pfSense adapter answers none), `invalid_argument` (a malformed request or value; nothing written), `unavailable` (nothing was
written: the platform refused the write, ...). While it serves Core, the adapter calls Core's DNS statistics
methods and nothing else: a `metricsClientIp` change runs `MetricsClientReconcile`, and after a failed grant or undo
`GetDNSBLStats` and `GetResolverStats` (issue #4449). They share no lock with the settings store, so they never wait on the save that waits on the
adapter.

### SettingsChanged

The Outpost's notice that its configuration may have changed. Core reads the backend again and answers what
`GetSettings` answers for every projection. It takes no `requestId`. A failed read is `unavailable` (`internal`, logged,
when the method's 25 s deadline cut it off), and Core keeps the values it last read. The Outpost calls it:

- after every `write_config()` of a save page that writes a Core-modelled setting;
- after an HA policy receive that changed the configuration, with `pendingApply: true` (issue #4599);
- in the quarter-hour maintenance, when the revision its configuration projects differs from the one `GetSettings`
  reports. So a failed notice, or a change made outside the save pages (a restore, a config history revert, a
  migration), reaches Core by the next maintenance run.

The one optional parameter, `pendingApply` (bool, default false), says that a change waits for an apply. Once the read
succeeds, Core starts the `apply` Update at once when an apply is owed or a change waits for one,
as its quarter hour would, though the scheduled-work off switch is present: the receive is an event, as a page save is (an Update that already runs is no error: Core asks
again [when it ends](#update-and-schedule)). A save page never sends it: a deferred page's change waits for the
next Update. Any other parameter is `invalid_argument`.

A failed notice never blocks or undoes the Outpost's change: it is reported. The next maintenance run sends
`SettingsChanged`, without `pendingApply`, only when the revisions differ; a change that waits for an apply is found by
Core's next quarter hour, which reads the pending marker again. While `scheduledWorkDisabled` is true, neither happens
(issue #6327).

When Core hosts pfB-DNS, the answer also carries `dnsGeneration` (#4303), the pfB-DNS reconfigure generation this notice started,
and `dnsInstance` (#4459), the Core instance it belongs to ([GetDNSStatus](#getdnsstatus)'s `instance`). Core answers before
it reconfigures pfB-DNS (an API call never waits for the gateway), and a listener change restarts the gateway after the
answer. [GetDNSStatus](#getdnsstatus) reports the generation once the gateway serves what that reconfigure made, so the apply
waits on the pair from this one answer, at most 20 s plus one status call, and only then judges the gateway. An answer without
both waits for nothing.

Validation: before the Outpost persists a change, it calls [`ValidateSettings`](#validatesettings) with it. An
`invalid_argument` blocks the change, with nothing persisted. Without a verdict of Core (no answer, or another
error), the editors of feeds and groups save nothing, nor does the Groups page when it sets **Exempt** (issue #6793). For the
other settings the Outpost's own checks decide.

### ValidateSettings

A dry run of `SaveSettings`: `changes` is validated over the settings Core read last (the defaults while Core is uninitialized)
and the reply is `{}`. It takes no `requestId`, and it changes nothing: no write, no revision or
generation change. A fault is the same `invalid_argument` with the same field errors `SaveSettings` gives for these
`changes` (`changes.dns.decisionCacheMax`), except the rules for an IP
group a write adds, for a reference a change adds to an alias or a Schedule the platform does not have (`missing_alias`, `missing_schedule`), and for a change of the action of a group or a continent (the checks of its editor, such as an open inbound permit or a continent without a country, issue #6549), which only a write (`SaveSettings`, `InitializeSettings`) applies. An item the first two rules refuse also hides
its list's list-wide errors, such as a repeated feed header, which the dry run still reports. A page's dry run sends the projection as `config.xml` holds it,
which may carry an entry Core has not loaded yet. Which entry of a group is new is told by the settings Core read last, where `SaveSettings` reads the backend first: until Core reads a configuration that was changed behind its back, the dry run also refuses an entry of it that Core's data does not have. While Core is uninitialized it cannot tell which entry is new, and refuses none for that reason (issue #6638). A pass says the values are valid, not that a later `SaveSettings` succeeds.

#### Checking a whole settings document offline

`ValidateSettings` needs a running Core and checks changes over what it holds. A platform that renders a whole candidate
configuration and checks it before placing it, as Andaru's apply is to do with each service's own validator (issue #4548), uses
`pfb-core --check-settings` instead: no socket, no state directory, no lock, no backend read or write, nothing published
or applied.

```text
pfb-core --check-settings [--current-settings PATH] [--list-scripts PATH] < document
```

- **Input.** The candidate document on stdin, read to its end, as a [settings backend](#settings-backends) holds it: one JSON object,
  projection id → field → value (the shape of `InitializeSettings`' `settings` and of the adapter's `settings` reply), read-only
  projections included. A projection or field it leaves out, or gives as `null`, is its default, as at a load.
- **Check.** The one Core runs when it reads its backend (`settings.Check`, which the store's load shares): every value
  validated as stored, a retired field dropped, a legacy token read as its current value. As at a load, an entry is not held
  to the rules for an IP group a write adds. It checks the settings, not the transport: the adapter's 32 MiB cap
  on a whole reply is not applied.
- **Against the settings in force** (issue #4752). `--current-settings` names a file (an absolute path) that holds the settings
  in force, a document of the same shape as the candidate (not the settings file's, which wraps each projection in `values`). What the candidate adds or changes is then held to
  the rules of a write. An added list entry must pass the rules for one (IP groups, the regexes of a Custom List), and
  no Group Policy may lose a DNSBL group it names, and no feed may take the header of a group's own entries. A value a load would
  clean or convert (a group name, a feed header, a legacy token, an integer outside its range) is accepted only where the
  settings in force hold the same value in the same place: the same field, and for a list entry the entry stored under the same
  key, each of which stands for one entry. Anywhere else it is validated as given, but for the white space that Core takes off ([`url`](#projections-feedsipv4-feedsipv6-feedsdnsbl)). So an added or changed value gets the verdict and
  the field errors `SaveSettings` gives it, except for the references below, and that a retired field is still dropped and a read-only projection still
  checked, where `SaveSettings` refuses both by name. The check does not know the platform either: `SaveSettings` also refuses
  an alias in a User Group or a Schedule in a Group Policy on a platform without them, and one a change adds that the platform does not hold
  (`platform_without_aliases`, `platform_without_schedules`, `missing_alias`, `missing_schedule`).
  One more case differs: when an added entry takes the name or header that a stored one is cleaned to, `SaveSettings` refuses the
  added entry, while the check leaves the stored one out and names it in `faults`, so a platform shows `faults` as well as
  `fieldErrors` before it stores the candidate. An entry a load leaves out is only named in `faults`: what else it holds is not
  validated. A field the candidate leaves out is still its default, never the value in force.
- **References** (issue #4549). The check also refuses what Core loads and `SaveSettings` takes, and an Update finds only when it
  runs a feed. It looks for them once every field is valid on its own. Core's own read and the API's methods do not refuse
  them, so a node with a leftover goes on, and an Update that has to run such a feed reports it.
  - A feed that is not `disabled`, in a group that is not `Disabled`, whose `credential` names no set of the `credentials` projection
    (`unknown_credential_set`), or a set without a usable value for a field that the feed's `basicUser`, `basicPassword`, `url` or
    headers name (`credential_fields_missing`): what makes an Update report `credential_missing` when the feed has to run. A
    feed on `hold` that has its list and its saved download makes no request and reports nothing, but is refused all the same. Both are at the feed's `credential`. With `--current-settings`, a set or a field that the same feed lacked in the settings in force, while it and its
    group were on, is accepted. A field that the `feeds.bundle` of Core's share renamed has its value by its old and its new name, as in an Update.
    A feed whose `id` is in that `feeds.bundle` is checked with the source and the script that the catalog gives it, here and below.
  - With `--list-scripts`, which names a file (an absolute path) with the names of the administrator's list scripts as a JSON list of strings
    (`["ip_pre_mine.star"]`), a feed's `preScript` or `postScript` (`unknown_list_script`) that is not the name of a script of the group's
    type and slot, or is neither in that list nor in the `feeds.bundle` of Core's share, whose scripts need no naming. A newer
    `feeds.bundle` in a state directory is not looked at, so the list also names the scripts that only that one has. Only a feed that is not `disabled`, in a group that is not `Disabled`,
    is checked. The list is what there will be with the candidate, so the settings in force excuse nothing here. Without the
    flag no script is checked.
- **CrowdSec's LAPI URL** (issues #6816 and #6839). Once every field is valid on its own, and while `crowdsec.enabled` is true, the check returns
  `invalid_http_url` for a `crowdsec.lapiUrl` that would prevent the bouncer from starting, uses a port of 0 or above 65535, or has whitespace or a
  control character in the host. Core still loads these values. The bouncer still starts if only the stricter URL check would refuse the value, so an
  upgrade preserves its tables. With `--current-settings`, the check accepts the same URL if the bouncer is enabled in the settings in force.
  The check skips `appsecUrl` and `appsecTimeout`. A value that the bouncer refuses keeps it off.
- **Output.** One JSON object on stdout, `{"fieldErrors": [{"field": "dns.decisionCacheMax", "message": "...", "code": "...", "params": {...}}], "faults": [...],
  "faultCodes": [{"code": "...", "params": {...}}], "sets": [...]}`, all four lists always present (and, with `--current-settings` and a document that passes, `crowdsecUnchanged`, below): every setting at fault (`<projection>.<field>`, with the list item's path below it, each item by its
  place in the candidate, also beside entries that are left out), and the values a load would leave out (the faults it notifies), whatever the verdict.
  Field errors appear in schema projection order, with fields ordered by name, followed by any unknown projections (`"message": "no such projection"`).
  Once there are no field or unknown-projection errors, the checks of several fields and references run. Their errors appear in schema projection order
  and, within each projection, in the order the checks report them. With
  `--current-settings`, a name refused as a field error is not left out, so it is not a fault too. `faultCodes` holds the code and
  the params of each of the `faults`, in the same order ([Codes of the settings checks](#codes-of-the-settings-checks)).
- **Firewall sets** (issue #4839). `sets` names every firewall set an Update of the document publishes, so that a platform that owns
  its firewall table can declare them before the first Update fills them: the GeoIP continents, the IP groups, DNSBLIP and the
  selected aggregates, in `resource` order.

  ```json
  {"name": "pfB_Abuse_v4", "family": "ipv4", "resource": "ip-set/Abuse/ipv4", "action": "deny", "direction": ["ingress"]}
  ```

  `name` is the alias the apply loads, `resource` the id in Core's store, and `action` and `direction` are what the
  [apply's request](#update-command-version-2) carries for it (`direction` is left out when there is none). The Update chooses
  its sets with the same code, from the settings a load gives: names cleaned, the entries in `faults` left out. A set is named even
  when nothing can fill it yet (no country data, no DNSBL build, an empty list). When two groups take one id, it is named once, for
  the set Core builds itself, else for the first group; until that set has its data, an Update may publish the configured
  group under the id, with that group's action. So a platform that declares its sets from this list must always pass
  `--current-settings`, a file holding `{}` while it has no settings in force: the rules of a write refuse to add a group
  under such a name. With every document it puts in force, an imported or restored one included, checked against the one before it,
  from `{}` on, no such group can be in force. A group already in force is accepted, so a platform that took its first
  settings without this check has no such guarantee. CrowdSec's sets are not named. A document that does not pass has `"sets": []`.
- **Sets that a change cannot alter** (issue #6821). With `--current-settings`, each entry of `sets` has `"unchanged": true` or `false`, and the
  report has `"crowdsecUnchanged": true` or `false` for CrowdSec's two tables. Without that flag, and with a document that does not pass, neither
  is there.
  - `true` means: the settings that decide this set's contents are the same in both documents. These are the group's own lists with their
    credentials, the ingest settings, the settings of Extras, those of the IP policy, and the hooks that are on. For a Deny set they are also
    the Exempt groups of its family, the Deny groups before it with De-Duplication (not where either has an Alias Deny action), and every IPv4
    Deny group with Reputation. For a combined set they are those of all its members, for DNSBLIP also the lists of the DNSBL groups, the DNSBL
    policy, the category providers and `dns.regexCap`. For a group with a feed from a file of the node (`file://`), and for the Deny sets of
    a family with such a feed in an Exempt group, they are those of every list: Core writes such files itself, as the Match lists of Reputation.
  - `false` means that the change may alter the set, not that it does. A set that the settings in force do not have is `false`, and so are
    CrowdSec's tables while either document has pfBlockerNG or the bouncer switched off, or no key.
  - It says nothing about what is not in the settings: a newer download of a feed, newer GeoIP data, new DNS answers for the domain names of a
    Custom Source, a catalog of feeds newer than the one of Core's share, the contents of script files and what a script reads besides its input,
    a temporary unlock that begins or ends, and a table that the firewall refused in only one of the Updates (with De-Duplication, its addresses move to
    other sets). It is about Updates of both the IP and the DNSBL lists: one of the DNSBL lists alone builds DNSBLIP without the other sets.
  - So the caller has two duties. It passes the settings by which the rows it has were built, as the current ones: those of the last applied Update of
    both the IP and the DNSBL lists, not those that were saved last. CrowdSec's tables follow a save without an Update, so for
    `crowdsecUnchanged` they are the settings that Core has loaded. And it compares the contents of its own list scripts and hook scripts itself:
    with another one, no set counts as unchanged.
- **Exit status.** 0 when Core would load the document, no reference or LAPI URL above is refused, and with `--current-settings` a write would take what it adds; 1 when
  not; 2 for a usage error (any other flag or an argument), input that is not such an object (nothing on stdout, the reason on
  stderr; nothing is read past the refused value), settings in force that cannot be read or that Core would not load (likewise),
  list-script names that cannot be read or a `feeds.bundle` of Core's share that is not valid, with `--list-scripts` (likewise),
  or a report it cannot write.

### Codes of the settings checks

A client that shows its own text (issue #5120) looks it up by `code` and fills in `params`. `message` stays for people, for logs and
for a client that does not know a code. The codes come with every field error of `--check-settings`, with its faults
(`faultCodes`), and with the field errors that `GetSettings`, `InitializeSettings`, `SaveSettings` and `ValidateSettings` answer
for what they name, for a setting. The table also lists the values of `reasonCode` ([The code of a reason](#the-code-of-a-reason)). A conflict of the settings has no field error and no code. A request whose parameters are malformed (an
unknown, mistyped or missing one) is a client's mistake, not a setting's: its field errors have no `code`.

- A code stands for one sentence, and what varies in it is a param. The wording of `message` may change; a sentence that comes
  to say something else gets a new code.
- `params` is an object of named strings, numbers and lists of strings, left out when the code has none. It holds nothing that
  `message` does not show, so no secret.
- `platform_refused` is an `invalid_argument` that the platform's adapter answers. The adapter's text is its `detail`
  and its `message`. A `conflict` the adapter answers is the method's `conflict`, with the adapter's text as its message (one
  from Core when there is none). Any other error of the adapter makes the call fail with
  `unavailable`, without a field error.
- The `detail` of `typed_regex` is the English reason the decider does not serve the pattern, which may quote the pattern.

In the text below, `{name}` is where `message` shows the param; a list reads `[a b]` there. Where the text has `"{name}"`, `message`
escapes a `"`, a `\` and a character that does not print, as Go's `%q` does; the param is the value as it is.

| Code | Params | `message` |
|---|---|---|
| `above_maximum` | `max` (number) | `must be at most {max}` |
| `already_listed` | | `is in the list already` |
| `api_key_placeholder` | | `holds the _API_KEY_ placeholder: add the API key or disable the feed` |
| `authorization_and_basic` | | `an Authorization header and Basic credentials exclude each other` |
| `baseline_id` | | `is the ID of Baseline` |
| `basic_field_name` | | `a Basic credential names a credential field` |
| `below_minimum` | `min` (number) | `must be at least {min}` |
| `bootstrap_timeout` | `host` (string) | `the check timed out before the bootstrap servers resolved {host}` |
| `bootstrap_unresolved` | `host` (string) | `the bootstrap servers did not resolve {host}` |
| `bypass_all_alone` | | `a policy with Bypass All can hold nothing else that decides` |
| `catalog_not_waiting` | `version` (string) | `the feeds catalog {version} does not wait to be accepted` |
| `continents_incomplete` | `count` (number) | `must hold each of the {count} continents once` |
| `core_busy` | | `Core is still finishing a change of its own, such as the end of a temporary unlock` |
| `credential_field_in_host` | | `a credential field can stand only after the URL's host` |
| `credential_fields_missing` | `set` (string), `fields` (list of strings) | `the credential set "{set}" has no usable value for {fields}` |
| `credential_set_and_own` | | `a feed has a credential set or credentials of its own, not both` |
| `credential_set_format` | | `a feed of this format takes no credential set` |
| `credential_set_missing` | | `headers and Basic credentials need a credential set` |
| `credentials_in_url` | | `holds credentials: put them in credentials` |
| `credentials_need_http` | | `headers and Basic credentials need an http:// or https:// URL` |
| `credentials_need_scheme` | | `need a scheme:// url` |
| `dnsbl_group_in_use` | `policy` (string), `group` (string) | `the Group Policy "{policy}" uses the DNSBL group "{group}", which would not exist or be disabled` |
| `dnsbl_settings_missing` | `detail` (string) | `No DNSBL settings from Core -- clients get SERVFAIL until the next Update: {detail}` |
| `dnsbl_settings_unread` | `detail` (string) | `Failed to read the DNSBL settings: {detail}` |
| `dnsbl_snapshot_missing` | `detail` (string) | `No DNSBL snapshot -- DNSBL not loaded: {detail}` |
| `dnsbl_snapshot_previous` | `detail` (string) | `The previous DNSBL snapshot is served until the next Update: {detail}` |
| `dnsbl_snapshot_unusable` | `detail` (string), `previous` (string) | `No DNSBL snapshot -- clients get SERVFAIL until the next Update: {detail}; the previous one: {previous}` |
| `doh_server_required` | | `blocking DNS over HTTPS needs at least one server` |
| `duplicate_key` | | `repeats an earlier item's` |
| `empty_user_group` | | `names a User Group without members` |
| `entry_reference` | `kind` (string) | `does not name a {kind}` |
| `feed_ftp_login` | | `feed ftp credentials contain a control character` |
| `feed_ftp_no_file` | | `feed ftp URL names no file` |
| `feed_ftp_path` | | `feed ftp path contains a control character` |
| `feed_ftp_type` | | `feed ftp URL has a type suffix` |
| `feed_host_bracketed` | | `feed host is a bracketed IPv6 literal` |
| `feed_host_internal` | | `feed host resolves to a non-permitted address` |
| `feed_host_invalid` | | `feed host is not a valid IDN name` |
| `feed_host_ip_form` | | `feed host is a non-canonical IP literal` |
| `feed_host_percent_encoded` | | `feed host is percent-encoded` |
| `feed_host_unresolved` | | `feed host did not resolve` |
| `feed_rsync_url` | | `feed rsync URL holds a login, ?, # or an IPv6 address` |
| `feed_source_unsupported` | | `not a feed source Core can download` |
| `hook_credential_sets` | | `only a Starlark (.star) hook has credential sets` |
| `hook_script_name` | | `must be named for the row's fire point: hook_<when>_` |
| `identifier_taken` | `user` (string) | `belongs to the User "{user}" already` |
| `identifiers_required` | | `needs at least one IP address, network or MAC address` |
| `invalid_address` | | `must be an IP address without a zone` |
| `invalid_address_or_cidr` | | `must be an IP address or a CIDR` |
| `invalid_bind_address` | | `must be an IP address or empty` |
| `invalid_bind_address_family` | | `must be an IPv6 address or empty` |
| `invalid_header_name` | | `a header's name is not valid` |
| `invalid_header_value` | `header` (string) | `the value of the header {header} holds a control character` |
| `invalid_http_url` | | `must be an http:// or https:// URL with a host, a port from 1 to 65535 if it has one, and no credentials, query, fragment or whitespace` |
| `invalid_identifier` | | `must be an IP address, a network without host bits or a MAC address, in lower case and its shortest form` |
| `invalid_network` | | `must be an IP address or a network without host bits, in lower case and its shortest form` |
| `invalid_proxy_url` | | `must use http, https, socks5 or socks5h with a port from 1 to 65535 and no credentials, path or query` |
| `ip_unlock_kept` | `address` (string), `table` (string) | `an Unlock covers the entries of feeds only: GeoIP or a Custom List blocks {address}, so it is not unlocked from {table}` |
| `ip_unlock_not_blocked` | `address` (string) | `nothing to unlock: {address} has no block that an Unlock lifts` |
| `left_out_empty` | `projection` (string), `field` (string), `value` (string) | `{projection}: the {field} "{value}" is left out: nothing is left of it once the characters that are no letter, digit or underscore are removed` |
| `left_out_taken` | `projection` (string), `field` (string), `value` (string), `becomes` (string) | `{projection}: the {field} "{value}" is left out: it becomes "{becomes}", which another one holds` |
| `local_feed_unreadable` | | `not a regular file directly in a folder a local feed may sit in` |
| `local_path` | | `a local file is a file:// url` |
| `lookup_frequency` | | `the text has a domain name, whose addresses change: it needs a frequency from hourly to weekly` |
| `mirrors_with_credentials` | | `a feed with credentials, headers or a credential set has no mirrors` |
| `missing_alias` | `alias` (string) | `there is no Host or Network alias "{alias}"` |
| `missing_schedule` | `schedule` (string) | `there is no Schedule "{schedule}"` |
| `name_required` | | `is required` |
| `name_taken` | | `is used already` |
| `no_aaaa_line` | `line` (number), `value` (string) | `line {line} is not one domain, which is all that a Custom List with the action No AAAA takes: "{value}"` |
| `no_aaaa_source` | | `only a Custom List of domains or TLDs can have the action No AAAA` |
| `no_dnsbl_build` | | `Core holds no DNSBL build to unlock a domain in; run an Update first` |
| `not_a_boolean` | | `must be true or false` |
| `not_a_box_address` | | `must be an address of the box: not unspecified, link-local or IPv4-mapped` |
| `not_a_list` | | `must be a list` |
| `not_a_quarter_hour` | | `must be 0, 15, 30 or 45` |
| `not_a_string` | | `must be a string` |
| `not_allowed` | `allowed` (list of strings) | `must be one of {allowed}` |
| `not_an_integer` | | `must be a whole number` |
| `not_an_object` | | `must be an object` |
| `no_country_data` | `country` (string) | `there is no GeoIP data to take the country "{country}" from: download it first` |
| `not_of_a_download` | | `a feed that is downloaded has no typed content` |
| `not_of_a_feed_entry` | | `only a country and an AS number have one in a group: it belongs to the feed` |
| `not_of_a_typed_feed` | | `a feed whose content is typed has no such setting: it downloads nothing` |
| `not_with_a_credential_set` | | `a feed with a credential set needs a valid certificate and TLS 1.2 or later` |
| `pattern_mismatch` | `pattern` (string) | `must match {pattern}` |
| `platform_refused` | `detail` (string) | `{detail}` |
| `platform_without_aliases` | | `this platform has no aliases` |
| `platform_without_schedules` | | `this platform has no Schedules` |
| `policy_decides_nothing` | | `the policy decides nothing: it needs a DNSBL group, another feature that decides, or Bypass All` |
| `read_only_projection` | | `is read-only: Core reads it from the platform and does not change it` |
| `repeated_header` | `header` (string) | `the header {header} is given twice` |
| `required` | | `required` |
| `reserved_alias` | | `must be an alias that pfBlockerNG does not make` |
| `reserved_group_name` | `name` (string) | `"{name}" is reserved: pfBlockerNG uses the name pfB_{name} for an alias or a rule of its own` |
| `reserved_header` | `header` (string) | `the header {header} is set by the download itself` |
| `reserved_value` | `value` (string) | `"{value}" is reserved` |
| `server_address` | | `must be one IPv4 or IPv6 address` |
| `server_host` | | `must be a DNS hostname, with Encrypted (Auto) or (DoH) optionally with :port` |
| `server_relay` | | `must be an HTTPS relay URL without user information, a query, or a fragment` |
| `server_transport` | | `must be normal, auto, doq, doh, dot or odoh` |
| `statistics_unopened` | `database` (string) | `Failed to open {database} database` |
| `tld_allow_tld_required` | | `TLD Allow needs at least one TLD` |
| `tls_certificate_unusable` | `detail` (string) | `TLS certificate not loaded: {detail}; DoT, DoH and DoQ handshakes fail until a usable one is handed over` |
| `top_list_tld_required` | | `TOP1M needs at least one TLD` |
| `typed_as_number` | `line` (number), `value` (string) | `line {line} is an AS number, which is an entry of its own in a group: "{value}"` |
| `typed_exempt_size` | `line` (number), `min` (number), `max` (number), `value` (string) | `line {line} is outside the size that an Exempt group takes, a prefix length from {min} to {max}: "{value}"` |
| `typed_line` | `line` (number), `value` (string) | `line {line} is nothing this type can use: "{value}"` |
| `typed_other_family` | `line` (number), `value` (string) | `line {line} is an address of the other family: "{value}"` |
| `typed_regex` | `line` (number), `detail` (string) | `line {line} is no regular expression that DNSBL can use: {detail}` |
| `typed_regex_too_long` | `line` (number), `max` (number) | `line {line} is over the {max}-character length cap ("Limit Regex Length to {max} Characters")` |
| `unknown_asn` | `asn` (string) | `the ASN data has no AS number "{asn}"` |
| `unknown_category` | `category` (string) | `the DNSBL Category provider has no category "{category}"` |
| `unknown_country` | `country` (string) | `the GeoIP data has no country "{country}"` |
| `unknown_credential_set` | `set` (string) | `there is no credential set "{set}"` |
| `unknown_dnsbl_group` | `group` (string) | `there is no DNSBL group "{group}"` |
| `unknown_feed` | `feed` (string) | `there is no feed "{feed}" of this type` |
| `unknown_field` | | `no such field` |
| `unknown_list_script` | `script` (string) | `there is no list script "{script}" for this group type and slot` |
| `unknown_projection` | | `no such projection` |
| `unknown_user` | | `names no User` |
| `unknown_user_group` | | `names no User Group` |
| `unsupported_type` | `type` (string) | `field type "{type}" is not supported` |
| `update_running` | | `an Update is running` |
| `url_required` | | `required unless the feed is disabled` |
| `user_groups_required` | | `needs at least one User Group` |
| `variant_of_itself` | | `names the feed itself: only a variant has it` |

### Projection `dns`

The DNSBL resolver settings pfB-DNS serves. Issue #4303: pfB-DNS runs in Core's process, so it reads this projection and
`policy/dnsbl` from Core's settings at start and takes a change at `SettingsChanged` or once an Update is done, as one new
generation over the DNSBL snapshot it serves, except that what the snapshot is built with or records (`tldWildcard`, `regexCap`,
the `psl*` and `idn*` fields, `cnameValidation`, and from `policy/dnsbl` TLD Allow
(`tldAllow` and its four lists)) takes effect with the next Update's snapshot, and a snapshot of an earlier version serves the saved
settings for what it lacks until then. `groupPolicy` and `groupPolicyBypassList`, and `enabled` of `policy/dnsbl`,
wait for the next Update too: Core serves them as the last Update that applied them had them, on every platform, a `--settings-file` one
included, and as saved while no Update has (a first start, an upgrade; issue #6100), so pfB-DNS serves from a first start without an Update.
At `SettingsChanged` take effect `replyLogging`, `metricsClientIp`, `decisionCacheMax`, `control` and `controlLegacy`, which say how the service runs
(after the reply, which never waits for the gateway; settings that did not change
keep what DNSBL control commands changed at runtime); nothing writes `pfb_unbound.ini`. The field list with registry keys is on [#3842](https://github.com/pfBlockerNG/pfBlockerNG/issues/3842#issuecomment-6834529521).

| Field | Type, default |
|---|---|
| `replyLogging`, `pslIncludePrivate`, `idnBlockMalicious` | bool, `true` |
| `tldWildcard`, `pslAllowPrivate`, `idnEscalateSuspicious`, `cnameValidation`, `control`, `regexCap`, `metricsClientIp` | bool, `false` |
| `controlLegacy` | bool, `false`; `requires` `control` |
| `pslFeedPrivatePolicy`, `pslFeedIcannPolicy` | enum `ignore` / `apex` / `honor`, `honor` |
| `idnMode` | enum `off` / `confusable` / `on`, `off` |
| `decisionCacheMax` | int 1000 to 5000000, `10000`; a stored signed 64-bit integer outside the range loads as `10000` |
| `groupPolicy` | bool, `false` |
| `groupPolicyBypassList` | list keyed by `cidr`, `[]`: an IP address or a CIDR |
| `pfbDnsEnabled` (derived) | bool, `false`: the pfB-DNS switch `dns/pfb_dns` is on, as `pfb_dnsbl_active()` reads it |

`pfbDnsEnabled` (issue #4038) is the Outpost's answer, read-only through the adapter: the DNS page owns it and Core never
writes it. A write carries it as read; the pfSense adapter refuses a changed value (`dns.pfbDnsEnabled`) and writes
nothing, and the next read answers config.xml again. Core's own schema takes any boolean, so a store without that adapter
(the file backend) keeps what it is given. DNSBL is active only while it and `policy/dnsbl.enabled` are on, so the Core
Updater publishes no `dnsbl/*` and no DNSBLIP while it is off. Parity fixture:
`tests/core/fixtures/settings_pfb_dns_parity.json`, frozen by `CoreSettingsPfbDnsParityTest`;
`go/pfb_core/settings/pfb_dns_parity_test.go` runs Core against it.

*Amendment 2026-12-30 (issue #6168): `noAaaa` and `noAaaaList` are removed. A stored one is dropped as the settings load, and a save that sends one is
refused (`unknown_field`). The list is a [Custom List](#projections-feedsipv4-feedsipv6-feedsdnsbl) of domains whose entry has the `action` `noaaaa`. An Outpost
that stores the list converts it itself, before Core reads its settings, by the rules of #6162 ([lists of `policy/dnsbl`](#projection-policydnsbl)): the feed and its
group are named `User_No_AAAA`, and the entry is `enabled` as `noAaaa` was. Of two lines for one domain, only the last one counted, so the others become comments.*

The Group Policy fields (issue #4036) are the Group Policy bypass table of pfB-DNS's decider, which
loads the list only while its switch is on. Core holds the switch and the stored list separately, so a list survives while
its switch is off.

- A `groupPolicyBypassList` entry is an IP address without a zone, or an address with a prefix length of digits within
  its family. Host bits under the prefix and a prefix length with leading zeros are allowed, as pfB-DNS's decider reads them. The
  entry is lower case, as the Outpost stores it. Each entry is listed once. Entries are compared as written, so one network
  under two spellings (`10.0.0.1`, `10.0.0.1/32`, `10.0.0.1/032`) is two entries.
- The Outpost does not project an entry of a row that names no address (a row of three fields, for one). An entry in netmask
  form (`10.0.0.0/255.255.255.0`) or with an IPv6 zone (`fe80::1%em0`) is not held either: the DNSBL page never saves one.
- On a write, the Outpost merges the list into its text area: a line whose entry stays is kept, a line holding no entry
  Core can hold (a comment, an entry of a kind above) is kept, a line whose entry went is dropped, and a new entry is appended.
  The list is compared as a set, so a write that only reorders it changes nothing.

Parity fixture: `tests/core/fixtures/settings_dns_parity.json`. `CoreSettingsDnsParityTest` (PHPUnit) freezes it against
today's PHP. `go/pfb_core/settings/parity_test.go` runs Core against it: a posted case is saved, and a stored case is loaded
as the adapter's read brings it in, then written back. Its `refused` rows are values of the Group Policy fields
that both the Outpost's write and Core refuse, naming the field. A case of those fields also holds, under `ini`, the raw
text of the `[GP_Bypass_List]` section for its stored values (null: no section), as
the retired ini writer gave it; pfB-DNS no longer reads that form (issue #4356).

### Projections `feeds/ipv4`, `feeds/ipv6`, `feeds/dnsbl`

The feeds of the IPv4, IPv6 and DNSBL types, and their groups (issue #6119); `go/pfb_core/settings/sharedfeeds.go`. A feed exists once per type,
and groups refer to it. Firewall rule options and the DNSBL build options stay with the Outpost. Each projection has two lists.

**`feeds`**, keyed by `id`:

| Field | Type, default | Meaning |
|---|---|---|
| `id` (key) | UUID in lower case | that of the [feeds catalog](#the-feeds-bundle) for a feed of the catalog, else a random one. It names the feed's files, so a new name of the feed moves nothing |
| `catalogFeed` | UUID or `""`; `""` | of a variant: the catalog feed it was made from |
| `name` | string `[A-Za-z0-9_]+` | unique in the type, not `DNSBLIP` or a GeoIP continent alias; what logs and reports show |
| `typed`, `text` | bool, `false`; UTF-8 string, `""` | a feed whose content is typed (a Custom List, issue #6130), and that content. In a DNSBL one, a domain with a leading dot is itself and all its subdomains, and may be a top-level domain, `.lan`. As Deny, one that the Public Suffix List has (`.com`, `.co.uk`; `.github.io` while `pslIncludePrivate` is on) is itself alone. Without the dot it is, as Permit, itself and its `www.` name, and as Deny itself alone: `tldWildcard` and `tldExclusions` are for downloaded feeds, but `tldExclusions` also narrows a `\|\|name^` rule typed here as Deny. Under an Adblock header, a plain leading-dot domain is refused. A leading-dot Adblock rule such as `.example.org^$denyallow=skip.example.org` is accepted and matches only subdomains outside the exclusion |
| `content` (DNSBL only) | enum `domains`, `regex`, `tlds`; `domains` | what the `text` of a typed feed is a list of (issue #6162); a download has `domains`. `regex`: a line is an RE2 pattern and an optional description after a `#`. `tlds`: a line is a domain name suffix, which blocks or allows every name under it and itself, on the Public Suffix List or not; what follows a `#` is a comment |
| `state` | enum `enabled` `hold`, `enabled` | of a downloaded feed only. On and off belong to a group's entry. A save that sends the former `flex` is refused (`not_allowed`, issue #6582) |
| `skipCertificateCheck` | bool, `false` | of a downloaded feed only, not beside `credential` (`not_with_a_credential_set`): any certificate is taken, over TLS 1.2 or later (issue #6582) |
| `allowOldTls` | bool, `false` | of a downloaded feed only, not beside `credential`: TLS 1.0 and 1.1 are taken too. The certificate must still be valid. Both settings hold from the first attempt and for the servers that the feed redirects to, but never for an HTTPS proxy. They do nothing for a transfer without TLS |
| `updateFrequency` | enum `Never` `01hour` `02hours` `03hours` `04hours` `06hours` `08hours` `12hours` `EveryDay` `Weekly`, `Never` | of a typed feed: how often its domain names are looked up. While the text of an IP type has a domain name, `Never` is refused; else it says nothing |
| `ownTime`, `weekday`, `hour`, `minute` | bool, `false`; as in [`schedule`](#projection-schedule) | a time of its own instead of the Default Schedule |
| `format` | enum `auto` `rsync`, and `regex` in an IP type; `auto` | of a downloaded feed only |
| `url` | string without control characters or `<>"`, no userinfo, a local file as `file://`; `""` | of a downloaded feed only. Core takes the white space and line breaks off both ends, as of a feed's login and headers, a credential set's values and every key, token, user name and password below but the proxy's. A stored feed that is refused without them keeps them on a load, and so does a check where the settings in force hold the same value. Required and without `_API_KEY_` while an entry of a group has the feed on |
| `mirrors` | list keyed by `url` of `{url}` (checked and trimmed as `url` is, but `_API_KEY_` is not refused; no address twice, `url` included), `[]` | of a downloaded feed only, not beside `credentials`, `credential`, `basicUser`, `basicPassword` or `headers` (`mirrors_with_credentials`; the last three without a `credential` are `credential_set_missing`). Tried in order after `url` when `url` fails (issue #6713) |
| `credentials` | secret string: the URL's userinfo (only beside a `scheme://` url; no `/`, `?`, `#`), `""` | of a downloaded feed only; with the format `rsync`, the login of the rsync daemon |
| `credential` | string `[A-Za-z0-9_-]{0,64}`, `""` | of a downloaded feed only: the id of a [credential set](#projection-credentials), `""` for none; not beside `credentials`, nor with the format `rsync` |
| `basicUser`, `basicPassword` | string, `""` | of a downloaded feed only: the set's fields sent as Basic credentials |
| `headers` | list keyed by `name` of `{name, value}`, `[]` | of a downloaded feed only: the request headers |
| `bindAddress` | string, an interface's IPv4 address, `127.0.0.1` for `lo0`, `0.0.0.0` for an interface without an address (below), or `""` for none; `""` | of a downloaded feed only. Core takes an IPv6 address here too, from a platform that sends one address |
| `bindAddressV6` | string, that interface's IPv6 address, `::1` for `lo0`, or `""` for none; `""` | of a downloaded feed only. With both fields `""` the system chooses the source address |
| `preScript`, `postScript` | string, a file name in Core's script directory or `""`; not `.` or `..`, no leading `-`, `/` or control character; `""` | |

**`groups`**, keyed by `name`, in config order:

| Field | Type, default |
|---|---|
| `name` (key) | string `[A-Za-z0-9_]+`, IP at most 24 characters; an IP group a write adds may not be `DNSBLIP` or a GeoIP continent (`Top` `Africa` `Antarctica` `Asia` `Europe` `NAmerica` `Oceania` `SAmerica` `PS`), whose aliases pfBlockerNG builds itself (#4593); one stored under such a name still loads and saves |
| `action` | enum: IP `Disabled` `Deny_*` `Permit_*` `Match_*` (`Inbound`/`Outbound`/`Both`) `Alias_Deny` `Alias_Permit` `Alias_Match` `Alias_Native`, and in `feeds/ipv4` and `feeds/ipv6` alone `Exempt` ([below](#exempt-groups)); DNSBL `Disabled` `unbound`; `Disabled` |
| `cidrLimit` (IPv4) | int 0 to 32 (0: off), `0`; the group's own CIDR limit, over `cidrLimitV4` of [`ingest`](#projection-ingest), for its downloaded feeds. Countries, AS numbers and Custom Lists are not cut (issue #5861). Another group of the same feed has its own limit |
| `listClass` (IP, derived) | enum `none` `deny` `permit` `match` `native`, `none` |
| `statesRemoval` (IP) | bool, `true`: Kill States of the group, the list's part in [`killStates`](#projection-policyip); pfSense's adapter has none |
| `entries` | list keyed by `ref`, `[]`: what the group is made of |

An entry is a feed of the type, or data that Core has already:

| `kind` | In | `ref` | Other fields |
|---|---|---|---|
| `feed` (default) | every type | the `id` of a feed of the same type | |
| `country` | IP types | a code of the GeoIP data, such as `NL` or `NL_rep` | `name`, `preScript`, `postScript` |
| `asn` | IP types | `AS64500` | `name`, `preScript`, `postScript` |
| `category` | DNSBL | `<provider id>/<category>`, such as `ut1/adult` (issue #6102) | |

Every entry has `enabled` (bool, `true`), and one of a DNSBL group `action` (`deny`, `permit` or `noaaaa`; `deny`). `noaaaa`, for a Custom List with the
`content` `domains` or `tlds` alone (`no_aaaa_source`), gives the names no IPv6 address: an AAAA query gets an empty answer. It blocks and permits nothing. Each line is one domain
(`no_aaaa_line`): `example.com` is that name alone, `.example.com` takes in all below it, and so does each line of `tlds`. Two entries of a group cannot have one
name in the logs; the same country, AS number or category can be in several groups. A feed that a group names cannot be left out of `feeds`. A
feed that no group has on stays in the settings and is not downloaded. The next Update removes its files, unless it is on Hold or set to Never.

A feed is downloaded and parsed once, whatever number of groups it is in, and each group's own list of it is `<group>.<name>_v4` (or `_v6`) in the
folder of the group's class. The name of a feed or an entry has to arrive with no other characters than those of its pattern: Core cleans the
name of a group alone ([`renamed`](#settings-backends)).

A save that changes `text` is refused for the lines that the type cannot use, the first 20 of them with their numbers: an address of the other family, an AS
number, an Adblock rule that the build would ignore and that the stored text does not have (issue #6796), or anything else (`go/pfb_core/customsource`). A comment starts with `#`. A stored text with such a line loads, and the line is skipped.
A feed that moved to another ID keeps its files, times and failures (`platform.feedIds`, [above](#settings-backends)). A changed text is built by the next Update that builds its type, a Reload included. The domain names of an IP type are looked up then too, and
later as often as `updateFrequency` says; a name without an answer keeps the addresses it had.

`listClass` (issue #4031) is where the Update pass keeps the group's list, derived by the adapter and never stored: `none` for a
`Disabled` and an `Exempt` group; `native` when either Advanced Inbound or Outbound invert (`autoaddrnot_in`, `autoaddrnot_out`) is stored `on`
(any case; `yes`, `1`, `on` with a leading space and an array are not on); else `match`, `permit` or `deny` by the action's family, and `native` for
`Alias_Native`. A write validates the token and ignores it: no key is stored for it, and the next read derives it again from
the stored action and inversions, so a write that changes `action` leaves the inversions alone.

#### Exempt groups

An IP group with the action `Exempt` (issue #6162) takes addresses out of the block lists and does nothing else. Its entries are of any kind, downloaded
feeds included, and are downloaded, looked up and parsed as those of any other group.

- **What it opens.** Every set of the class `deny` that Core builds from the IP groups and from DNSBLIP loses the networks of all Exempt groups of its family.
  The sets of `feeds/geoip`, the addresses typed in a Custom List without domain names, and the classes `permit`, `match` and `native` keep theirs. A
  Custom List with any domain name counts as looked up as a whole, so it also loses the exempt addresses that are typed beside the names. The connections of an exempt address are not ended by
  [`killStates`](#projection-policyip) either.
- **What Core publishes.** Nothing: an Exempt group has no `ip-set/<group>/<family>` resource, no list in a class folder and no part in an aggregate, so
  the Outpost gets no firewall set for it and must make no alias and no rule. The group is in the settings that Core returns, and its feeds are in
  the schedule and in the feed failures like any other. `LookupListed` names no set of the group: it gives the Deny set of a group that would hold the
  address, with the state `exempt`, and says nothing of DNSBLIP.
- **Size.** A network counts when its prefix length is 8 to 32 (IPv4) or 32 to 128 (IPv6). An Update skips any other. A save refuses one that is
  typed (`typed_exempt_size`): in a text that the change brings, and in one that an Exempt group newly names. No CIDR limit applies.
- **When it counts.** The addresses, networks and ranges typed in a Custom List count as the settings have them, in an Update of any scope, unless
  the source has a script. Every other list, and what a domain name resolves to, counts as an Update parsed it last.
- `reservedFilter` of [`ingest`](#projection-ingest) switches nothing of this. While it is on, a downloaded list of an Exempt group loses its private and
  reserved addresses, as every downloaded list does.
- An Outpost that derives `listClass` answers `none` for the group.

A feed with a `credential` (issue #4983) takes its secrets from that set. Its `url` is a template: `{field}` after the host, or in
a header's value, stands for the value of the set's field, percent-encoded in the URL. A read shows the `url` and the headers as they
are stored, so a secret belongs in the set. Core puts the values in place only in the request; its logs, issues and files name the template. Headers and Basic credentials need a set and an `http(s)://` url; a header
is named once, is none the download sets itself (`Host`, `Connection`, `If-None-Match`, `Range`, ...), and `Authorization`
excludes Basic credentials. They are sent to the feed's own scheme, host and port, and to the same host after a redirect from `http` on
port 80 to `https` on port 443; no other redirect gets them, nor does a later `http` hop. Such a feed always needs a valid certificate and TLS 1.2 or later: `skipCertificateCheck` and `allowOldTls` are refused beside a set, and do nothing for a feed that got its set from the catalog since. One
whose set is missing or lacks a value is accepted (only [`--check-settings`](#checking-a-whole-settings-document-offline) refuses it) but not run: it makes no request, its last list stays, no failure is counted, and the
Update reports the issue `credential_missing`, whose `credential` names the set and the fields. The feed stays pending, so the Update after
the value is filled in runs it; a Reload still parses its saved download.

Core gives an `rsync` feed's user to rsync in the environment (`USER`) and the password on its standard input
(`--password-file=-`), so neither is an argument (issue #5865). rsync never asks for a password: without one it sends an empty one
to a daemon that wants a login. A user or password with a line break or a NUL fails the feed, and so do a password of more than
511 bytes, which rsync would cut, and an `rsync://` URL with an `@`, `?` or `#` before its path or, with the feed-host filter off,
with an IPv6 address without brackets as its host. A failed transfer says rsync's exit code alone (`rsync exit 5`: the daemon refused the login), never its
output. The sign-in does not protect the connection nor prove which server answers, as plain FTP does not.

`bindAddress` and `bindAddressV6` are the source addresses of the feed's HTTP, FTP and rsync downloads (rsync's `--address`,
issues #5329 and #5902): a connection leaves from the one of the family of the address it goes to. The feed host, or the host of a redirect, is
reached at its first address of a family that the feed has a source address for; the feed-host filter, when on, still judges all of
its addresses first. With the filter on, no other address is tried when that one does not answer. With it off, HTTP and FTP go on to
the next address that the feed has a source address for, and rsync to the next one of the same family. A host without an address of
such a family fails the feed (`bind_address_family_missing`), and no connection is made to it. Through a proxy, HTTP and FTP connect
to the proxy: its addresses count, not the feed host's, and with the filter on or off they go on to its next one. With
`0.0.0.0` or `::`, which bind nothing, in either field no such feed is downloaded, so none leaves by the default route: it fails
(`bind_address_unspecified`, or an earlier failure such as a host that does not resolve) and keeps its last download. pfSense sends
`0.0.0.0` for a feed whose interface has no address or is gone (issue #5937), and takes it back only for a feed whose interface has none
at that time. A `file://` feed, and one over HTTP whose host has only addresses of the firewall itself, ignore both. A platform may send one address of either family in `bindAddress` and leave `bindAddressV6` out.

Parity fixture: `tests/core/fixtures/settings_feeds_parity.json`. `CoreSettingsFeedsParityTest` (PHPUnit) freezes the adapter's read.
`go/pfb_core/settings/feeds_parity_test.go` runs Core against it.

### Projection `schedule`

The scheduler's inputs beside the schedule that each feed has in `feeds/*` (issue #3941), published as `settings/schedule`.
`ModelFromSettings` (`go/pfb_core/schedule/settings.go`) builds the runtime model from these values and the three feed
projections, keyed by `feeds/ipv4`, `feeds/ipv6` and `feeds/dnsbl`.

| Field | Type, default | config.xml |
|---|---|---|
| `scheduledUpdates` | bool, `true` | `gen/pfb_scheduled_feed_updates` |
| `weekday` | int 1 to 7, `7` | `gen/pfb_schedule_weekday` |
| `hour` | int 0 to 23, `0` | `gen/pfb_schedule_hour` |
| `minute` | int 0 to 45, a multiple of 15, `0` | `gen/pfb_schedule_minute` |
| `categoryUpdates` | bool, `false` | Blacklist `blacklist_enable` is not empty and not `Disable`, as the retired PHP runtime model read it; Core writes `Enable` or `Disable` |
| `categoryFrequency` | enum `Never` `01hour` `02hours` `03hours` `04hours` `06hours` `08hours` `12hours` `EveryDay` `Weekly`, `Never` | Blacklist `blacklist_freq` |
| `categoryProviders` | list keyed by `id`, `[]` | Blacklist `item`, in config order |

| Provider field | Type, default |
|---|---|
| `id` (key) | string `[A-Za-z0-9_-]+`, not `0`: the item's `xml` |
| `selected` | bool, `false`: id in `blacklist_selected` |
| `title`, `feed` | text, `""`: the item's `title` and `feed`, set by the package's Blacklist definitions. The pfSense adapter refuses a write that changes one |
| `username` | text, `""`: the item's `username`, which the Extras transfer of the provider's archive authenticates with |
| `password` | secret text, `""`: the item's `password` |

Text is a string of valid UTF-8 without a control character or a BOM, the characters the GUI's free-text filter refuses (#1723).
An item whose title, feed, username or password is not text does not project, and Core then neither schedules nor downloads that provider, where PHP's `bl` verb still would. The Blacklist page
stores a username or password as typed, without the whitespace, control and invisible characters around it
(`pfb_sync_filter_password()`), and refuses one with such a control or invisible character inside. Before #6302 it stored
them HTML-escaped (`PFB_FILTER_HTML`), and a login saved then stays so until it is entered again. The projection reads the
stored value as it is, and a Core write stores the value as Core sends it.

A missing or invalid stored slot field reads as its default, independently of the other slot fields.
A provider with an invalid identity, titled `Shallalist`, with no feed, or
repeating an earlier id is left out. Scheduled Blacklist updates run only when enabled, with a category of a selected provider
that an enabled group uses (an entry of the kind `category`), and a frequency other than `Never`, which is their cadence.

Writes change only changed keys, together with the other projections in one `write_config()`. An unknown
provider id is `invalid_argument` naming the field: this projection cannot create one. A provider left out of the list
is unchanged, not deleted. Provider selection removes its id from `blacklist_selected` or appends it, preserving the
other ids' order. A changed username or password writes the item's
`username` or `password` (`""` clears it). A write that changes a provider's title or feed is `invalid_argument`. All these values participate in the revision.
After a `SaveSettings`, Core reads its backend again, so derived schedule membership is current at once.

Parity fixture: `tests/core/fixtures/settings_schedule_parity.json`. `CoreSettingsScheduleParityTest` freezes the adapter
read. Each case's `model` is the frozen record of the old PHP runtime model, removed in #4614 after the tick retired (#4599);
`go/pfb_core/settings/schedule_parity_test.go` checks validation and read-back, and `go/pfb_core/schedule/settings_test.go`
compares Core's models with that record. Rejected PHP models are recorded as `null`, separately
from the valid defaulted projection.

### Projection `ingest`

**Amendment 2026-11-17 (issue #4053):** the DNSBL WebServer/VIP response is removed, and with it the `sinkholeV4` and
`sinkholeV6` fields, and `dns`'s `logViaWebserver`.

What the feed phase (the Core translation of the download and parse stages, map #3813) reads of the package settings and of the
platform it runs on (issue #3975), published as `settings/ingest`. It is **read-only** ([`readOnly`](#settings)): Core never
changes it, the adapter never writes it, and a change set that names it is refused. A fact that is the box's own (an interface
address, a VIP, the proxy) moves the revision when it changes, as `bindAddress` and `bindAddressV6` do; a save's
start and the Update's start read the backend again ([Update and schedule](#update-and-schedule)).

| Field | Type, default | config.xml / platform (PHP reader) |
|---|---|---|
| `reservedFilter` | bool, `true` | ip `suppression` is `on` (`$pfb['supp']`): downloaded lists lose their private and reserved addresses, and the CIDR limits apply |
| `cidrLimitV4` | int 0 to 17 (0: Disabled), `0` | ip `suppression_cidr`: plain digits 1 to 17, else 0 |
| `cidrLimitV6` | int 0 to 64 (0: Disabled), `0` | ip `suppression_cidr_v6`: plain digits 1 to 64, else 0 |
| `dnsblIp` | bool, `false` | DNSBL `action` is valid and not `Disabled` (`pfb_dnsblip_action_value()`) |
| `dnsblParseMode` | enum `strict`, `ports`, `lenient`; `ports` | DNSBL `pfb_dnsbl_parse_mode` through `PfbDnsblParseMode` (#4272): the retired checkbox token `on` reads `lenient`; `off`, `''` and an absent key read `ports` |
| `feedHostFilter` | bool, `true` | `pfb_feed_filter_enabled()` |
| `feedHostAllowlist` | list keyed by `cidr`, `[]`; item `{cidr: string}` | `pfb_feed_internal_allowlist()`: IP addresses and CIDRs, each once |
| `selfAddresses` | list keyed by `address`, `[]`; item `{address: string}` | the addresses pfSense calls the box's own (`is_ipaddr_configured()`) beyond `127.0.0.1` and `::1` |
| `proxyUrl` | string `scheme://host:port` (`http`, `https`, `socks5`, `socks5h`) or `""`; `""` | System `proxyurl` and `proxyport`; a host without a scheme means HTTP |
| `proxyUser` | string, `""` | System `proxyuser`, or decoded proxy URL userinfo |
| `proxyPassword` | secret string, `""` | System `proxypass`, or decoded proxy URL userinfo |
| `proxyUnusable` | bool, `false` | A configured proxy that Core cannot represent; remote transfers refuse instead of bypassing it |
| `scheduledWorkDisabled` | bool, `false` | The `.pfb_cron_disable` marker is a file (`pfb_cron_disabled()`); its content is ignored (issue #4031) |
| `packageDisabled` | bool, `false` | General `enable_cb` is not `on`: pfBlockerNG's master switch is off (issue #4563) |
| `skipFeedLimit` | int 0 to 6 (0: no limit), `0` | General `skipfeed`, the retry cap Core compares a feed's failed downloads today with (issue #4038) |
| `feedSanity` | bool, `false` | General `pfb_feed_sanity` is `on`, the ADR-49 feed sanity scan (issue #4038) |
| `requireConverterScripts` | bool, `true` | General `pfb_require_converter_scripts` is `on`: a feed whose download is a web page, or JSON or XML Core has no reader for, fails with `converter_script_needed` unless a pre-script runs (issue #5136); a CSV list that has a shipped script fails so whatever the setting is (issue #6138); one whose pre-script is missing fails with `script_failed` first |

- **CIDR limits.** A limit beyond what the IP page offers (hand-edited config.xml: 18, 8.5, `1e1`, negative) reads as
  0, as a group's own `cidrLimit` reads a value out of its range; today's PHP applies such a number as typed. A limit
  applies only while `reservedFilter` is on.
- **Allowlist.** Base64 as General stores it. What follows a `#` in a line is a comment and does not count (#6707). The rest is in
  lower case and split on whitespace and commas, an entry that is no address or subnet dropped, as PHP drops it. Core's list holds an address or a CIDR with no zone and no leading zero in the prefix length, each once, so
  an entry PHP keeps and Core's list cannot hold (`fe80::1%em0`, `10.0.0.0/08`) is not listed. The list is read whether the
  filter is on or off.
- **Self addresses.** What pfSense lists as the box's own: interface addresses, virtual IPs (CARP and IP alias) and the PPPoE
  server's address, IPv4 then IPv6 (`get_configured_ip_addresses()`, `get_configured_ipv6_addresses()`), each once. Never
  listed, though PHP would call them the box's own: `0.0.0.0`, `::`, link-local addresses, an IPv4-mapped IPv6 address and any
- **Proxy.** `pfb_global()` configures `CURLOPT_PROXY` only when `system/proxyurl` is nonempty (`"0"` is empty). The ingest mapper preserves HTTP, HTTPS, SOCKS5/SOCKS5h, hostnames, and IPv4/IPv6 literals; it strips brackets only for validation and rebuilds bracketed IPv6 URLs. Unsupported schemes, malformed hosts, whitespace, and non-scalar nonempty URLs set `proxyUnusable`, never “no proxy.” cURL ignores the proxy URL's path, query, and fragment; Core drops them.
- `CURLOPT_PROXYPORT` is considered only if the proxy URL has no port: that URL port wins even when `proxyport` is set. Otherwise PHP's `empty()` means `""` and `"0"` leave the option unset; numeric prefixes are read (`3128abc` → 3128), while `00`, `abc`, and service names read as zero. The default is 443 for HTTPS proxies and 1080 for other supported schemes. Ports outside 1–65535 are unusable to Core.
- Encoded URL userinfo is decoded into `proxyUser` and secret `proxyPassword`; explicit `proxyuser` and `proxypass` replace it only when both are nonempty. Core sends these as Basic proxy credentials; PHP's legacy `CURLOPT_PROXYAUTH` string disables authentication for explicit credentials, a documented divergence in the feed-fetch parity fixtures.
- `feedfetch` refuses remote feeds with `proxy_unusable` when the configured proxy cannot be used, preserving last-known-good; for FTP it supports only an HTTP proxy and refuses HTTPS/SOCKS rather than sending Basic credentials in cleartext. The proxy is not applied to local files, self-hosted feeds (PHP uses its stream wrapper), or rsync. An empty URL (`""` or `"0"`) means no proxy.
- **Sinkhole addresses.** What `pfb_global()` resolves from the stored VIP ids, whatever the DNSBL state. A VIP id that resolves to
  nothing, or to an address of the other family or with a zone (a link-local VIP: today's PHP writes it as typed), reads as `""`.
  *Withdrawn 2026-11-18 (issue #4053): the fields are removed with the VIP response; see the amendment above.*
- *Amendment 2026-12-25 (issue #5991): the Automatic Apply Window is removed. `applyWindow` is a retired field: a stored one is
  dropped as the settings load. Version 2 apply requests no longer hold `pendingOutsideWindow`, and `updater.json` no longer
  records `applyHeld` (issue #5486): every Update that finds work builds and applies it.*
- *Amendment 2026-12-28 (issue #6162): `reservedFilter`, `cidrLimitV4` and `cidrLimitV6` are the new names of `suppression`, `suppressionCidrV4` and
  `suppressionCidrV6`, and the `cidrLimit` of an IPv4 group is that of its `suppressionCidr`. A stored `ingest` field with an old name is dropped as the settings
  load, and a stored group keeps its limit. A platform must send the new names: Core refuses the old one of a group in a save.*
- **Retry cap.** A value the General page and the wizard never write (hand-edited config.xml: 10, `03`, 2.5, negative, a
  leading or trailing space as in `" 3"` or `"3 "`, which PHP 8 compares as 3) reads
  as 0, no limit, as a CIDR limit out of its range does; today's PHP compares such a value as typed (`-1` stops every
  download of the feed). A non-numeric value or an array reads as 0, which is what today's comparison makes of it. Core counts a
  feed's failed downloads of the day (a transfer that failed, not one cancelled) in the Core Updater's own state
  (`updater.json`), not from the PHP error log, and starts again when the local date changes. The widget's Clear Failed
  Downloads resets it through [`ResetFeedFailures`](#resetfeedfailures).
- **Core refuses what it reads.** `proxyUrl` must use `http`, `https`, `socks5` or `socks5h` with a port from 1 to 65535 and no userinfo; a listed self address an IP address that is not unspecified, link-local, IPv4-mapped or zoned; an allowlist entry an address or a CIDR without a zone. A backend answer that breaks a rule fails the read ([Settings backends](#settings-backends)).

Parity fixture: `tests/core/fixtures/settings_ingest_parity.json`. `CoreSettingsIngestParityTest` (PHPUnit) froze it
against the PHP readers Core replaced (`pfb_global()`, `pfb_list_cidr_floors()`, `pfb_feed_internal_allowlist()`, `pfb_ip_is_self()`, the
cURL proxy options) and the adapter. `go/pfb_core/settings/ingest_parity_test.go` runs Core against it, hostile rows
included.

### Projection `policy/ip`

The IP policy the Update loop applies after the feeds are downloaded (issue #4031), published as `settings/policy/ip`; writable.
The adapter builds it from one field table (`pfb_core_policy_ip_fields()`: field, config.xml key, kind), shared by the read,
the write validation and the merge, and Core's schema (`go/pfb_core/settings/policy.go`) holds the same rules.

| Field | Type, default | config.xml (PHP reader) |
|---|---|---|
| `dedup` | bool, `false` | ip `enable_dup` is `on`, any case (`$pfb['dup']`) |
| `aggregate` | bool, `false` | ip `enable_agg` (`$pfb['agg']`): each published table is merged into the fewest networks that hold the same addresses ([no two overlap](#resources), issue #5132) |
| `killStates` | bool, `false` | none: pfSense's adapter has no such field |
| `max` | bool, `false` | Reputation `enable_rep` (`$pfb['rep']`) |
| `maxLimit` | int 0 to 50 (0: none), `0` | Reputation `p24_max_var`: plain decimal digits 1 to 50 as typed, else 0 |
| `pMax` | bool, `false` | Reputation `enable_pdup` (`$pfb['prep']`) |
| `pMaxLimit` | int 0 to 50, `0` | Reputation `p24_pmax_var`, as `maxLimit` |
| `dMax` | bool, `false` | Reputation `enable_dedup` (`$pfb['drep']`) |
| `dMaxLimit` | int 0 to 50, `0` | Reputation `p24_dmax_var`, as `maxLimit` |
| `countryWhitelistAction` | enum `ignore` `match`, `ignore` | Reputation `ccwhite`: `match` only when stored exactly so |
| `countryBlacklistAction` | enum `none` `block` `match`, `none` | Reputation `ccblack`: `block` or `match` only when stored exactly so; `none` is stored as `""` |
| `countryWhitelist` | list keyed by `code`, `[]`; item `{code: string [A-Z][A-Z0-9]}` | Reputation `ccexclude` (CSV) |
| `etBlock`, `etMatch` | list keyed by `category`, `[]`; item `{category: string ET_[A-Za-z0-9_]+}` | Reputation `etblock`, `etmatch` (CSV) |
| `aggregates` (derived) | list keyed by `class`, `[]`; item `{class: string}`, `deny` `permit` `match` `native` | General `pfb_agg_types` (CSV), the Uber aggregate selection (ADR-11) as `pfb_global()` reads it (`pfb_agg_types()`): each type once, in `PFB_AGGREGATE_TYPES` order, lower-cased |

- **Kill States** (issue #4931). With `killStates` on, Core ends the open connections of listed addresses after each Update that loaded sets, but for
  the lists whose `statesRemoval` is off ([how, and the differences from pfSense](nft-outpost.md#kill-states-after-an-update)). pfSense does this in its
  own apply and from its own configuration, so its adapter answers neither field, which then have their defaults. It refuses a field it does not know,
  so Core's write leaves out each of the two that is at its default, and a write that sets one is refused whole with nothing changed.
- **Limits.** A value that is no plain decimal 1 to 50 (`abc`, `-5`, `1e1`, `8.5`, `51`, `5,10`, `05`, a leading space, an array)
  reads as 0. Today's PHP passes on as typed to the shell script any value of the characters `[a-zA-Z0-9,_-]` (`abc`, `-5`,
  `1e1`, `51`, `05`, `5,10`) and treats `8.5`, a leading space, an empty value, `0` and an array as unset (`x`); Core reads a
  limit it cannot use as none. A write of N above 0 stores `N`, a write of 0 stores `""`.
- **CSV lists.** The whole stored CSV must pass `PFB_FILTER_CSV` (`[a-zA-Z0-9,_-]+`), as today's PHP requires, else the list is
  empty. The tokens that match the item pattern are listed, each once (the first): a token PHP would pass on as typed (`USA`,
  `us`, `DE_rep`, `Spam`) is dropped. A write stores the list as a CSV in the given order.
- *Amendment 2026-12-28 (issue #6162): the Suppression lists `suppressionV4` and `suppressionV6` are removed. A stored one is dropped as the settings load. An
  [Exempt group](#exempt-groups) does what they did, whatever `reservedFilter` is; an Outpost that stores such lists converts them to one itself, before
  Core reads its settings.*
- **Uber aggregates.** Core publishes each as the fewest networks that hold the addresses of its lists, with `aggregate` on or
  off (issue #5130). `aggregates` is the Outpost's answer: a write never stores it, and the next
  read answers config.xml again (issue #4038). A token today's reader ignores (lower case, unknown, padded with a space) selects nothing. Parity
  fixture: `tests/core/fixtures/settings_aggregate_types_parity.json`, frozen by `CoreSettingsAggregateTypesParityTest`;
  `go/pfb_core/settings/aggregate_types_parity_test.go` runs Core against it.
- **Core refuses what it reads.** A limit outside 0 to 50, an action outside its tokens, a country code or ET category outside
  its pattern, and a repeated item. The adapter's write validation names the same fields (`policy/ip.<field>[<i>].<item field>`).
- **Write.** Only the keys of the fields whose value differs from what the read gives are written, with the other
  projections in the one `write_config()`; an unchanged write is a no-op. A value the read normalizes
  (a limit of `abc` reads 0) stays until Core changes that field. All values participate in the revision.

Parity fixture: `tests/core/fixtures/settings_policy_ip_parity.json`. `CoreSettingsPolicyIpParityTest` froze it against
the PHP Core replaced (the Reputation block and the toggles of the retired `sync_package_pfblockerng()`) and the adapter read; `CoreSettingsPolicyIpBackendTest` covers the write.
`go/pfb_core/settings/policy_ip_parity_test.go` runs Core against it, hostile rows included.

### Projection `feeds/geoip`

The nine GeoIP continents of the Continents pages (issue #4031), published as `settings/feeds/geoip`; writable. One field,
`groups`: a list keyed by `name` that always holds each continent once, in the order of `$pfb['continents']`: `pfB_Top`,
`pfB_Africa`, `pfB_Antarctica`, `pfB_Asia`, `pfB_Europe`, `pfB_NAmerica`, `pfB_Oceania`, `pfB_SAmerica`, `pfB_PS`. Core
cannot add or remove a continent. The section of a continent is `installedpackages/pfblockerng<name in lower case without
spaces>/config/0` (`pfblockerngtopspammers`, `pfblockerngafrica`, ..., `pfblockerngproxyandsatellite`); a section never saved
projects the defaults.

| Group field | Type, default | config.xml |
|---|---|---|
| `name` (key) | enum of the nine | |
| `action` | enum of the IP group actions (see above), `Disabled` | `action`; one the apply pass skips (not an IP action, an array, missing) reads `Disabled` |
| `listClass` (derived) | enum `none` `deny` `permit` `match` `native`, `none` | from `action`, `autoaddrnot_in` and `autoaddrnot_out`, as for an IP group |
| `statesRemoval` | bool, `true` | none, as for an IP group |
| `countriesV4`, `countriesV6` | list keyed by `code`, `[]`; item `{code: string}` matching `(A[12]_)?[A-Z][A-Z0-9](_rep)?` | `countries4`, `countries6`: a CSV of the codes the page stores (`US`, `US_rep`, `A1`, `A2`, `A1_US_rep`) |

- **Country lists.** Today's PHP splits the CSV on `,` and names a file `{ccdir}/{token}_v4.txt` after each token with no check.
  The adapter lists the tokens that match the item pattern, each once (the first): `USA`, `us`, `U`, `../x`, a code with a leading space and an empty
  token are dropped, and an array where the CSV belongs reads as no country. There is no whole-CSV rule, unlike `policy/ip`.
  A write stores the list as a CSV in the given order.
- **Write.** The groups must hold exactly the nine names, once each: an unknown, missing or repeated name, a field missing from or
  added to a group, or a value of the wrong type is `invalid_argument` naming `feeds/geoip.groups[<i>]...`, and nothing is
  written. A continent whose `action` or country lists changed has only those keys of its own section written (a section never
  saved is created holding only them), in the one `write_config()` of the other projections; an unchanged write is a no-op.
  `listClass` is validated as the enum and ignored.
- **Core refuses what it reads.** A name outside the nine or repeated, a number of groups other than nine, an action outside
  the IP actions, a list class outside the five, a country outside its pattern or repeated, an unknown field.

Parity fixture: `tests/core/fixtures/settings_feeds_geoip_parity.json`. `CoreSettingsFeedsGeoipParityTest` froze it against
the PHP Core replaced (the continent statements of the retired `sync_package_pfblockerng()`) and the adapter read;
`CoreSettingsFeedsGeoipBackendTest` covers the write. `go/pfb_core/settings/feeds_geoip_parity_test.go` runs Core against it,
hostile rows included.

### Projection `policy/dnsbl`

The DNSBL build policy the Update loop applies (issue #4031), published as `settings/policy/dnsbl`; writable. The adapter builds
it from the field table `pfb_core_policy_dnsbl_fields()` (field, config.xml key, kind), the mechanism of `policy/ip` extended with
kinds for the Enable/Disable switches, a bounded count, CSVs without the whole-CSV rule, text areas with their own line reading and
derived fields; Core's schema (`go/pfb_core/settings/policy.go`) holds the same rules. pfB-DNS's decider on the Core input reads
`tldAllow` with its four lists (issue #4036). `dns.idnMode` stays
the only projection of the IDN mode.

| Field | Type, default | config.xml (PHP reader) |
|---|---|---|
| `enabled` | bool, `false` | dnsbl `pfb_dnsbl` is `on`, any case |
| `top1m` | bool, `false` | dnsbl `top1m_enable` |
| `top1mCount` | int 1 to 1000000, `1000` | dnsbl `top1m_count`: plain digits 1 to 1000000, else 1000 |
| `top1mInclusions` | list keyed by `tld`, `[]`; item `[A-Za-z0-9_-]+` | dnsbl `top1m_inclusion` (CSV, whole-CSV rule) |
| `tldExclusions` | list keyed by `domain`, `[]`; same item | dnsbl `tld_wildcard_exclusion` (text area) |
| `tldAllow` | bool, `false` | dnsbl `tld_allow` |
| `tldAllowGtld`, `tldAllowCctld`, `tldAllowItld`, `tldAllowBgtld` | list keyed by `tld`, `[]`; item without control character, space or comma | dnsbl `tld_allow_gtld`, `_cctld`, `_itld`, `_bgtld` (CSV, no whole-CSV rule) |
| `safeSearch` | bool, `false` | SafeSearch `safesearch_enable` is exactly `Enable` |
| `safeSearchYoutube` | enum `Disable` `Moderate` `Strict`, `Disable` | SafeSearch `safesearch_youtube`, the exact token |
| `safeSearchDoh` | bool, `false` | SafeSearch `safesearch_doh` is exactly `Enable` |
| `safeSearchDohList` | list keyed by `host`, `[]`; item without control character, space or comma. `=<name>` selects the DNS over HTTPS server of that name alone, `*` every server of Core's list, also one that a later version adds (issue #6817). `doh_servers.txt` in Core's share names those servers for a platform that offers the choice, one on each line, in lower case and without a final dot, also while Core does not run; any other item selects each server whose line in the list holds it, so `cloudflare-dns.com` also selects `family.cloudflare-dns.com` | SafeSearch `safesearch_doh_list` (CSV, each token trimmed); pfSense's pages store no `=` and no `*` |
| `dnsblIpAction` | enum of the IP group actions, `Disabled` | dnsbl `action`, as `pfb_dnsblip_action_value()` |
| `blockResponse` (derived) | enum of texts `null` `nxdomain` `nodata`, `"null"`: the answer to a blocked name | the answer of `pfb_dnsbl_policy_config()` (dnsbl `block_response`) |
| `logBlocks` (derived) | bool, `true`: whether a block is logged | the logging of `pfb_dnsbl_policy_config()` (dnsbl `block_log`) |
| `groups` (derived) | list keyed by `name`, `[]`; item `{name, blockResponse: the enum above, logBlocks: bool, primary: bool, top1mFilter: bool}` | the groups `feeds/dnsbl` projects, in its order: the effective answer and logging of the group, whether its stored `order` is `primary`, whether its `filter_top1m` toggle is on |

- **Lists.** Each entry is listed once (the first). A TLD exclusion entry is what
  `pfb_text_area_decode()` yields (comments cut, lower-cased, a NUL stripped, a CR a line end). An entry Core cannot hold (one with
  a space inside) is not listed. The TLD Allow buckets and the DoH list take the stored CSV's tokens (the DoH ones
  trimmed), the gtld bucket's empty token after `arpa` (no local TLD) is dropped, and an array where a scalar is stored reads as no
  entry. A write of a text area follows the rule of `policy/ip`: lines whose entry stays are kept, lines that hold no entry are
  kept, and the other entries are appended; a CSV is stored in the given order. A text entry its own reader would cut or skip (one
  holding `#`: the text area ends a line there) is refused, since it would not be read back. Core rebuilds the TOP1M whitelist
  before each DNSBL build, so a write that changes `top1m`, `top1mCount` or `top1mInclusions` flags nothing.
- *Amendment 2026-12-29 (issue #6162): `whitelist`, `tldBlacklist`, `regex` and `regexList` are removed. A stored one is dropped as the
  settings load, and a save that sends one is refused (`unknown_field`). Each list is a [Custom List](#projections-feedsipv4-feedsipv6-feedsdnsbl): a feed of
  `feeds/dnsbl` with `typed` `true` and the lines in `text`, in a group of its own that has the action `unbound` and the default blocking mode. An Outpost that
  stores the lists converts them itself, before Core reads its settings:*

  | Removed | Name of the feed and of the group | `content` of the feed | `action` of the entry | `enabled` of the entry |
  |---|---|---|---|---|
  | `whitelist` | `User_DNSBL_Whitelist` | `domains` | `permit` | `true` |
  | `tldBlacklist` | `User_TLD_Blacklist` | `tlds` | `deny` | as `dns.tldWildcard` was |
  | `regexList`, `regex` | `User_Regex_Blacklist` | `regex` | `deny` | as `regex` was |

  *An empty list makes no source. The order of the lines and all comments stay; a leading dot in the whitelist stays and covers every name under the
  domain. A line that the list did not use becomes a comment, as a save would refuse it. Where a name is taken, the converted source or group gets a number
  behind its name. `regexCap` of `dns` stays and holds for the patterns of a Custom List. No Group Policy turns these patterns off. A log row names the group and the list (`DNSBL_User_TLD_Blacklist`, `DNSBL_User_Regex_Blacklist`) where it had `DNSBL_TLD` and `DNSBL_Regex`.*
- **TOP1M count.** Plain digits whose value is 1 to 1000000 are the count; anything else (`-1`, `abc`, `1e1`, `5abc`, `+5`,
  `1000001`, an array, `0`, empty) is 1000. Today's PHP keeps `-1`, `abc`, `1e1`, `1000001` as typed, and an array.
- **Derived fields.** `blockResponse`, `logBlocks` and `groups` are answered by every read and validated for type, and a write
  ignores them: they follow `block_response`, `block_log`, `global_log_mode`, and each group's `block_response`, `block_log`, `order` and `filter_top1m`,
  which the Outpost owns. Core reads again after each save. The revision covers them, so it moves
  when a group's stored answer or logging changes.
- *Amendment 2026-12-31 (issue #6583): `blockResponse` and `logBlocks` replace the one field `logging`, here, in each item of `groups` and in the
  `content` of a Group Policy. `blockResponse` is a text, also for `"null"`; a JSON `null` gives the default, as for every field. As the settings load, a stored `logging`
  becomes both fields, and a save that sends `logging` is refused (`unknown_field`):*

  | Stored `logging` | `blockResponse` | `logBlocks` |
  |---|---|---|
  | `disabled_log`, and `enabled`, the removed VIP response | `null` | `true` |
  | `disabled` | `null` | `false` |
  | `nxdomain_log` | `nxdomain` | `true` |
  | `nxdomain` | `nxdomain` | `false` |
  | `nodata_log` | `nodata` | `true` |
  | `nodata` | `nodata` | `false` |

- **SafeSearch.** The three switches are exactly `Enable` and `YouTube` exactly `Moderate` or `Strict`; today's PHP runs the
  SafeSearch phase for any stored value other than `Disable` (`enable`, an array), and acts only on the exact tokens: Core reads the
  exact ones.
- **Core refuses what it reads.** A `top1mCount` outside 1 to 1000000, an entry that is empty, repeated or off its pattern, an
  action or answer outside its tokens, a `groups` item with a repeated or non-word name; the adapter's write validation names
  the same fields (`policy/dnsbl.<field>[<i>].<item field>`).
- **Write.** Only the keys of the fields whose value differs from what the read gives are written, in the one `write_config()`
  with the other projections; an unchanged write is a no-op.

Parity fixture: `tests/core/fixtures/settings_policy_dnsbl_parity.json`. `CoreSettingsPolicyDnsblParityTest` freezes it against
the statements of `pfb_global()` and the apply pass, run as shipped, and the adapter read (the TLD Exclusion List and
TLD Allow rows lost their PHP readers with the manifest writer, issue #3977); `CoreSettingsPolicyDnsblBackendTest` covers the write.
`go/pfb_core/settings/policy_dnsbl_parity_test.go` runs Core against it, hostile rows included.

### Projection `extras`

What the Extras stage of an Update (the country, ASN and TOP1M downloads, map #3813) reads of the package settings
(issue #4031), published as `settings/extras`. The key and the three tokens are **secrets**: the adapter's read carries them to Core
in clear, as it carries feed credentials, and only Core's API hides them. Whether the TOP1M whitelist is on is
`policy/dnsbl`'s `top1m`.

| Field | Type, default | config.xml (PHP reader) |
|---|---|---|
| `countryProvider` | enum `maxmind` `ipinfo` `ip2location`, `maxmind` | ip `geoip_provider`, the source of the country data (issue #291): `ipinfo` or `ip2location`, else `maxmind` |
| `asnProvider` | enum `ipinfo` `ip2location`, `ipinfo` | ip `asn_provider`, the source of the ASN data (issue #291): `ip2location`, else `ipinfo` |
| `maxmindAccount` | string `[A-Za-z0-9_]*`, `""` | ip `maxmind_account`, as `pfb_global()` filters it (`$pfb['maxmind_account']`): a word, not `0`, else `""` |
| `maxmindKey` | secret string `[A-Za-z0-9_]*`, `""` | ip `maxmind_key`, the same rule (`$pfb['maxmind_key']`) |
| `maxmindLocale` | enum `en` `fr` `pt-BR` `de` `ja` `zh-CN` `es`, `en` | ip `maxmind_locale`: a locale the IP page offers, else `en` |
| `ipinfoToken` | secret string without control characters, `""` | ip `asn_token` (`$pfb['asn_token']`; a stored `0` is none), for the country and the ASN data |
| `ip2locationToken` | secret string without control characters, `""` | ip `ip2location_token` (`$pfb['ip2location_token']`; a stored `0` is none), for the country and the ASN data |
| `top1mProvider` | enum `tranco` `cisco` `openpagerank` `majestic` `cloudflare`, `tranco` | DNSBL `top1m_source`, as its gateway adapter reads it (`alexa` is Tranco, `domcop` Open PageRank) |
| `top1mToken` | secret string without control characters, `""` | DNSBL `top1m_token` |
| `passTimeoutSeconds` | integer 60 to 7200, `1800` | general `pfb_reentry_timeout`, the Database Download Timeout (issue #6431): whole seconds in the range, else `1800`, as `pfb_reentry_timeout()` reads it |

- **Where Core and today's PHP differ.** A locale the page never stores (`EN`, `xx`, a path in a hand-edited config.xml) is used as
  typed in a file name by PHP and reads as `en`. A token holding a control character (a line break, a NUL) or bytes that are not
  UTF-8 is URL-encoded or header-stripped by PHP and reads as `""`: Core's tokens go into a URL or an HTTP header as they are.
- **Writes.** Only a changed field is stored, in its registered key; `""` clears a secret (no page can). An unchanged write, its
  secrets in clear, writes nothing. A secret takes part in the revision, which is keyed.
- **The pass limit.** `passTimeoutSeconds` bounds the downloads of one run of an Extras verb (`dc`, `dcc`, `bu`, `al`, `asn`, `bl`, ...): at the
  limit the rest of them stop, as does the extraction or the ASN table of one under way, and the log says so. The country conversion of `dc` and
  `dcc` is local work after them and has no limit. A stopped download is a failed one: the next Update that runs the Extras tries again when the
  country data, TOP1M or a category folder is missing, else the next occurrence of the Extra does. Each download keeps its own limit of 600
  seconds for each of up to three attempts, so one source that stalls can use up the default pass. Version 4.0 bounded the nested
  `pfblockerng.php` pass the same way (issue #2851).
- **Core refuses what it reads.** A `passTimeoutSeconds` that is no integer from 60 to 7200, an account or key outside `[A-Za-z0-9_]`, a country provider, ASN provider, locale or TOP1M provider outside its tokens, a token with a
  control character, and `0` as the account, the key, the IPinfo token or the IP2Location token (the Outpost reads a stored `0` as none).

Parity fixture: `tests/core/fixtures/settings_extras_parity.json`. `CoreSettingsExtrasParityTest` (PHPUnit) freezes it against
today's readers (`pfb_global()`, the gateway) and the adapter, with the write path. `go/pfb_core/settings/extras_parity_test.go`
runs Core against it, hostile rows included, and pins that a read shows each secret as its presence only.

### Projection `hooks`

The Update hook rows of the Hooks page (issue #4031), published as `settings/hooks`. It is **read-only**
([`readOnly`](#settings)): the Outpost's page owns the rows, the adapter never writes them, and a write whose `hooks` differs from
what config.xml projects is refused (`invalid_argument`, field errors `hooks.<field>`), as for `ingest`.
It holds one field, `rows`: a list keyed by `id`, in the stored order.

| Row field | Type, default | Stored row (PHP reader) |
|---|---|---|
| `id` (key) | string, a decimal number | the row's index in the stored list (`hooks/row`, a bare list or a lone row, as `pfb_get_hooks()` tolerates) |
| `when` | enum `pre` `post` | `when`, exactly one of the two |
| `script` | string `hook_<when>_*.sh`, `.py` or `.star`: a file name, no `/`, no control character | `script` |
| `description` | string without control characters, `""` | `description`, sanitized and trimmed |
| `timeout` | int, at least 1 (seconds), `60` | `timeout` as `pfb_hook_timeout()` reads it: a number of at least 1, else 60 |
| `enabled` | bool, `false` | `enabled` is exactly `on`, as the runner reads it |
| `credentialSets` | list keyed by `id`, `[]`: `id` a [credential set](#projection-credentials)'s id; only beside a `.star` script | a `.star` row's `credential_sets`, ids separated by commas, each valid id once, in the stored order (issue #5490); `[]` for another row |

- **Rows that are not listed.** A row today's runner would never run: `when` that is not `pre` or `post`, a `script` that is not a
  bare file name `hook_<when>_*.sh`, `.py` or `.star` (a path, `..`, a leading `-`, another extension, the other fire point's name), a row
  that is not an object. Core is stricter in one case: a script name holding a control character, which today's
  `pfb_hook_script_valid()` accepts when such a file exists, is not listed. A disabled row is listed, with `enabled` false. The ids
  of the rows that follow a row that is not listed keep their stored index.
- **Not in the projection.** Whether the script file exists in the hook directory: whoever runs the hook checks that, against its
  own directory.
- **A timeout stored as an array** (hand-edited config.xml) reads as the default; `pfb_hook_timeout()` reads PHP's `1`.
- **Core refuses what it reads.** A script that is not such a file name or names the other fire point, `when` outside its tokens, a
  timeout below 1, an id that is no index or repeats, a description with a control character, credential sets beside a script that is
  not `.star` (`hook_credential_sets`), a set id outside `[A-Za-z0-9_-]{1,64}` or one given twice.

Parity fixture: `tests/core/fixtures/settings_hooks_parity.json`. `CoreSettingsHooksParityTest` (PHPUnit) freezes it against
the PHP readers (`pfb_hook_timeout()`, `pfb_hook_script_valid()`; `pfb_get_hooks()` until #3977) and the adapter.
`go/pfb_core/settings/hooks_parity_test.go` runs Core against it, hostile rows included.

## Update and schedule

Core runs the singleton Update and its quarter-hour scheduler (issue #3941, map #3813) when it starts with
`--update-cmd PATH` ([Update command](#update-command)). Without the flag Core runs no scheduler and `StartUpdate`,
`GetUpdate`, `GetUpdateFailures`, `GetSchedule` and `ResetFeedFailures` answer `unavailable` ("Core runs no scheduler: start it with --update-cmd"). The pfSense
layer relays these calls but `GetUpdateFailures` from its authenticated pages; Core is never exposed to a browser.

- **One Update at a time.** Every trigger goes through one gate: the scheduler's own `scheduled`, and `manual`, `apply` and
  `retry` from `StartUpdate`. The gate is a nonblocking lock held for the whole run: a second Update is refused, never
  queued (only a refused `apply` is asked for again, see below). Core takes the gate for short work of its own too, such as the end of a
  temporary unlock or the log trim: an Update asked for meanwhile starts when that ends, before any other such work. Once that work has lasted 3 seconds the Update is
  refused (`conflict`, "Core is still finishing a change of its own") instead, so that the caller gets an answer in time (issue #6328). While an Update runs, a `scheduled` trigger is skipped (its occurrences stay unreserved, so the next quarter hour
  plans them again; one refused for Core's own work is skipped too); a `StartUpdate` gets `conflict` ("an Update is running") and can read the running Update with
  `GetUpdate`.
- **A refused `apply` starts when the running Update ends** (issue #5868). Whoever asked for it (a `StartUpdate`, a
  [`SettingsChanged`](#settingschanged) with `pendingApply` or the quarter hour), Core then reads the settings again and starts
  one `apply` Update if a change still waits for it, or a failed apply is owed. It starts 5 seconds after the
  end, so that a client that polls `GetUpdate` still reads the ended Update's result. A change the running Update applied starts
  none, and neither does a change no `apply` was asked for: it waits for the next Update. The quarter hour asks instead when that
  start fails, when Core restarted meanwhile or the Update that ran was an earlier Core's, and for an `apply` asked for
  while an ended Update's result waits to be recorded (`unavailable`, not `conflict`).
- **Scheduler.** At every quarter-hour boundary (a Unix time that is a multiple of 900 s) Core reads the schedule in the
  host's time zone, which `--zoneinfo PATH` names as a time zone file (TZif) that Core reads again at every evaluation and at
  every `GetSchedule`, so a change of the host's zone applies at the next one without a restart. Without the flag, or when the
  file is missing or damaged, it is the process's local zone (logged once per outage). Core plans what is due from
  `settings/schedule` and the `settings/feeds/*` projections as they are then (a save or `SettingsChanged` refreshes them),
  reserves the occurrences and starts a `scheduled` Update with the feeds and Extras (`extra:dcc`, `extra:bl`) that are due.
  Nothing due starts nothing. Core reads `settings/ingest` again first. While `packageDisabled` is true (issue #4563) it plans
  and reserves nothing and starts only the `apply` of a change that waits for one (see
  [the Core Updater loop](#the-core-updater-loop)). While `scheduledWorkDisabled` is true it starts nothing at all (issue #5029).
- <a id="a-waiting-change"></a>**A waiting change (issue #6095).** A quarter hour starts one Update at most, which runs with the settings as they are when it
  starts. With something due it is the `scheduled` one. While a change waits for an apply, or an apply is owed, that Update also does what an
  `apply` does ([StartUpdate](#startupdate)), applies once and settles the change, whether or not a due feed fails. It asks the sources
  of the feeds that are due and of those that an `apply` downloads, and of no other. With nothing due the quarter hour starts the `apply`
  Update. When the apply fails, the change goes on waiting and the next quarter hour's Update tries again. A change saved while an
  Update runs waits for the next one, unless the running one has yet to read the settings.
- <a id="a-missing-download"></a>**A missing download (issue #6116).** The saved download of a feed can go missing, as after a power loss with
  `/var` on a RAM disk. The Update of the next quarter hour downloads each enabled feed that lacks it, also one on `hold` or set to `Never`, and
  its list stays in use until the new one is made. With nothing due that is a `retry` Update; with something due the `scheduled` one does it. A
  feed is left alone when it lacks a value of its credential set or has a source that Core refuses, and for the rest of the day once its
  downloads failed as often as [`skipFeedLimit`](#projection-ingest) allows, or once it failed in a way that this limit does not count, such as an
  unanswered `whois` or `asn` lookup, or a download whose script or parse failed, which is not saved. Until the next day, or a
  [`ResetFeedFailures`](#resetfeedfailures), only an Update that comes to the feed for another reason tries it again. With `scheduledUpdates` off or
  `scheduledWorkDisabled` on, a missing download starts no Update, and is made only by one that comes to every feed, as after a changed Extra.
- **Fresh facts at the start.** Before each Update's program runs, Core reads its settings backend again, as `SettingsChanged`
  does (issue #3975): the interface addresses and the proxy of [`settings/ingest`](#projection-ingest) change outside Core, and
  the Outpost's maintenance run that tells Core is up to 15 minutes away. A failed read keeps the values in Core's memory, is logged
  once per outage, and the Update still starts. The [Core Updater loop](#the-core-updater-loop)'s worker reads the backend itself,
  so that Update fails when its own read fails too.
- **Restarts.** `schedule_state.json` retains settled outcomes and pending occurrences. Each admitted Update has an independent worker
  holding the private `update.log.lock` flock and `update.log.request`, `.result` and `.status` receipts. Stopping or losing Core
  stops scheduling and API observation, not that worker; its log continues and its result file remains until the next admission
  replaces it. Startup and `GetUpdate` reconcile a terminal receipt once its worker has released the lock; until then
  `GetUpdate` shows that Update running, without `finishedAt` and `result` (issue #4517). A busy lock and valid status
  identify the original live worker and prevent a duplicate. A malformed receipt makes the API unavailable, not idle. If a worker
  dies before publishing completion, Core salvages complete result lines, records failure and does not rerun the transaction.

### Projection `maintenance`

What Core's timed lanes decide from (issue #3996), published as `settings/maintenance`. It is **read-only**
([`readOnly`](#settings)): config.xml and the platform own it, and a change set that names it is refused.

| Field | Type, default | config.xml / platform (PHP reader) |
|---|---|---|
| `enabled` | bool, `false` | General `enable_cb` is `on` |
| `scheduledWorkDisabled` | bool, `false` | the file `.pfb_cron_disable` exists |
| `metricsExport` | bool, `false` | General `pfb_metrics_export` is `on` |
| `clearIpCounters` | enum `never`, `daily`, `weekly`; `never` | `pfblockerngglobal` `widget-clearip` |
| `clearDnsblCounters` | enum `never`, `daily`, `weekly`; `never` | `pfblockerngglobal` `widget-cleardnsbl` |
| `feedCatalogUpdates` | enum `notify`, `auto`, `off`; `notify` | Feeds page `pfb_feeds_catalog_updates`: what Core does with a new [feeds bundle](#the-feeds-bundle) |
| `logMaxLines<Log>` | int ≥ 0, `20000` | General `log_max_<log>`: `nolimit` is `0` (no line cap); anything but a positive number is `20000` |
| `logMaxDays<Log>` | int 0–3650000, `0` | General `log_max_days_<log>`: a number, clamped; anything else is `0` (no age cap) |
| `logTrimMarginPct` | int 0–1000, `0` | General `pfb_log_trim_margin_pct`: a number, clamped; anything else is `0` |

`<Log>` is each log Core trims in its log folder (issue #4450), with the General key it reads: `Log` (`log`, Core's `pfblockerng.log`),
`Errlog` (`errlog`, `error.log`), `Extraslog` (`extraslog`, `extras.log`), `Dnslog` (`dnslog`, `dnsbl.log`), `Dnsreplylog`
(`dnsreplylog`, `dns_reply.log`), `DnsblParseErr` (`dnsbl_parse_err`, `dnsbl_parsed_error.log`), `IpParseErr` (`ip_parse_err`,
`ip_parsed_error.log`), `IpBlocklog` (`ip_blocklog`, `ip_block.log`), `IpPermitlog` (`ip_permitlog`, `ip_permit.log`), `IpMatchlog`
(`ip_matchlog`, `ip_match.log`) and `Unilog` (`unilog`, `unified.log`). After each maintenance tick Core trims them as the driver's `pfb_log_mgmt()` trims its own logs, under the
admission an Update takes, so no Update appends to a log while it is rewritten (issue #4519); an Update asked for meanwhile
[starts after it](#update-and-schedule). Core writes `pfblockerng.log`, `error.log` and `extras.log` without timestamps,
so they take the line cap alone. pfB-DNS appends to `dnsbl.log` and `dns_reply.log` outside that admission: a row it appends while
either is rewritten can be lost, as with the driver's trim before. The event log (issue #4724) appends nothing to its four logs while
they are rewritten, and loses no row. Core does not trim the files that [a journal](#the-journal) replaced, and without `--log-dir` it trims none.

- **Garbage reads as never.** A counter cadence that is none of the three exact values (`Daily`, `1`, empty, an array, absent) is `never`.
  Core refuses what a backend answers outside the schema, as for `ingest`: an unknown enum value, a non-string enum, a bool that is not a JSON bool and
  a field the projection lacks fail the read naming `maintenance.<field>`; a field the backend leaves out is its default.

Parity fixture: `tests/core/fixtures/settings_maintenance_parity.json` (`config` as sections `gen` and `pfblockerngglobal`, the sentinel as `cronDisable`).

### Projection `events`

What Core makes its logs of security events by (issue #4724, [FirewallEvents](#firewallevents)), published as `settings/events`. It is
**read-only**: the pages save the settings and tell Core (`SettingsChanged`), and the next event follows them.

| Field | Type, default | config.xml (PHP reader `pfb_core_events_settings()`) |
|---|---|---|
| `syslog` | bool, `false` | General `log_syslog` is `on`: the security events also go to the platform's system log |
| `rdns` | bool, `false` | `pfb_resolve_enabled()`: the host names of addresses are looked up |
| `asn` | bool, `false` | IP `asn_reporting` is not `disabled`, or a token of a source of the ASN data is set, `asn_token` or `ip2location_token`, whichever source is chosen: the data of the former one stays in use after a change |
| `etHeader` | string, `""` | Reputation `et_header`: the name of a feed that holds it gets the ET IQRisk category of the address |

Parity fixture: `tests/core/fixtures/settings_events_parity.json`.

### Projection `credentials`

The credential sets feeds name (issue #4983), published as `settings/credentials`. It is **read-only**: the Outpost stores them, in
`installedpackages/pfblockerngcredentials` on this node only (no sync sends them). It holds one field, `sets`: a list keyed by `id`. A [Starlark hook](#starlark-hooks) gets the sets its row names, too (issue #5490).

| Set field | Type, default |
|---|---|
| `id` (key) | string `[A-Za-z0-9_-]{1,64}` |
| `values` | list keyed by `name`, `[]`: `name` a string `[A-Za-z0-9_]+`, `value` a secret string without control characters, `""` |

A set or a value whose id or name breaks its rule or repeats an earlier one is left out; a value with a control character reads as `""`.
The values are as stored. Where Core uses them (a feed, a hook), a field that the feeds catalog renamed has its value by its old and its new
name, from the catalog in use ([feeds-catalog.md](feeds-catalog.md)).

Parity fixture: `tests/core/fixtures/settings_credentials_parity.json`, with the feed rows that use a set and the verdict on each.
`CoreSettingsCredentialsParityTest` (PHPUnit) holds the adapter to it, `go/pfb_core/settings/credentials_parity_test.go` Core.

### Projection `policy/clients`

Who is who on the network, and which DNS policies apply to whom and when (issue #1621), published as `settings/policy/clients`;
writable. `go/pfb_core/clientpolicy` holds the rules and works out the policies of a client; pfB-DNS answers its queries by them (issue #1617,
[architecture-notes.md](architecture-notes.md)).

| Field | Item fields |
|---|---|
| `users` | list keyed by `name`: `name`, `description`, `identifiers` (list of `{identifier}`: an IP address, a network or a MAC address), at least one |
| `userGroups` | list keyed by `id`: `id`, `name`, `description`, `users` (list of `{user}`, a User's name), `networks` (list of `{network}`, an IP address or a network), `aliases` (list of `{alias, label}`, a name on the platform and what to call it) |
| `policies` | list keyed by `id`, in the order they apply: `id`, `name`, `description`, `enabled` (bool, `false`), `userGroups` (list of `{group}`, a group's ID), `schedule` (the name of a Schedule on the platform, `""` for always), `scheduleLabel` (what to call it), `bypassAll` (bool, `false`), and what it decides (below) |
| `policyOnlyGroups` | list keyed by `group`: `group`, the name of a DNSBL group that serves only the policies that name it |

- **Names and IDs.** A name has 1 to 128 characters, no control character and none of `<>"`, and is unique in its list whatever its
  case. An ID is `[A-Za-z0-9._-]{1,128}` and stays when the name changes. The name `Baseline` and the ID
  `group-policy.dnsbl.baseline` are reserved for the policy that always applies last, which is not listed.
- **Addresses** are in lower case and their shortest form, a network without host bits. An identifier belongs to one User.
- **References.** A group names Users there are; a policy names at least one group, each with a member. A change set is checked
  against the lists it leaves out. Aliases and Schedules are the platform's, and names only: a save is refused when the platform has
  none of the kind at all, or when it adds a name the platform does not have. A name that goes later stays stored and keeps its
  policies from applying ([PlatformChanged](#platformchanged)). An alias that pfBlockerNG makes (`pfB_*`) is refused.
- **What a policy decides.** Its fields are named as Baseline's own in `dns` and `policy/dnsbl` where they say the same. A switch is
  `fallthrough` (the default: the policy says nothing of the feature), `on`, or `off`: the feature is off for the client in every later
  policy and in Baseline too. A list counts only while its switch is on, except `tldExclusions`, which also counts
  while `tldWildcard` is off. A switch that is on needs an entry in its list, except `tldWildcard`:

  | Field | Type, default |
  |---|---|
  | `dnsblGroups` | list of `{group}`: names of groups of `feeds/dnsbl`, or titles of Blacklist category providers of `schedule` |
  | `tldWildcard`, `tldExclusions` | a switch; list of `{domain}`. Falling through, the policy's groups are blocked as Baseline's are. `off` is for the policy's own groups alone, and the list still narrows their Adblock rules (#6742) |
  | `tldAllow`, `tldAllowList` | a switch; list of `{tld}`, of every kind of TLD |
  | `top1m`, `top1mCount`, `top1mInclusions` | a switch; 1 to 1000000, `1000`; list of `{tld}`, needed with `top1m`. A domain it lists is permitted against the feeds of the policy, of every later one and of Baseline. What the user blocks and what a setting blocks (`tldAllow`, `idnMode`) stays blocked, whichever policy has it (#6096) |
  | `idnMode`, `idnBlockMalicious`, `idnEscalateSuspicious` | as in `dns`; `idnMode` can fall through |
  | `cnameValidation` | a switch |
  | `noAaaa` | enum `fallthrough` (the default) or `off`: `off` turns off No AAAA of the later policies and of Baseline. The names themselves are in the policy's DNSBL groups, in the entries with the action `noaaaa` (issue #6168) |
  | `safeSearch`, `safeSearchYoutube`, `safeSearchDoh`, `safeSearchDohList` | as in `policy/dnsbl`, the first and the third switches; `safeSearchYoutube` can fall through |
  | `blockResponse`, `logBlocks` | how the policy's features answer and whether they log, as in `policy/dnsbl`; a group keeps its own, except for some regular expressions in downloaded feeds, which take the policy's |
  | `ztaMode` | enum `fallthrough`, `off`, `tag`, `monitor`, `enforce`; `fallthrough` (#5744): pfB-ZTA's mode for the client, by the first policy that does not fall through, else `ztaMode` of `pfbdns`. `bypassAll` is `off` at its place in the order. The interfaces are `ztaInterfaces` of `pfbdns` for all |
  | `ztaExempt` | string, `""` (#5744): the alias of destinations that are never denied to the client, beside `ztaExempt` of `pfbdns` and of its other policies. While it does not exist the policy exempts nothing, and applies |

  A policy needs something that can decide, also while it is off; `tldWildcard`, and `cnameValidation` on, alone cannot. A change that
  leaves a policy with nothing is refused (`policy_decides_nothing`), but one that had nothing before the change stays as it is. One that
  bypasses all holds nothing else that decides.
- **Removed field** (issue #6168). A policy had `noAaaaList`, and `noAaaa` could be `on`. A load drops the list and reads `on` as `fallthrough`. A write that
  names the list is refused (`unknown_field`).
- **Removed fields** (issue #6162). A policy had `permit`, `deny`, `permitRegex` and `denyRegex`, lists of rules typed in it, and `regex`, the
  switch of `denyRegex`. A load drops them without an error, whatever they hold, and does not convert them. A policy that had nothing else
  stays, and decides nothing. A write that names one of them is refused (`unknown_field`). In their place, a policy uses DNSBL groups
  (`dnsblGroups`) that have Custom Lists: typed feeds of `feeds/dnsbl`, each with the `content` it needs (`domains`, `regex` or `tlds`),
  which the entry of the group permits or denies (`action`). Baseline uses each group that is on too, so what the group blocks or permits
  applies to other clients too. If it is meant for policies alone, name the group in `policyOnlyGroups`.
- **Baseline** is not listed: it is what `dns` and `policy/dnsbl` say, over every DNSBL group that is on but `policyOnlyGroups`. With no
  policies, that is all there is.
- **DNSBL groups stay.** A save of `feeds/dnsbl`, `schedule` or `policy/clients` after which a policy names a group that is not on is
  refused at `policy/clients.policies[i].dnsblGroups[j].group`; to rename a group, send both projections in one save. A reference that
  was broken already (a restored configuration) refuses nothing: the policy does not apply, with a notice. A save that leaves a group
  in `policyOnlyGroups` that is not there, on or off, is refused too, but for one that was missing already.
- **When it takes effect.** Whatever a save changes here takes effect with the next Update, all of it together: a policy switched on or
  off, added, deleted or moved, what it decides, the Users and the User Groups. The Update writes who the policies apply to, and a
  layer for each policy that is on, into the DNSBL snapshot. What the platform changes (an alias's members, a Schedule's times, which
  MAC address holds an address) takes effect once Core has read it, a MAC address within 5 seconds. The Update reports a policy without
  its group (`policy_group_missing`, no layer) or without its TOP1M list (`policy_top1m_missing`).
- **Labels.** A platform whose aliases and Schedules have IDs sends the IDs as names and saves with each reference a label: what the
  administrator calls it (0 to 128 characters, held to the rules of a name; `""` where the name says it already). A notice says the
  label in place of the name, also once the alias or Schedule is gone from the platform. The platform saves a label again when the
  administrator renames the object.
- **Storage.** The adapter keeps the projection as one JSON document, base64 in dnsbl `pfb_client_policies` (empty for empty
  lists), and holds a write to its shape; Core holds it to the rules above. A stored document that does not read, or has another
  shape, reads as empty lists, with an error in the log. It stays stored until a write changes the projection.

Parity fixture: `tests/core/fixtures/settings_policy_clients_parity.json`. `CoreSettingsPolicyClientsParityTest` (PHPUnit) holds the
adapter to it, `go/pfb_core/settings/policy_clients_parity_test.go` Core.

### Projection `spoa`

What Core's one SPOA listener answers from pfBlockerNG's IP lists (issue #4454), published as `settings/spoa`. It is **read-only**: the
IP page saves it and tells Core. `enabled` and `aliases` take effect at `SettingsChanged`, without an Update, on every platform: Core rebuilds the lists' tree before it answers when the switch or the alias
filter changed: no restart. Any other read of the settings that finds them changed (the maintenance lane's, the one before an
Update) rebuilds it too. That rebuild names the list files by the feeds of the Update that wrote them: a feeds change waits for
its Update. An Update's end reads the lists again while they are on, or were on until then; with the lists off nothing is read.
A build that finds the settings changed while it ran is dropped, not served. One that cannot read the Deny folder or a list in it is
dropped too, once every list was read before (issue #4391): those lists stay, all of them, until an Update, `ReloadSPOA` or a change of the filter
finds every list readable. Until then, as at Core's start, the lists that could be read are served. A missing folder holds no lists.
While `ingest.packageDisabled` is true no list answers from `SettingsChanged` on, as with `enabled` off (issue #6815), though the lists'
files stay. The listener stays too, so HAProxy is told that no list blocks the client.

| Field | Type, default | config.xml (PHP reader `pfb_core_spoa_settings()`) |
|---|---|---|
| `enabled` | bool, `false` | IP `spoa_enable` is `on` (the one SPOA switch, which CrowdSec's `spoa` reads too, #4749) |
| `aliases` | string, `""` | IP `spoa_aliases`, a comma-separated filter of the Deny aliases or feeds to answer from (empty: all of them). A Permit, Match or Native name selects nothing (issue #4391); the adapter strips the whitespace around each name, and one the IP page would refuse reads as `""`. Core refuses a name over 64 characters, an empty name, whitespace or a character no name holds, naming `spoa.aliases` |
| `unlimitedPermits` | string, `""` | always `""`: the pf aliases (`pfB_<group>_v4`, `_v6`), separated by commas, of the Permit groups whose inbound rule lets in every connection from their addresses. pfSense saves no Permit Inbound or Permit Both group without a protocol, and a port or a destination (issue #6448) |
| `permitBeforeCrowdsec` | bool, `false` | always `false`: pfSense has CrowdSec's rules before the Permit ones. A platform whose Permit rules come first sends `true` |

HAProxy names the client's address alone, so where the firewall's answer depends on more, Core gives the stricter one (issue #6786):

- **A temporary IP unlock** lifts the block of the feeds, a country or an AS number that is an entry of a group included, from when Core stores it, just before the Outpost
  opens the tables, until it ends. The lists of GeoIP and Custom Lists go on blocking the address, and so does CrowdSec. When Core cannot read its sets, and so which lists
  those are, an unlock lifts nothing.
- **An unlock that ends by `exempt`** leaves the address in the lists, so they block it here again. An Exempt group takes it out of the lists of the feeds at the next Update
  of the IP lists; a Permit entry never does.
- **A Deny list blocks completely,** whatever the direction or the ports of its group's rule.
- **A Permit alias of `unlimitedPermits`** lifts the block of every Deny list, GeoIP and Custom Lists included, and with `permitBeforeCrowdsec` CrowdSec's bans and captchas
  too. AppSec still judges the request. What counts is the set that the firewall last reported as loaded, so after an Update that failed it can be the older one until an Update succeeds. A set
  that cannot be read lifts nothing. Any other Permit alias lifts nothing either, as its rule may not cover the request: HAProxy names neither the port nor the destination.

Both fields are read with the lists: a change of them alone takes effect when the lists are read next, normally at the end of the next Update. With `enabled` off, no Permit alias
is read, and CrowdSec's decisions stand.

So on pfSense no Permit group lets a client through HAProxy (issue #6798). What does depends on what blocks the address:

- **An entry of a group** (a feed, a country or an AS number): put the address into a group with the action **Exempt**, which takes it out of these lists at the next Update of
  the IP lists. Where the Alerts page shows the block, unlock the address there for a while.
- **A continent of the GeoIP pages:** change the selected countries.
- **An address typed in a Custom List:** take it out of the Custom List. Where the list has domain names too, **Exempt** works as for a feed.
- **CrowdSec:** delete the decision in the CrowdSec engine. AppSec refuses a request by its own rules, without a decision to delete.

Parity fixture: `tests/core/fixtures/settings_spoa_parity.json`.

### Projection `pfbdns`

pfB-DNS's own settings (issues #4303, #4298), published as `settings/pfbdns`, from which Core derives what pfB-DNS serves. It is
**read-only**: DNS > General saves them, and DNS > DNSBL `ztaMode` and `ztaExempt`; both pages tell Core (`SettingsChanged`). Lists of
interfaces and ports are the stored text, which Core checks itself (a port that is no port leaves its transport out, with a warning in Core's log and the startup notice).

When a change takes effect (issue #6100): `ztaMode`, `ztaInterfaces` and `ztaExempt` with the next Update, as the last Update that applied
them had them until then, and as saved while no Update has; every other field at `SettingsChanged`. Core does the same on every platform.
pfSense makes its `mode` and `interfaces` wait by answering the ones pfB-DNS serves with until its apply (`pfb_dns_served()`). A
platform whose settings Core reads from a file (`--settings-file`) gets those two at `SettingsChanged`.

For ODoH, Core fetches the public key configuration directly from the DNS server over certificate-verified HTTPS and caches it in memory. All ODoH queries and retries use the configured relay. Server checks show the DNS hostname and the relay URL in the address column. When available, a check includes the relay's report about the DNS server.

| Field | Type, default | config.xml (PHP reader `pfb_core_pfbdns_settings()`) |
|---|---|---|
| `interfaces` | string, `all` | `dns/pfb_dns_interface`: plain DNS's interface list |
| `dot`, `doh`, `doq` | bool, `false` | the transport toggles `dns_shared/pfb_dns_<kind>` |
| `dotPort`, `dohPort`, `doqPort` | string, `853`, `4443`, `853` | `dns_shared/pfb_dns_<kind>_port` |
| `dotPort6`, `dohPort6`, `doqPort6` | string, `""` | `dns_shared/pfb_dns_<kind>_port6` |
| `dotInterfaces`, `dohInterfaces`, `doqInterfaces` | string, `all` | `dns_shared/pfb_dns_<kind>_interface` |
| `dohTrusted` | string, `""` | `dns_shared/pfb_dns_doh_trusted` |
| `dnsName` | string, `""` | `dns/pfb_dns_name`, normalized; `""` when invalid |
| `ddr` | bool, `false` | `dns_shared/pfb_dns_ddr` |
| `ddrDoH443Interfaces` | string, `""` | `dns/pfb_dns_ddr_doh_443_interfaces` |
| `ztaMode` | enum `off`, `tag`, `monitor`, `enforce`; `off` | `dns/pfb_zta_mode`: whether pfB-ZTA tags connections, and logs the denied ones too, or rejects and logs them (#5744); anything else is `off` |
| `ztaInterfaces` | string, `""` | `dns/pfb_zta_interfaces`: the interfaces whose clients pfB-ZTA protects (#5744) |
| `ztaExempt` | string, `""` | `dns/pfb_zta_exempt`: the alias of the destinations that are never denied (#5744) |
| `vipOnly` | bool, `false` | the VIP-only listener policy (`pfb_dns_listen_vip_only()`) |
| `mode` | enum `unbound`, `standalone`; `unbound` | `dns/pfb_dns_mode`; anything else is `unbound` |
| `servers` | enum `system`, `custom`; `system` | `dns/pfb_dns_servers`; anything else is `system` |
| `customServers` | string, `""` | `dns/pfb_dns_custom_servers` (base64 of JSON rows): one server per line, as its transport, address and optional host. ODoH uses `odoh <server-hostname> <relay-https-url>`. |
| `transport` | enum `normal`, `auto`, `dot`, `doh`, `doq`, `odoh`; `normal` | `dns/pfb_dns_transport`. pfSense offers ODoH in Custom Servers. A file platform may select ODoH for System servers and supply `host` and `relay` for each one. |
| `unboundFallback` | bool, `true` | always `true`. `false` (issue #6528) is for a platform that promises recursive resolution only: in Unbound mode pfB-DNS then asks neither the System servers nor the public ones when Unbound counts as down. The query gets `SERVFAIL`, no notice is filed, and Unbound is asked again for the next one. Domain overrides keep their own servers. Only the System servers then resolve the host name of a server that is given without an address, so such a server needs one of them |
| `secondServerDelayMs` | int 0..5000, `100` | `dns/pfb_dns_second_server_delay`, clamped. Minimum wait in milliseconds before pfB-DNS may ask a second server on the same route while the first is pending (the actual wait adapts upward from a per-route EMA of recent good response times, clamped below the per-attempt timeout); `0` asks one server at a time |
| `cacheMaxTime` | int 0..604800, `3600` | `dns/pfb_dns_cache_max`, clamped |
| `cacheSize` | int 0..1000000, `10000` | `dns/pfb_dns_cache_size`, clamped |
| `udpQueries` | int 16..4096, `512` | `dns/pfb_dns_max_udp_queries`, clamped: UDP queries in flight |
| `tcpQueries` | int 16..4096, `512` | `dns/pfb_dns_max_tcp_queries`, clamped: TCP and DoT queries in flight |
| `dohDoqQueries` | int 16..4096, `512` | `dns/pfb_dns_max_doh_doq_queries`, clamped: DoH and DoQ queries in flight |
| `tcpConnections` | int 8..1024, `128` | `dns/pfb_dns_max_tcp_conns`, clamped: TCP and DoT connections |
| `dohConnections` | int 8..1024, `128` | `dns/pfb_dns_max_doh_conns`, clamped: DoH connections |
| `doqConnections` | int 8..1024, `128` | `dns/pfb_dns_max_doq_conns`, clamped: DoQ connections |
| `connectionQueries` | int 1..100, `32` | `dns/pfb_dns_max_conn_queries`, clamped: queries in flight on one connection |
| `idleTimeout` | int 15..300, `30` | `dns/pfb_dns_idle_timeout`, clamped: seconds an idle connection is kept |

The delay applies only to queries forwarded by pfB-DNS. It leaves individual `CheckUpstreamServers` probes unchanged.
The DNS trace includes `selectedServer` when requests overlapped and an upstream reply was used.

Parity fixture: `tests/core/fixtures/settings_pfbdns_parity.json` (`config` as stored keys), passed by
`go/pfb_core/settings/pfbdns_parity_test.go` and `tests/php/CoreSettingsPfbDnsProjectionParityTest.php`.

### StartUpdate

Asks for an Update. It takes a `requestId` ([replay](#requestid-and-replay)) and `trigger`, which is required:

| `trigger` | Runs | Other parameters |
|---|---|---|
| `manual` | the feeds of `scope` (`ip`, `dnsbl` or `both`, default `both`), parsed again with `forceParse` (a boolean, default `false`) and downloaded again as `forceDownload` says (`none`, `scheduled`, `feeds` or `all`, default `none`); of the Extras, whatever the scope and unless `forceDownload` is `all`, only `extra:dcc` when configured country or TOP1M data is missing, and the archives of the selected Blacklist providers whose folder is missing or empty | `scope`, `forceParse`, `forceDownload` |
| `apply` | the apply, with every Custom List, the pending feeds, every feed whose list was never published (a group a save or an HA receive added) or whose saved download is gone, every feed that a changed setting makes another list of, parsed again from its saved download (issue #5909), and the countries, AS numbers and Blacklist categories whose data is new or that were never made of it; no Extras | none: `scope`, `forceParse` and `forceDownload` are refused |
| `retry` | the pending feeds, those with [a missing download](#a-missing-download) and due Extras, the way a quarter-hour run plans them, even when nothing is due; while a change waits or an apply is owed, also what `apply` runs | none: `scope`, `forceParse` and `forceDownload` are refused |

What `forceDownload` downloads again, whether it is due or not and without asking the source whether it changed (issue #5906):

| `forceDownload` | Downloads |
|---|---|
| `none` | nothing |
| `scheduled` | the enabled feeds of the scope, but for one that has its list and its saved download and whose group's `updateFrequency` is `Never` or whose `state` is `hold` |
| `feeds` | every enabled feed of the scope, those included (issue #5857) |
| `all` | what `feeds` does, and of the Extras what is set up and in use: with scope `ip` the country and ASN data, with `dnsbl` the TOP1M list and the archives of the selected Blacklist providers, with `both` all of them |

A feed whose body turns out unchanged is not parsed again without `forceParse`, but for one with a list script, one whose parse settings changed (below) and a typed Custom
List. With it every feed of the scope is parsed again, whatever `forceDownload` is, one that `scheduled` leaves out from its saved
download, without a request. Only a feed that `forceDownload` downloads while its credential set lacks a value is not run, unless its parse settings changed (below).

An `apply` parses a feed or a Blacklist category again, without asking its source, when a setting that its parse reads is not the one its list was made with: `reservedFilter`,
a CIDR limit, the format or another one, but not `requireConverterScripts`, the ET IQRisk categories or a list script. When an Update that comes to such
a feed downloads it and that makes no new list, as the source does not answer or the download cannot be used, the saved download is parsed with the setting in its place; a download that failed
is still reported, and so is a saved download that cannot be parsed when the new one has no entry. A download without any entry does not replace the saved one then; the next check asks for it again. A feed that was never downloaded is downloaded, but for one past the retry cap, whose source only a
`manual` Update asks again that day.

A changed list script (another one selected, one removed, or its file or one that it loads edited) waits for the feed's own time, as a changed source does (issue #6095).
The Update whose check finds the feed due runs the script, on the saved download when the source is unchanged. So does each Update that parses the feed for another
reason: a new download, a changed parse setting, `forceParse` or `forceDownload`. A feed set to `Never` or on `hold` that has its list and its saved download has no such time, so
only those other reasons give it the new script. A script that waits leaves no change pending and no apply owed.

A changed
source waits for the feed's next check: an `apply` does not parse the feed for it. When another setting changes too, or later, the saved download of the former source is parsed
with it (issue #6095), but only while what reads that download is what read it last: the parser that the format and the URL of an IP feed choose, that of a `geoip` feed, and the
split of an ET IQRisk file. Otherwise every changed setting waits with the source, and so it does for a list of an earlier version, which does not say what read its download. A forced parse does not wait. When nothing can be read of the saved download, the feed fails
(`no_usable_entry`) and keeps its list. A DNSBL feed is not parsed again for a changed setting while the ICANN suffix list cannot be read.

An `apply` also reports a feed whose list script cannot run (`list_script_refused`), and does not parse it for that alone.

A `manual` Update follows a changed parse setting too, in every feed of its scope, whatever it forces (issue #6095). Of a feed that it does not download, such as one set to `Never` with `forceDownload` alone, or one whose credential set lacks a value, it parses
the saved download.

A feed set to `Never` or on `hold` that has its list and its saved download is downloaded again by `feeds` and `all` alone. When that
download fails, the feed keeps its list and nothing retries it. A feed that has no saved download is downloaded once, by an `apply`, by a
`manual` Update of its scope, forced or not, or by the Update of the next quarter hour ([a missing download](#a-missing-download)). That is a feed that
was just added, and one whose saved download is gone: the same Updates download it and retry it, and its list stays in use until the feed
has been downloaded and its new list made (issue #6055). A download whose pre-script or parse fails is not saved, so each Update that comes to the feed asks for it again, as for one that was just added;
but the schedule of a feed on `hold` comes to it again at its next time, not each quarter hour, as its list is still in use.
A Custom List has its domain names looked up again by each value but `none`. A country, an AS number and a Blacklist category ask no source:
they are made of data that Core has, and again when that changes.

An Extra that `all` downloads and that fails keeps its data and is listed among the failures; nothing retries it before its next
scheduled run, unless its country, TOP1M or Blacklist data is missing: any Update but an `apply` asks for that again. What
succeeds counts as a check (`lastSuccessfulCheck`): the country download for `extra:dcc`, the archives for `extra:bl`, and each feed that
`forceDownload` downloads, a Custom List included when each of its domain names had an answer, but no country, AS number or Blacklist category. A
scheduled run that is due stays due. An unchanged TOP1M list is not published again; country and ASN data is converted and a
Blacklist archive unpacked after each download, as after a scheduled one. While data of `extra:dcc` is missing, all its sources
in use are run, whatever the scope; with scope `ip` TOP1M is then only asked whether it changed.

The reply is `{}` once the Update is admitted, not when it ends: read it with `GetUpdate`. A value the table does not allow
(`scheduled` is not one) is `invalid_argument` with one field error per fault (`trigger`, `scope`, `forceParse`, `forceDownload`) and nothing
starts. `conflict` means an Update is running, or that Core is still finishing work of its own (issue #6328): `reasonCode` says which (`update_running`, `core_busy`). `unavailable` means Core is stopping or runs no scheduler. A `retry` plans like
a quarter-hour run, so one whose model cannot be built from the settings (not initialized, or a value the schedule refuses)
starts nothing and is `unavailable` too, with the reason, as `GetSchedule` is; a `scheduled` one is logged and skipped. An
`apply` plans nothing and needs no model.

Two optional parameters, which any trigger takes, name the package operation the Update runs for (issue #4035; spec
`docs/specs/go-updater-pipeline.md` section 5, "Install and upgrade are one Update"):

| Parameter | Values | The Update's hooks see |
|---|---|---|
| `lifecycle` | `install`, or absent | `PFB_POST_INSTALL=1` with `install`, else `0`; `PFB_PRE_UNINSTALL` is always `0` |
| `pkgOp` | `install`, `upgrade`, `reinstall`, `delete` or `""` (the same as absent) | `PFB_PKG_OP` set to it, empty when absent |

Any other value, `null` aside, is `invalid_argument` with a field error on the parameter, and nothing starts. `uninstall` is
not a `lifecycle` an Update takes: the uninstall runs its hooks through [`--run-hooks`](#hooks-outside-an-update). Core copies
both into the request the Update command receives on stdin, whose worker gives them to the Update's hooks (see
[Update command](#update-command)). The package resync that sends them is not wired yet.

### GetUpdate

Progress is polled, not streamed. `after` is an opaque cursor: the `next` of an earlier reply, passed back as the decimal
string it is (`{"after": "1099511627800"}`). A client never builds, orders or does arithmetic on one. Absent (or `null`) and
`"0"` read from the start of the Update's log. A value that is not a string of decimal digits, or does not fit 63 bits (a JSON
number, `"-1"`, `"abc"`, `"1.5"`, `""`), is `invalid_argument` with a field error on `after`. The reply is:

| Field | Value |
|---|---|
| `running` | `true` while an Update runs, explicitly `false` otherwise |
| `update` | `null` until Core has a current Update or retained worker receipt; otherwise `{"trigger", "scope", "forceParse", "forceDownload", "startedAt", "finishedAt", "result"}` from that Update's status: times are Unix seconds, `finishedAt` and `result` appear only once it ended, `result` `success` (exit 0 and usable result), `skipped` (exit 75) or `failed` |
| `log` | the per-Update transcript's bytes from the cursor, at most 64 KiB, never ending inside a UTF-8 character; `""` before the first Update |
| `next` | the cursor after `log`, a JSON string: pass it as `after` in the next call; `"0"` before the first Update |
| `pendingApply` | `true` while the settings file Core read last (`--settings-file`) holds a `pendingToken` that no apply has settled ([Settings backends](#settings-backends)); absent otherwise, and always absent with another settings backend |

The last Update stays readable until the next one starts. A client follows an Update by calling again with the last `next`
as `after`. The cursor names the Update it belongs to, so the first call after a new Update has started reads that Update's
log from its start: the client needs no other signal. A cursor of an earlier Update, or one past the log's end, reads from the
start. It is a string because it exceeds 2^53, which a browser or a PHP float holds exactly, from the 8193rd Update of a Core.

The cursor generation is stored with worker status and remains valid for the same retained log across a Core restart. Before
following a cursor after a new admission, clients should compare `update.startedAt` and drop `after` if it changed. `startedAt`
has one-second precision and may not distinguish two Update admissions made in the same second.

### GetUpdateFailures

Takes no parameters; read-only (issue #5121). `{"failures": [...]}` is what Updates left failed, and country data that is old
(`country_data_old`), sorted by `resource`, `[]` when there is none. It survives a restart of Core. Each failure is:

| Field | Value |
|---|---|
| `resource` | what failed: `feed/<feed id>`, an `ip-set/*`, `ip-aggregate/*` or `dnsbl/*` id, `policy/<policy id>` (a Group Policy), `dnsbl` (the DNSBL bypass list, which becomes a Group Policy), `geoip`, `ip-set/feeds` and `dnsbl/feeds` (the kept lists), `geo-catalog`, `ip-holes` (the temporary IP unlocks), or an Extra: `extra/geoip/<file>`, `extra/geoip/countries`, `extra/asn/<file>`, `extra/top1m`, `extra/blacklist/<provider id>` |
| `stage` | `download`, `script`, `parse`, `dedup` or `apply` |
| `code` | one of the codes below; a client decides and translates on it |
| `params` | an object of what varies in the text of the `code`, as with the [codes of the settings checks](#codes-of-the-settings-checks): only with a code whose meaning below names its params |
| `message` | English detail for people, at most 1,024 bytes of ASCII. The known secrets are hidden in it, as in the [log](#logs-in-the-services-output) |
| `since` | when the Update started that found the resource failing first, in Unix seconds; kept while later ones fail, even with another code |
| `feed`, `group`, `provider` | the names a text needs, each only when there is one: the feed's name, the groups that use it, and the Blacklist provider's id or the TOP1M provider |

`resource`, `stage` and `code` together identify a failure, and it is open while any entry has those three. Two entries can share them:
keeping lists and putting them back fail separately, and so do a feed's pre- and post-script, and a feed's new download and the
copy that Core has.

A failure closes when an Update does the failed work again without it, or when what it names left the settings or was switched off
there (a feed, the last list script of a feed, a Group Policy, Baseline's TOP1M or an Extra), which the next Update sees:

- **A feed** closes once its source answers and its list is built, or, for a failure on the copy that Core has, once
  that copy is parsed again without one. A failed download also closes when the source answers with a list that its
  script or its parse then fails at. A failure of
  its script or its parse stays open beside a later failed download or check, which ends before either runs again. An
  Update that does not ask the source (the feed is not due, is of the other scope, is past the retry cap, when a feed without a saved download is not parsed either, or is only
  parsed again by a Reload) says nothing about a new download. Core does not keep a new download that its script or its
  parse failed at. A Reload parses the one before it (but the text of a Custom List is taken from the settings again), so that failure stays open until an Update asks the source and then
  runs the script and the parse again. The script or the parse can also fail on the copy that Core has: in a Reload,
  after a check that finds the feed unchanged, or on a download with the same bytes. That failure closes with the next
  Update that parses the copy without one, such as a Reload (issue #5337). The failures of a feed put on hold close with
  the next Update that finds its list and its saved download, as it is not downloaded again. Those of a feed set to `Never` that has both stay
  open: a failed download, or what failed on a new one, until all feeds are forced, and what failed on the copy until an
  Update parses that again, or finds it unchanged, without one (issue #5857).
- **A set** that was not loaded closes with the next apply that reports a whole result and covers the set.
- **The DNSBL bypass list** closes with the next Update, of any scope, that can make it a Group Policy or finds it empty.
- **A missing GeoIP database** closes with the next Update that builds the IP lists with one, finds that neither dMax nor Max needs
  it, or finds one it cannot open (`country_lookup_failed`). An Update of scope `dnsbl` does not build them, so it does not close it
  when the database is back.
- **An Extra** closes with its next download, or a check that finds it unchanged. Every other failure closes when its part of the
  build runs again: the DNSBL's, a Group Policy's included, with the next DNSBL build.
- **Old country data** (`country_data_old`, resource `extra/geoip`, issue #5907) is no failure an Update found: Core adds it to the
  answer while pfBlockerNG is on, has the MaxMind Account ID and License Key or uses IPinfo or IP2Location (`countryProvider`), and the last successful check of the country data is
  seven days old or more. Without a recorded check, the file time of the country database counts. Nothing is deleted.
- **An empty set of countries** (`country_set_empty`) closes with the next Update that builds the IP lists and finds a network in the set, or lists made
  from MaxMind's data. A download of the provider of the country data that is no longer chosen closes with the next Update; one of the ASN data,
  which has one resource for either provider, with the next download, by the next daily check.

Any other setting that changes inside such work closes nothing by itself: a list script taken away from one of a feed's
two slots, a Group Policy's own TOP1M, another TOP1M provider. The failure closes with the next Update that does that work,
and one that follows it on the same resource keeps its `since`.

An Update closes nothing of work that it did not reach. One that the apply defers closes what it did before. The failures are saved
once, at its end: an Update killed before that closes nothing, and one killed just after it has closed them, whatever `GetUpdate`
says of that Update.

While pfBlockerNG is off, no source is asked and nothing is built, but the apply that runs then closes the failures of sets. An
Update that fails as a whole is `failed` in [GetUpdate](#getupdate), and is no entry here.

But for `country_data_old`, which comes with time and goes with a change of the settings too, only an Update changes the answer, and before `GetUpdate` shows it finished: a client that follows Updates reads the failures again
when `update.finishedAt` appears or `update.startedAt` moves, and needs no other signal.

```json
{"failures": [{"resource": "feed/ipv4:2f1c7a52-6c1e-4b0e-9a57-3d8e5b7f9c10", "stage": "download", "code": "http_status", "params": {"status": 404},
  "message": "the feed failed at its fetch stage; its last list stays: 404 Not Found", "since": 1764849600, "feed": "Abuse", "group": "Bad_hosts"}]}
```

| `code` | `stage` | Meaning |
|---|---|---|
| `archive_not_publishable` | download | a download of the Extras is no archive Core can publish |
| `asn_data_missing` | download | Core has no ASN data to take the AS number from; the last list stays |
| `asn_not_in_data` | download | the ASN data does not have the AS number; the last list stays. One that it has with networks of the other family alone is no failure: its list is empty |
| `baseline_commit_failed` | parse | the new list was not put in place whole; the next Update finishes it |
| `baseline_unavailable` | download | the copy of the last download is no file Core can read |
| `below_min_content` | download, parse | the start of the body (its first 64 KiB) holds no line but blank ones and comments |
| `bind_address_family_missing` | download | the feed's host, a redirect's host or the proxy has no address of a family that the feed's `bindAddress` or `bindAddressV6` has |
| `bind_address_unspecified` | download | the feed's `bindAddress` or `bindAddressV6` is `0.0.0.0` or `::`, which names no interface |
| `blacklist_not_archive` | download | the Blacklist provider answered with no archive |
| `bypass_migration_refused` | apply | the DNSBL bypass list of an earlier version cannot become a Group Policy, and stays as it is; `message` says why |
| `cancelled` | download, script, parse | the run was cancelled |
| `category_not_in_data` | download | the DNSBL Category provider's download does not have the category; the last list stays |
| `compressed_mime_not_allowed` | download | the compressed body holds no list, but a file of another type |
| `continent_set_failed` | parse | a GeoIP continent set was not built |
| `converter_script_needed` | parse | the download is a web page, JSON or XML that Core has no reader for, or a CSV list that has a shipped script, and no pre-script takes the list out of it; the last list stays; params: `kind`, what the download is: `html`, `xml`, `json` or `csv`, and for `csv` `script`, the script to select |
| `country_conversion_failed` | parse | the country lists were not made from the GeoIP download; the next daily run tries again, from the files that are there |
| `country_data_missing` | parse | GeoIP continents are selected, and there are no converted country lists to build them from |
| `country_data_old` | download | the country data had no successful check for seven days, or its conversion fails for as long; `since` is that check, or the first failed conversion; params: `reason`, the code of the open failure of the download or the conversion, with that code's own params, a failed download before a failed conversion, or what stops the daily check: `token_missing` with IPinfo and no `ipinfoToken`, or with IP2Location and no `ip2locationToken`, or `updates_off` while `scheduledWorkDisabled` is true (Scheduled Feed Updates off does not stop it); no `reason` when none is known. `provider` is `ipinfo` or `ip2location`, and not there with MaxMind |
| `country_database_missing` | dedup | there is no GeoIP database, and dMax, or Max with a country excluded, needs one: an Update that recomputes the lists without it makes no whole /24 for either, and keeps the listed addresses; a feed that did not change keeps the /24s Max made earlier |
| `country_lookup_failed` | dedup | the GeoIP database cannot be opened: an Update that recomputes the lists makes no whole /24 for dMax, nor for Max while a country is excluded; a feed that did not change keeps the /24s Max made earlier |
| `country_not_in_data` | download | the GeoIP data has no list of the country for the group's type; the last list stays |
| `country_set_empty` | parse | the set of a GeoIP alias or group holds nothing, as the data of IPinfo or IP2Location has no network for the countries it selects: neither knows a represented country (`XX_rep`), a proxy or a satellite provider, and IP2Location does not know Kosovo either (issue #291). Params: `provider`, `ipinfo` or `ip2location`. Not raised with MaxMind's data |
| `credential_missing` | download | the feed waits for values of its credential set; params: `set`, its id, and `fields`, those without a usable value, `[]` when the set does not exist |
| `curl_incomplete` | download | no complete answer: no connection, a TLS failure, a timeout or a body cut short |
| `custom_source_unavailable` | download | the text of a Custom List could not be stored |
| `dnsbl_parse_failed` | parse | the DNSBL list could not be parsed |
| `dnsbl_snapshot_failed` | apply | what pfB-DNS serves was not written; it keeps the previous data |
| `dnsbl_unlocks_unreadable` | apply | the temporary unlocks could not be read, so none is kept |
| `download_too_large` | download | the body is over the size limit |
| `et_reprocess_failed` | parse | the ET IQRisk download could not be split into categories again |
| `extra_failed` | download | an Extra failed for a reason without a code of its own; the message has it |
| `extraction_failed` | download, parse | the archive could not be unpacked; at `parse`, the ET IQRisk download that Core keeps could not be split into categories again |
| `feed_directory_invalid` | download | Core was started with a feed folder it cannot use |
| `feed_directory_missing` | download | Core was started without a feed folder |
| `feed_directory_unavailable` | download | the feed folder is not there |
| `feed_fetch_failed` | download | the download failed for a reason without a code of its own |
| `feed_folder_unrecoverable` | download | an interrupted run in the feed folder could not be finished, so the feed is not run |
| `feed_force_prepare_failed` | download | what a forced download drops first could not be removed |
| `feed_host_refused` | download | the feed-host policy refuses the host, such as one with a private address |
| `feed_host_unresolved` | download | the name of the host did not resolve |
| `feed_kind_invalid` | download | the feed is of no kind Core knows |
| `feed_lists_not_kept` | apply | parsed lists could not be kept for, or put back after, a restart that empties the database folder |
| `feed_name_invalid` | download | the name of the feed cannot be a file name, so the feed is not run |
| `feed_name_refused` | parse | the name of the feed cannot name DNSBL data, so the feed is left out |
| `feed_probe_failed` | download | the check for a new version failed for a reason without a code of its own |
| `feed_redirect_refused` | download | the server redirects to a place Core does not follow, or too many times |
| `feed_source_invalid` | download | the URL, domain or AS number of the feed is not valid |
| `feed_waits_for_ram` | apply | the new list of the DNSBL feed does not fit in the RAM of the box with the others: its last list stays, or the feed is left out when it has none, until an Update finds the room |
| `fetcher_missing` | download | an internal error: the feed has nothing to download with |
| `foreign_member` | download | the GeoIP archive holds a file MaxMind does not ship |
| `html_error_page` | download | the server answered with a web page, not a list |
| `http_status` | download | the server answered with a status that gives Core no list: an error, a success without a list such as 204, or 304 Not Modified when Core has no copy to keep; params: `status`, the HTTP status, a number |
| `inner_mime_not_allowed` | download | the archive holds no list, but a file of another type |
| `invalid_filename` | download | the name of the Blacklist archive, without its suffix, is not one Core takes |
| `ip_parse_failed` | parse | the IP list could not be parsed |
| `ip_unlocks_unreadable` | dedup | some temporary IP unlocks could not be read, so those addresses are blocked again |
| `list_script_refused` | script | a list script of the feed does not exist or does not fit; a post-script is skipped, and for a pre-script the feed's list is not updated (`script_failed` when the Update runs the feed, but for one that stays on Hold); params: `slot`, `pre` or `post`, and `script`, its name |
| `local_feed_failed` | download | the local file of the feed could not be read |
| `local_too_large` | download | the local file of the feed is over the size limit |
| `member_refused` | apply | rows of the set that are no address or prefix were left out |
| `mime_not_allowed` | download | the body is a file of a type that is no list |
| `names_unanswered` | download | a domain name of the Custom List has no answer, and Core has only the parsed list of before a restart, which does not say which addresses are those of the name; that list stays |
| `no_database` | download | the GeoIP archive holds no database |
| `no_usable_entry` | parse | the list has content, and none of it is an entry Core can use, such as a changed format, or a web page while `requireConverterScripts` is off; the last list stays; params: `lines`, the lines that Core could not read (no comment, no header that opens the list, no line without a letter or digit), and `skipped`, those of them that the Feed Line Parsing setting skipped |
| `normalized_feed_unavailable` | parse | the downloaded list could not be read again for its parse |
| `not_a_maxmind_db` | download | the downloaded database is none |
| `nul_bytes` | download | the body holds binary data |
| `nul_in_every_line` | parse | every line of the list holds a NUL, such as UTF-16 without its mark |
| `parsed_publish_failed` | parse | the parsed list could not be put in place |
| `policy_group_missing` | apply | the Group Policy does not apply, as a DNSBL group it uses does not exist or is disabled; params: `policy` and `group`, their names |
| `policy_top1m_missing` | apply | the Group Policy has no TOP1M list, and blocks what it would permit; params: `policy`, its name |
| `probe_failed` | download | the archive is damaged |
| `proxy_unusable` | download | the proxy of the settings cannot be used for the download |
| `publication_failed` | download | the download of an Extra could not be put in place |
| `regex_cap_exceeded` | parse, apply | the feed's regex rules are more, or compile to more instructions, than one feed may have: the new list is refused, or served without them |
| `regex_feed_heavy` | parse | a warning: the feed is served, and its many regex rules slow DNS lookups |
| `reputation_not_recorded` | apply | what Reputation blocks could not be kept for the logs, which name a feed for it until an Update can; the lists are published all the same |
| `rows_left_out` | parse | rows of the list cannot be stored and were left out |
| `rsync_failed` | download | rsync failed |
| `rsync_too_large` | download | what rsync brought is over the size limit |
| `rsync_unavailable` | download | Core was started without an rsync program |
| `run_folder_failed` | download | the working folder of the feed could not be made, or the record of the download's source could not be written in it |
| `run_folder_unrecoverable` | parse | an interrupted run of the feed could not be finished |
| `safesearch_row_refused` | parse | a row of the SafeSearch data has the wrong shape and was left out |
| `script_directory_invalid` | download | Core was started with a script folder it cannot use |
| `script_failed` | script | the pre-script of the feed failed, does not exist or does not fit (`list_script_refused`); the last list stays |
| `semantic_invalid` | download | the TOP1M download holds no list of domains |
| `set_id_taken` | apply | another group, or a set Core builds itself, has the name of this set, which is not published |
| `set_not_applied` | apply | the firewall did not take the set whole; what it holds of the set is not known. For `geo-catalog`: the catalog was not put in place |
| `set_not_read` | apply | the set could not be read back to load it; the firewall keeps what it had. For `geo-catalog`: the catalog could not be read, and the last one stays |
| `set_unpublishable` | apply | the name of the group is reserved or too long for a firewall table |
| `staging_space_low` | download, parse | the disk has less room than the archive takes, so it is not unpacked |
| `top1m_missing` | apply | TOP1M is on and there is no TOP1M whitelist, so it permits nothing; the rest of the DNSBL is published |
| `top1m_whitelist_failed` | parse | the TOP1M whitelist was not built; the last one stays |
| `unsafe_member_name` | download | the archive holds a file that would leave its folder |
| `validators_retire_failed` | download | what Core keeps to ask for changes only could not be dropped |
| `whois_partial` | download | some entries of the AS or domain list could not be resolved; the others are in the list |
| `xlsx_too_many_addresses` | download | the workbook holds more addresses than Core takes |

### GetSchedule

Takes no parameters; the reply is computed from the settings and the scheduler's state at the call:
`{"scheduled": bool, "feeds": {"lastRun", "nextDue"} or null, "extras": {"extra:dcc": {...}, "extra:bl": {...}}, "lastSuccessfulCheck":
{id: time}}`. `scheduled` is the General switch for scheduled feed updates. `feeds` is the feeds' entry, `null` when scheduled
updates are off or no feed is or will be due. `extras` holds the Extras that are enabled and will be due. A time is Unix seconds,
`lastRun` 0 when never run. `lastSuccessfulCheck` is always an object: the time of the last successful check of every item (a feed
id or an Extra) that has had one, `{}` when none has; its feeds are the metrics export's
`pfblockerng_feed_last_success_timestamp_seconds`, which names them by type and name, but for those that it leaves out, such as those set to `Never`. The time is the one at which the Update ended,
or, for an Update that was interrupted, at which Core recorded it. A feed's is that of the last Update, of any trigger, that downloaded it or was told that its file is unchanged, also when the apply of that
Update deferred, and for a feed set to `Never` too (issue #5886). An Update that asks the feed's source for
nothing, such as a Reload or an apply from saved downloads, leaves the time as it is, but for the schedule of a feed on `hold` that has its list and its saved download. So does a
download that failed, or a Custom List of which only a part of the domain names had an answer. That of `extra:bl` is the last Update, of any trigger, that downloaded the archives of all selected providers or was told that they had not changed (issue #6101). That of `extra:dcc` is the check of the country data (issue #5863): the
last Update, of any trigger, that asked its provider and in which the download succeeded, an unchanged file included. TOP1M
and the ASN data, which the same Extra downloads, do not count, whether they succeed or fail. A daily run that succeeds without asking
the provider, as with no account, key or token saved, leaves that time as it is and is completed for the schedule. An item's `lastRun` is
the later of its last successful check and the slot it completed last. When the model cannot be built (the settings are not initialized, or hold a value the schedule refuses) the call is
`unavailable` with the reason.

### ResetFeedFailures

Privileged; mutating (`requestId`). Issue #4257 (owner, 2026-11-26, decision 3 on #3977, which amends the "no API change"
constraint for this method): the Core Updater counts each feed's failed downloads for the local day in `updater.json` in the
state directory, and stops retrying a feed whose count reaches the retry cap (`ingest.skipFeedLimit`) until the day ends. A `geoip` feed is
still read at each of its checks, as it asks no source: past the cap only its retries stop. The
widget's "Clear Failed Downloads" calls this method, beside what it clears in the Outpost, so the next Update that comes to a
cleared feed (its next scheduled run, a manual Update, or the next quarter hour's for a
[missing download](#a-missing-download)) fetches it instead of skipping it; the reset itself starts none.

| Params | Reply |
| --- | --- |
| `{"requestId": "..."}` | `{}` |

Every feed's count is reset, and so are the feeds that [a missing download](#a-missing-download) tries no more that day; the Updater's other state is kept, and a state with neither, or no state at all, is not
written. A reset may come while an Update runs: it stands, and only that Update's failures after it are counted; the
running Update still skips the feeds it found at the cap when it started, so the next one fetches them. A state
that cannot be read or written is `unavailable`; without `--update-cmd` the method answers `unavailable` like the other
methods of this section.

### SetTemporaryUnlocks

Privileged; mutating (`requestId`). Issue #4264 (owner, 2026-11-24, on #3977,
which amends the "no API change" constraint for this method): Core holds the Alerts page's temporary DNSBL unlocks. Each
Lock and Unlock on the page sends the whole set of unlocked domains, each with its type and expiry, and Core republishes
`dnsbl/manifest` with them as its `unlock` rows (`{"kind":"unlock","domain":...,"type":...,"expires":...}`), its other rows
and its metadata as they were, without running an Update; pfB-DNS on the Core input takes them through its poll and reads
the domain of each unexpired row alone. Issue #1508 (owner, 2026-12-14): each unlock lasts until its `expires` (Unix
seconds), a day at most. An Update's DNSBL build keeps every unexpired unlock, and ends one only when it has expired or when
a Custom List on Permit in a DNSBL group of Baseline allows every name the unlock allows, as pfB-DNS reads both, and no Group Policy is on. Amendment (owner, 2026-12-14): before
an unlock takes effect, Core records it in its ledger of temporary actions, the store resource `temporary-actions` (one row
per action: `kind` `dnsbl-unlock`, `target` the domain, `scope` the type, `expires`), and arms one timer for its expiry. A
Set records only the unlocks it adds; one it keeps was recorded when it was added. The timer republishes the manifest without
the row of that domain, type and expiry, then removes the entry. When Core starts, it undoes and removes every entry already
past its expiry and arms the rest again. An undo that fails, for example while an Update runs, stays in the ledger and is
retried after 5 seconds, doubling up to one minute. pfB-DNS reads the unlocks again at the first expiry among those it
serves, so it stops serving an unlock at its expiry even while an Update holds the store. Deleting an entry of such a source does
not end an unlock: it runs to its expiry.

An entry with `"lock": true` is a temporary lock instead (issue #1508: the page's temporary block of a permitted domain), stored as
a `lock` row: pfB-DNS blocks a name at or under that domain that its DNSBL validation would block (a feed listing, or a TLD
Allow, IDN or block-regex match) though an allow of the user or of a feed allows it, and the entry closest to the name wins between a lock and an
unlock. A query pfB-DNS does not validate against DNSBL (a client of a Group Policy that bypasses all) is not
affected. A lock follows the unlock's rules: it lasts until its `expires`, Updates keep it
(a permit does not end it, nor an unlock below a live lock), a Set records only the locks it adds, pfB-DNS stops serving one at its expiry even while an
Update runs, and its ledger row has the `kind` `dnsbl-lock`, whose timer republishes the manifest without that domain's lock
row of that expiry. A set names each domain once, ignoring case and leading or trailing dots; a second entry is
`invalid_argument` on its `unlocks[<i>].domain`.

| Params | Reply |
| --- | --- |
| `{"requestId": "...", "unlocks": [{"domain": "example.com", "type": "DNSBL", "expires": 1900000300, "lock": false}, ...]}` | `{}` |

`unlocks` is required, at most 4096 of them (a page holding more is refused on every click until a Lock or an expiry brings
it under). Each `domain` is a domain as `PFB_FILTER_DOMAIN` takes it, each `type` is the page's DNSBL type, 1 to 64 word
characters (`PFB_FILTER_WORD`), and each `expires` is a time in Unix seconds no more than 24 hours after Core's clock; `[]`
ends every unlock and every lock. Anything else is `invalid_argument` with a field error per entry (`unlocks[<i>].domain`,
`unlocks[<i>].type`, `unlocks[<i>].expires`), and changes nothing. An entry already past its expiry has ended: it is not
stored. While an Update runs the method answers `conflict`: the Update is the store's writer. A store that holds no `dnsbl/manifest` has nothing to
keep an unlock in: a set with an unexpired entry is `conflict` ("run an Update first"), any other set is `{}`, and neither
writes anything. Without `--resource-dir` the method answers `unavailable`; without `--update-cmd` nothing else
writes the store, and it is written at once.

### PlatformChanged

Privileged; not mutating. Issue #4448: the platform document changed. Core asks its driver for it again (the `platform` request on the
Outpost's job link; without both `--jobs-fd` and `--settings-backend-cmd` Core reads the document's file itself, and the platform sends this call) and applies the configuration it derives to pfB-DNS, latest first; an unchanged one is a no-op. The reply does
not wait for the apply. The Outpost sends it once a changed document is in place. After each quarter-hour maintenance run Core
wakes pfB-DNS to read the platform again itself (issue #4599), while it hosts pfB-DNS. For this call and for `SettingsChanged`, the Outpost reads the platform's facts again before it forwards the call (at most
4 s), so that Core reads a document that holds what PHP just changed.

The document's schema is in issue #4448 (`go/internal/platform`). Each section is `loaded`, `absent` or `failed`. A failed section
keeps its last good data, and a document that cannot be read keeps the last one and is asked for again 30 s later. Each lease
carries its own `expires` (Unix seconds; 0 states none), and pfB-DNS serves a lease, a failed family's kept ones too, only until
it expires (#4538), looking at the expiries again at least once a minute with no new read of the document. Since a renewal
changes a lease's expiry, it changes the document too: Core is told at most once per lease read. pfB-DNS serves
nothing, and Unbound keeps its port, until every section but the DHCP lease families has had good data, the `acls` section
included. The Outpost reads the facts (the settings job's `dns` op) every 5 minutes and Kea's leases, each address family on
its own, every minute, and at once when the facts name other Kea paths. It walks the Resolver's ACL every second, reading again
only when a file the walk read changed; `acls` rows are distinct netblocks with an action of `allow`, `refuse` or `deny`. A
loaded section with neither rows nor `openListeners` refuses every client but localhost; an absent one allows every client. The section may name
`openListeners` (issue #6569), addresses that pfB-DNS listens on: a client that no row names is allowed there, and refused on every other
address. A row wins on every address, as Unbound's `access-control` wins over its `interface-action`. Give each address a listener of
its own: plain UDP on a wildcard listener does not see which address the client asked, and refuses the client. An address that the box does not have yet does no harm. A
link-local address (`fe80::/10`, written without its interface) is open on every interface that has it, and for DoH through a front end the
address asked is the one that the front end connects to. An `absent` section with rows or `openListeners` refuses the document. In Unbound mode
pfB-DNS gives Unbound the client's own address, so Unbound's PROXY listener has to allow these clients as well. Without an `access-control` row for them,
Unbound needs `interface-action: 127.0.0.1@<port> allow`, with the PROXY listener's own port: without a port the line is for another listener, and
Unbound answers REFUSED. Keep that listener on loopback, because whoever reaches it can claim any client address. The Outpost never writes the field. A Core that could not be told is told again on the next read. Section reasons name no
path: the Outpost logs the details.

The `firewall` section (issue #4724), beside `dns`, is what the platform calls the things a [firewall event](#firewallevents) names:
`interfaces`, each device's description, and `clients`, the name of each address the platform knows (its own, DHCP leases and static
mappings, host overrides, virtual IPs) and of each port forward's target, `<address>:<port>`. The `dns` op's reply carries it as
`firewall`.

The `aliases` and `schedules` sections (issue #1621), beside `dns`, are what [`policy/clients`](#projection-policyclients) points at,
each by name:

- **`aliases.aliases`:** an alias's current members, as networks. pfSense sends each Host or Network alias but pfBlockerNG's own,
  nested aliases expanded, with the addresses its firewall table holds when a host name is among the members. Those of a host name
  follow at the next read of the facts, which is due every 5 minutes.
- **`schedules.schedules`:** a Schedule's time ranges, each with `month`, `day`, `position` (weekdays, 1 Monday to 7 Sunday) and `hour`
  (`"8:00-17:00"`, the end not included, up to `24:00`). A field left out allows every value.

pfB-DNS serves nothing until both have had good data once, as with the facts above. A name that is not in a loaded
section is an alias or a Schedule that does not exist: its policies do not apply, and the administrator gets a notice (`notify`). An
`absent` section, or one left out, is a platform that has none at all: Core refuses a save that points at one. Core also
refuses a save that adds a reference to a name a loaded section does not have, so also any name when its map is empty (`{}`); without
the map Core cannot tell, and refuses none. A dry run does not check that. For `FilterReloaded`, which
pfSense causes when a change of an alias, a Schedule or the time zone is applied, the Outpost reads the facts again without holding the call back,
and Core reads the document and the time zone again.

A client's MAC address is not in the document, as it must be known at the first query. Core asks the Outpost for the kernel's ARP and NDP
table (the `neighbours` request on the job link, data-free, `go/internal/link`), which has the MAC address and the interface of each address, when a query needs it while a User has a MAC
address, and while pfB-ZTA is on also for a reply with an address and for a denied connection. The nftables Outpost answers the request too ([nft-outpost.md](nft-outpost.md)). Core never reads the table
itself: while the Outpost is down, the addresses it knows stay. An answer holds for
5 seconds, and reading it holds a query back 250 ms at most. An address the kernel has no entry for any more stays its last device's for
24 hours, until another device has it, or until Core knows more than 16,384 addresses and forgets those without an entry: a device that was silent for a while may ask before the kernel knows it again. An IPv6 link-local
address that two devices hold, on two networks, has no MAC address.

### ClearDNSCache

Privileged; mutating (`requestId`). Issue #4298: empties pfB-DNS's reply cache (the forwarder's otter cache) at once; Clear Cache on
DNS > Status sends it. `cleared` is `false` when pfB-DNS serves nothing, so there is no cache to empty.

### GetDNSStatus

Privileged; read-only. Issue #4459: pfB-DNS's state, which pfBlockerNG reads for its readiness, the apply's wait, the DNS status
panel, the DNSBL counts and the decider's status ledger. No file and no socket of the gateway carries it.

| Field | Meaning |
| --- | --- |
| `instance` | This Core's run: 32 lower-case hex digits, new at every start of Core. A caller that sees another instance talks to a Core that started meanwhile and serves the settings it read at its start |
| `generation` | The latest reconfigure generation (`SettingsChanged`'s `dnsGeneration`) pfB-DNS applied: a step for it ended serving it, or stopped for settings that serve no DNS. It covers the listeners, the forwarding and the DNSBL settings of that notice (#4842), but not the DNSBL snapshot of an Update (`snapshot`), nor a setting that waits for one ([Projection `dns`](#projection-dns)). A notice whose DNSBL settings the decider refuses is never reported here; a later one it takes is |
| `outcome.state` | `starting` (the server is being replaced or a start runs), `serving`, `stopped` (pfB-DNS serves nothing, also from the moment a stop withdraws the server) or `failed` (the latest start failed; it is tried again after 30 s) |
| `outcome.generation` | The latest reconfigure generation a step ended for, as Core had asked when the step began; a start in progress keeps the one before |
| `outcome.error` | Why the latest start failed, as one line: with `failed`, and with `starting` while that start is retried. Absent in every other case, and once newer settings or another configuration are asked for |
| `status` | The applied status while a server serves (also in the moment between a start's end and its `serving` outcome), `null` otherwise: `version` (1), `pid` (Core's), `ready`, `upstream` (omitted when not numeric), `no_module`, `reply_log`, `dns_name`, `listeners` (`kind`, `address`, `state` `listening` or `refused`, `reason`), `name_answers`, `ddr`, `advertisements`, `degraded` (`part`, `reason`, and [`reasonCode` and `reasonParams`](#the-code-of-a-reason) for a reason that has a code), `cache` (`entries`, `max`, omitted when no router) ([dns-gateway-transports.md](dns-gateway-transports.md), "Applied status") |
| `dnsbl` | What the decider loaded, `null` while nothing serves or pfB-DNS serves without the DNSBL module: `entries` (the loaded entry total), `regex` (the regex patterns loaded: Baseline's, block and allow, and those only the Group Policies block by, each pattern of a DNSBL group once, however many policies have it, but none of a Custom List whose `content` is `regex`: those count in the `entries` of its group in the `dnsbl/manifest` alone), `rejects` (per feed and group, the entries the snapshot's build refused: `feed`, `group`, `shape`, `wire_cap`, and `suffix_drop` and `suffix_demote` when nonzero; only rows with a nonzero bucket) and `ledger` (the open status-ledger entries: `facility`, `item`, `stage`, `message`, `first_seen`, `last_seen`, Unix seconds) |
| `snapshot` | Whether pfB-DNS serves the DNSBL snapshot file the latest Update left (#4850): `loading` (an Update ended and the file has not gone to the decider yet: queued, being loaded, or waiting for a start), `served`, `failed` (the latest load, at a start or after an Update, did not succeed: the generation served before stays, or after a start the previous snapshot, and without one that loads clients get SERVFAIL (#4986); the reason is in `dnsbl.ledger`, or only in the log when the file loads but the lists cannot be built from it, and the next load that succeeds ends it: each Update that ends tries the file again, also when it wrote no new one (#4944)) or `null` (pfB-DNS serves without the DNSBL module, or serves nothing and no load is waiting: it is off, or cannot start yet as no platform document was read, and its start then reads the file). It is `loading` from before `GetUpdate` reports that Update finished, so a caller that saw that and then reads `served` has its lists. After an Update that wrote no new file it is as before, with two exceptions: after `failed` it is `served` if the file now loads, and while pfB-DNS is starting it is `loading` until pfB-DNS serves, if there is a file. After a restart of Core it says what the start loaded. A build that fails or that the memory gate refuses writes no file either: the Update's log says so, and `served` is then the earlier file |
| `zta` | pfB-ZTA's rules in the firewall (issue #5744). `state`: `off` (no interface is protected, or pfB-DNS has no configuration to serve, and the firewall has no rules), `pending` (a change is on its way, or Core does not know yet what to protect or who is exempt), `on` (the firewall has them) or `refused` (the latest request failed; it is tried again). `mode`, with `on` only: the strongest mode that a client has who is not exempt, `enforce`, `monitor` or `tag`, or `off` without one, such as outside the Schedule of the only policy that sets one. `error`: why, with `refused` only. The Outpost's suspension of Enforce is not in it ([architecture-notes.md](architecture-notes.md)) |

An apply that told Core (`SettingsChanged`) waits until the `instance` its answer named reports that generation or a newer one, a
`stopped` or `failed` outcome for it or a newer one, or another `instance` answers.

While no Core runs (it crashed, and the next one has not started yet) the Outpost answers this method itself: `503`
`{"error": {"code": "unavailable", "message": "Core not connected"}}`. Every other method gets no answer then.

### DNS statistics

Privileged. Issue #4449: the widget, the Alerts page, the metrics job and every counter clear read and clear the DNS statistics,
and the Update and the client-IP setting save them, through Core, never opening the databases. Rows come as the databases hold
them, keyed by column name. A database that does not exist yet reads as empty and is not created by a read; one Core creates is in
WAL mode. The detail tables grow with every client and query dimension, so a read
carries them only with `detail` `true`: the metrics job's read; the dashboard's reads carry `[]`. A detail read carries at
most 20000 rows of each detail table (`dns_metric_blocks`, `dns_metric_queries`): past that it answers `unavailable` naming the
table, until the DNSBL statistics are cleared; the read without `detail` still answers. Core logs the refusal once per
table per episode: again only after a read of that table has fit, or once more after Core restarts.

| Field | Meaning |
| --- | --- |
| `groups` | The DNSBL groups: `groupname`, `timestamp`, `entries` (a count, or `disabled`), `counter` |
| `totals`, `owners`, `detail` | With `detail`: the DNSBL metric tables, per-group block totals, the group epochs, and the per-client blocks |
| `resolver` | The Resolver's query count: `totalqueries`, `queries`; at most one row |
| `detail` (Resolver) | With `detail`: the per-client query counts |
| `lastClear` | When the client counters (`ip`) and the DNS counters (`dnsbl`) were last cleared, in the host's time zone: `""` before any clear, `Unknown` for a side not cleared since the stamps began |
| `clientEpoch` | `""` while the database grants no client addresses; otherwise the opaque epoch it grants them under. A policy row that is not exactly one valid row answers `unavailable` |

The metrics job collects under the epochs it was given and, holding its publication lock, sends them back to
`ValidateClientEpochs` before it publishes client addresses. An owner who turned reporting off meanwhile, even off and on again,
gets `{"valid": false}`, and nothing is published; so does an empty epoch, or a database that does not exist. A database that
cannot be read answers `unavailable`. `epochs` must name at least one database, and only `dnsbl` or `resolver`
(`invalid_argument`, field `epochs` or `epochs.<name>`).

`ClearDNSCounters` (mutating) with `dnsbl` empties the DNSBL metric tables, zeroes the group counters and the Resolver's query
counts, and keeps the group epochs and the client policy; with `ip` it only stamps `lastClear.ip`. Each database is cleared in one
transaction; a failure answers `unavailable` and leaves it as it was. The stamps live in the Resolver database, which a clear
creates when it does not exist yet. The counters lane runs the same clear before its job, which keeps `pfctl -z` and
`unbound-control flush_stats` on the platform.

`SaveDNSBLStats` (mutating) is the Update's statistics step: it writes each group's row and gives every owner an epoch, in one
transaction on the DNSBL database, which it creates when it does not exist yet. A built-in group, or a `DNSBL_` feed group, not in `active`
keeps its row, counter and details, marked `disabled`; the built-in groups always keep theirs. A row without the `DNSBL_` prefix
that is not built-in (from an older release) is never the configuration's and stays as it is. A feed group no longer in `configured` loses its row, its
counts and its epoch, so a group created again under that name starts from zero; `configured` `null` (the configuration could not
be read) deletes nothing; `groups` and `active` are required (`invalid_argument`). A failure answers `unavailable` and changes
nothing, and the Outpost apply then keeps the Resolver from reloading until a retry succeeds.

`MetricsClientReconcile` (mutating) is the databases' half of the client-IP setting; the platform keeps the order around its own
configuration write (`pfb_metrics_client_save()`). With `on` `true` every database grants client addresses, created when it does
not exist; one whose valid policy already grants keeps its epoch, so a collection under it still publishes, and an invalid policy
is replaced by one valid grant. With `on` `false` every existing
database sums its details over the client addresses and grants none, under a new epoch; none is created. `waitMs` bounds each
database's wait for another writer, at most and by default 5000 ms. Each database commits on its own: a failure answers
`unavailable`, names the database, and leaves the ones before it reconciled. A call is safe to repeat; nothing retries it
automatically.

### GetMetrics

Privileged; read-only. Issue #4974: Core answers the metrics of the [metrics export](../specs/metrics-export.md) itself, in the
Prometheus text format 0.0.4, for a platform without pfSense's PHP job. The method takes no parameters and works in every Core.
Core keeps no file, timer or listener for it: it reads its sources when it is asked, and who asks decides whether metrics are
exported. The `metricsExport` setting still only starts pfSense's job.

- **Same series:** the families, types, labels and HELP texts are the export's; the order of the series may
  differ. `tests/core/fixtures/metrics_render.json` pins Core's renderer and `pfb_metrics_render()` to the same text.
- **Sources:** Core reads them at the same time, each for at most 5 s. One that fails, does not answer in time or holds a row that is
  not valid drops its own families and reports `pfblockerng_metrics_source_up` 0. The answer is `200` all the same, within 10 s. Core
  logs why a source is down once, until the reason changes. Requests that come while a source is read share that read. One that hangs is
  not read again beside itself, and its late answer is dropped.
  A request whose caller went away, or that Core's stop interrupts, gets `unavailable`, never part of an answer.

| `source` | What Core reads |
| --- | --- |
| `pfctl` | How many entries each IP set holds, as Core last built it, from the resource store's index; no set while the package is off. After an apply that failed, the kernel can still hold the set before it |
| `pf_rules` | The Outpost's `tables set-counters` ([nft-outpost.md](nft-outpost.md#counters)); pfSense's Outpost refuses it, so this source is down there. The request waits behind the bouncer's table changes, so the source can be down while a long one runs |
| `dnsbl_db`, `resolver_db` | The [DNS statistics](#dns-statistics) with their details; up and not read while the DNSBL is off |
| `schedule_state` | `GetSchedule`'s `lastSuccessfulCheck`, only of feeds that are configured and enabled |
| `sync_status` | The failures the last apply left open, from the Updater's state: its issues, and the resources it could not load |
| `py_sync_status` | `GetDNSStatus`'s `dnsbl.ledger` |
| `pass_status` | When the last Update started and when the last one to end ended, from the Updater's state. An `apply` Update is not counted, nor one that was skipped or failed at its first stage, the settings read. An Update the apply deferred is counted |
| `crowdsec`, `spoa` | `CrowdSecStatus` and `GetSPOAStatus`; no such source while the bouncer, or pfBlockerNG's lists on the SPOA listener, are off. `spoa` stays while the package is off but `spoa.enabled` is on: its listener still answers, from no list |

- **Update times:** a start later than the end is an Update that runs or was cut short, also after Core started again.
- **Open failures** stay until the next apply, which replaces those of its scope: a manual Update of one scope
  keeps the other's. An Update that ends without an apply keeps them all, and an apply whose result is not whole only adds to them. A
  feed that failed is built again at its next check, so its entry closes also when it returns unchanged.
- **Client addresses** are in the answer only while `metricsClientIp` is on and the database grants them. Right before it answers, Core
  reads the setting again and checks the epochs as `ValidateClientEpochs` does. When one no longer stands, the answer names no client:
  the counts of those lines are added up without the address. This last check is made once: a change while it runs can miss this answer,
  never one whose request comes after the change.
- **Version:** `pfblockerng_info` carries the version `GetVersion` answers.

### DNSBL Control

`DNSBLDisable`, `DNSBLEnable`, `AddBypass` and `RemoveBypass`: privileged; mutating (`requestId`). Issue #4459: DNSBL Control
(`dnsbl-control` of `pfblockerng.php`) through Core. Core holds what they set, in memory only, and accepts them whether or not
pfB-DNS serves (issue #4584). `live` in the reply says which: `true` once the serving decider applied the change, so that the next
query sees it; `false` when it is held until pfB-DNS starts, and is then in effect for the first query answered.

The change lasts through a restart of pfB-DNS inside Core, an Update and a settings change, until:

- a later command replaces it, or its `seconds` run out. They count from the call: a late start or a restart does not extend them,
  and a command whose time ran out before pfB-DNS served never takes effect. When a timed `AddBypass` ends, a bypass from the
  settings' Group Policy list or an earlier untimed `AddBypass` still applies. A `DNSBLDisable` or `AddBypass` without `seconds`
  cancels the time of the one it replaces: it lasts;
- DNSBL Control is turned off in the settings, which clears everything held, the running times included;
- for `AddBypass` and `RemoveBypass`, a settings change takes exactly that address into the settings' Group Policy list, or drops it
  from there: the list then decides. An address range in the list that covers the client does not count as that address.
  Turning Group Policy off or on counts as dropping or taking in every address of the list. The list is empty once it is a Group Policy
  (issue #1617), and a command does not end the bypass that a Group Policy gives;
- Core restarts.

- `DNSBLDisable` stops blocking; with `seconds`, for that long. `DNSBLEnable` blocks again.
- `AddBypass` stops blocking for the client `ip`; with `seconds`, for that long. `RemoveBypass` ends the client's bypass.
- `seconds` is a JSON integer from 1 to 3600, taken by `DNSBLDisable` and `AddBypass` only; `ip` is an IPv4 or IPv6 address
  without a zone (in any valid spelling: the decider gets it canonical), required by `AddBypass` and `RemoveBypass`. Either one on a method that
  does not take it is `invalid_argument` "unknown parameter"; anything else invalid is `invalid_argument` with the field named.
- DNSBL Control off in the settings (the `dns` projection's `control`) is `conflict`, and so is a command the decider
  refused, which changes nothing; `message` says why. A timed command is refused while one of the same kind still runs: a
  `DNSBLDisable` until the first one's time is over or cancelled, also after a `DNSBLEnable`; an `AddBypass` while the same client's is in effect.
  Both are the same whether or not pfB-DNS serves.
- pfB-DNS that serves without the DNSBL module is `unavailable`.

| Params | Reply |
| --- | --- |
| `{"requestId": "...", "seconds": 300}` | `{"applied": true, "live": true, "message": "Python_control: DNSBL disabled for 300 second(s)"}` |

### FilterReloaded

Privileged; not mutating. Issue #4303 slice C: pfSense reloaded its filter. The Outpost reads pf's rules again on it
([FirewallEvents](#firewallevents)), and pfB-DNS reads the platform document again ([PlatformChanged](#platformchanged)); without
pfB-DNS, Core answers `{}` and does nothing. The CrowdSec bouncer's rule hook sends it when the PHP process of any reload ends, with
the bouncer on or off. It no longer reaches the bouncer (#4332): a filter reload leaves its tables on CE 2.9 and Plus, and each
pull's reconcile repairs a table that went missing.

### SimulateFirewall

Privileged; read-only. Issue #5138: what pf, with the rules it has loaded now, would do with the first packet of a new connection.
The Outpost answers it itself, from the kernel (`go/internal/pfread`), and Core never sees it. The body is a `fwsim.Packet`, and may
have `Tables` beside its fields: by the name of a table, whether to suppose that it holds the packet's destination, in place of what pf has
in it (issue #6739). The answer is a `fwsim.Result` (`go/fwsim/model.go`), with Go's field names; its kinds (`Verdict`, a step's `Point`, `Kind` and
`Action`, a route's `Kind`, a set's `Is`) are numbers, in the order that `model.go` declares them from 0. Like Core's methods it serves root
alone, called with POST. A body that is not one packet, or a packet the simulator refuses, is `invalid_argument`; pf or the
interfaces that cannot be read is `unavailable`, and a ruleset that the reader made and the simulator refuses is `internal`. A pf
that is stopped (pfSense's setting that disables all packet filtering) applies no rule. An address with no route is no route
(`route/none`), as is a reject or blackhole route; a route that the kernel cannot give is a routing step with the code
`route_socket`, and one whose interface it does not name `route_interface`. A route with several next hops (ECMP) names them all in
`Routes`. The kernel picks one for each flow, so the code is `one_of_routes` unless all leave by one interface, where the choice
changes neither pf's rules nor its translations. What an outbound IPsec policy (`setkey -DP`) sends into a tunnel leaves by
`enc0`, where pf sees it before it is encrypted: the route is the policy's (`ipsec/10.20.0.0/16`), with the far end of the tunnel
as its next hop. The encrypted packet, which the firewall itself sends, is not simulated.

What a route-based tunnel (VTI) carries, pf also sees on `enc0`, unless pfSense is set to filter IPsec on assigned interfaces. What comes
out of the tunnel it sees there alone, so with `In` the tunnel's interface, such as `ipsec1`, the first steps are those of `enc0`, and
their `After` says so. What goes in has the steps of the tunnel's interface and then those of `enc0`, whose `After` has `enc0` as `In`,
as pf then has it, also for a connection of the firewall itself. The second are left out when the rule that passed it on the first keeps a
state that is not bound to that interface, as pfSense's own rules do here and one with `reply-to` always does, and no translation on that
interface changed the packet: pf finds that state before it asks the rules.

Such a state can be in the way instead, so that pf drops the packet. The verdict is then unknown, with the code `passed_twice`:

- After a translation on the tunnel's interface, which always keeps a state that is not bound unless the rule binds it, when the rule of
  `enc0` keeps one too and `enc0` does not translate the packet for certain.
- When no translation there changed the packet, the state is not bound, and a gateway of a rule sent the packet into the tunnel, on the way
  in (policy routing) or on the tunnel's interface: pf sends it there again each time it finds the state.
- When a rule of `enc0` has a gateway into a tunnel, for the same reason. With another gateway, such as the WAN's, the packet leaves there
  without encryption, and pf asks no more rules.

After the steps of the tunnel's interface the code is `ipsec_no_sa` when the tunnel has no usable security association, so that the kernel
drops the packet there, and `ipsec` when it has no ends yet. Else it is `ipsec` when `enc0` is down or the kernel's settings are of neither
of pfSense's two modes, and also for what comes out of the tunnel, unless pf is stopped.

A policy that a socket has of its own is not known, such as the bypass of strongSwan's IKE. For a policy the code is `ipsec` when
it is not of one tunnel with a request ID of its own; else `ipsec_no_sa` when that tunnel has no usable security
association (`setkey -D`), so that the kernel drops the packet and asks for one; else `ipsec` when pf does not filter on `enc0`.
It is `ipsec_maybe` when a policy that may take the packet names a protocol, a port or an address that cannot be read, and no
policy before it surely decides; and `ipsec_unread` when the policies or the associations cannot be listed. One that a `discard`
policy drops is no route (`ipsec/discard`), as is one through the firewall that an inbound policy takes only out of a tunnel
(`ipsec/cleartext`). A blackhole or reject route goes before the policies for IPv4 that the firewall forwards. An address with no
route can still have a tunnel, but not for the firewall's own IPv6. A rule that tests a tag no loaded rule sets, such as Captive
Portal's, which pf's ether rules set, has the code `tag`, and a port forward to one of pfSense's proxies on the loopback, its
reflection's (tagged `PFREFLECT`) or `tftp-proxy` (port 6969), `proxy`. An outbound NAT rule with `endpoint-independent` assumes
`endpoint_independent` for UDP: the source has no UDP mapping, which pf would reuse. A step names pf's rule by kind and number
(`filter/85`), with the path of its anchor between them for one in an anchor (`filter/openvpn/x/0`). A rule in an anchor that asks
a table, which may be the anchor's own, has the code `anchor_table`, unless another of its conditions rules it out. The code is
`anchor` for a rule that steps into an anchor from inside another anchor, or that has a condition or an effect of its own, also
when that anchor holds no rules. When a translation (NAT, 1:1 NAT or a port forward) in an anchor matches and a later one outside
it does or may too, or the anchor is stepped into again and matches there, pf's version says which decides, and the code is
`order`. Nothing is sent and nothing changes.

### LookupListed

Read-only. Issue #4300: what the lists in force say of up to 1024 addresses and domains, for a page that shows many. It resolves nothing and
changes nothing. One lookup runs at a time; another waits for it. The answers are in the order asked. An address or a domain that is none is
`invalid_argument`, naming it (`addresses[<index>]`, `domains[<index>]`), and nothing is looked up. An IDN may be given as text or in its `xn--` form.
A domain is any name that a client can ask: a URL or an address among them is taken as a name. The answer spells each address and domain
its own way: `::ffff:192.0.2.5` is `192.0.2.5`, and a domain is in lower case, in its `xn--` form and without the trailing dot.

```json
{"addresses": [{"address": "192.0.2.5", "country": "NL", "asn": "  ASN:  AS64500 | domain:  example.com | name:  Example Inc. |",
   "as": {"number": 64500, "name": "Example, Inc.", "domain": "example.com"}, "unknown": [],
   "sets": [{"table": "pfB_Abuse_v4", "class": "deny", "action": "deny", "direction": ["egress", "ingress"], "state": "held",
     "entry": "192.0.2.0/25", "generation": "12", "feeds": [{"feed": "A1_v4", "kind": "feed", "entry": "192.0.2.0/25"}]}]}],
 "domains": [{"domain": "ads.example", "result": {"id": "layers", "status": "blocked", "code": "block", "params": {"policy": "p.kids"}, "details": [...]}, "generation": "7"}],
 "client": {"id": "clients", "status": "pass", "code": "policies", "details": {...}}}
```

**Addresses.** `sets` has each set that says something of the address, by its table in the firewall: the groups' sets, the combined ones and
CrowdSec's. It is empty when none does. A set is judged as the firewall has it: the generation that was applied last (`generation`), less
the temporary unlocks of now. `pending` is `true` while a newer one, or the removal of the set, waits to be applied; `feeds` may then
be those of the newer one. Once an Update has applied that the package is off, the firewall has none of these sets, and none is named.

| Key of a set | Meaning |
|---|---|
| `class` | `deny`, `permit`, `match`, `native`, or `crowdsec` |
| `action`, `direction` | what pfBlockerNG's own rules do with the set: `deny`, `permit` or `match`, for new connections that go out (`egress`) or come in (`ingress`). `alias_only`: it has no rule of pfBlockerNG's, and only the administrator's rules say what it does. CrowdSec's set has neither key |
| `state` | `held`; `unlocked`: a temporary unlock keeps the address out of it until `expires` (Unix seconds); `exempt`: a feed lists the address and an [Exempt group](#exempt-groups) keeps it out; `unknown`, with `reason` |
| `reason` | `not_applied`: the firewall has not been given the set yet, or not since the package was turned on; `unreadable`; `not_loaded`: CrowdSec's bouncer has read no decisions since it started, could not write the table last, or does not run and has not emptied its tables, so the table keeps what it had |
| `entry` | the set's own row that holds the address, which Aggregation can have made wider than the feed's; of an `exempt` one, the feed's; and the address itself where the set was built without it for an unlock |
| `feeds` | the lists that the set was made from and that have the address, each with its `entry` as the last Update published it and its `kind`: `feed`, `geoip`, `custom` (a Custom List), `resolved` (a Custom List of domain names: the addresses that they have) or `dnsbl` (DNSBLIP). `feed` of a continent's set is the country's list that has the address, else the continent's. De-Duplication leaves an address in one list of several |
| `reputation` | `{"network", "feed", "entry"}`, only for a /24 that Reputation blocks as a whole: the feed that lists the address itself, or the word `Reputation` and the /24 |
| `origin`, `scenario` | of CrowdSec's decision |

`exempt` is judged by the settings and the feeds' parsed lists of now, for the Deny groups' own sets; DNSBLIP, GeoIP and the combined sets have no such row.

**A record, not a reading.** Core answers from what it had the firewall load, and reads no table. So an answer can differ from the firewall:

- while an Update applies its sets, until it ends;
- while a temporary unlock is being carried out or taken back, or that fails: the unlock's own state counts, `unlocked` until `expires` and `held` after it;
- when an unlock ended because the address was added to an Exempt or a Permit group: the address stays out of the table, and the set is `held`, until the next Update is applied;
- when an address was unlocked after a newer set without it was published: the older set that the firewall still has (`pending`) says `unlocked`, and keeps the address;
- with the package off on nftables, where the Outpost leaves its sets loaded and none is named.

Core evaluates no firewall rule here: a set that holds an address blocks it only where a rule uses the set.

`as` (issue #6818) is the AS of the address, its `name` and `domain` as the ASN database has them (`""` for none); it is left out when the database has
no AS for the address, and when `unknown` names `asn`. `asn` is the same as the one text that pfSense shows, which leaves out `"`, `{`, `}` and `,` and makes each run of white space one space, with none at the ends.

`unknown` of an address names what Core cannot tell, so that its absence from the answer means nothing: `sets` (no resource store, one that
cannot be read, a feed's list that cannot be read, or no Update of the IP lists yet: then the sets named may not be all), `feeds` (a Core without the event log, or a published list that cannot be read), `country` and `asn` (the database is missing or cannot be read).

**Domains.** `result` is the step of [the DNS trace](dns-trace.md) that decides the name before anything is resolved, mostly `layers`, for an
A query: its codes and details are listed there. A CNAME target is not judged, as that takes an answer. `client` is the address whose Group
Policies apply, and `time` (Unix seconds, default now) the moment their Schedules are read at. The answer's `client` is the trace's `clients`
step: without a client its code is `no_client`, or one that says more, such as `no_snapshot`, `dnsbl_off` or `blocking_off`, and the domains were looked up for Baseline alone. `mac_unknown` there means that the client
may be a User whose policies are not in the answer. It is left out when no domain came as far, as when pfB-DNS refuses the client.
Where only the address asked decides whether the client is allowed (`openListeners`), the domains are looked up as if it were. `generation`
is that of the DNSBL snapshot that the domain was looked up in. Without pfB-DNS each `result` is
`unknown` with the code `not_serving`.

A Core started with `--dns-only` answers too. It runs no event log and no bouncer, so `feeds` is unknown, and so is CrowdSec's set for every address: its tables keep what they had.

### SimulateTraffic

Read-only. Issue #4300: why can a client not reach this? The answer has the steps that the traffic takes and the layers that block it, as codes
with their arguments, and the changes of the settings that turn the result around. It changes nothing, and Core evaluates no firewall rule: that step is the platform's.

| Parameter | Meaning |
|---|---|
| `target` | a URL, with or without its scheme, a domain or an address. Of a URL the host alone counts: its scheme, port, path and credentials are not in the answer. An IDN may be given as text. A network and a name that ends in a number, such as a mistyped address, are refused |
| `client` | the client's address, which decides the Group Policies and the Resolver ACL. Without it Baseline alone applies |
| `direction` | `egress` (default): the client is behind the firewall, and the lists judge the target. `ingress`: the connection comes in from `client`, which the lists judge instead, by their rules for that direction. Both ends are then needed, of the same IP version, and `target` is an address, as such a client does not ask pfB-DNS |
| `time` | Unix seconds, default now: the moment the Schedules of the policies are read at. Everything else is as it is now |
| `qtype` | a DNS record type, `TYPE<number>` for one without a name, default `A`. Only the addresses of this type are looked up in the IP lists: ask again with `AAAA` for IPv6. For a type that has no address nothing is looked up |
| `transport`, `listener` | `UDP` (default), `TCP`, `DoT`, `DoH` or `DoQ`, and the address of pfB-DNS that is asked. A platform may allow more clients on some of its addresses (`openListeners`) |
| `resolveUpstream` | default `true`: the name is resolved. The queries are real ([the DNS trace](dns-trace.md)). A name whose addresses DNSBL hides is resolved too, which a client's query would not do, to look them up in the IP lists: the servers of a blocked domain see the name, and Unbound logs the query as the client's. With `false` nothing is sent, and what rests on it is unknown |

Input that is no traffic is `invalid_argument`, naming the field. An address skips the DNS steps: the parameters for them are checked, and have no effect.

```json
{"input": {"kind": "domain", "target": "both.example", "client": "192.0.2.8", "direction": "egress", "time": 1797595200, "qtype": "A", "transport": "UDP", "resolveUpstream": true},
 "segments": [..., {"id": "answer", "status": "blocked", "code": "blocked", "details": {...}},
   {"id": "ip_lists", "status": "blocked", "code": "blocked", "details": [{"address": "192.0.2.9", "status": "blocked", "code": "blocked", "sets": [...]}]},
   {"id": "firewall", "status": "unknown", "code": "platform"}],
 "diagnosis": [{"layer": "dns", "code": "blocked", "params": {"policy": "p.kids", "rule": "both.example"}}, {"layer": "ip", "code": "blocked"}],
 "changes": [{"layer": "dns", "code": "add_entry", "action": "permit", "list": "<ID>", "group": "Kids_Ads", "entry": "both.example", "policies": ["p.kids"]},
   {"layer": "ip", "code": "add_entry", "action": "exempt", "list": "<ID>", "group": "Free", "entry": "192.0.2.9"}]}
```

**Segments.** Those of [the DNS trace](dns-trace.md) for a domain, then:

- `ip_lists`: for each address, what [LookupListed](#lookuplisted) says of it, with the `status` and the `code` of a new connection that goes out to it. With `ingress` it is the client's address alone, for a connection that comes in
  from it: read the two directions below the other way round.
  When all are blocked the segment is, and when only some are it is `some_blocked` (`alert`). Otherwise it has the code of the first address that is not known, else `listed` when one is, else `no_match`. When DNSBL hides the addresses of the name, these are the ones
  that the client would get without that.
- `firewall`: always `unknown`, `platform`. The platform puts the steps of its own rules in this place, such as those of [SimulateFirewall](#simulatefirewall).

| Code of an address | Status | Meaning |
|---|---|---|
| `blocked` | `blocked` | a set that pfBlockerNG's own rules block for connections that go out holds it, or CrowdSec's. Whether those rules are in place, such as an interface chosen for them, is for the firewall's step |
| `firewall_decides` | `unknown` | such a set and a Permit set hold it, so the order of the rules decides; or no such set does, but one for the administrator's own rules (`alias_only`), a combined set that the administrator chose included |
| `unknown` | `unknown` | Core cannot tell what a set holds that could block the address, permit it, or be used by the administrator's own rules, and no other blocks it. A set for connections that come in, or a Match set, does not count |
| `listed` | `pass` | sets say something of it, and none blocks a connection that goes out: a set for connections that come in, a Permit or Match set, an unlock, an Exempt group |
| `no_match` | `pass` | no set says anything of it |

Without an address the segment is `no_address` (`skipped`), or `not_resolved` (`unknown`) when Core does not know the addresses, also after a failed resolution.

**Diagnosis.** One finding for each layer that stops the traffic or that Core cannot tell; `{"layer": "", "code": "none"}` when there is no such layer, which leaves the
firewall's own rules, the route and the server.

| Layer | Codes |
|---|---|
| `dns` | `blocked`, `cname_blocked` (a CNAME target, `name`), `no_aaaa` (No AAAA) and `safesearch` (SafeSearch hides the name or its IPv6), each with `policy` and `rule`; `refused` and `no_reply`: the Resolver ACL; `resolution_failed` and `no_record`, with `rcode`; `no_record` as a second finding, without it: the name has no address of the type asked; `unknown` (`because`: the segments) |
| `ip` | `blocked`, `some_blocked`, `firewall_decides`, `unknown`, `not_resolved`. Beside `some_blocked` there is a second finding when an address is not known |

**Changes.** What turns the result around (issue #6739): what lets a blocked target through, or blocks one that nothing blocks. Of the same layer each works alone, and the one that affects the fewest policies comes
first. When DNS and an IP list both block the target, it needs one of each layer, and `diagnosis` names both layers also when one of them has no change here. The list is empty where Core is not certain that a change works:
the outcome is not known, or a temporary lock or unlock, a bypass, No AAAA, the Resolver ACL, CrowdSec or a list of countries that is no entry of a group decides it. It is empty for `ingress` too. The settings of the last save count, and
a change applies with the next Update. The platform adds the changes of its own firewall rules, and leaves out an `ip` change after which its
rules still decide as before, where there is a client to ask for: [SimulateFirewall](#simulatefirewall) with `Tables` says so.

| Field | Meaning |
|---|---|
| `layer` | `dns` or `ip`, as in `diagnosis` |
| `code` | `add_entry`: add `entry` to a Custom List. `remove_entry`: take `entry` out of one. `turn_off`: turn `feature` off |
| `action` | of the Custom List for `add_entry`: `permit` or `deny` of a DNSBL group, `exempt` for a group with the action `Exempt`, or `deny` for one that denies what goes out |
| `list`, `group` | the ID of the Custom List and the name of its group, as the settings have them. Without `list`, `group` has none that fits; without `group` too, no group fits |
| `policy`, `feature` | of `turn_off`: the ID of the policy to turn it off in, or none for the setting of all clients; and the setting, as the `layers` step names it |
| `entry` | the domain or the address to add, or the line to remove |
| `policies` | the IDs of the Group Policies whose clients the change affects; none means every client |

`generation` in the `answer` step and in each set that an Update made names the lists that were used; each set counts its own, and CrowdSec's sets and what an Exempt group keeps out have none. At most four simulations ask pfB-DNS at once, and one at a time reads the sets, in turn with `LookupListed`: another waits.
A Core started with `--dns-only` answers too, with CrowdSec's set unknown.

### FirewallEvents

Privileged; mutating. Issue #4723: the platform's driver hands Core the packets that pfBlockerNG's firewall rules logged. Core
checks every event, and one it cannot use refuses the whole call (`invalid_argument`, naming `events[<index>]`). It then hands them in order to
its [event log](#the-event-log), which takes them over without making the call wait. It needs no link to an Outpost: any privileged caller may be the sender (issue #4759). A Core started without `--firewall-events` has none, and the
method is `unavailable`. It must not answer that for a passing state: a repeat with the same `requestId` gets the same answer for as long as the replay cache holds it.
`lost` is the number of events the driver dropped since the last call Core took; Core logs it.

An event (`go/internal/firewall`) names no file and no log format:

| Field | Value |
|---|---|
| `time` | RFC 3339; the log's own time of the packet, or the time it was read if the log has none that can be read |
| `rule` | `id`, the platform's lasting number or name of the rule; `list`, the address list it matches (`pfB_<name>_v4` or `_v6`, or the CrowdSec bouncer's `crowdsec_v4` or `crowdsec_v6`), or `pfb_zta` for the rules of pfB-ZTA's Monitor and Enforce, which match no list; `side`, the packet's address the list is matched against, `source` or `destination` |
| `action` | `block`, `permit` or `match` |
| `interface` | the platform's device name, as `em0` |
| `direction` | `in` or `out`, as the interface saw the packet |
| `protocol` | `number`, and `name` as the firewall writes it (pfSense: `tcp` for IPv4, `TCP` for IPv6; nftables: `tcp` for both) |
| `source`, `destination` | the addresses, both of one family |
| `ports` | `source` and `destination`; left out when the log shows none |
| `tcpFlags` | TCP only: the flags' letters, as `SA` |
| `detail` | without ports only: the log's two fields after the addresses, as an ICMP type and its id or its code; left out when both are empty |

Every text is printable ASCII without spaces, commas and double quotes, at most 64 characters. An interface's name, the box's own networks and its
clients' names are platform facts and not part of an event.

The sender is the platform's Outpost. Both Outposts queue, batch and repeat in the same way (`go/internal/eventsend`; **Sends** and
**While Core is down or slow** below). The [nftables Outpost](nft-outpost.md#firewall-events), started with `--log-group <N>`, reads the
packets its platform's rules log to an NFLOG group, learns the rule from the log prefix, and counts the kernel's losses in `lost` too.

On pfSense the Outpost is started with `--filter-log <path>` (`go/pfb_outpost/filterlog.go`). It:

- **Follows the log** from the end it has when the Outpost starts, looking every second, or as soon as a slower look or call ends. After a rotation it reads the old file on until
  syslogd has written to the new one. A log that appears later, or was emptied, is read from its start. It starts no `tail` or `clog`.
  Three cases lose lines without counting them: a log that is emptied and grows past its old length between two looks, one that is
  emptied before a look has read all of it, and a file that is rotated away a second time before it was looked at. If syslogd changes files
  in the middle of a look, the old file's last lines can come after the new one's first; each event has its own time.
- **Reads the times** that name no zone in the zone `/etc/localtime` has at that look, so a changed time zone needs no restart.
- **Knows the rules** by tracker and action from `pfctl -vvsr`, which it reads again for a tracker it does not know, once each, and after
  each [FilterReloaded](#filterreloaded) that passes through it. When `pfctl` fails, the rules it read before stand, and it runs
  again in the next second; until it succeeds, a line of a rule it has not read yet is passed over.
  A line names only the tracker, so one that was logged just before a reload and read after it is taken for a line of the new rules.
- **Sends** at most 500 events a call, in log order. It repeats a call that Core did not answer, or answered with `unavailable`, byte for byte, each second, so its
  `requestId` keeps Core from taking it twice. Only a Core that dies after taking a call and before answering it leaves that call to be taken again by
  the next Core, which remembers no `requestId`.
- **While Core is down or slow** keeps the newest 10000 events beside the call under way, and counts the older ones it drops in `lost`.
  A call that gets any other error counts too, since a repeat would get the same answer. Events the Outpost holds when it stops, and lines written while it does not run, are not sent.

#### The event log

Issue #4724 (`go/pfb_core/eventlog`). Core started with `--firewall-events` attributes the events and is the only writer of `ip_block.log`,
`ip_permit.log`, `ip_match.log` and `unified.log` in `--log-dir`, which both journals together make unnecessary. What goes to [a journal](#the-journal)
goes neither to these files nor to the platform's log port. The rows are those of the PHP filterlog daemon it replaced (issue #4725;
docs/misc/alerts-reports-pipeline.md): `tests/core/fixtures/firewall_events_corpus.json` holds the rows and syslog lines it made.

- **The feed and its entry** come from an index, in memory, of the lists in `--db-dir`. Core reads them again for the first events after the
  lists' digest there (`ip_lists.xxhash128`) was replaced, which an Update does as soon as they are published, and after each Update, for the
  countries' lists and the ET IQRisk categories. The address looked up is the one the rule matches its list against (`rule.side`).
  The lists of the group whose rule matched are looked in first (issue #5133): the last that holds the address itself, else the first
  with a network around it, of which the widest is named. Only when none of them holds it are all lists of the rule's action, and the native ones,
  looked in, in the same order: by name, the lists that Core generates after the others. `ip_lists.groups` there says which lists each
  alias was published from, as JSON:
  `{"pfB_A_v4": ["deny/A1_v4", "deny/A_custom_v4"]}`. Each Update of scope `ip` or `both` writes it with the lists and the digest covers it, so a
  feed that moved to another group counts from the next Update on. A combined list has no entry there, so all lists are looked in for it,
  and so they are for a continent, whose networks are still named by the country.
- **pfB-ZTA** (issue #5744): a connection that its Monitor or Enforce logged matched no list. Its row, in `ip_match.log` or `ip_block.log`, has the list `pfb_zta`, the feed `pfB-ZTA` and
  `Unknown` as the entry.
- **Reputation** (issue #5134): for a list that holds the address through a /24 that Reputation put there (Max, dMax or pMax), the row names the
  /24 in one more column, before the last one (`+` or `-`). The feed and entry are then those of the group that hold the address
  themselves, as the last Update read them; when none does, the feed is the fixed word `Reputation` and the entry the /24. All other
  rows keep their 23 columns (24 in `unified.log`). A /24 that a provider lists, that CIDR Aggregation merged, or, with De-Duplication or CIDR Aggregation on, that a feed holds nearly all of is no
  /24 of Reputation. `ip_lists.reputation` beside the lists holds the /24s of each alias and the feeds' own entries inside them, as JSON:
  `{"pfB_A_v4": {"key": "…", "networks": ["192.0.2.0/24"], "entries": {"A1_v4": ["192.0.2.9"]}}}`. An Update of scope `ip` or `both` writes it,
  one of scope `dnsbl` changes the entry of DNSBLIP alone, and an IP Update with Reputation off removes the file. An alias without such a /24 has only its `key`, which every alias has: it names the lists that the entry was made from. In a combined list, the alias of the feed's own group decides. The security event has the /24 as `reputation=`.
- **The country and the AS** come from `.country.mmdb` in `--cc-dir`, beside the country lists, and `asn.mmdb` in `--geoip-dir`. The databases stay open and are opened again when their file changes. The answers
  for at most 4096 recent addresses are kept for each database, until it changes; the AS's also until events are taken while its lookup is off.
- **Changes** of the lists' digest, the databases and the settings above are looked for once for the events that wait together when the writer
  takes them, up to the 10000 of the bound below, and for each host name that comes (issue #5161). An event that comes after such a change has
  it, while a repeat reuses the preceding event's attribution. Events taken together have the same feeds' lists and databases. The countries' lists
  and the ET IQRisk categories count from the end of the Update that replaced them, as above.
- **The host's name** is looked up with at most 128 lookups at a time, 5 s each, and is kept for 24 hours (a failed lookup for 5 minutes). An event
  waits for its own host's name only, so rows can be out of order by those seconds. While 128 lookups run or 10000 events wait, a new
  host's name is `Unknown` at once. At most 10000 names are kept: when they are all in use, they are dropped and looked up again.
- **The interface's and the client's names** come from the platform document's `firewall` section, which pfB-DNS's host reads, so the flag needs
  `--dns-host`. A device without a name keeps its own, as `ovpns1`. A repeat row marked `-` carries its own packet's timestamp (#5485) and reuses the
  preceding row's attribution, including its names. When that row is no longer last, Core writes a new event row. A journal entry uses the names known when it is written.
- **pfB-DNS's rows** of `dnsbl.log` and `dns_reply.log` go into `unified.log` as pfB-DNS writes them, handed over inside Core.
- **Security events**: each block, permit and match, and each DNSBL block, goes to the platform's log port as fields. pfSense's implementation
  (`go/internal/syslogport`) sends them to the local syslog as `pfblockerng`, facility `local6`, severity `info`, while `settings/events` has
  `syslog` on; otherwise it makes no line.
- **Bounds:** at most 10000 events and 10000 of pfB-DNS's rows wait for the writer. Past that the newest are lost, and Core logs how many.
- **Where the rows differ from the daemon's:** the host and the direction follow the side the rule matches, not a guess over the box's own
  networks; a feed with two networks around the address has the wider one named, not the first in its file; a network whose text starts
  otherwise than the address (`10.0.0.0/7` for `11.1.1.1`) is found; the AS is the host's own, not its /24's or /48's; and an AS's
  name stays in UTF-8, without the quotes, braces and commas, which `GeoLookup` leaves out too.

#### The journal

Issue #4980. On a platform with systemd, Core writes what pfBlockerNG's rules logged and what pfB-DNS answered to a journal instead of to
files. Two flags, each optional and each the absolute path of a journal's native socket, such as `/run/systemd/journal.firewall/socket`, which
Core's user must be allowed to write to:

| Flag | Takes | Needs | Row files it replaces |
|---|---|---|---|
| `--firewall-journal` | each block, permit and match | `--firewall-events` | `ip_block.log`, `ip_permit.log`, `ip_match.log` |
| `--dns-journal` | each DNSBL block, and each DNS reply while `dns.replyLogging` is on | `--dns-host` | `dnsbl.log`, `dns_reply.log` |

Core neither writes, trims nor serves (`ListLogs`, `ReadLog`, `ClearLog`) a file that is replaced; one from before stays as it is. `unified.log`
has the rows of the log that keeps its files, and is replaced only with both flags. The journal's own limits are the retention. Both flags may
name one socket. With both, Core needs no `--log-dir`: its other logs go to [its output](#logs-in-the-services-output).

`settings/events.syslog` does not decide about a journal, and what goes to one is not sent to the platform's log port too: the platform exports it from the journal.
What is logged at all stays with the settings per list, per DNSBL group and `replyLogging`.

**Entries** (`go/internal/journalport`) are in [journald's native protocol](https://systemd.io/JOURNAL_NATIVE_PROTOCOL/). Their fields are a
contract. A value Core does not know has no field, where the rows say `Unknown`, `Unk`, `unk` or `null`. Every entry has:

| Field | Value |
|---|---|
| `MESSAGE` | the event as a sentence, such as `Blocked TCP 192.0.2.1:40000 to 198.51.100.2:443 on WAN: list pfB_Top_v4, feed Abuse_v4` |
| `PRIORITY` | `6` |
| `SYSLOG_IDENTIFIER` | `pfblockerng` |
| `PFB_TIME` | the event's own time, RFC 3339 in UTC with its fraction of a second; the journal's timestamp is when the entry arrived |
| `PFB_KIND` | `firewall`, `dnsbl` or `dns_reply` |

A `firewall` entry, with the column of the block, permit and match logs (from 0) that each field stands for:

| Field | Column | Value |
|---|---|---|
| `PFB_ACTION` | 4 | `block`, `permit` (the rows say `pass`) or `match` |
| `PFB_REPEAT` | the last, 22 or 23 | `1` when it repeats the event before it (same rule, action, addresses and destination port; without ports, `PFB_DETAIL_2` stands in for the port), else `0` |
| `PFB_RULE` | 1 | the rule's lasting number or name |
| `PFB_LIST` | 14 | the address list the rule matches |
| `PFB_FEED`, `PFB_ENTRY` | 16, 15 | the feed and its entry that hold the address; `Reputation` and the /24 when only Reputation blocks it |
| `PFB_REPUTATION` | 22 of 24 | the /24 that Reputation blocks as a whole, when it is why the list holds the address |
| `PFB_DIRECTION` | 12 | `in` when the list holds the source, `out` when it holds the destination |
| `PFB_INTERFACE`, `PFB_DEVICE` | 3, 2 | the interface's name for the user, and the device's |
| `PFB_IP_VERSION` | 5 | `4` or `6` |
| `PFB_PROTOCOL`, `PFB_PROTOCOL_NUMBER` | 7, 6 | the protocol's name in capitals, as `TCP`, and its number |
| `PFB_TCP_FLAGS` | 7 | the flags' letters, for IPv6 too |
| `PFB_SOURCE`, `PFB_DESTINATION` | 8, 9 | the addresses |
| `PFB_SOURCE_PORT`, `PFB_DESTINATION_PORT` | 10, 11 | the ports, if the packet showed them |
| `PFB_DETAIL_1`, `PFB_DETAIL_2` | 10, 11 | without ports: the event's `detail` |
| `PFB_COUNTRY` | 13 | the listed address's ISO code |
| `PFB_HOST` | 17 | the listed address's host name |
| `PFB_CLIENT_NAME` | 18 | the platform's name for the other address |
| `PFB_ASN`, `PFB_ASN_DOMAIN`, `PFB_ASN_NAME` | 19, 20, 21 | the listed address's AS, as `AS64500`, without the rows' HTML |

A `dnsbl` entry, with the columns of `dnsbl.log`. Column 4 has no field: it is always `Python`.

| Field | Column | Value |
|---|---|---|
| `PFB_ACTION` | 5 | `block`; `alert` for a lookalike name (`Homoglyph_Alert`), which still resolves |
| `PFB_REPEAT` | 9 | `1` when it repeats the block before it, else `0` |
| `PFB_QNAME`, `PFB_QTYPE` | 2, 10 | the name and the type asked for; no name for the DNS root |
| `PFB_CLIENT` | 3 | the client's address |
| `PFB_BLOCK_TYPE` | 5 | the kind of block |
| `PFB_GROUP`, `PFB_FEED` | 6, 8 | the DNSBL group and feed |
| `PFB_EVALUATED` | 7 | the domain or rule that matched |
| `PFB_TRANSPORT` | 11 | `UDP`, `TCP`, `DoT`, `DoH` or `DoQ` |
| `PFB_LISTENER`, `PFB_LISTENER_INTERFACE` | 12, 13 | the address asked, and its interface |
| `PFB_POLICY` | 14 | the ID of the Group Policy that decided; Baseline's rows have no such column |

A `dns_reply` entry, with the columns of `dns_reply.log`:

| Field | Column | Value |
|---|---|---|
| `PFB_REPLY_FROM` | 2 | `reply`, `cache`, `local`, `servfail`, or `resolver` for the box's own query |
| `PFB_QNAME`, `PFB_QTYPE` | 6, 3 | the name and the type asked for; no name for the DNS root |
| `PFB_CLIENT` | 7 | the client's address |
| `PFB_ANSWER`, `PFB_ANSWER_TYPE` | 8, 4 | the answer or why there is none, as `NXDOMAIN`, or `noAAAA` where No AAAA hides the IPv6 addresses, and its type |
| `PFB_TTL` | 5 | seconds |
| `PFB_COUNTRY` | 9 | the ISO code of the address answered |
| `PFB_TRANSPORT`, `PFB_LISTENER`, `PFB_LISTENER_INTERFACE` | 10, 11, 12 | as above |
| `PFB_POLICY`, `PFB_POLICY_ACTION`, `PFB_POLICY_RULE` | 13, 14, 15 | the ID of the Group Policy that decided, what it did (`permit`, `unlock`, `safesearch`, `noaaaa`, `bypass`) and by which rule. A row that Baseline decided has none of them, or the last two when it has the next fields. With the next fields, all three are of the allow that beat that block |
| `PFB_FEED`, `PFB_GROUP`, `PFB_EVALUATED` | 16, 17, 18 | the feed, the group and the entry of the block that an allow or a temporary unlock outranked; only in the row of such a name |

- **Text:** every value is one line of UTF-8. A control character is written as `\x0a`, a byte that is no UTF-8 as U+FFFD, so no value makes a field or an
  entry. DNS names and answers have the rows' escapes: a control character, a backslash and `< > & ' "` as a backslash and three decimal digits; but a
  carriage return is `\x0d` and a line feed `\x0a`, where the rows have a space.
- **Length:** a value past 4000 bytes is cut and ends in `…`. `journalctl -o json` shows no longer value than 4096 bytes, and an entry always
  fits in one datagram.
- **Losses:** nothing waits for a journal. Up to 10000 entries wait for each flag, also when both name one socket: a few MiB, and about 120 MiB if
  all are DNS replies of the greatest length. Past that the newest are lost. So is an entry while there is no socket.
  Core logs how many were lost, at most once a minute and when it stops. It finds a journal that comes, or comes back, with the next entry. A repeat
  can follow an event whose entry was lost; it has all its fields itself.
- **journald's own rate limit** (`RateLimitIntervalSec=`, `RateLimitBurst=`) drops entries after Core sent them, and Core cannot count those. The platform
  sets it for the journals it gives.
- **A journal that stands still** can leave entries unread in its socket. When that socket is replaced or closed they are lost, and Core cannot count
  those either: the kernel had taken them.
- **A stopping Core** gives each journal about a second to take what waits.

### CrowdSecStatus

Privileged; read-only. Issue #4303 slice C: the CrowdSec bouncer's status (docs/specs/crowdsec-integration.md D1), which it publishes
after every pull and every pull interval: `version`, `start_time`, `update_frequency_seconds`, `updated_at`, `last_pull`,
`last_error_time` (Unix seconds, `0` for never), `last_error`, `lapi_requests`, `lapi_errors`, `banned.{ipv4,ipv6}.{total,origins}`,
`dropped.{ipv4,ipv6}.{packets,bytes}` and, with SPOA on, `spoa`. It never holds the key. `running` is `false` and `status` `null`
while no bouncer runs (it is off, could not start, or has not published yet). The CrowdSec Status page and the metrics export read it.
A bouncer that is being started again is not running, though the last one still answers the SPOA listener (issue #4805). `GetSPOAStatus`
counts those answers; `spoa`'s counters start at zero with the next bouncer.

### GetTemporaryUnlocks

Privileged; read-only. Issue #3977 (owner, 2026-11-27): Core's set is the Alerts page's source of truth. The page reads it
to show the unlocked domains and to build the set its next Lock or Unlock sends.

| Params | Reply |
| --- | --- |
| `{}` | `{"unlocks": [{"domain": "example.com", "type": "DNSBL", "expires": 1900000300, "lock": true}, ...]}` |

The unlocks are the current `dnsbl/manifest`'s `unlock` and `lock` rows whose `expires` is after Core's clock, in the
manifest's row order (the locks, then the unlocks, each in domain order), with `"lock": true` on a lock (absent on an unlock); `[]`
when the store holds no manifest.
Without `--resource-dir` the method answers `unavailable`.

### SetTemporaryIPUnlocks

Privileged; mutating. Issue #1508 (owner, 2026-12-14): Core is the only writer of temporary IP unlocks, the Alerts page's
Unlock and Lock of an IP. The page sends the whole set it wants, as for [SetTemporaryUnlocks](#settemporaryunlocks).

| Params | Reply |
| --- | --- |
| `{"requestId": "...", "unlocks": [{"address": "203.0.113.5", "table": "pfB_Feed_v4", "expires": 1900000300}], "exempt": ["198.51.100.7"]}` | `{}`, or `{"queued": true}` |

- An unlock lifts the block of its `address` in every Deny table whose set holds it through a feed, DNSBLIP included (a set
  whose `listClass` is `deny`, the Deny aggregate included), and in `table`, the one whose alert it was unlocked from (issue
  #4716). A table that also holds the address through GeoIP (a continent; a country or an AS number that is an entry of a group opens as a feed does) or a Custom List (the files its
  metadata `kept` names) keeps blocking it. With deduplication on, an entry an earlier feed also holds is
  that feed's, for both, if its action blocks at least the same directions (issue #5119). `table` matters for a Native one: the
  user's rules decide what a Native table does, so no other Native table is changed, nor a Permit or Match one. In each table the range that holds the address is split on its own.
- Each `address` is one host address, without a zone and not IPv4-mapped, named once for a `table`; `table` is a pfBlockerNG
  table of the address's family. Several rows may name one address from several tables: the end of one leaves out the tables
  another still covers. `expires` is required: Unix seconds, more than 0 and at most a day ahead. An unlock whose `expires` is not
  after Core's clock has ended (often between the page's Get and its Set) and is dropped, as if the Set did not name it, also
  one Core does not hold: once its undo has run, Core cannot tell it from one it never held (issue #5813). The reply does not say so: a Set
  of ended unlocks alone is carried out as an empty one, which locks every address, and is answered as one. `GetTemporaryIPUnlocks` names
  what is unlocked. Leading and trailing whitespace is dropped. A row outside
  these rules is `invalid_argument` with a field error, and nothing changes. `unlocks` and `exempt` hold at most 4096
  entries each; more is `invalid_argument` naming the field.
- A new unlock of an address neither the table's set nor a Deny set (as Core last built them) holds is refused with `conflict`
  ("... is not currently blocked by ...", `reasonCode` `ip_unlock_not_blocked`), #1470, and so is one whose own `table` holds the address through GeoIP or a Custom
  List ("an Unlock covers the entries of feeds only ...", `ip_unlock_kept` when it is the only failure), before Core keeps anything: a request Core refuses leaves a queued one
  as it was. An unlock Core holds, or one of the queued request, is refused for that second reason alone, and only when the request gives it a later
  `expires` than the held and the queued one have (issue #5811); with the same or an earlier one it is taken.
- Core keeps the request in `ip-unlocks.pending` in `--state-dir` (synced to disk) first, then carries it out under the
  Update gate. Each new unlock is recorded in the temporary-actions ledger, with its one scheduled undo, and stored in the
  `ip-holes` resource before the Outpost's `iphole` job takes the address out of each live table and the table's alias
  file, so a Core that stops in between still puts it back. An unlock the set no longer names is put back by the `iphole`
  job into each table whose set still covers the address, then dropped; several of one address that end together put it back
  into each table once (issue #5812). One whose put-back fails stays held, so its undo
  puts the address back at its expiry, and the rest of the request is still carried out. A request
  that gives the unlock another `expires` has it punched again, as some of its tables may have the address back (issue #5811). A failed put-back of an unlock
  that has already expired is left to its undo, which the ledger retries: it is logged, not reported in the reply, and another unlock of the address that ends
  in the request puts the address back itself into those of the tables that it covers too. Which
  unlocks to punch is worked out under the gate, against the unlocks Core holds then, so a request sent while an earlier
  one is still putting the same address back still punches it. An address in `exempt` (an Exempt group or a permit now
  covers it) is dropped without being put back. A Core that stops runs no further job and keeps the request for its next
  start.
- The reply waits at most 3 s for the jobs, well within the page's own wait; past that it is `{"queued": true}` and Core
  still carries the request out. While an Update, the recording of its result, or another holder of the Update lock
  (the log trim, `ClearFeedData`) has it, the reply is `{"queued": true}` and Core tries the request again as soon as the lock is
  given back, after an Update that was waiting to start; it is also retried with the ledger's backoff (5 s doubling to 1 min), for a worker an earlier Core left running, whose end this Core
  does not see. While another pass holds the feed-pass lock (job exit status 75) it is queued too, and retried with that
  backoff, and so is one that finds no Outpost at `--jobs-socket`: that job changed nothing either. Core logs why
  once for each request it queues so. A kept request is carried out after a restart.
- A punch done once is done: the job exits 0 for an address already out of the table and its alias file, and puts the
  live table back as it was, entry for entry, when it cannot write the alias file. A table with no alias file has only its
  live table changed. On nftables a table with no set file is left as it is, and a punch whose file cannot be written fails
  without its own put-back: Core's restore refills the set from the file, at once when no table was punched, else when the
  unlock ends. Until then the set stays punched while its file holds the address, so a load by the platform blocks it again
  ([the iphole job](nft-outpost.md#the-iphole-job)).
  A restore adds the address alone, beside what a punch left of its containing entry; that alias file
  no longer matches the Outpost's cursor, so the next apply of the table fetches the full body and replaces the table. When the punch of some tables fails, the
  others stay unlocked and the unlock stays held until its end; the next Update leaves the address out of the failed ones too.
  A request that gives such an unlock another `expires` that Core takes (above), as the page's Unlock of the address does, has it punched again in each table, and answers `unavailable` while one still fails
  (issue #5811). One that sends it back as Core holds it, as the page does for each address it does not change, asks no job for it. Core keeps in memory which unlocks these are, and those whose put-back failed: after a restart, such a request is answered as carried out.
  When every punch fails, Core has the Outpost put the
  address back at once and drops the unlock; one the job refused before it acted (exit status 2) is dropped; one whose
  put-back fails too stays held, so its undo puts the address back at its expiry. The reply is then `unavailable` with the
  job's reason, and the request is not tried again. An Outpost at `--jobs-socket` that dies before it accepts a job's
  connection ends that job as exit status 126, which Core cannot tell from a job that died halfway. When every punch failed so and the put-back cannot reach the
  Outpost, the request stays queued and is tried again; when the put-back fails for another reason, the unlock stays held without
  a punch, and its address stays blocked until the next Update, which leaves it out, or until a request that gives it another `expires` has it punched.
- Every Update keeps each unexpired unlock out of every Deny set and its table's set (`ip-set/...` metadata `unlocked` names the
  addresses carved out), also a set that gets the address during the unlock, unless GeoIP or a Custom List of the set holds it. At `expires` the ledger's undo puts the address
  back, once, into each of those tables whose set still covers it, also one GeoIP or a Custom List holds it in by then; one that fails does not stop the others, and the undo is
  retried with backoff. The address's other unlocks that have ended by then end with it, so each table gets the address back once (issue
  #5812); one whose put-back fails stays held for its own undo.
- **An Update can end an unlock early** (issue #5811). When an Update has ended, whatever its result, and when Core starts, Core checks each
  unlock it holds, and each one of a request queued behind the Update, against the sets as last built. One ends when GeoIP or a Custom List
  holds its address in every table that holds it, of its own `table` and the Deny tables: it lifts nothing any more. It ends as if a
  request left it out: the `iphole` job puts the address back into each table whose set covers it, and Core drops the unlock; a new one of
  a request is not carried out, which Core logs. An unlock that still lifts a block in one of those tables stays, also when its own `table`
  blocks the address again, and so does one whose address none of them holds, as a feed can bring it back, and one Core cannot check because a set does
  not read (logged). A put-back that finds an Update running, the Outpost busy, or no Outpost is tried again with the ledger's backoff; one that fails
  otherwise is logged, not reported in the reply, and the unlock stays held until the check after the next Update, or its end. Until the check has run, `GetTemporaryIPUnlocks` still names
  the unlock. Core logs each unlock it ends so. A request that comes once Core has ended an unlock, and
  names it, is refused with `conflict` when a new unlock of that address would be, unless a queued request names it too. When the unlock ends only after Core took the request, the request is carried out without it: Core logs that, and
  the answer is `conflict` only when the request gives that unlock a later `expires` than Core still holds then. It is `conflict` also when an address could not be punched
  or restored in the same request, and the message names both. A request answered `{"queued": true}` gets no such answer, only the log. Without an unlock the check reads `ip-holes` alone.

### GetTemporaryIPUnlocks

Privileged; read-only. The Alerts page reads it to show the unlocked addresses and to build the set its next Lock or
Unlock sends.

| Params | Reply |
| --- | --- |
| `{}` | `{"unlocks": [{"address": "203.0.113.5", "table": "pfB_Feed_v4", "expires": 1900000300}], "queued": true, "denyTables": ["pfB_Feed_v4"]}` |

The unlocks are those of a queued Set, with `"queued": true`, also one an Update ended early that the Set still names, else those Core holds;
only unexpired ones ([SetTemporaryIPUnlocks](#settemporaryipunlocks)).
`denyTables` (absent when there is none) names the Deny tables of both families, which every unlock of an address of the
family covers besides its own `table`, each as far as its feeds hold the address.

### Update command

`--update-cmd PATH` names the program an independent worker runs for each admitted Update; the path comes only from the flag. On pfSense it is `outpost:apply`, the Outpost's [apply job](#outpost-jobs). Core refuses to start (exit status 2, a line naming the flag) when it is not valid UTF-8 or holds a control character, and when it is given without `--update-loop` (issue #3977: the Outpost serves no version 1 request). In production the program is the Outpost apply, run by the [Core Updater loop](#the-core-updater-loop) with a [version 2](#update-command-version-2) request. Only Core's test binary runs the program without the loop (program mode), with the version 1 request below, through a fake program.
The worker receives this request on stdin and reports progress and results as follows:

- **stdin:** one JSON object, `{"version": 1, "trigger": "scheduled|manual|apply|retry", "scope": "ip|dnsbl|both",
  "force": "none|parse|download|both", "reach": "feeds|all", "feeds": [ids], "extras": ["extra:dcc", "extra:bl"], "lifecycle": "install", "pkgOp":
  "install|upgrade|reinstall|delete"}`. `force` is the forced parts of `StartUpdate`, `both` for a parse and a download, and `reach` is there only when the
  forced download takes all feeds (`feeds`) or the Extras too (`all`). `reach`, `feeds`, `extras`, `lifecycle` and `pkgOp` are left out when empty, and the last two
  are what `StartUpdate` was given; a feed id is the schedule's (`ipv4:<header>_v4`, `ipv6:<header>_v6`, `dnsbl:<header>`). A `scheduled` or `retry`
  Update names what to run; a `manual` one runs its scope. `lifecycle` is only
  `install` and `pkgOp` only `install`, `upgrade`, `reinstall` or `delete`; absent or `null` is none, and any other value or
  type refuses the request (exit 2, nothing runs), as an unknown field does. Every hook the Update fires gets
  `PFB_POST_INSTALL=1` with `lifecycle` `install` (else `0`), and `PFB_PKG_OP` set to `pkgOp`; without `pkgOp` it is read from
  a `pkg` ancestor process, as outside an Update. The requests Core writes are pinned on both
  sides by `tests/core/fixtures/update_request_v1.json`.
- **stdout and stderr:** the per-Update transcript, `update.log` in `--state-dir`: a regular file, never a pipe. `GetUpdate`
  reads this file; the browser never tails the rotating main log. There is no whole-transcript cap or trimming. For PHP hook and
  per-list script invocations, the transcript includes the first 1,048,576 combined stdout/stderr bytes and one notice only
  when an additional byte exists; the remaining captured bytes are appended once to the main log. The allowance resets for
  each invocation. Ordinary progress and later scripts remain visible; Go FeedPhase output is unchanged by this PHP-only rule.
  A Core restart does not truncate the transcript; completion retains it until a later admitted Update replaces the pathname.
  Admission succeeds before replacement, and descriptors opened before replacement remain attached to the old inode; they
  cannot write into the new transcript.
- **fd 3:** the worker's durable `update.log.result` file: result lines, each one JSON object `{"version": 1, "outcomes": {id:
  "success"|"retry-cap-reached"}, "attempted": [ids], "geoipReady": bool, "checked": [ids]}` and a newline, every field but `version` optional. The
  program writes each outcome as it finishes. Complete lines are preserved for recovery; if the final unterminated line is invalid,
  that line is dropped and the Update fails while earlier complete lines remain settleable. Any malformed complete line or more than
  1 MiB in all fails validation without a usable result. `retry-cap-reached` completes the item's reserved occurrence without a
  successful check: a feed past its retry cap (but a `geoip` feed), or without its credential set or its pre-script, a feed whose check found that it needs a download, which its
  source then did not give in full, a due `extra:dcc` that succeeded without asking the provider of the country data, and a due `extra:bl` that succeeded without
  the archive of a selected provider or its answer that it had not changed. `checked` names the items whose source the Update asked and got all of, or that had not changed, whatever its trigger: it sets the time of
  their last successful check and completes no occurrence, so one that is due stays due (issue #5886). The
  result file remains after the run and is replaced by the next admission.
- **Exit status:** 0 is success. A non-zero exit fails the Update, and a valid result it wrote still counts. **75** means the
  program deferred the Update (a lock held, the schedule switched off): the Update ends with the result `skipped`, not
  `failed`, of what the program wrote on fd 3 only `checked` is recorded (no outcome, no attempt, no GeoIP readiness), and the
  reserved occurrences stay pending for the next quarter hour. A skipped Update replaces the previous transcript like any other, and its
  own transcript holds what the program printed before it deferred.
- **Worker lifetime and bounds:** Core admits one Update under the private `update.log.lock` flock, then the independent worker
  owns the transaction, command and receipt. Stopping or losing Core does not signal the worker or its program; a restarted Core
  observes the busy lock or reconciles the terminal receipt at startup and before `GetUpdate`. There is no whole-Update timeout or
  Core-owned process-group kill. Downloads and scripts keep their operation-level bounds; a worker killed before completion is
  recovered as failed from its complete result lines, never relaunched.

- **Scheduled maintenance.** With `--maintenance-cmd PATH`, each quarter-hour boundary admits a separate maintenance worker; a busy lane skips rather than queues.
  Core reads [`maintenance`](#projection-maintenance) again before each decision and runs the worker only while `enabled` is true and `scheduledWorkDisabled` is false (while it is true, that read takes in nothing else: a change waits for the next full read, such as that of `SettingsChanged` or of an Update that was asked for, issue #6327);
  it logs one line when the lane flips between running and skipping, and a failed read keeps the values read last (logged once per outage). The program is run with no arguments.
  It uses `maintenance.log` and its own `maintenance.log.lock`, `.request`, `.result` and `.status` receipts, never the Update lease or `Scheduler.Done`.
  Core shutdown ends observation but the worker keeps its lock and can finish; a restarted Core cannot start a duplicate. Update and maintenance use different locks and can overlap.
  Exit status 75 and `ErrRunning` are benign skips of a program that defers itself; other failures are logged. Maintenance has no whole-program timeout; bounds belong to the invoked operations.
- **Timed lanes.** Core, not the Outpost, decides when each program is due, from `maintenance` in memory or, at a day change, read again.
  With `--metrics-cmd PATH`, Core starts PATH with no arguments at every Unix minute boundary while `enabled` and `metricsExport` are true; `scheduledWorkDisabled` does not stop it, and a minute boundary never reads the backend.
  With `--counters-cmd PATH`, at each boundary that falls on a later local date (in the `--zoneinfo` zone) than the previous boundary, Core reads `maintenance` again and starts PATH with the verbs due as arguments, `clearip` when `clearIpCounters` is `daily` (or `weekly` on a Sunday), then `cleardnsbl` likewise; none due starts nothing. It ignores `enabled` and `scheduledWorkDisabled`, but while the latter is true a day change, like a quarter hour, takes in no other change of the settings (issue #6327).
  Without `--counters-cmd`, a Core with `--db-dir` and without `--dns-only` makes the same decision and clears its own DNSBL statistics when `cleardnsbl` is due. When `clearip` is due it logs that no program clears the IP counters, and leaves the time of the last IP clear as it was (issue #5091).
  A day-change read that fails keeps the values read last (logged once per outage), and a Core stopped during it starts nothing after it.
  Core logs one line when the metrics lane flips between starting and skipping its runs, and at each day change the counter verbs it starts, or that none is due: one line, or two when, without `--counters-cmd`, both are due.
  A lane whose previous run is still alive skips the boundary rather than queueing it. Core only starts and observes: it never signals the program, a Core stop leaves a running one alone, and its output is discarded.
  A failure to start or a non-zero exit is logged once per outage, as is settings that cannot be read, in which case nothing starts. The bound of a run belongs to the program Core is given.

The scheduler records the result in `schedule_state.json` (0600, `{"schema": 1, "items": {...}}`, replaced atomically), either
when the worker reports completion or when a later Core reconciles its receipt: each feed's outcome, the attempted ids that stay
pending, and the GeoIP readiness the program saw (`true` until the first report). The Extras plan uses the last readiness reported.
The cutover imports configuration only, so a Core that finds no state file starts empty.

**Stopping.** TERM or INT stops scheduling and ends Core's Update observation; it does not signal an admitted worker or its program.
The worker retains its lock, log and receipt until its transaction completes. A new Core observes a live worker or reconciles its
terminal receipt; it does not relaunch the same transaction.

### The Core Updater loop

Issue #4038, spec `docs/specs/go-updater-pipeline.md` section 3. With `--update-loop`, which needs `--update-cmd`, each
admitted Update runs the Core Updater loop in its worker. The rc script always passes the flag (issue #3977).

- **Paths.** Core copies its path flags into the worker's request as a `loop` object: `settingsCmd`
  (`--settings-backend-cmd`), `settingsFile` (`--settings-file`; neither means `settings.json` in `--state-dir`), `resourceDir`, `scriptDirs`,
  `rsyncBin`, `mainLog` (`--main-log PATH`, Core's main log, which needs
  `--update-loop` and `--log-dir`), `dbDir` (`--db-dir`, the package's database folder), `geoipShareDir` (`--geoip-dir`, the GeoIP
  share), `ccDir` (`--cc-dir`, its country folder; absent: `cc` in the share), `logDir` (`--log-dir`; absent: the loop's
  logs go to [Core's output](#logs-in-the-services-output)), `shareDir` (Core's share, the PSL and the SafeSearch lists Core ships: `share` beside the `bin` folder Core runs from, which no flag names, #4454), `asnTable`
  (`--asn-table`), `hookDir` (`--hook-dir`, the folder of the [Starlark hooks](#starlark-hooks)), `zoneinfo` (`--zoneinfo`) and the user agent (`--user-agent`). Settings never go there. A path must be absolute, clean, valid UTF-8 and free of control characters; an empty
  single path means none, an empty list item is refused. With the switch on, Core refuses to start (exit status 2, a line
  naming the flag) when a flag, `--settings-backend-cmd` among them, gives such a path. An Update whose loop holds one is
  refused at admission, before the schedule occurrence is committed or `update.log` is replaced, and the worker refuses a
  request whose `loop` has an unknown member or such a path. Only the request carries `loop`: the status the worker
  publishes never does, so a Core that does not know the member still reads it.
- **Snapshot.** Once it has completed the ownership handshake with Core and holds `update.log.lock`, the worker reads the
  settings backend once itself (the Core API's own read before the launch stays) and keeps the settings and
  `platform.pendingToken` in memory only. A backend that fails, does not answer within its read timeout, answers revision
  0, or holds no initialized settings fails the Update before any later stage. A `scheduled` Update ends `skipped` when
  `ingest.scheduledWorkDisabled` is true, as for exit status 75; other triggers run. While `ingest.packageDisabled` is
  true (issue #4563), every Update but an `apply` ends `skipped` the same way. An `apply`, which a save that turns the
  package off starts, builds nothing and runs the apply at once, with no `ip-set`,
  `ip-aggregate` or `geo-catalog` resource and no removal: the Outpost takes the package down (its rules, and the pfB
  tables its teardown removes), and the store keeps its resources. The feeds pending stay pending until the package is on again. While the switch is off, Core's quarter hour reads
  the settings backend again and starts nothing but an `apply` Update, and that only while `platform.pendingApply` is
  true, the settings file's `pendingToken` waits, or an earlier apply failed, and `ingest.scheduledWorkDisabled` is false: the save that turned the package off could not start its own
  (`conflict`) and [none started when the running Update ended](#update-and-schedule). A package resync of a switched-off package (an install or upgrade) asks for an `apply` too, with its
  lifecycle: its apply, not a skipped `manual` Update, settles the change the resync marks pending (an apply that fails or
  is deferred leaves it pending).
- **Output.** The loop writes its lines to `update.log` and, with `--main-log`, appends them to the main log too; without `--log-dir`
  they go to [Core's output](#logs-in-the-services-output) instead of the main log. A stage
  that fails writes one line, sanitized as program output is (control characters, TAB and LF escaped) and cut to 300
  bytes of reason; the same text is the receipt's failure. A missing main log is created as the PHP logger creates it:
  mode 0666 less the umask. A main log that is a symbolic link, not a regular file (a FIFO is refused without waiting
  for a reader) or a file with more than one hard link fails the Update before the snapshot.
- **Stages.** The stages of the spec's section 3 run in order (issue #4038), but for the Update of a switched-off package
  (see the snapshot above). An Update whose loop lacks `resourceDir`,
  `dbDir`, `geoipShareDir` or `shareDir` fails when it reaches the work list, before any stage publishes. Feed outcomes are written
  to `update.log.result` in the version 1 shape as each feed finishes; the Extras line also carries `attempted` and
  `"geoipReady": true`. The `--update-cmd` program is the Outpost apply: it runs once, with a version 2 request on stdin
  and `update.log.apply` as its fd 3, read with the
  version 2 rules. An Update the work list finds nothing due for runs the apply only while
  the store holds an `ip-set`, `ip-aggregate` or `geo-catalog` generation, or a removal, that no apply which ran to its end
  (exit status 0) was requested to load: `updater.json` records each such request, so an id the apply refuses is not
  requested again until it changes. The request lists what the store holds, so such an Update applies what an earlier
  one published. A narrow scope runs none of the other side's stages but one: an `ip` Update builds and publishes nothing
  of DNSBL; a `dnsbl` Update parses no IP feed and builds no continent set, but publishes DNSBLIP's sets
  (`ip-set/DNSBLIP/*`), and only those, built from the lists its DNSBL build wrote alone: with a deny action opened for the Exempt groups,
  but deduplicated against no IP group's or continent's list, since none of their sets is applied with them, until the
  next Update of scope `ip` or `both`. Its request lists them alone (issue #4564).
  What its apply was requested to load is recorded beside what the other applies were. The `pre` hook fires
  only when a pass runs. Exit status 75 of the apply makes the Update `skipped`, 2 fails it; what an apply that failed
  otherwise reported is settled before the Update fails. The pending token handed to the apply is the Core Updater's own
  snapshot's, as the settings read gave it, and only an Update of scope `both` hands one:
  only that builds all of a pending change of that snapshot. A one-scope
  `manual` Update hands none, and its apply settles nothing and moves no HA apply record (issue #4621); nor does that of an Update of scope `both` that hands none, or the token of an earlier change, while
  a change waits. The change stays pending for the next Update that takes it. The apply replaces a pending-changes marker that holds no valid token with a
  fresh mark and files `pending_token_invalid` (#4263), so such a marker cannot fail every Update. The Core Updater's own state is
  `updater.json` in the state directory: the last request as above (`requested`, each id and the generation the apply was
  asked to load; `requestedRemoved`, each removal), and the feeds left pending (`pendingFeeds`), which keep, until an Update's settle succeeds, the earlier
  ones and every feed that Update ran, the token of the settings file applied last, unless an Update since began to build another file's lists or found the package switched off by it (`appliedToken`, issue #5713), the retry cap's ledger (`failures`, each feed's failed downloads on the local
  day `failuresDay`), the feeds that [a missing download](#a-missing-download) tries no more that day (`unmade`), and what [GetMetrics](#getmetrics) reads: `lastStart`, `lastEnd` and `openFailures` (De-Duplication reads the tables among them, issue #5214), and what [GetUpdateFailures](#getupdatefailures) answers: `openWork`. `geoip.update` is consumed only
  once the settle succeeded, and only when no country failed or was out of scope. The first loop run
  moves the PHP pass's DNSBL downloads from `dnsblorig` into `dnsbl` under `dbDir` (`update/dnsblorig.go`).
  The last stage, after the settle, is Kill States (`killStates` of [`policy/ip`](#projection-policyip)): it asks the Outpost to end the
  connections of listed addresses, waits for at most two minutes under the Update lock, and fails no Update.
- **Lock.** In loop mode the worker itself holds the Update lock, and no process it starts inherits it, with two exceptions on
  purpose: the apply's holder (`--update-hold`) while the apply runs, and each hook's process, the stand-in ("Outpost jobs") or the
  child of a [Starlark hook](#starlark-hooks), which keeps it until the hook's own process exits, so a worker killed during a hook
  admits no next Update while the hook still runs; a Starlark hook's child dies with the worker. The stand-in gives the hook job no lock, so a service the hook leaves running never holds it; it passes TERM on to the hook, and
  the hook dies with the stand-in. The worker's rsync dies with the
  worker. Two departures stay: a killed worker's settings adapter call is left to finish, and a pre-script
  that its watchdog is ending may outlive the lock for the watchdog's TERM grace (issue #4038, sub-slice 9j-2, #4226).

### Update command, version 2

Version 2 is the contract of the Outpost apply (issue #4037; spec `docs/specs/go-updater-pipeline.md` section 8). The
update command hands a request of version 2 to the Outpost apply (`pfb_outpost_apply()` in `pfblockerng_extra.inc`;
`docs/misc/architecture-notes.md` "The Outpost apply"), which validates it and writes the result line
(`pfb_core_update_v2_request()`, `pfb_core_update_v2_result()`); a request of any other version is refused (exit 2,
nothing run, no result; issue #3977). The apply writes one result line, at its end. The contract is frozen in
`tests/core/fixtures/apply_contract_v2.json`, which `tests/php/CoreUpdateV2ContractTest.php` runs and #4038 runs from Go.

The invocation is the one above: the same `--update-cmd`, stdin and stdout as regular files, the result lines on fd 3, and the
same meaning of the exit status (0 success, 75 deferred, 2 a refused request, anything else failure).

**stdin:** one JSON object of at most 1,048,576 bytes and nothing after it but white space, nested at most seven levels deep
(the object itself is the first level). A request nested deeper is refused as "the request is not one JSON object". Of keys
that appear twice in one object, the last is read:

```json
{"version": 2, "trigger": "apply", "scope": "both", "pendingToken": "0123456789abcdef",
 "resources": [{"id": "ip-set/Abuse/ipv4", "generation": "42", "action": "deny", "direction": ["ingress", "egress"], "entries": 15234},
               {"id": "ip-aggregate/deny/ipv4", "generation": "17", "action": "alias_only", "entries": 90211},
               {"id": "geo-catalog", "generation": "3"}],
 "removed": ["ip-set/Old/ipv4"],
 "dnsbl": {"generation": "88", "groups": [{"name": "Ads", "entries": 120344, "changed": true}], "regexes": 12},
 "issues": [{"resource": "feed/ipv4:2f1c7a52-6c1e-4b0e-9a57-3d8e5b7f9c10", "stage": "download", "code": "curl_incomplete", "message": "..."}]}
```

The request is validated whole before anything runs. Anything it does not understand refuses it: the program logs the reason,
writes no result and exits 2. A field that is `null` is absent; an unknown field, at any level, is refused.

| Field | Rule |
|---|---|
| `version` | the integer `2` |
| `trigger` | required: `scheduled`, `manual`, `apply` or `retry` |
| `scope` | `ip`, `dnsbl` or `both`; `both` when absent |
| `pendingToken` | 1 to 64 printable ASCII characters other than the space; compared and stored, never parsed |
| `settings` | a string of base64 characters: `platform.applySettings` of the settings read the Update began with, which the apply uses in place of the current settings (issue #5990); without it the apply uses the current ones. pfSense's alone: the nftables Outpost ignores it |
| `lifecycle` | `{"lifecycle": "install", "pkgOp": ...}` with `pkgOp` absent or one of `install`, `upgrade`, `reinstall`, `delete`; absent by default. The install lifecycle a package resync recorded, which any Update but a `manual` one carries (issue #4599): the apply removes the record it equals |
| `reload` | a boolean; `false` when absent. `true` asks for the firewall reload an earlier apply reported not launched: the apply takes the path with a rule change and launches the reload, though config.xml's rules compare equal (issue #4598) |
| `resources` | a list of resources (below) |
| `removed` | a list of the ids whose resources left the configuration |
| `dnsbl` | `{"generation", "groups", "regexes"}`: `groups` a list of at most 4,096 `{"name", "entries", "changed"}`, a name of 1 to 128 letters, digits and underscores, each once. `regexes`, a non-negative integer, is the count of the regular expressions in the DNSBL snapshot this Update wrote, counted as `GetDNSStatus` counts `dnsbl.regex`; it is absent when the Update wrote none. Unless pfB-DNS starts during the apply, it loads that snapshot only when the Update ends, so `GetDNSStatus` still gives the previous one's count until then (issue #5667) |
| `issues` | a list of at most 4,096 `{"resource", "stage", "code", "message"}`; a `credential_missing` one also has `credential`, `{"set", "fields"}`: the set's id and its fields without a usable value, `[]` when the node has no such set. The Outpost writes the notice from them: one per set, and another only for a field not named yet. A Group Policy with a `policy_group_missing` one, resource `policy/<id>`, does not count in the DNSBL statistics (issue #5821) |

`resources` and `removed` hold at most 2,048 ids together, so that the report of every request accepted fits one result line
(below). `scope` does not constrain what the request lists (`scope: "dnsbl"` with an `ip-set` is accepted): the validator
checks the request's shape, and the apply honours `scope` when it acts: `dnsbl` acts on DNSBLIP's sets
(`ip-set/DNSBLIP/*`) alone (issue #4564). Each of `resources` and `removed` is still
refused over 4,096 entries with `<list> holds more than 4096 entries`, a check that runs before the combined bound.

For every Update of scope `both`, whatever its trigger, Core writes `pendingToken` as the settings read gave it (`platform.pendingToken`) and does not validate it. It leaves the token out of a Reload that may not have built the change ([above](#the-core-updater-loop), issue #5831): pfSense's apply of a `manual` Update without a token settles nothing while its marker is pending. The apply reads
a value outside the rule above as no token, so the request is not refused for it (issue #4263, owner 2026-11-23). When the pending-changes
marker still holds such a token, the apply replaces it by a fresh mark (what was pending stays pending, for the next apply
to settle) and files the issue `pending-marker` `apply`
`pending_token_invalid` with Core's issues: a notice, and a status entry until the next apply. An empty marker is a mark to
version, not a bad token.

- **A resource** is `{"id", "generation", "action", "direction", "entries"}`. The `id` is a [resource id](#resources) the
  apply handles: an `ip-set`, an `ip-aggregate` or the `geo-catalog`, never a `dnsbl/*` id (pfB-DNS fetches those). Each
  id appears once across `resources` and `removed`. The `geo-catalog` takes only its `id` and `generation`.
- **A generation** is a string of 1 to 20 ASCII decimal digits, leading zeros included, whose value fits an unsigned 64-bit
  integer; it is kept as the string it is (`"007"` stays `"007"`).
- **`action`** is `deny`, `permit`, `match` or `alias_only`; every `ip-aggregate` is `alias_only`. **`direction`** is a
  non-empty list of `ingress` and `egress`, each once, for an `ip-set` whose action is not `alias_only`, and absent
  otherwise. **`entries`** is a non-negative integer of at most 9223372036854775807 (2^63-1); a larger number is refused, as
  it is in a DNSBL group's `entries`.
- **An alias.** Each `ip-set` and `ip-aggregate` id maps to the alias the apply loads: `ip-set/<group>/ipv4` (or `ipv6`) is
  `pfB_<group>_v4` (or `_v6`), and `ip-aggregate/<class>/<family>` is the ADR-11 alias `pfB_<Class>_Aggregated_v4|_v6` of
  the class `deny`, `permit`, `match` or `native` (lower case in the id). An alias is at most 31 characters, the longest
  name pf takes for a table (a group of at most 24 characters), and the eight aggregate aliases are reserved: an `ip-set`
  whose alias would be one of them (`ip-set/Deny_Aggregated/ipv4`) maps to no alias. An id that maps to no alias (another
  class, a group with `-`, a group too long, a reserved name) refuses the request. Distinct ids therefore never share an
  alias. The id is never used as a path or a table name; the alias is.
- **An issue's** `resource` and `code` are strings of 1 to 256 printable ASCII characters (bytes 0x20 to 0x7E): any other
  byte, a non-ASCII character included, refuses the request, so no Unicode version can make the two sides disagree.
  Its `stage` is one of the sync-status ledger's:
  `download`, `script`, `parse`, `dedup` or `apply`. Its `message` is any string, kept as bounded text: invalid UTF-8 is
  replaced, each run of control characters and line or paragraph separators becomes one space (so the lines of a tool's
  error output stay apart as words), every other `\p{C}` character is removed, the surrounding white space is trimmed, the
  text is cut to at most 1,024 bytes, never inside a character, and trimmed again. Markup in it stays as it is, for the page
  that shows it to escape.

**fd 3:** result lines, each one JSON object and a newline, in printable ASCII; the apply writes one, at its end (an id it names
on no line stays pending, so a crash part way loses only the report; spec §8.4, amendment of 2026-11-26). The fields
appear in this order; a field is left out when the apply has nothing to say in it, and `version` is always present:

```json
{"version": 2, "applied": {"ip-set/Abuse/ipv4": "42"}, "removed": ["ip-set/Old/ipv4"], "changedAliases": ["pfB_Abuse_v4"],
 "ipChanged": true, "dnsblChanged": false, "reloadLaunched": true,
 "failed": [{"id": "ip-set/Big/ipv4", "stage": "apply", "message": "pfctl: table limit"}]}
```

| Field | Meaning |
|---|---|
| `applied` | each resource applied, its id mapped to the generation string the request gave |
| `removed` | each removal applied, the ids as the request gave them |
| `changedAliases` | the alias of every table (on nftables, set) the apply replaced or refilled with success: the `post` hook's `PFB_CHANGED_IP_ALIASES` |
| `ipChanged` | the `post` hook's `PFB_IP_CHANGED`: the firewall's rules changed, on every platform (#5113). On pfSense, the apply needed a filter reload; on nftables, where the platform owns the rules, a new set was loaded, a set was removed, or `reload: true` asked for the refill of every set (not in a `dnsbl` Update). New contents alone leave it `false`: they are in `changedAliases` |
| `dnsblChanged` | the `post` hook's `PFB_DNSBL_CHANGED` |
| `reloadLaunched` | written only when a filter reload was needed: whether it was launched. `false` fails every resource the apply would report applied, and Core owes the reload: its next request carries `reload: true` until an apply that succeeded launched one (issue #4598) |
| `failed` | `{"id", "stage", "message"}` per resource not applied, `stage` being `fetch` or `apply`, the message bounded as an issue's is, except that its 1,024 bytes are counted as written on the line, JSON escapes included |

Every id on a result line is one a request may hold: the `geo-catalog`, or an id that maps to an alias. A `changedAliases`
entry is a pfBlockerNG alias name: `pfB_` and letters, digits and underscores, at most 31 characters. `applied`, `removed`
and `failed` name at most 2,048 ids together, each id once across the three, and `changedAliases` at most 2,048 aliases,
each once. Each of `applied`, `removed` and `failed` is still refused over 4,096 entries the same way, before their
combined bound of 2,048 ids; `changedAliases` is refused over 2,048 with `changedAliases holds more than 2048 entries`.

A result line is at most 524,288 bytes, its newline included: half of the 1 MiB Core reads back from fd 3 in all, so the
lines of one Update leave room for each other. When a line would be longer, every `failed` message longer than
`left out to fit the result line` (31 bytes, as written) becomes that text, and a shorter one is kept, so shortening never
lengthens a line; nothing else is ever shortened or left out. With the bounds above, the report of every request accepted
fits: the longest, every one of 2,048 ids of 36 bytes failed and every alias of 31 characters changed, is 286,826 bytes
once shortened. A report beyond the bounds is refused, and no line is written for it.

Core reads the result file whole and holds the apply (#4037, slice 8e) to three rules of the file, beyond those of each line:

- an id is named on one result line only, across the whole file: an id on two lines (applied on one and failed on another,
  or applied twice) refuses the result;
- `changedAliases` names only aliases of ids the request holds, in `resources` or in `removed`: any other alias refuses the
  result;
- the file as a whole stays within 1 MiB. When it is longer, Core keeps the complete lines inside the first 1 MiB and reports
  the rest as cut: what those lines report is settled, and the ids they do not name stay pending. When the line that crosses
  the 1 MiB bound is itself over the line bound, the whole result is refused instead;
- a line is empty or holds only spaces (Core skips it), or is one object: a tab, a carriage return or any other byte
  outside printable ASCII refuses the result.

A line Core refuses (another version, an unknown field, an id outside the request, a failure message holding a control
character or a line or paragraph separator, a line over the line bound) refuses the whole result. One exception: the
unterminated last line of a file within 1 MiB that the apply's death cut short. That is a line shorter than the line bound,
of printable ASCII, that opens an object and ends before the object does. Then the lines before it count. An unterminated
last line that is complete, malformed or followed by other data is refused like any other line.

Core owns every retry of the apply (issue #4598, owner 2026-12-11). The apply reports each resource's outcome, including a
table it could not remove or re-block, and keeps no retry state: a failed apply marks nothing pending and sets no due flag.
Core records an apply owed after any apply that failed (a non-zero exit other than 2 and 75, a signal or an unreadable
result), and while one is owed its scheduler asks for an `apply` Update on a quarter hour with nothing due and
scheduled work on; that Update builds the DNSBL data and applies the store again under the Update lock. A
scheduled or retry Update does so too, beside the work that is due ([a waiting change](#a-waiting-change)). An
`apply` that parses feeds again after a changed setting (issue #5909) records the debt before it parses the first, and so does any other Update that does: whatever then ends
it, a crash, a deferral and a refused request included, a later apply loads their new lists. In an
apply an unchanged table whose `ip/<alias>/apply` ledger entry is open is replaced from its mirror. The debt is paid by an
apply of both scopes that succeeded, so after a one-scope Update that recorded it the `apply` Update is still asked for. An owed reload is paid by any apply that launched one. A failed apply that
wrote no result line, or one Core cannot read whole, owes the firewall reload too: it may have needed one it did not launch.

Besides the pending feeds, an `apply` Update, as a `scheduled` one, makes each country, AS number and Blacklist category of an enabled group again whose
data is new since it was made, or that was never made of it (issues #5500 and #5555). Core tells new data by its file, so no
marker is needed. One that fails is reported, keeps its last list, and is tried again on the next day or once the data is new again. A category of a provider that was never downloaded waits
for the first download and is no failure; one that the data of its provider has no more is a failure (`category_not_in_data`). A feed, category,
continent or whitelist the apply tried and could not build keeps its last good version and is reported, and is tried again
at its own next check or by the next Update that builds; a pending feed the apply could not start (a credential set without its
value, a folder it cannot recover) stays in `pendingFeeds`; one that was not pending is only reported. Neither asks for another apply. On pfSense the Outpost's pending
mark asks for the same `apply` Update, so nothing changes there.

### Hooks outside an Update

`pfb-core --run-hooks pre|post` runs the ADR-12 hooks of one fire point once and exits (issue #4035; spec
`docs/specs/go-updater-pipeline.md` section 5, "Hooks outside an Update"). It is for the two callers that fire hooks without an
Update, while the Core API may be stopped: the uninstall disable pass and the `runhooks` test verb of `pfblockerng.php`, both
through `pfb_core_run_hooks()` since #3977 (this machine's binary, the context on stdin, stderr appended to the main log; a
package without the binary logs that once and runs no hook).

```text
pfb-core --run-hooks pre|post --hook-dir PATH [--hook-user NAME] [--settings-backend-cmd PATH | --settings-file PATH] --state-dir DIR < context
```

- **Flags.** The same flags the daemon takes, `--hook-dir`, and `--hook-user`, which the daemon refuses. The hook rows come from the [`hooks`](#projection-hooks) projection, read once
  through the settings backend: the adapter program of `--settings-backend-cmd` or the platform's `--settings-file`, else `settings.json` in `--state-dir`, with
  the [`credentials`](#projection-credentials) a `.star` hook chooses, which it gets and hides as in an Update ([Starlark hooks](#starlark-hooks)). The fields the feeds catalog renamed come from
  [the feeds bundle](#the-feeds-bundle) in `--state-dir`, or the shipped one. Only
  those two projections are read, each on its own: another projection holding a value Core refuses, or
  one Core does not know, does not stop the run, although the daemon refuses to start on it. Nor does a `credentials` projection Core
  refuses: one line says so, and the hooks run without sets, so that one that chooses a set is skipped with its line. A state directory without
  `settings.json` is an uninitialized Core, which the daemon serves: one line is logged, no hook runs, and the status is 0.
  When the settings are read from it (neither `--settings-backend-cmd` nor `--settings-file`), a `--state-dir` that does not
  exist or is not a directory is not one: one line, which quotes the path and gives the reason,
  is logged, no hook runs, and the status is 1.
  `--hook-dir` is the absolute folder the hook files are vetted in and run from. A `.sh` or `.py` hook runs through the
  interpreter its own `#!` line names; one whose `#!` names an absolute path to nothing is logged with that path and skipped
  (#4322). A `.star` hook runs in a pfb-core child, `pfb-core --star-script --hook PATH`, which calls its `hook(ctx)` (#4365).
  When the one-shot runs as root, that child runs as the account `--hook-user` names, with its uid, its gid and no other
  group, in a session of its own, and with only `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR` and the `PFB_*` entries of the environment
  (#5107). No hook gets a descriptor the one-shot inherited. Without `--hook-user`, or with an account that does not exist or is root's, the hook is logged with the reason and skipped;
  the other hooks run. Started by any other user, the one-shot runs the hook as that user and ignores `--hook-user`. Other daemon flags are accepted and ignored. It opens no socket, takes neither `core.lock` nor the Update lock, waits for neither, and publishes nothing.
- **stdin.** Exactly one JSON object, with only these members, each optional:

  | Member | Type and values | Hook variable |
  |---|---|---|
  | `trigger` | string | `PFB_TRIGGER` |
  | `lifecycle` | `"uninstall"` | `PFB_PRE_UNINSTALL=1` (absent: `0`); `PFB_POST_INSTALL` is always `0` |
  | `pkgOp` | `"install"`, `"upgrade"`, `"reinstall"`, `"delete"` or `""` | `PFB_PKG_OP` (absent: empty) |
  | `ipChanged`, `dnsblChanged` | bool, `post` only | `PFB_IP_CHANGED`, `PFB_DNSBL_CHANGED`: `1` or `0` |
  | `changedIpAliases`, `changedDnsblGroups` | string, `post` only (the names separated by spaces) | `PFB_CHANGED_IP_ALIASES`, `PFB_CHANGED_DNSBL_GROUPS` |

  A member that is absent sets no variable, except as the table says. `PFB_WHEN` is the fire point, and `post` also gets
  `PFB_STATUS=ok`, the reserved value. A string reaches the hook as the UTF-8 text its JSON decodes to, escapes resolved, as an
  environment entry, never through a shell. A string value may not hold U+FFFD, which is also what invalid UTF-8 and a lone
  surrogate escape (`"\ud800"`) decode to; a valid surrogate pair is its character. The hook's environment is pfb-core's own
  without any `PFB_*` entry, plus the variables above, so a `PFB_*` variable of the caller never reaches a hook. The `runhooks` verb's context is `{"trigger": "manual-test"}`
  for `pre` (or the trigger argument it is given) and, for
  `post`, the trigger with `"ipChanged": false, "dnsblChanged": false, "changedIpAliases": "", "changedDnsblGroups": ""`.
- **Refusals.** A member not in the table (names are case-sensitive), a member given twice, a value of another type or outside
  its values, a `post` member for `pre`, a string holding a NUL or U+FFFD (invalid UTF-8 and a lone surrogate escape
  included), input over 16 MiB, and input that is not exactly one JSON object (empty input, `null`, an array, two objects,
  trailing data) refuse the run: nothing runs, the settings backend is not called, one line is logged, with any member name
  it gives quoted, and the exit status is 2.
- **The run.** The hook runner of the Core Updater runs the enabled rows of the fire point one after another in list order,
  with its vetting, launchers, per-hook timeouts and survivor lifetime. A hook that is skipped, fails or times out is logged
  and the next one runs. TERM, INT or HUP ends a running hook as an Update's cancellation does: no further hook starts, one
  line says the run was cancelled, and the exit status is 1. Every enabled row of the fire point not yet started counts as
  not run, a row whose script vetting would have skipped included. A hook that the same signal ends first, as one sent to
  the whole process group does (a terminal's Ctrl-C, a hangup, `kill -TERM -<pgid>`), counts as cut short: a hook that ends
  by a signal or with a status above 128 while, or within 250 ms before, the run is cancelled. Its status line is logged
  first, as for any failed hook, then the line that the run was cancelled. A hook that exits 130 on its own, with no signal
  to the one-shot, is a failed hook. Three limits follow. First, a hook that handles the signal itself and exits with a
  status from 1 to 128 counts as run, so with nothing else left unrun the status is 0. Second, a group signal that the
  one-shot acts on more than 250 ms after the last hook's death (a starved host) is not seen as cutting that hook short,
  and the status is 0.
  Third, a HUP or INT that pfb-core inherited ignored (`nohup`, a background job of a shell without job control) stays
  ignored, and its hooks inherit that ignore. A signal that comes while the one-shot waits for its context ends the wait:
  one line is logged, nothing runs, and the status is 1; when the context had been read in full by then, the one-shot goes
  on with it as if the signal had come next. One that comes during the settings read is acted on once that read ends (at
  most the adapter's 10 s read timeout); it leaves the status 0 when the fire point has no enabled hook.
- **Output.** stderr is the main log: every runner line and all of each hook's sanitized output, without time stamps. The
  one-shot's own lines (a refused context, settings it cannot read, an uninitialized Core) carry the `pfb_core:` prefix and
  the date and time, as the daemon's do. With `"lifecycle": "uninstall"` stdout, the package operation's console, gets the
  same text, each piece after the main log has it, the one-shot's own lines on settings it cannot read included; a failed
  write to either, a closed pipe included (SIGPIPE does not end the one-shot), is dropped and never stops the other. A
  refused context, and a signal while the context is read, are logged to stderr alone: the lifecycle is not known then.
  Without a lifecycle stdout stays empty. There is no transcript and no
  separate error log.
- **Exit status.** 0 once the hooks ran, whatever they did, and for an uninitialized Core; 1 when the hooks did not all run:
  the settings cannot be read (a missing or failing backend, a `--state-dir` that is no directory, or hook rows Core refuses,
  as for a Core that cannot read its settings at start), when nothing runs, a signal came while the context was read, or a
  signal left an enabled hook unrun or cut one short; 2 for a usage error (`--run-hooks` without `pre` or
  `post`, an argument after the flags, no `--hook-dir`, neither backend flag, a relative `--hook-dir`)
  or a refused context, when nothing runs.

Corpus: `tests/hooks/fixtures/oneshot`, run through the binary by `go/pfb_core/hooks/oneshot_test.go`.

## Resources

The resource store is a directory (`--resource-dir`) that holds the bodies the Core Updater publishes for the Outpost apply and for
pfB-DNS to fetch: IP sets, IP aggregates, the geo catalog and DNSBL scopes (issue #4032; spec `docs/specs/go-updater-pipeline.md`
section 8.2). Only the Core Updater writes it. The Core API reads it and never writes it, never creates its directory, and
never follows a symlink out of it. It holds data and caches, never settings or secrets. Per resource it keeps the current
generation, the applied baseline (the generation its consumer last reported applied: the Outpost apply; for `dnsbl/*`,
issue #4303, nothing reports one, as Core's pfB-DNS serves the snapshot file the Update writes, and the Updater folds an
empty report; an apply that took the package down leaves no IP set one) and the delta between them, and nothing else.

**Resource ids.** `ip-set/<group>/<family>`, `ip-aggregate/<class>/<family>`, `geo-catalog`, `temporary-actions` (Core's
ledger of temporary actions, issue #1508), `ip-holes` (Core's temporary IP unlocks, issue #1508) and `dnsbl/<scope>`. A
`<group>`, `<class>` or `<scope>` is one segment of `[A-Za-z0-9_-]+`, a `<family>` is `ipv4` or `ipv6`, and an id is at most
128 bytes. Any other id is `invalid_argument`.

**Body and digest.** A body is canonical: its members are unique and sorted in byte order, one per line, each line ending
in a newline. Its `digest` is the xxh128 of that body, 32 lower-case hexadecimal characters, and `entries` is the number of
members. A member is not empty, is valid UTF-8, holds no control character, does not start with `#` and is at most 1 MiB
long. A body whose records carry one value each (IP or CIDR members, domains) holds that value per line; a body whose
records carry several fields (a `dnsbl/*` scope with per-entry flags, the `geo-catalog` rows) holds one JSON object per
line (JSON Lines), each line a member like any other (owner, 2026-11-17, #4049). An `ip-set` or `ip-aggregate` member is
one address or prefix of the resource's family in one spelling per network, what Go's `netip.Prefix.Masked()` prints: a
bare address for a host, `address/length` without host bits for a prefix, the length in canonical decimal (`/024` is
published as `/24`, as pfctl reads it). A row that is no address or prefix of the family (a range, a netmask, a host name,
a zone) is left out with an issue, and so is one the address guard of #1922 refuses, judged on the masked network: an
IPv4 network whose first octet is 0, the IPv6 network `::`, and so any prefix length of 0 (issue #4038, sub-slice 9b;
`go/pfb_core/update/apply/member.go`). The body of an `ip-aggregate`, and that of an `ip-set` while `aggregate` of
[`policy/ip`](#projection-policyip) is on, holds the fewest networks for its addresses, also those an unlock or an Exempt group
leaves (issues #5130, #5132): no two members overlap or are the halves of one network. With it off, members of an `ip-set` may
overlap. A **generation** is a number the Core Updater advances when a body or its `metadata` changes. `metadata` is an object the
Core Updater publishes with the body (for an IP set, its action and direction). A change of metadata alone is a new generation,
answered as a `delta` whose `addEntries` and `removeEntries` are `0`.

**DNSBL resources** (issue #4036; written by `go/pfb_core/dnsbl`). pfB-DNS fetches these to build what the manifest
`pfb_py_sources.json` and its files give it today:

| Id | Body | Metadata |
|---|---|---|
| `dnsbl/manifest` | JSON Lines, the rows below; published after every body it names | `{"groups": [{"name", "entries"}], "feeds": N, "entries": N}`: the entries of each group's feed bodies, groups in feed order, and their total |
| `dnsbl/feed-<feed>` | plain text: the feed's rows, each a domain or a verbatim ABP rule, as a `.raw` file holds them; `<feed>` is the feed header, letters, digits and underscores; two feeds of one header share one body holding the rows of both | `{}` |
| `dnsbl/top1m` | plain text: the TOP1M whitelist, one domain per line; published only while TOP1M is on | `{}` |
| `dnsbl/safesearch` | JSON Lines: `{"host", "a", "aaaa"}`, a CNAME row with `"cname"` and its target; one row per host | `{}` |
| `dnsbl/psl` | JSON Lines: `{"section": "icann" \| "private", "rule"}`, the rules between the PSL file's section markers, comments and blank lines left out | `{}` |

The manifest's rows, one per line:

- `{"kind": "config", "builtinLogFlag", "top1mEnabled"}`, once;
- `{"kind": "unlock" | "lock", "domain", "type", "expires"}` (a temporary unlock or
  lock, [SetTemporaryUnlocks](#settemporaryunlocks)) and
  `{"kind": "tld_exclusion", "domain"}`, one per entry, whatever `dns.tldWildcard` says (the kinds `whitelist` and
  `tld_blacklist` are gone with their settings, issue #6162);
- `{"kind": "feed", "position", "feed", "group", "logFlag", "provenance": "feed" | "user", "mode": "deny" | "permit" | "noaaaa",
  "top1m", "content", "resource", "generation", "digest", "entries"}` per feed: `position` from 1 is the order the build reads the
  feeds in, and the last four describe the feed's body. `content` is there only for a Custom List of another content than
  domains (issue #6162): `tlds`, whose rows are suffixes, or `regex`, whose rows are `<number> <line>`: the
  line is the pattern, with a `#` and a description if it has one, and the number has six digits, so that the sorted rows keep the
  order of the source;
- `{"kind": "member", "resource", "generation", "digest", "entries"}` per other body.

A client sorts the `feed` rows by `position` and fetches each named body at the named generation. The store keeps only a
body's current generation and its applied baseline, so a body can move on between the client's read of the manifest and its
fetch: `GetResourceBody` then answers `not_found`, and the client keeps the set it serves and tries again at its next poll.
A feed's rows are a set: order and repeats inside a feed are not kept (owner, 2026-11-23). A row the store cannot hold
(empty, not UTF-8, a control character, a leading `#`, over 1 MiB) is left out and counted for the Core Updater. TOP1M on
without a TOP1M list publishes an empty `dnsbl/top1m`, which permits nothing (#6791). A PSL text without its four section markers publishes nothing. The generation of `dnsbl/manifest` is the `dnsbl.generation`
of the apply request ([Update command, version 2](#update-command-version-2)).

**Request.** `{"resources": {"<id>": <cursor>, ...}}`. A cursor is `{}` (none) or `{"generation": "<decimal string>", "digest":
"<32 hex>"}`: the generation and digest of the body the caller applied. Both fields come together; a field that is `null` is
absent. A missing or empty `resources` answers `{"resources": {}}`. A caller never does arithmetic on a generation: it keeps the
strings it was given and sends them back. A generation is a string because it can exceed 2^53.

**Reply.** HTTP `200` and `{"resources": {"<id>": <item>, ...}}`, one item per requested id. An item carries no members:
`GetResourceBody` streams them. It is exactly one of:

| Item | When | Keys |
|---|---|---|
| `{"kind": "unchanged"}` | the cursor's generation is the current one and its digest matches | `kind`, `generation` |
| `{"kind": "delta"}` | the store holds the cursor's generation with that digest: it is the applied baseline, the only generation kept besides the current one, and the delta from it is held | `kind`, `generation`, `from` (the cursor's generation), `addEntries`, `removeEntries`, `digest`, `entries`, `metadata` |
| `{"kind": "full"}` | there is no cursor, the store does not hold the cursor's generation (it is neither the current one nor the applied baseline), the digest differs, or the applied baseline's body or a part of the delta from it fails verification | `kind`, `generation`, `digest`, `entries`, `metadata` |
| `{"error": {"code": "not_found", ...}}` | the store has no such resource: never published, removed, or the store directory or its index does not exist | `error` |
| `{"error": {"code": "unavailable", ...}}` | the store cannot serve it: its index cannot be read, or its body is missing, not a regular file, or fails verification | `error` |

A key that does not belong to the kind is absent. `generation`, `digest`, `entries` and `metadata` describe the current body;
the delta's `add` part is what turns the body of the cursor's generation into it with its `remove` part, and
`addEntries` and `removeEntries` are their line counts. A resource's error does not change the HTTP status, so one
unreadable resource does not hide the others. A caller treats `not_found` as a resource that left the configuration.

*Amendment 2026-11-20 (issue #4049): the reply no longer carries `members`, `add` and `remove`; `GetResourceBody` streams
them from disk, and a delta carries `addEntries` and `removeEntries` instead. The Core Updater writes the delta from the
applied baseline when it publishes a generation, by one merge pass over the two sorted bodies, so a read only streams
files. Every file a reply relies on is verified whole against the index at the call, a chunk at a time: neither side holds
a body in memory.*

Fetching never advances a cursor and never changes the store. The digest in the cursor is what makes the fallback safe: a store
that was lost and rebuilt, edited by hand, or that reuses a generation number answers `full`.

**Refusals.** `invalid_argument` (`400`), with nothing read from the store, when `resources` or a cursor is not a JSON object,
a cursor holds an unknown key, an id is not a valid resource id (field `resources`, the message quotes the id), a cursor has
only one of `generation` and `digest`, a `generation` is not a string of ASCII decimal digits that fits 64 bits (`"007"` is
valid, `"-1"`, `"1.5"` and `""` are not), or a `digest` is not 32 lower-case hexadecimal characters. The field of a fault in a
cursor is `resources.<id>.generation` or `resources.<id>.digest`. More than 16 resources in one call are refused too, with the
field `resources`. The reply's size does not grow with the bodies: it carries none.

Without `--resource-dir` the call is `unavailable` (`503`), whatever it asks. A `--resource-dir` that does not exist is not an
error at start: every resource is `not_found` until the Core Updater creates it.

### GetResourceBody

`{"id": "<id>", "generation": "<decimal string>", "part": "members"}` asks for the body of a generation the store holds: the
current one or the applied baseline. `{"id": "<id>", "generation": "<g>", "part": "add" | "remove", "from": "<f>"}` asks for
a part of the delta from generation `f` to the current generation `g`; a `delta` item names both. The generations are the
strings `GetResources` gave, sent back as they are. A field that is `null` is absent, as in a `GetResources` cursor.

**Reply.** HTTP `200`, `Content-Type: text/plain; charset=utf-8`, `Cache-Control: no-store` and a `Content-Length`: the
part's lines, one per line, each ending in a newline, in canonical order (byte order, unique). A `members` body is exactly
the bytes whose xxh128 is the item's `digest`; its line count is `entries`. An `add` or `remove` part's line count is
`addEntries` or `removeEntries`. Core reads the file whole against its index before it sends the first byte, so a damaged
file is never served; the body comes from disk a chunk at a time. A caller writes it to a file (curl's `CURLOPT_FILE`),
checks the digest over those bytes, and hands the file on (`pfctl -T replace|add|delete -f`) without parsing it into an
array.

The Outpost apply (issue #4037) takes an `ip-set/*` or `ip-aggregate/*` part only when every line is safe to hand to pf as
one entry of the resource's family: one address, or one address followed by `/` and a prefix length, where `inet_pton()`
parses the address as that family (so no range, netmask, host name, zone or white space) and the prefix length is decimal
digits without a sign or a leading zero, at most the family's width. It does not compare spellings: hexadecimal digits in
either case and an uncompressed IPv6 address are taken, and one canonical spelling per network is the Core Updater's to
publish. One line that fails refuses the whole resource, which keeps its cursor. The Outpost also bounds every part by what
`GetResources` said of it: its line count times the longest line a member may be, 64 bytes and a line feed for an IP
member (no address or prefix the rule takes is longer) and 1 MiB and a line feed for any other. A `Content-Length` over
that bound is refused before the body is read, and a body that runs past it is cut off there and refused. Any other
answer is an error envelope, read at most 64 KiB whatever its status; a longer one is malformed. The Outpost sends its
stored cursor only while its mirror on disk is the body that cursor records (the same digest); a mirror edited, missing or
not a regular file sends `{}`, so a store rebuilt with another body under the same generation cannot answer `unchanged` to
it. A delta part that does not arrive as `GetResources` described it (over its bound, not plain text, another line count,
members out of byte order or a line repeated), parts that name one member in both (Core never emits that), a mirror this host
cannot open for the merge, or a merge that is not the item's `digest` and `entries`, is discarded and the full body asked
for; a line that is not a member is not, even in a part that is also out of byte order. A part the transport ends part way (the call's
deadline, a reset, a connection closed short of its `Content-Length`) is Core not answering: the resource fails as
unreachable and no full body is asked for under the same deadline. Any failure of the transfer itself, a reply curl cannot frame
included, counts as unreachable and does not fall back. A part this host cannot write whole (a full disk), or a merged mirror it
cannot create, write or close, fails the resource as a mirror failure, and no full body is asked for.

**Errors**, in the JSON envelope: `not_found` (`404`) when the store does not hold that part (the resource is unknown or
removed, the generation is neither the current one nor the applied baseline, or the delta is not the one from that
generation to the current one: it was pruned when another generation was published or applied; ask `GetResources` again);
`unavailable` (`503`) when the store's index cannot be read or the file fails verification, or without `--resource-dir`; `invalid_argument` (`400`) when `id` is
missing or not a resource id, `generation` or `from` is not a string of decimal digits that fits 64 bits, `part` is not one
of the three, `from` is missing with `add` or `remove`, or present with `members`. The field error names the parameter.

### ReportApplied

Removed by issue #4303. Its one reporter was pfb-dns's Core input, which fetched the `dnsbl/*` resources over this API.
pfB-DNS now runs in Core's process and serves the DNSBL snapshot the Update worker writes (`<state>/dnsbl.snapshot`),
loaded at start and when an Update is done (`GetDNSStatus`'s `snapshot` says when), so nothing reports what it serves and Core keeps no `applied.json`. A call
is answered `not_found`, as for any method Core does not have.

### DNSBL snapshot upgrades

Keep the resource store and state directory together when upgrading Core. With DNSBL on, Core detects an older
`<state>/dnsbl.snapshot` before it starts DNS and rebuilds it from the local `dnsbl/manifest`, the lists it references,
and the local settings and data. This requires no feed downloads. The manifest, resource IDs, and API responses keep their
existing formats. Core rebuilds version 1 and version 2 snapshots as version 3. The binary snapshot is private to Core,
and both the active file and `dnsbl.snapshot.previous` must be version 3 to serve. A feed Update can pick up rule forms
that an older parser omitted before publishing the local lists.

When pfB-DNS is serving on pfSense, the package's installer runs the new binary once as Core's account to prepare
the replacement before restarting the service. The old file remains in place during preparation. At startup Core
takes the Update lock and activates the prepared file only if its checksum and recorded inputs agree. An intervening
Update or settings change can require the startup rebuild. If preparation fails or an Update owns the lock, the installer
keeps the running Core and leaves the install step pending. The installer reports the failure and the Core log gives
the reason. Retry the package upgrade once the reason has been resolved.

Core can rebuild before starting its DNS listeners when no current preparation is available. If this rebuild fails,
Core keeps the old file and tries a compatible previous snapshot. With neither file usable,
clients receive SERVFAIL once the listeners start. A subsequent Update can rebuild and activate the snapshot. After a
downgrade, run an Update with the older Core to regenerate a snapshot it can serve.

## List scripts

Core keeps the list scripts a feed's `script_pre` and `script_post` name (issue #4454); each feed has its
own two (issue #5976), and so has a Custom List. The built-ins come from [the feeds
bundle](#the-feeds-bundle) and are searched first: Core writes them to `builtin_scripts` in `--state-dir` when it starts and when it changes to another bundle. The admin's
sit in `list_scripts` there, which only the list-script methods change. No flag names a folder of them. A name is one file name, stripped of leading and trailing white
space: `ip_pre_`, `ip_post_`, `dnsbl_pre_` or `dnsbl_post_`, then the rest of the name (possibly empty, as 4.0's `ip_pre_*.sh` match allowed), then `.star`, `.sh` or `.py`, with no control or
format character; anything else is `invalid_argument` (`name`). A feed stores the bare name, so a saved reference survives
the move. A name with `pfB_` after the group prefix (`ip_pre_pfB_AWS_EU.star`), in any letter case, is reserved for the built-ins
(issue #5137): `SaveListScript` refuses it, so a script shipped later never takes the name of one of the admin's.
That holds for the import below too: a 4.0 script with such a name stays where it is, and a feed that names it
as its pre-script fails and keeps its last list (a post-script is skipped), until the admin renames the script and selects it for the feed again.

On pfSense, the Edit List Scripts page calls these methods, and the IP and DNSBL list pages offer the names
`ListListScripts` gives and the scripts the list's feeds already name, so saving a list keeps them while Core does not answer or
does not have them yet. They also offer the built-in pre-script that a feed added from the Feeds page needs, even when Core lacks it
(issue #5692). The page's Create and the import below pass `create`, so neither replaces a script saved since
Core was asked for its list. The package resync, and the quarter-hour maintenance for a Core that answered late, send the
scripts 4.0 kept (`/usr/local/pkg/pfblockerng/list_scripts/`, then `/usr/local/pkg/pfblockerng/`) through
`SaveListScript` and remove each one Core saved, with the copy 4.0 shadowed; a name Core already keeps is never sent
again, so each moves once, and its 4.0 file is removed only when `ReadListScript` gives the same content. Otherwise the
file stays, and the resync logs its path. A name the admin saved while the import ran is a `conflict`, and the 4.0 file
stays for the next run to compare (`pfb_list_scripts_import()`, pinned by `ListScriptImportTest`,
`ListScriptImportOnceTest`, `ListScriptImportKeepTest` and `ListScriptCreateTest`). Only the scripts move: a
helper file a 4.0 script ran beside it does not. The exception is the 25 AWS region scripts 3.3 and 4.0 shipped
(`ip_pre_AWS_<region>.sh`): an install or upgrade removes them from both folders before the import, edited or not, and points
the IP lists that name one at `ip_pre_pfB_AWS_<region>.star` (`pfb_list_scripts_star_retire()`, issue #5173).

## The feeds bundle

Issue #5692. The catalog of feeds, the built-in list scripts and all their texts are released by
[pfBlockerNG/feeds](https://github.com/pfBlockerNG/feeds) as one signed file, whose format its README describes. The package ships a
release as `feeds.bundle` in Core's share. When Core starts, it uses the newer of that file and `feeds.bundle` in `--state-dir`, the last
one it downloaded and used. A package that ships a newer release than the kept one therefore wins.

Core checks <https://feeds.pfblockerng.com/feeds.bundle> for a newer release (`feedbundle.Kept`). `maintenance.feedCatalogUpdates` says how:

| Value | A new release |
|---|---|
| `notify` (default) | is downloaded and checked, and waits in `--state-dir` as `feeds.bundle.new`. `GetFeedCatalog` names it in `waiting`. `AcceptFeedCatalog` puts it in use |
| `auto` | is used as soon as it is checked, and so is one that waited |
| `off` | is not asked for: Core sends no request, deletes what it downloaded and uses the package's copy |

- **When.** The first check is a minute after Core starts, unless one was answered less than a day ago (the time of `feeds.check` in
  `--state-dir`). Then one check a day. A check without an answer is tried again every hour, and logged once until one is answered. There
  is none while `enabled` is false or `scheduledWorkDisabled` is true, and none by a Core that only serves DNS.
- **The request** goes through the proxy of the `ingest` settings, and is not sent when that cannot be used. Its user agent
  is `pfBlockerNG`, without the ID of the firewall that a feed's download sends, and it names the ETag of the release Core has. Core follows no
  redirect and reads at most 8 MiB.
- **A release is taken** only when it is newer than those Core has: by its date, then by its number. The same version is no news. An older
  one, or one of the same date and number with another commit, is refused. The files stay as they are after any failure.
- **In use** means that `GetFeedCatalog` answers from it and that its list scripts are the built-ins. An Update that runs may take either
  release's scripts. No Update starts for it, and no setting changes: a feed's address in the configuration stays.

`go/pfb_core/feedbundle` refuses a file, whole, and Core logs why, when:

- the public key in that package does not accept the signature in the first line;
- its `format` is above the one this Core reads;
- its content could do harm or names something that is not there: a script whose name is a path or an administrator's, a header or
  group that is no word, an address or link that is not http, https or (a link) mailto, or a script, credential set or English text
  that the bundle lacks.

A list that names a pre-script that Core does not have, a shipped one or an administrator's, fails in an Update, and its last list
stays: its raw download would list what the script leaves out.

Without a valid file, `GetFeedCatalog` answers `unavailable`, and the built-in scripts stay as the last start left them.

## Logs in the service's output

Issue #5010. Core started without `--log-dir` writes no log file. Its logs are lines of its standard error, which a service manager such as
systemd keeps in its journal. pfSense starts Core with `--log-dir`, and nothing here applies to it.

- **Flags.** `--main-log` needs `--log-dir`. `--dns-host` needs `--log-dir` or `--dns-journal`, and `--firewall-events` needs `--log-dir` or
  `--firewall-journal`: their rows go to files or to [a journal](#the-journal), never to the output.
- **A line** is `<part>: <text>`, or `<3><part>: <text>` for an error. systemd reads the `<3>` as the priority (`SyslogLevelPrefix=`, on by
  default) and removes it; leave that setting on. The other lines get the unit's `SyslogLevel=`.

  | Part | Lines | File with `--log-dir` |
  |---|---|---|
  | `update` | the Update loop's lines; an error is what `error.log` holds, once | `pfblockerng.log`, `error.log` |
  | `script` | what a list script or a hook prints | `pfblockerng.log` |
  | `extras` | the Extras' downloads and the GeoIP conversion; an error is a download or conversion that failed | `extras.log` |
  | `ip_parse_error`, `dnsbl_parse_error` | feed lines Core cannot use, with the fields of the file's row | `ip_parsed_error.log`, `dnsbl_parsed_error.log` |
  | `pfb_dns_proxy error`, `pfb_dns_proxy warning`, `pfb_dns_proxy info` | pfB-DNS's module | `py_error.log`, for its errors |

  Core's daemon writes its own lines (`pfb_core: <date> <time> <text>`) as it does with `--log-dir`, without a mark.
- **One entry of these parts is one line.** Control characters, a TAB, a line break and malformed UTF-8 are escaped as `\xNN` or `\u{HEX}`, and blank lines are left
  out. A text past 4000 bytes is cut and ends in `…`, so that a line is one write to a pipe and stays far below the 48 KiB at which journald splits one. So no
  text of a feed, a server or a script starts a line, or passes for the line of another part or priority.
- **Credentials.** In the lines of an Update, `[redacted]` stands for each secret of the settings and the user name that goes with it, as stored,
  as sent, without the spaces around it, percent-encoded, as a URL's path and a URL's user print it, as a Starlark string's `repr()` holds it,
  and as the Basic authorization they make: the values of the [credential sets](#projection-credentials), a feed's stored login
  (`credentials`), the proxy password, the MaxMind, IPinfo, IP2Location, TOP1M and Blacklist provider credentials, and CrowdSec's API key and captcha
  secret. Of a feed with a credential set, that is also the login and the header values it makes of them, and the URL it fills in shows as
  its template, `{field}` and all, so that no value of the set shows in it however short: as sent, as Go's client writes it, and without its
  query, its path decoded or not, from its host on (so also when a server names it with https after a redirect), an IDN host
  in its ASCII form too. Only these known secrets
  are hidden (#5492): any other URL shows as it is stored, its path and query too. A key or a login typed into a feed's URL
  is no known secret and shows in the logs; keep it in a credential set where the source can take one. An rsync source with a login in it is
  refused: the login of an `rsync://` feed goes into `credentials`.

  The third field of a parse-error row, the parser's own form of the line, is `[redacted]` whole when the line holds any of these.

  What stays visible: the names of credential sets and their fields; and a secret or a user name under six bytes that stands alone, such as
  in a path that a server sends back without the URL's host, or in a URL that a server writes in another form (another port, another letter case of the host, or its path
  decoded with the query kept), but in its Basic authorization of eight bytes or more. They are also ordinary words,
  which Core's other lines hold. A secret that a server or a script sends back changed is visible too: cut over two lines, in another letter
  case, or encoded in another way, such as its percent-encoding in lower case.
- **What stays a file.** `update.log`, the transcript of one Update, with its limits, and `maxmind_ver`, which is in `--geoip-dir`, beside the database it
  describes, and which no type of the log methods serves there.
- **An Update waits for the output**, as any service does: while nothing reads it, the Update stands still.

journald limits a service to 10000 lines in 30 seconds by default and logs how many it dropped. A large feed of unusable lines can pass
that: set `LogRateLimitIntervalSec=` and `LogRateLimitBurst=` for the unit.

## Logs

Core serves the Logs page's files in the folders it writes (issue #4453), so the page opens no path there. Core holds the
type table (`go/pfb_core/logs_api.go`); the driver names a type and a file, never a path. The methods exist when Core was
started with `--db-dir`; without `--log-dir` there is no type `corelogs`.

| Type | Folder | Files | Clear |
|---|---|---|---|
| `corelogs` | `--log-dir` | `pfblockerng.log`, `error.log`, `dnsbl.log`, `dns_reply.log`, `py_error.log`, `extras.log`, `dnsbl_parsed_error.log`, `ip_parsed_error.log`, `maxmind_ver`, `ip_block.log`, `ip_permit.log`, `ip_match.log`, `unified.log` | emptied in place |
| `masterfiles` | `--db-dir` | `masterfile`, `mastercat` | no |
| `top1m` | `--db-dir` | `pfbalexawhitelist.txt` | removed |
| `originallogs` | `original/` | `*orig`, `*raw` | removed |
| `origdnslogs`, `dnsbl` | `dnsbl/` | `*orig`, `*raw`; `*txt`, `*ip` | removed |
| `denylogs`, `permitlogs`, `matchlogs`, `matchgenlogs`, `nativelogs` | `deny/`, `permit/`, `match/`, `match/generated/`, `native/` | `*txt` | removed |
| `etiprep` | `ET/` | every file | no |
| `GeoIP` | `--cc-dir` (default `cc` in `--geoip-dir`) | `*txt` | no |
| `category` | `folder`, one folder name in `--db-dir` | every file | no |
| `psl` | Core's share, `share/` beside its `bin/` (#4454) | `dnsbl_psl` | no |
| `safesearch` | Core's share | `pfb_dnsbl.doh.conf`, `pfb_dnsbl.safesearch.conf`, `pfb_dnsbl.youtube_restrict.conf`, `pfb_dnsbl.youtube_restrictmoderate.conf` | no |

`corelogs` is without the files that [a journal](#the-journal) replaced. `psl` and `safesearch` exist only when Core finds its own install. A name is one path element the type offers. Only a regular file is read: a link or anything else is `invalid_argument`, and
a missing file `not_found`. `ListLogs` of a missing folder lists nothing. Clearing a file already gone succeeds. The driver's
own logs (`pfblockerng.log`, `error.log`, `extras.log`, `wizard.log`) and the alias files stay the driver's.

A `ReadLog` preview holds whole lines only: when the last `tail` lines exceed 8 MiB, it holds the last lines that fit, so
`data` may hold fewer lines than `tail` and `lines`. A preview whose line count outlasts the method's deadline is `unavailable`; one that finished counting is sent. A whole-file
stream sends the length the file had when Core opened it, so a file that grows meanwhile still ends at that length. A file
cleared meanwhile ends the stream early, and the client sees fewer bytes than the stated length.

## Errors

Every error is the same envelope, with the HTTP status its code maps to:

```json
{"error": {"code": "invalid_argument", "message": "a mutating method needs a valid requestId",
  "fieldErrors": [{"field": "requestId", "message": "required"}]}}
```

`fieldErrors` is present only when a named parameter is at fault. `message` is for people; a client decides on `code`.

The field error of a setting also has a `code` of its own, and `params` when that code has any ([Codes of the settings checks](#codes-of-the-settings-checks)).

A refusal's `message` never quotes an id that is not a resource id (longer than 128 bytes, or of another shape). A
`field` name may carry the key as sent: a mistyped entry is reported under `resources.<key>` before the key is
validated.

| `code` | HTTP | When |
|---|---|---|
| `invalid_argument` | 400 | Body not one JSON object, unknown or mistyped parameter, bad or missing `requestId`, a `GetResources` request that names a bad id or cursor or more than 16 resources, a `GetResourceBody` request with a bad `id`, `generation`, `part` or `from` ([Resources](#resources)) |
| `unauthenticated` | 401 | The caller is not the admitted local process (see [Local authentication](#local-authentication)) |
| `not_found` | 404 | No such method, or no such API version; a `GetResourceBody` part the store does not hold |
| `method_not_allowed` | 405 | Not `POST` |
| `conflict` | 409 | A `requestId` reused with a different body; a settings call the store's state refuses ([Settings](#settings)); `StartUpdate` while an Update runs or Core is still finishing work of its own ([Update and schedule](#update-and-schedule)); `ClearFeedData` while an Update holds the admission; a DNSBL Control command refused ([DNSBL Control](#dnsbl-control)) |
| `payload_too_large` | 413 | Body over the limit |
| `internal` | 500 | The method failed unexpectedly or ran past its deadline (logged); also any code a method returns that is not in this table |
| `unavailable` | 503 | A repeat of a `requestId` whose first request still ran when the repeat's own deadline passed; the settings backend failed; Core runs no scheduler (no `--update-cmd`) or no resource store (no `--resource-dir`), or is stopping; the schedule cannot be computed ([Update and schedule](#update-and-schedule)); a DNSBL Control command while pfB-DNS serves without the DNSBL module; a DNS statistics database that cannot be read or cleared; a list `ClearFeedData` could not remove; `GetDNSStatus` while no Core runs (the Outpost's answer) |

### The code of a reason

`code` is one of the classes above. A refusal that a person can cause and mend says why with `reasonCode` too, and with the values of that text in `reasonParams`
(issue #6462), so that a client can show a text of its own. `AcceptFeedCatalog`, `SetTemporaryIPUnlocks`, `SetTemporaryUnlocks` and `StartUpdate` do: `{"error": {"code": "conflict", "message": "an Update is running", "reasonCode": "update_running"}}`. An answer whose result
holds a `reason`, such as `CheckFeedURL`'s, has the two beside it. Both are left out when Core has no code for the reason: an error of the network, of the
operating system or of a program has none, and neither has a malformed call. The codes and their params are in the table of the
[codes of the settings checks](#codes-of-the-settings-checks). The `message` may add to the text of the code what to do about it.

## requestId and replay

A mutating method (`InitializeSettings`, `SaveSettings`, `StartUpdate`) takes a `requestId` in its
parameters: a string of 1 to 128 printable ASCII characters without spaces.
The method declares `requestId` in its own parameters, since unknown
parameters are refused. The client makes one per logical operation (a UUID will do) and sends it
again, with the byte-identical body, to resolve an unknown outcome such as a timeout.

- The first request with a `requestId` runs the method, to its end even when its caller disconnects (up to the method
  deadline). Every repeat with the same method, `requestId` and body gets the
  first response, status and bytes, whatever it was (an error included), and the method does not run again.
- A repeat that arrives while the first still runs waits for its result; it never runs the method itself.
- The same `requestId` with a different body is `conflict`, and nothing runs.
- Core remembers the last 4096 finished `requestId`s (one still running is never forgotten), in memory only: a
  restarted Core remembers none. A client that cannot tell
  whether its request ran before a restart reads the state it changed instead of repeating it.

A read-only method takes no `requestId` and is never replayed.

## Limits and timeouts

| Limit | Value |
|---|---|
| Request body | 16 MiB (`payload_too_large` above) |
| Resources per `GetResources` call | 16 (`invalid_argument` above) |
| Request header | 16 KiB |
| Reading the header | 5 s; a client that has not sent it by then is disconnected |
| Reading the whole request | 10 s |
| Running a method | 25 s (its context is cancelled) |
| Writing the reply | 45 s from the end of the header (covers the body read and the method) |
| Idle keep-alive connection | 60 s |

## Local authentication

**Decision: Unix socket, file permissions plus the kernel's credential of the caller.** Only processes on the pfSense host
can reach a Unix socket at all, so Core is unreachable from any other host by construction, with no listener and no
firewall rule to get wrong. Each connection's uid comes from the kernel (`LOCAL_PEERCRED` on FreeBSD, `SO_PEERCRED` on
Linux), so there is no secret to create, store, rotate or leak. PHP reaches the socket with native curl
(`CURLOPT_UNIX_SOCKET_PATH`). Loopback TCP plus a token file was rejected: any local user can connect to loopback, so
everything would rest on keeping the token file secret, and a client would need to read it.

Two fences, each enough on its own against an unprivileged user:

1. **File permissions.** Core creates the socket's directory mode 0700 and the socket 0600, both its own (root's). An
   existing directory is used only while it is a real directory (not a symlink) of Core's user with mode 0700 or 0750;
   anything else, a shared directory such as `/tmp` included, stops the start instead of being changed. Another
   user cannot even connect (`EACCES`). With `--socket-group` (below), that group's members can too.
2. **Caller uid.** Every request is checked against the admitted uids. Any other caller gets `unauthenticated` and no
   method runs.

Flags: `--allow-uid UID` is a privileged caller (default 0, root: PHP on pfSense). Repeat it to admit several uids
(issue #4785: Andaru's engine and its Outpost); each admitted uid has the same rights.
`--socket-group GROUP` (a group name or number, issue #4797) lets that group's members reach the socket: Core makes
the socket mode 0660 and its directory 0750, both the group's, so an admitted uid that runs as another user can
connect. The group is in addition to the owner, who keeps its own access, and the caller uid check still decides who
is served: a member whose uid is not admitted gets `unauthenticated`. A number is taken as a gid as it is, with no
group record needed; a name must resolve. A client also needs search permission on every directory above the
socket's, which Core does not change. The socket's directory belongs to that one Core: share it with no other
server's socket, and it may not be the state directory or inside it (that refusal is a usage error). Giving the
files to the group needs root, `CAP_CHOWN`, or membership of the group (Linux's rule); without it the start stops,
leaving the directory 0700 and no socket. A group the host does not know is a usage error. Without the flag
(pfSense passes none) the socket stays 0600 and its directory 0700.

**A second local client: pfb-dns** (history). pfb-dns fetched `dnsbl/*` and its settings from Core over this API as a
further local client (`--client-uid`, `--socket-group`), until issue #4303 moved it into Core's process.

*Amendment 2026-11-21 (issue #4036): a further local client was served every method, so admitting pfb-dns's user would
have let any process of that user call `SaveSettings` or `StartUpdate`. It is now served the read methods pfb-dns needs
and `ReportApplied` only, reads only the `dns` and `policy/dnsbl` projections and the `dnsbl/*` resources, and has
a replay memory of its own.*

*Amendment 2026-11-25 (issue #4250): Core's rc line passes `--client-uid` and `--socket-group` with `unbound`'s uid and
gid, read from the system at each start (owner, 2026-11-24: pfB-DNS may call Core as `unbound`; no dedicated user). A
system without that user starts Core with no client.*

*Amendment 2026-11-30 (issue #4303): pfB-DNS runs in Core's process, so no further local client remains. `--client-uid`,
`--socket-group`, the client method limits and `ReportApplied` are removed; the socket is root's alone again (directory
0700, socket 0600).*

## On pfSense

| What | Where |
|---|---|
| Binary | `/usr/local/pkg/pfblockerng/core/bin/pfb-core`, one per package, built for the package's architecture (issue #4322; static, `CGO_ENABLED=0`; built by `scripts/build-pfb-dns.py`) |
| Outpost | `/usr/local/pkg/pfblockerng/core/bin/pfb-outpost` (issue #4303), built beside pfb-core. It owns the API socket and runs pfb-core as its child, `pfb-core --link-fd 3 --jobs-fd 4 <every Core flag>`, fd 4 being the link Core asks for the Outpost's jobs on ("Outpost jobs"). Each request goes to Core over a fresh socketpair, handed over the link (`go/internal/link`, a `SOCK_SEQPACKET` socketpair) with the caller's `getpeereid()` uid, which Core admits as it did the socket's. Core that exits is started again at once, or 5 s later when it exited before within 10 minutes; Core dies with the Outpost (the link's EOF). A call while Core is down gets no answer: the Outpost closes the connection, which `pfb_core_call()` reports as status 0, as it did a missing socket |
| rc script | `/usr/local/etc/rc.d/pfb_core.sh`, written by `pfb_core_service()`; pfSense service `pfb_core`; it starts pfb-core with `--settings-backend-cmd`, `--update-cmd`, `--maintenance-cmd`, `--metrics-cmd`, `--counters-cmd`, `--zoneinfo /etc/localtime` (the host's zone, which the scheduler reads local time in), the Core Updater loop's folders below and the feed phase's flags below; pfB-DNS (issue #4303, #4448: `--dns-host`, and its files `--dns-stats-from /var/unbound` (the folder 4.0 kept the DNS statistics in, #4449) and `--dns-maxmind-db`; the Outpost gets `--unbound-conf /var/unbound/unbound.conf`, whose ACL it walks for the platform document), with which Core serves DNS from `/usr/local/etc/pfb_core/dnsbl.snapshot` on the sockets the Outpost binds ("Listeners"); what SPOA answers from is the `spoa` projection's (#4454), never a flag |
| Loop folders | Issue #4038: `--resource-dir /var/db/pfblockerng/core/store`, `--db-dir /var/db/pfblockerng/core` and `--db-from /var/db/pfblockerng` (Core moves there at start what 4.0 kept at the top), `--geoip-dir /usr/local/share/pfb_core/geoip`, `--cc-dir /usr/local/share/pfb_core/geoip/cc` and `--geoip-from /usr/local/share/GeoIP` (#4450: Core's GeoIP is in its own share, and at start it moves there the regular files it downloads and the country folder 4.0 kept in the shared one, never a link), `--log-dir /var/log/pfblockerng/core` and `--log-from /var/log/pfblockerng` (#4450: Core's logs are in its own folder, and at start it moves there the ones an earlier install kept in the package's), `--asn-table /usr/local/share/pfb_core/pfblockerng_asn.txt` and `--asn-table-seed /usr/local/www/pfblockerng/pfblockerng_asn.txt` (#4450: Core's ASN table is its own; Core without one starts it from the copy the package ships), `--hook-dir /usr/local/pkg/pfblockerng/hooks` (#5107), each `escapeshellarg()`-quoted, then `--update-loop` and `--main-log /var/log/pfblockerng/core/pfblockerng.log` (#3977, #4450): an Update is the Core Updater's loop, which runs `--update-cmd` once, as the Outpost apply, and appends its lines to Core's main log too |
| Feed phase flags | The Outpost (not Core, #4454) gets `--feed-local-dir` once per folder a `file://` feed may sit directly in, from `pfb_feed_local_dirs()`: `/var/db/pfblockerng`, its `core` folder and that folder's `deny`, `permit`, `match`, `match/generated`, `native`, `original`, `dnsbl`, `dnsblorig`, `ET`, `ut1` and `shallalist` folders, `/usr/local/www`, `/usr/local/share/pfb_core/geoip`, `…/geoip/cc`, and the real path of the database folder (resolved when the script is generated, when it exists). Core gets `--rsync-bin /usr/local/bin/rsync` and `--user-agent` the cURL user agent of the package, `pfSense/pfBlockerNG cURL download agent-<unique id>`, as one quoted argument without the line break an id may end with. Each value is `escapeshellarg()`-quoted; Core refuses a relative path and a user agent with a control character as a usage error (exit status 2) |
| Supervisor | `daemon(8) -r -R 5 -t pfb_core` running `pfb-outpost --socket … --core … --core-pidfile /var/run/pfb_core.pid --tls-pem /var/etc/pfb_dns/tls.pem --unbound-conf … --core-user _pfblockerng --core-state /usr/local/etc/pfb_core --core-folder /var/db/pfblockerng/core --core-folder /var/log/pfblockerng/core --core-folder /usr/local/share/pfb_core --feed-local-dir … -- <Core flags>` (the Outpost reads pfB-DNS's certificate and hands it to Core with the listeners), pidfiles `/var/run/pfb_core_daemon.pid` (supervisor), `/var/run/pfb_outpost.pid` (the Outpost) and `/var/run/pfb_core.pid` (pfb-core, written by the Outpost) |
| Core's account | Issue #4229: pfb-core and every program it starts (the Update worker, the feed phase's list scripts and rsync) run as `_pfblockerng`, with its group alone; the Outpost, its jobs (but the `localfeed` reader, which runs as Core) and the lifecycle hooks but the Starlark ones (`--hook-user`, issue #5107) stay root. The account is Core's by its name and its shape (comment `pfBlockerNG Core`, home `/nonexistent`, shell `/usr/sbin/nologin`, primary group `_pfblockerng`), whatever its ids, which the Outpost looks up by name at each start. rc start makes the account when it is missing (`pw groupadd`, `pw useradd … -d /nonexistent -s /usr/sbin/nologin -h -`), with uid and gid 753 when both are free (free in freebsd-ports' `UIDs`/`GIDs`, below `pw`'s ids from 1000 and pfSense's local users from 2000) and else with ids `pw` picks, and refuses to start, logging why (the record without its password hash), when an account of that name has another shape. Before each Core start the Outpost makes Core's folders (`--core-folder`, 0755, and `--core-state`, 0700) where missing, under folders of root's, and refuses a link, a non-folder, or one another account owns; a folder of a uid no account has (the account lost and made again with other ids) is taken as root's. While the state folder is still root's (the first start after the upgrade from 4.0, whose Core ran as root) the Outpost first runs `pfb-core --move-earlier <Core flags>` as root, which moves 4.0's data into Core's folders under Core's lock and exits, then hands every tree to the account without following a link and leaving its owner a hard-linked file with a name outside Core's folders, the state folder itself last (an interrupted hand-over is redone in full); once the state folder is the account's, a start hands over only the folders themselves. `/var/db/pfblockerng` and its settings snapshots stay root's |
| Log | `/var/log/pfblockerng/core.log` (the Outpost's and pfb-core's stderr, through `daemon -o`) |
| Socket | `/var/run/pfb_core/api.sock`, the Outpost's: its directory 0700 and the socket 0600, root's |
| State (`--state-dir`) | `/usr/local/etc/pfb_core` (0700, `_pfblockerng`'s): Core's data and its lock, never settings; with `--update-cmd` also `schedule_state.json`, `update.log` and `lists/`, a copy of each feed's last parsed lists; with pfB-DNS also `dnsbl.snapshot` and the one before it, `dnsbl.snapshot.previous`; outside `/var`, so all of it survives a RAM-disk reboot without the RAM-disk archives |
| Settings backend | `/usr/local/pkg/pfblockerng/pfb_core_settings.sh` (`--settings-backend-cmd`): `config.xml` through PHP |
| Update program | `/usr/local/pkg/pfblockerng/pfb_core_update.sh` (`--update-cmd`): the `core_update` verb of `pfblockerng.inc` |
| Metrics program | `/usr/local/pkg/pfblockerng/pfb_core_metrics.sh` (`--metrics-cmd`): runs the `metrics` verb under `timeout -s TERM -k 5 50`; it tests nothing, Core decides |
| Counters program | `/usr/local/pkg/pfblockerng/pfb_core_counters.sh` (`--counters-cmd`): the `core_counters` verb of `pfblockerng.inc`, argument `clearip`, `cleardnsbl` or both |

- **Start** and **Stop** run under one lock (`lockf -k -t 20 /var/run/pfb_core.lock`; status 75 when another start or
  stop holds it). **Start** keeps a pfb_core supervisor that already runs. Otherwise it runs the package's pfb-outpost, and it
  fails when `daemon(8)` fails or its pidfile names no supervisor within 5 s; it returns once the supervisor runs, not once
  the socket listens. A package without an executable `pfb-outpost` or `pfb-core` starts nothing and logs why. That is not
  a failure.
- **Stop** sends TERM to the supervisor and to pfb-outpost, then KILL at 5 s. It signals a process only while its pidfile names it
  and its command line is pfb_core's, so a reused pid is never signalled. The Outpost passes TERM to pfb-core and KILLs it at
  4 s; pfb-core first ends a running Update (the program's process group gets TERM, and KILL 3 s later), then finishes the
  requests in flight (up to 3 s). The Outpost then removes the socket. A pfb-core still running at 5 s, by `/var/run/pfb_core.pid`, also gets KILL. A process still running at 7 s fails the stop, keeps the pidfiles and fails a start or
  restart over it.
- **Package lifecycle.** The install and every upgrade regenerate the script and restart the service. pfSense starts it at
  boot with the package's services. A removal stops it and deletes the script. Regenerating the script deletes
  the #3842/#3913 leftovers: `settings.json`, `settings.json.tmp` and `settings.lock` in the state directory, and
  `core_pushed` / `core_push_failed` in `/var/db/pfblockerng`, and (#3941) the PHP scheduler's `pfb_schedule_state.json` in
  `/usr/local/etc` and the schedule entries of `/var/db/pfb_outpost/pfb_due_ledger.json` (`extra:dcc`, `extra:bl`, the cache
  stamp and the times of `cron`; its `pending_apply` flag, `ss_refresh` and `apply_reconcile` stay). With Keep Settings off, a removal also deletes Core's install
  once `pfb_core` is stopped (`pfb_core_install_remove()`, #4450): its database, log and state folders and its share, a link as
  a link, then root's emptied database and log folders. If Core's, the daemon's or the Outpost's pidfile still names a live
  process, the install is kept and the removal says so.
- **Paths.** Core reads every path from a flag (`--resource-dir` and `--rsync-bin` must be absolute: a relative one is a usage error; the rc script passes `--resource-dir`, which the Core Updater publishes into). It names no pfSense path and imports nothing but the standard library, its
  own packages, `golang.org/x/net` and `golang.org/x/text` (the feed parser's UTS #46 conversion), `golang.org/x/sys` (CPU
  feature detection for xxh128), `github.com/zeebo/xxh3` (the feed content digest, xxh128 as PHP writes it; upstream,
  which replaced the pfBlockerNG fork of #3925, #4036), and pfB-DNS's `github.com/quic-go/quic-go` (DNS over QUIC) and
  `github.com/ncruces/go-sqlite3` (the DNS statistics), all pinned in `go/go.mod`, the one module
  Core shares with pfB-DNS and the CrowdSec bouncer (#4303). `go/pfb_core/boundary_test.go` enforces this, on Core's imports and
  on the packages Core links (`go list -deps`), build-constrained files included, and fails on a violation. The CI Go gate (`test.yml` `go-quality`, `scripts/agent/run-gates.sh`) runs it.

Log lines (stderr): `version <version>` first, the one `GetVersion` answers; `serving API v1 on <socket | the Outpost's link> for uids [<uids>]` once it listens (pfSense runs
Core on the Outpost's link); per refused request, `refused a caller of uid <uid>: it is not one of the privileged uids
[<uids>]`, or `refused a caller whose credential cannot be read: <error>`; `<Method> failed: ...` for an internal
error; `stopped` after a clean stop. Without `--log-dir`, Core's logs go there too ([Logs in the service's output](#logs-in-the-services-output)).

## Calling from PHP

```php
$r = pfb_core_call('GetVersion');
// ['status' => 200, 'body' => ['service' => 'pfblockerng-core', 'apiVersion' => 'v1', 'version' => 'v4.0.0', 'status' => 'serving'], 'error' => NULL]
```

`pfb_core_call($method, $params)` posts `$params` as one JSON object. It returns the HTTP status and the decoded reply
object, the error envelope included. When no HTTP reply came (Core down, socket missing, timeout), `status` is 0 and `error`
says why. The optional last parameter `$timeout` is the total time in seconds (default 30). Pinned by `PfbCoreCallTest`;
the rc script by `PfbCoreServiceTest`; the server by `go/pfb_core/*_test.go`.

On pfSense `config.xml` is Core's settings backend. The rc script starts Core with `--settings-backend-cmd
outpost:settings`: the Outpost's settings job, `/usr/local/pkg/pfblockerng/pfb_core_settings.sh`, runs `pfblockerng.inc core_settings`: `pfb_core_settings_backend()`
answers `read` with `pfb_core_dns_settings()` and writes as pfSense's pages do, taking no lock (issue #5330): it
writes only the fields that differ, runs `write_config()` (so Config History, backups and HA sync cover the
change), marks the changes pending for the next Update, and reports a refused `write_config()` as `unavailable`. A change
of `metricsClientIp` goes through `pfb_metrics_client_save()`, as the General page's does, and calls Core's
`MetricsClientReconcile`. The revision is
`pfb_core_settings_revision()`: 52 bits of the SHA-256 of the projected values.
`pfb_core_settings_validate()` is the dry run a page calls after its own checks and before `write_config()`: only
`invalid_argument` refuses the save, which then writes nothing; DNS > General, DNS > DNSBL and General are the pages. The page's
request waits on the dry run, so it asks with
`PFB_CORE_VALIDATE_TIMEOUT` (3 s) instead of the default 30 s: a Core that has not answered by then could not judge, and the
page's own checks decide. A save's other side effects wait for the written config too: DNS > DNSBL invalidates the TOP1M
baseline and requests the TOP1M rebuild only after `write_config()` succeeded. After
a written save they call `pfb_core_settings_changed(NULL, TRUE)` (`SettingsChanged`); the quarter-hour maintenance calls it
unforced (compare, then notify), and an HA receive forced with `pending_apply` (`pendingApply: true`). The Groups pages and the DNSBL Category (Blacklist) page notify the same way after their written saves, pinned
by `CoreSettingsFeedPageSavesTest`. The saves of a feed and of a group, and a save of the Groups page with a group
that exempts, need an answer of Core (issue #6793); other saves of these pages, and the delete of a feed, work while Core is down. A failed notice is logged once per outage and kept in
`/var/db/pfb_outpost/core_settings_failed` until one succeeds; DNS General shows it as a notice. Pinned by
`CoreSettingsBackendTest`, `CoreSettingsChangedTest`, `CoreSettingsPageSavesTest` and `CoreSettingsValidateTimeoutTest`.

A package without `pfb-core` is not supported. `stage_pfb_dns()` in `scripts/build-pkg-portable.py` stages `pfb-core` in the
same helper run as pfB-DNS whenever the source carries `go/pfb_core` and the port installs the `dns_proxy` payload (it
returns early otherwise), so a package built from this tree with the port as it is always ships it. On a build without it no
Core ever reads `config.xml`, and the notice "The saved settings are not in use yet" stays on DNS General for
good: by design, nothing hides it.

On pfSense Core runs each Update through the Core Updater loop (`--update-loop`), which runs `--update-cmd
/usr/local/pkg/pfblockerng/pfb_core_update.sh` once as the Outpost apply: the wrapper runs `pfblockerng.inc core_update`,
where `pfb_core_update_serve()` hands a [version 2](#update-command-version-2) request to `pfb_outpost_apply()` and refuses
any other version (exit 2, nothing run, no result). While it serves, `pfb_logger()` mirrors to stdout, which is Core's
`update.log`; the `pfblockerng_run.log` is not opened. Pinned by `CoreUpdateServeTest`.

The `.pfb_cron_disable` sentinel (`pfb_cron_disabled()`, the `maintenance` projection's `scheduledWorkDisabled`) suppresses
scheduled work: Core's quarter hour starts no Update while the sentinel exists. A `scheduled` Update
that already started tests it twice: the loop once, when it reads the settings, and ends the Update `skipped` before any stage;
the Outpost apply again when it starts, and exits 75. When the sentinel appears between the two, the stages before the apply
still run. A `manual`, `apply` or `retry`
Update asked for is unaffected.

**The Update page** (`pfblockerng_update.php`) is Core's client. Run Now, Force and the Wizard reload call `pfb_update_start()`: a
`StartUpdate` of `manual` with the page's scope and forced parts (allow-listed before the call), and an Update that already runs is
`conflict`, reported as "An Update is running."; another `conflict` is reported with the text for its `reasonCode`, or with Core's message when it has none. The live view polls `?ajax=update[&after=<cursor>]` once a second:
`pfb_update_view_response()` relays `GetUpdate` as `{running, done, log, next, update}` (`after` only as the string of decimal digits
it is; anything else is dropped), and the poller stops when `done` and the log is drained. A changed `update.startedAt` clears
the viewed log and drops the cursor; a Core that restarted answers `update` null, which leaves what is shown as it is. The status
line is `GetUpdate.running` (`pfb_update_running()`), and the Schedule section is `GetSchedule` (`pfb_update_schedule_view()`): Feed
groups from `feeds`, Extras from `extras["extra:dcc"]`, DNSBL Category from `extras["extra:bl"]`. A row says "The pfBlockerNG service is not answering"
(the transport's reason on hover) only when no HTTP reply came, and "The schedule is not available: <Core's message>" when Core
answered with an error. Every call of the page is bounded by `PFB_CORE_PAGE_TIMEOUT` (5 s, not `pfb_core_call()`'s 30 s), so a wedged
Core does not hold a php-fpm worker. Pinned by `UpdateViewResponseTest`, `UpdateScheduleRowTest`, `UpdateCoreCallBoundsTest` and
`UpdatePageCoreTest`.

The quarter-hour maintenance (`pfblockerng_maintenance()`, the `core_maintenance` verb; issue #4599 retired the tick and its
`tick`, `cron-tick` and `ss_refresh` verbs) keeps the Outpost's own duties and asks Core for no Update: the gateway's
certificate file, pfB-DNS's Resolver VIPs and advertisements unless an Update runs (issue #4798), the unforced settings notice, the
move of 4.0's list scripts into Core when the resync could not make it (issue #4454), the notice for country data that
`GetUpdateFailures` lists as old (`pfb_country_data_notice()`, issue #5907), the DNSBL apply entry's reading, log
maintenance unless Core reports an Update running or a pass runs, and the check for a new version, which reads the repository at
most once an hour (`pfb_software_update_background()`, issue #6430). Core's scheduler
starts what the tick asked for: at a quarter hour with nothing else due, an `apply` for a change that waits (the adapter's
`platform.pendingApply`; with something due, the `scheduled` Update applies it), and a `retry` for a `*.fail` marker of an enabled feed, in the folder Core's
feed stages keep it in (`original` for IP feeds, `dnsbl` for DNSBL feeds), or for [a missing download](#a-missing-download). The apply comes before any
retry. While `scheduledWorkDisabled` is set, the quarter hour starts none of it: no apply for a change that waits, no retry for a
missing DNSBL manifest, a failed feed or a missing download, and no feed that is due. Pinned by `CoreMaintenanceTest`,
`MaintenanceLogTest` and the Go scheduler tests.

**Page saves and the package resync** (#3977). A General save that changes the master enable and a DNS > General save that changes
the pfB-DNS switch send `StartUpdate` of `apply` (`pfb_apply_update_start()`, issue #6100). Any other setting these pages save that the
apply reads, or sends to the HA peers, only marks the change pending (`pfb_general_apply_settings()`, issue #4800;
`pfb_dns_update_settings()`, issue #4798). The CrowdSec save sends `SettingsChanged` alone and marks nothing;
the DNSBL page's save and the Alerts page's
settings edits send `SettingsChanged` alone, after marking the change pending, and the next Update applies it (issue #4706);
the package resync sends one `manual`
`StartUpdate` (an `apply` while the master switch is off, issue #4563), with `lifecycle: install` and its `pkgOp` after an install or upgrade (`pfb_resync_update_start()`; after an
install or upgrade it asks a Core that is not answering yet, still starting or answering `conflict` again, 50 times at most and 0.1 s apart, otherwise
it asks once, issue #5051; at a boot it sends none, unless it runs for an install or moved a list to its `.star` script, issue #5060). Neither waits for the Update. Each
marks the change pending before it asks, so an admitted Update that ends before its apply leaves it for the next one; when Core
does not start it, the reason is shown or logged. A resync that ends
without admission records its `lifecycle` and `pkgOp` in `pfb_resync_lifecycle.json` in the database folder (a temporary file
renamed over it). The adapter's read reports it as `platform.lifecycle` (`{lifecycle, pkgOp}`) with `pendingApply` true, so
Core's scheduler starts an `apply` Update even with nothing else pending, and an `apply` Update that carries no lifecycle of its
own carries the recorded one in its [version 2](#update-command-version-2) request (`lifecycle`). The apply removes the record
once it holds one equal to what it carried: another Update settling the change leaves it. No PHP pass runs in their place. The Alerts page reads and changes the temporary unlocks through `GetTemporaryUnlocks` and
`SetTemporaryUnlocks`.
