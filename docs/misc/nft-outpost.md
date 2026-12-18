# The nftables Outpost and its set files

`go/pfb_nft_outpost` is the Outpost of a Linux platform that keeps pfBlockerNG's sets in an nftables table (issue #4765,
slice 5a of #4739). Core reaches it over the job link [over a socket](core-api-protocol.md#outpost-jobs). It
replaces each set whole, and it keeps every set's members in a file, from which the platform fills the set whenever it
loads its own ruleset. It serves the CrowdSec bouncer's `tables` operations, the `iphole` job of a temporary IP unlock
(issue #4835, slice 5d) and, with `--core-socket`, the `apply` job of an Update (issue #4829, slice 5c-2). The set contents are pfBlockerNG's state, never the platform's configuration.

## Flags

```text
pfb_nft_outpost --jobs-socket PATH --core-uid UID --set-dir PATH [--core-socket PATH] [--table "inet andaru"] [--nft /usr/sbin/nft]
```

| Flag | Meaning |
| ---- | ------- |
| `--jobs-socket PATH` | The Unix `SOCK_SEQPACKET` socket the Outpost listens on, an absolute path. The platform makes its folder. The Outpost replaces a socket a previous run left there and sets the mode to `0660`. |
| `--core-uid UID` | The only user id admitted. Any other connection is closed unanswered, judged by the kernel's credential of the peer (`SO_PEERCRED`). |
| `--set-dir PATH` | The folder of the set files, their lock and the apply's cursor file, an absolute path. The platform makes it, owned by the Outpost's user. |
| `--core-socket PATH` | Core's API socket, an absolute path, from which the `apply` job fetches the sets. Without it the `apply` job is refused. Core must admit the Outpost's user id (`--allow-uid`) and let it reach the socket (`--socket-group`). |
| `--table "FAMILY NAME"` | The nftables table that holds the sets. Default `inet andaru`. |
| `--nft PATH` | The `nft` program, an absolute path. Default `/usr/sbin/nft`. |

It exits 2 on a usage error and 1 when it cannot listen or stops listening. It needs `CAP_NET_ADMIN` for `nft` and
nothing else; it links no module but the standard library, `golang.org/x/sys` and `github.com/zeebo/xxh3` (the xxh128 of
Core's resource digests, an approved module).

## Requests

Core calls the jobs it calls on pfSense; this Outpost carries out the ones it serves on the set files and nftables.
`tables` requests run one at a time, in the order the Outpost reads them. Core sends a call only once the one before it
was answered or abandoned, and a request abandoned before its turn never runs. Apply jobs and `iphole` jobs each
run in a queue of their own (below). Other jobs are answered at once.

The operations it serves of the CrowdSec bouncer's `tables` request (`go/pfb_core/crowdsec/tables.go`) take the same
arguments and answers as on pfSense (`go/pfb_outpost/tables.go`). A family `v4` or `v6` names the set `crowdsec_v4` or `crowdsec_v6`,
the names the pfSense Outpost gives its pf tables and the platform declares.

| Operation | What it does |
| --------- | ------------ |
| `counts` | Answers, per family, the entries of the set's file (0 without one) and whether nft holds the set (`nft -t list set`). A listing that fails for another reason than a missing set or table is an error. |
| `ensure <family>` | Makes the set's file, empty, when there is none; it keeps an existing one and runs no `nft`. |
| `flush <family>` | Empties the file and refills the set empty. |
| `replace <family> <size>` | Replaces the file with the list on fd 0, sorted and unique, and refills the set whole. |
| `patch <family> <size>` | Deletes the list's `-` lines from the file and adds its `+` lines (a line both deleted and added stays, as on pfSense), then refills the set whole from the merged file. |

Every change of a set's members (`flush`, `replace`, `patch`) refills the set whole:

1. Each line of the list, and for `patch` each line kept from the file, is checked first (see the format below); one bad
   line refuses the whole request, and neither the file nor the set changes.
2. When the new body equals the body of the set's last refill in this run and that refill found the set missing, the
   request is answered at once: the file holds it, and the platform fills the set from it when it declares it. Any other
   refill runs `nft`, since the kernel's set may have lost what the file holds.
3. The Outpost takes the set lock and runs `nft -f -` with the refill transaction.
4. When `nft` succeeds, or when its only errors say that the set or its table does not exist (the set is not declared
   now), the Outpost writes the file atomically and answers success. Any other `nft` error is the answer, and the file
   keeps its old body.

The file is written only after the refill, so after a failed refill it still holds the old body. Core marks the set
dirty on the failed answer, or `counts` answers the old entries when they differ from what Core's bouncer holds, and
Core's next reconcile replaces the set again.

**Bounds.** A request runs at most 90 seconds from its turn, the wait for the lock included. When that bound kills its
`nft`, the wait for `nft`'s output (at most 10 seconds) can come on top, so the request answers within 100 seconds,
under Core's own two-minute wait for it. Each `nft` run is bounded to one minute and killed when it overruns. When Core
hangs up (it gave up, or the bouncer stopped) before a request's turn, the request never runs: the Outpost checks for
the hang-up when the turn comes. A hang-up while the request runs is noticed asynchronously: the request ends soon
after, and its `nft` is killed, but it may still take the lock and its `nft` run may still start in between. The
answer's write is bounded to 10 seconds.

A killed `nft`, by a hang-up or by its bound, may already have committed its batch. The set then holds the new body and
the file the old one, until Core's next reconcile replaces the set again or the platform's next load fills it from the
file: the same window as a crash between the refill and the file write. Core's next reconcile also repairs a set that a
request it gave up on changed; when the bouncer stopped, the flush Core sends next runs after that request.

Refused for now, each in the form Core reads its answer in:

- `tables kill` and `tables counters`, with `refused: no tables operation is named ...`;
- `apply` without `--core-socket`, `settings`, `maintenance`, `metrics`, `counters` and any other program job, with an
  `Outcome` of exit 126 and an error starting with `refused:`;
- listener and platform requests, with an answer whose error starts with `refused:`.

A `hook` job is skipped: `Outcome{Exit: 126, Skipped: "hooks do not run on this platform"}`, which Core logs. An
Outpost holding only `CAP_NET_ADMIN` runs no administrator's script.

## The apply job

Core runs `--update-cmd outpost:apply` as on pfSense: the version 2 request on fd 0, the Update log on fds 1 and 2, the
result line on fd 3, and the exit status 0 (applied), 75 (deferred), 2 (refused) or 1 (failed)
([Update command, version 2](core-api-protocol.md#update-command-version-2)). The job takes no arguments and exactly those
four descriptors. Apply jobs run one at a time, in a queue of their own, so the bouncer's `tables` requests never queue
behind one. Each refill and removal takes the set lock, as a `tables` refill does, so a `tables` request may wait for the
one set an apply is refilling. Core's TERM stops the job: the step that runs fails
and the result line is still written. A hang-up is ignored, as on pfSense. The steps follow `pfb_outpost_apply()`:

1. The request is read with the apply's validator; a refused request exits 2 with its reason in the log and no line.
   Core's issues go to the log only.
2. Outside the apply window (`pendingOutsideWindow`) nothing is fetched or changed, and the line is `{"version":2}`. The
   Outpost keeps no pending mark: the pending-changes flag stays pfBlockerNG's.
3. A `dnsbl` Update acts on `ip-set/DNSBLIP/*` alone. The `geo-catalog` is reported applied without being fetched: nothing
   on this platform reads it.
4. Every set the request names is fetched from Core's API before any set changes: `GetResources`, at most 16 ids a call,
   then `GetResourceBody` for a `full` body or a `delta`'s `add` and `remove` parts. A part is bounded by its line count
   times 65 bytes, and every line must be a member of the set's family in its one spelling (the set-file format below).
   A full body must come in byte order, each member once; a delta is merged into the set file. The body must then be the
   `entries` and xxh128 `digest` Core named; a delta that is not is discarded and the full body fetched, and a part a
   publish pruned is asked for once more, as `pfb_outpost_fetch()` does (pruned again, its resource fails at the `apply`
   stage). A body that does not check fails its resource at the `fetch` stage. Every fetched body is held in memory until
   the refills: a reload of many large sets needs their size in RAM (a line is about 16 bytes for an IPv4 member and up to
   44 for an IPv6 one, so about 16 MB to 44 MB a million members), and a few times one body's size while it is checked.
   Set files are read for their cursors one `GetResources` call at a time.
5. Core not serving (no answer, an answer cut short, or an `unavailable` error reply) defers the apply: exit 75, no line,
   and no set, file or cursor changed. An item of `GetResources` that is `unavailable` or not an answer fails its own
   resource at the `fetch` stage. A resource Core answers `not_found` fails at the `apply` stage and keeps its file and
   cursor.
6. Scope `ip` aside, the DNSBL statistics go to Core with `SaveDNSBLStats`: each group of the request's `dnsbl` as
   `DNSBL_<name>`, its entries and the apply's time, `active` the same names, `configured` null and no built-in row (the
   Outpost holds no settings). Core deletes no row, and marks every row not in `active` (the built-in IDN, TLD Allow and
   Regex rows, and a group no longer sent) `disabled`. Core not serving the call defers the apply, as no set has changed
   yet; statistics that are not saved for another reason fail the apply (exit 1). There is no Resolver to reload.
7. Each removal refills its set empty under the set lock (a set nft does not hold is fine), deletes its file, syncs the
   set folder, and forgets its cursor. A removal with no set (the `geo-catalog`) is only reported.
8. Each changed set is refilled whole from its new body with nft, and its file written, even when nft held no such set
   before; then its cursor advances. A refill that
   fails fails its resource with `nft`'s reason, and the file and cursor keep the old body, so the next apply fetches the
   change again. An unchanged set is applied without a refill.
9. The result line reports the resources applied at the request's generation, the removals, the aliases refilled
   (`changedAliases`), `ipChanged` (a set was refilled or removed), `dnsblChanged` (a DNSBL group changed; not for scope
   `ip`) and every failure.

**The reload.** On nftables a full refill of every set stands for pfSense's filter reload (owner, 2026-12-17). A request
with `reload: true` sends no cursor, so every set is fetched whole and refilled, and the line says `reloadLaunched: true`
when no refill or removal it tried failed and Core's TERM did not stop it, else `false`, which fails the apply (exit 1) and every
resource it would report applied. Without `reload: true`, and for a `dnsbl` Update (it refills DNSBLIP's sets alone, so
the reload stays owed), the line has no `reloadLaunched`.

**Not on this platform:** the expected-alias and table-limit checks (Andaru declares the sets and their rules, and no set
has a size cap), the pending-changes marker and its settle, the due ledger, the install lifecycle record and hooks.
pfBlockerNG switched off sends no resource and no removal, and the set files are left as they are.

**The cursor file** `<set-dir>/.cursors.json` holds, per resource id, the generation, digest and entries of the body the
set file holds: `{"schema":1,"resources":{"ip-set/Abuse/ipv4":{"generation":"42","digest":"<32 hex>","entries":2}}}`. It is
written atomically, as a set file is. The Outpost sends a resource's cursor only while its set file's xxh128 is the
cursor's digest; a file that is missing, larger than 1 MiB, not of schema 1, or that holds one entry that is not a cursor
is no cursors, and every set is then fetched whole.

## The iphole job

`iphole punch|restore <table> <address>` carries out a [temporary IP unlock](core-api-protocol.md#settemporaryipunlocks),
as `pfb_ip_hole_run()` does on pfSense. It needs no `--core-socket`.

- `punch` takes the address out of the set: each member of the set's file that contains it is replaced by the prefixes that
  cover the rest of that member.
- `restore` adds the address alone, beside what a punch left of its member.

Both work on the set's file, refill the nftables set whole from the new body and then write the file, all under one hold of
the set lock. Both always run `nft`, also when the file already holds the wanted body, and are done once they hold, so Core
may send either again. The set's cursor is left alone: the file no longer matches it, so the next apply fetches the full
body and replaces the set.

| Exit | Meaning |
| ---- | ------- |
| 0 | Done. Also when nft holds no such set (the file is written, and the platform fills the set from it) and when the set has no file: then nothing changes, and the next apply fetches the set whole. |
| 1 | It failed, as the error says: the set's file does not read, `nft` failed (the file keeps its old body), or the file could not be written after the refill. Core sends the `restore`, which refills the set from the file, at once only when the unlock punched no table; else when the unlock ends (below). |
| 2 | Refused before any change: anything but `punch` or `restore`, a pfBlockerNG table (`pfB_<name>_v4` or `_v6`) and a plain address of its family, with exactly three descriptors and no environment. |
| 75 | Nothing changed, and Core tries again later: an apply runs, or the set lock could not be had within the request's 90 seconds. |

When the `punch` of one table fails and that of another succeeded, Core keeps the unlock, and sends the `restore` when it ends
(it expires, or is locked). Until then a set whose file could not be written stays punched in nftables while its file holds
the old body, so a load by the platform blocks the address again.

One punch leaves a file the Outpost does not read: that of an address in `::fffe:0:0/96`, which is unassigned, out of a member
that also covers the IPv4-mapped `::ffff:0:0/96`, such as `::/0`. The `restore` then fails with 1, so the unlock outlasts its
expiry until the next apply replaces the file.

Jobs run one at a time, in arrival order, so a `restore` never runs before the `punch` it undoes. A hang-up does not stop
one. An apply fetches its bodies before it refills, and would undo a punch made in between: a job that comes while an apply
runs therefore ends with 75, and an apply that starts while a job runs waits for it, also when Core's TERM comes, before it
reads its cursors or fetches anything.

## Set files

- **Path:** `<set-dir>/<set>`, one per set the platform declares: `crowdsec_v4`, `crowdsec_v6`, and the `pfB_*` sets the
  `apply` job loads, each named by its resource's alias (`ip-set/Abuse/ipv4` is `pfB_Abuse_v4`).
- **Format:** one member per line, each line ending in a newline. A member is an address or prefix of the set's family
  in one spelling: a host as Go's `netip.Addr.String()` gives it (a bare address, never `/32` or `/128`), any other
  prefix as `netip.Prefix.Masked().String()` gives it (`address/length` without host bits), as Core's bodies spell them. Members are unique and sorted in byte order, as in Core's canonical bodies. No ranges, comments, blank
  lines, zones or IPv4-mapped IPv6 addresses. An empty file is an empty set.
- **Overlap:** lines may overlap, such as a `/24` and a host inside it. The platform declares each set with
  `flags interval; auto-merge`; nftables then merges overlapping and adjacent members within the one transaction. A set
  declared without `auto-merge` refuses such a list (`Error: conflicting intervals specified`).
- **Atomic write:** `<set-dir>/.<set>.tmp` is written and synced, renamed over `<set-dir>/<set>`, and the folder is
  synced.

The refill transaction, one `nft -f -`, with at most 10000 members per `add element` statement:

```text
flush set inet andaru crowdsec_v4
add element inet andaru crowdsec_v4 { 192.0.2.0/24, 192.0.2.7, 198.51.100.7 }
```

## The lock

`<set-dir>/lock` is taken with `flock(LOCK_EX)`. The Outpost creates it if it is missing, mode `0644`, and opens it
read-only, so the platform can take it the same way whoever created it.

- The Outpost holds it from before it runs `nft` until the file is written, for every operation that changes a file. It
  tries it again every 100 ms while another holds it, within the request's bound; then the operation fails, and Core's
  next reconcile covers it.
- The platform holds it from before it reads the set files until its own `nft -f` that loads the table returns, in every
  path that replaces the table. The platform takes its own locks first; the Outpost takes only the set lock, so the two
  cannot deadlock.
- A load therefore reads the newest file, or commits before the next refill starts. It never commits an older body over a
  newer refill.

## What the platform must do

- Declare `crowdsec_v4`, `crowdsec_v6` and the `pfB_*` sets with `flags interval; auto-merge`.
- Fill each set from its file whenever it declares it or loads the table, under the lock. A missing or unreadable file
  fills the set empty.
- `counts` reads the entries from the files, not from the kernel. A set changed outside this contract, such as one an
  administrator flushes by hand, goes unnoticed until the next change or load.

## Tests and measurements

The unit tests in `go/pfb_nft_outpost` run unprivileged, with a fake `nft` and, for the apply job, a fake Core API. `TestLiveNftables` runs the Outpost against
the kernel's nftables in a network namespace of its own (the test binary runs itself again under `unshare -n`); it skips,
saying why, without root, `nft`, `unshare`, or the right to make a network namespace.

`go/pfb_nft_outpost/bench_refill.sh` measures one refill of a 1,000,000-address set and `nft`'s peak memory. It is no
gate.
