# The nftables Outpost and its set files

`go/pfb_nft_outpost` is the Outpost of a Linux platform that keeps pfBlockerNG's sets in an nftables table (issue #4765,
slice 5a of #4739). Core reaches it over the job link [over a socket](core-api-protocol.md#outpost-jobs). It
replaces each set whole, and it keeps every set's members in a file, from which the platform fills the set whenever it
loads its own ruleset. The set contents are pfBlockerNG's state, never the platform's configuration.

## Flags

```text
pfb_nft_outpost --jobs-socket PATH --core-uid UID --set-dir PATH [--table "inet andaru"] [--nft /usr/sbin/nft]
```

| Flag | Meaning |
| ---- | ------- |
| `--jobs-socket PATH` | The Unix `SOCK_SEQPACKET` socket the Outpost listens on, an absolute path. The platform makes its folder. The Outpost replaces a socket a previous run left there and sets the mode to `0660`. |
| `--core-uid UID` | The only user id admitted. Any other connection is closed unanswered, judged by the kernel's credential of the peer (`SO_PEERCRED`). |
| `--set-dir PATH` | The folder of the set files and their lock, an absolute path. The platform makes it, owned by the Outpost's user. |
| `--table "FAMILY NAME"` | The nftables table that holds the sets. Default `inet andaru`. |
| `--nft PATH` | The `nft` program, an absolute path. Default `/usr/sbin/nft`. |

It exits 2 on a usage error and 1 when it cannot listen or stops listening. It needs `CAP_NET_ADMIN` for `nft` and
nothing else; it links no module but the standard library and `golang.org/x/sys`.

## Requests

Core calls the jobs it calls on pfSense; this Outpost carries out the ones it serves on the set files and nftables.
`tables` requests run one at a time, in the order the Outpost reads them. Core sends a call only once the one before it
was answered or abandoned, and a request abandoned before its turn never runs. Other jobs are answered at once.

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
- `iphole`, with an `Outcome` of exit 2 and an error starting with `refused:`: Core reads exit 2 as refused before
  any change, and runs no put-back;
- `apply`, `settings`, `maintenance`, `metrics`, `counters` and any other program job, with an `Outcome` of exit 126
  and an error starting with `refused:`;
- listener and platform requests, with an answer whose error starts with `refused:`.

A `hook` job is skipped: `Outcome{Exit: 126, Skipped: "hooks do not run on this platform"}`, which Core logs. An
Outpost holding only `CAP_NET_ADMIN` runs no administrator's script.

## Set files

- **Path:** `<set-dir>/<set>`, one per set the platform declares (`crowdsec_v4` and `crowdsec_v6` now, the `pfB_*`
  sets once the `apply` job runs here).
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

- Declare `crowdsec_v4` and `crowdsec_v6` (and, later, the `pfB_*` sets) with `flags interval; auto-merge`.
- Fill each set from its file whenever it declares it or loads the table, under the lock. A missing or unreadable file
  fills the set empty.
- `counts` reads the entries from the files, not from the kernel. A set changed outside this contract, such as one an
  administrator flushes by hand, goes unnoticed until the next change or load.

## Tests and measurements

The unit tests in `go/pfb_nft_outpost` run unprivileged, with a fake `nft`. `TestLiveNftables` runs the Outpost against
the kernel's nftables in a network namespace of its own (the test binary runs itself again under `unshare -n`); it skips,
saying why, without root, `nft`, `unshare`, or the right to make a network namespace.

`go/pfb_nft_outpost/bench_refill.sh` measures one refill of a 1,000,000-address set and `nft`'s peak memory. It is no
gate.
