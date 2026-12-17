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

Core calls the jobs it calls on pfSense; this Outpost carries out the ones it serves on the set files and nftables. Requests
run one at a time, in arrival order, across every connection.

The CrowdSec bouncer's `tables` request (`go/pfb_core/crowdsec/tables.go`) takes the same operations, arguments and
answers as on pfSense (`go/pfb_outpost/tables.go`). A family `v4` or `v6` names the set `crowdsec_v4` or `crowdsec_v6`,
the names the pfSense Outpost gives its pf tables and the platform declares.

| Operation | What it does |
| --------- | ------------ |
| `counts` | Answers, per family, the entries of the set's file (0 without one) and whether nft holds the set (`nft -t list set`). A listing that fails for another reason than a missing set or table is an error. |
| `ensure <family>` | Makes the set's file, empty, when there is none; it keeps an existing one and runs no `nft`. |
| `flush <family>` | Empties the file and refills the set empty. |
| `replace <family> <size>` | Replaces the file with the list on fd 0, sorted and unique, and refills the set whole. |
| `patch <family> <size>` | Deletes the list's `-` lines from the file and adds its `+` lines (a line both deleted and added stays, as on pfSense), then refills the set whole from the merged file. |

Every change refills the set whole:

1. Each line of the list is checked first (see the format below); one bad line refuses the whole request, and neither
   the file nor the set changes.
2. When the new file's sha256 equals the body of the set's last refill that ended well in this run, the request is
   answered at once.
3. The Outpost takes the set lock, writes the file atomically, then runs `nft -f -` with the refill transaction.
4. The answer is success when `nft` succeeds, or when its only errors say that the set or its table does not exist (the
   set is not declared now; the platform fills it from the file when it declares it). Any other `nft` error is the
   answer, and the next request runs `nft` again whatever its body.

Refused for now, each in the form Core reads its answer in:

- `tables kill` and `tables counters`, with `refused: no tables operation is named ...`;
- `apply`, `iphole`, `settings`, `maintenance`, `metrics`, `counters` and any other program job, with an `Outcome` of
  exit 126 and an error starting with `refused:`;
- listener and platform requests, with an answer whose error starts with `refused:`.

A `hook` job is skipped: `Outcome{Exit: 126, Skipped: "hooks do not run on this platform"}`, which Core logs. An
Outpost holding only `CAP_NET_ADMIN` runs no administrator's script.

## Set files

- **Path:** `<set-dir>/<set>`, one per set the platform declares (`crowdsec_v4` and `crowdsec_v6` now, the `pfB_*`
  sets once the `apply` job runs here).
- **Format:** one member per line, each line ending in a newline. A member is an address or prefix of the set's family
  in the one spelling Go's `netip.Prefix.Masked()` gives it: a bare address for a host, `address/length` without host
  bits otherwise. Members are unique and sorted in byte order, as in Core's canonical bodies. No ranges, comments, blank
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

- The Outpost holds it from before it writes the temporary file until `nft` returns, for every operation that changes a file. It waits
  10 minutes at most for it, trying again every 100 ms; then the operation fails, and Core's retry covers it.
- The platform holds it from before it reads the set files until its own `nft -f` that loads the table returns, in every
  path that replaces the table. The platform takes its own locks first; the Outpost takes only the set lock, so the two
  cannot deadlock.
- A load therefore reads the newest file, or commits before the next refill starts. It never commits an older body over a
  newer refill.

The file is written before the refill, so after a failed refill the file is newer than the kernel's set. The answer is
an error, Core sends the request again, and the next platform load reads the newer file.

## Tests and measurements

The unit tests in `go/pfb_nft_outpost` run unprivileged, with a fake `nft`. `TestLiveNftables` runs the Outpost against
the kernel's nftables in a network namespace of its own (the test binary runs itself again under `unshare -n`); it skips,
saying why, without root, `nft`, `unshare`, or the right to make a network namespace.

`go/pfb_nft_outpost/bench_refill.sh` measures one refill of a 1,000,000-address set and `nft`'s peak memory. It is no
gate.
