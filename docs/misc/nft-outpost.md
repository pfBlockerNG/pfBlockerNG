# The nftables Outpost and its set files

`go/pfb_nft_outpost` is the Outpost of a Linux platform that keeps pfBlockerNG's sets in an nftables table (issue #4765,
slice 5a of #4739). Core reaches it over the job link [over a socket](core-api-protocol.md#outpost-jobs). It
replaces each set whole, and it keeps every set's members in a file, from which the platform fills the set whenever it
loads its own ruleset. It serves the CrowdSec bouncer's `tables` operations, the `iphole` job of a temporary IP unlock
(issue #4835, slice 5d) and, with `--core-socket`, the `apply` job of an Update (issue #4829, slice 5c-2). With `--feed-local-dir`
it serves Core the local feeds ([Local feeds](#local-feeds), issue #5092). With `--log-group` it also sends Core the packets that pfBlockerNG's rules log ([Firewall events](#firewall-events), issue #4854, slice 5f). The set contents are pfBlockerNG's state, never the platform's configuration.

## Flags

```text
pfb_nft_outpost --jobs-socket PATH --core-uid UID --set-dir PATH [--core-socket PATH] [--log-group N] [--feed-local-dir DIR]... [--table "inet andaru"] [--nft /usr/sbin/nft]
```

| Flag | Meaning |
| ---- | ------- |
| `--jobs-socket PATH` | The Unix `SOCK_SEQPACKET` socket the Outpost listens on, an absolute path. The platform makes its folder. The Outpost replaces a socket a previous run left there and sets the mode to `0660`. |
| `--core-uid UID` | The only user id admitted. Any other connection is closed unanswered, judged by the kernel's credential of the peer (`SO_PEERCRED`). |
| `--set-dir PATH` | The folder of the set files, their lock, the apply's cursor file and the script of a running `pinholes` request, an absolute path. The platform makes it, owned by the Outpost's user. |
| `--core-socket PATH` | Core's API socket, an absolute path, from which the `apply` job fetches the sets. Without it the `apply` job is refused. Core must admit the Outpost's user id (`--allow-uid`) and let it reach the socket (`--socket-group`). |
| `--log-group N` | The NFLOG group, 0 to 65535, whose packets are sent to Core as [firewall events](#firewall-events). It needs `--core-socket`. Without it nothing is read. |
| `--feed-local-dir DIR` | A folder a local (`file://`) feed may sit directly in, an absolute path; repeatable ([Local feeds](#local-feeds)). Without one the `localfeed` job is refused. |
| `--table "FAMILY NAME"` | The nftables table that holds the sets. Default `inet andaru`. |
| `--nft PATH` | The `nft` program, an absolute path, which `counts`, `counters`, `set-counters` and `pinholes` run. Default `/usr/sbin/nft`. |

It exits 2 on a usage error and 1 when it cannot listen or stops listening. It needs `CAP_NET_ADMIN` for nftables,
the NFLOG group and the connection tracking table, and nothing else. Besides the standard library it links `golang.org/x/sys`, `github.com/zeebo/xxh3` (the xxh128 of
Core's resource digests) and, for the refills, `github.com/google/nftables` with the modules that needs: `github.com/mdlayher/netlink`,
`github.com/mdlayher/socket`, `golang.org/x/net` and `golang.org/x/sync`. `boundary_test.go` holds it to them.

## Requests

Core calls the jobs it calls on pfSense; this Outpost carries out the ones it serves on the set files and nftables.
`tables` requests run one at a time, in the order the Outpost reads them. Core sends a call only once the one before it
was answered or abandoned, and a request abandoned before its turn never runs. Apply, `iphole` and `pinholes` jobs each
run in a queue of their own (below). Other jobs are answered at once.

The operations it serves of the CrowdSec bouncer's `tables` request (`go/pfb_core/crowdsec/tables.go`) take the same
arguments and answer in the same form as on pfSense (`go/pfb_outpost/tables.go`); the text of a failure is this Outpost's own. A family `v4` or `v6` names the set `crowdsec_v4` or `crowdsec_v6`,
the names the pfSense Outpost gives its pf tables and the platform declares.

| Operation | What it does |
| --------- | ------------ |
| `counts` | Answers, per family, the entries of the set's file (0 without one) and whether nft holds the set (`nft -t list set`). A listing that fails for another reason than a missing set or table is an error. |
| `counters` | Answers the packets and bytes of the named counters `crowdsec_v4` and `crowdsec_v6`, per family, a missing one as 0 ([Counters](#counters)). |
| `set-counters` | Answers the packets and bytes of the named counter of each `pfB_` set, by the set's name ([Counters](#counters)). Only this Outpost serves it. |
| `ensure <family>` | Makes the set's file, empty, when there is none; it keeps an existing one and leaves nftables alone. |
| `flush <family>` | Empties the file and refills the set empty. |
| `replace <family> <size>` | Replaces the file with the list on fd 0, sorted and unique, and refills the set whole. |
| `patch <family> <size>` | Deletes the list's `-` lines from the file and adds its `+` lines (a line both deleted and added stays, as on pfSense), then refills the set whole from the merged file. |
| `kill <size>` | Ends the connections that the addresses of the list on fd 0 have ([Ending connections](#ending-connections)). It changes no set and no file. |
| `kill-listed <size>` | Ends the connections of the addresses in the sets that the list on fd 0 names ([Kill States after an Update](#kill-states-after-an-update)). It changes no set and no file. Only this Outpost serves it. |

Every change of a set's members (`flush`, `replace`, `patch`) refills the set whole:

1. Each line of the list, and for `patch` each line kept from the file, is checked first (see the format below); one bad
   line refuses the whole request, and neither the file nor the set changes.
2. When the new body equals the body of the set's last refill in this run and that refill found the set missing, the
   request is answered at once: the file holds it, and the platform fills the set from it when it declares it. Any other
   refill is carried out, since the kernel's set may have lost what the file holds.
3. The Outpost takes the set lock and sends the kernel [the refill transaction](#the-refill-transaction).
4. When the kernel carried it out, or answered that the set or its table does not exist (`ENOENT`: the set is not declared
   now), the Outpost writes the file atomically and answers success. Any other error of the kernel is the answer, and the file
   keeps its old body.

The file is written only after the refill, so after a failed refill it still holds the old body. Core marks the set
dirty on the failed answer, or `counts` answers the old entries when they differ from what Core's bouncer holds, and
Core's next reconcile replaces the set again.

**Bounds.** A request runs at most 90 seconds from its turn, the wait for the lock included. When that bound kills its
`nft`, the wait for `nft`'s output (at most 10 seconds) can come on top, so the request answers within 100 seconds,
under Core's own two-minute wait for it. Each refill, up to its send, and each `nft` run is bounded to one minute; an `nft` that overruns is killed. When Core
hangs up (it gave up, or the bouncer stopped) before a request's turn, the request never runs: the Outpost checks for
the hang-up when the turn comes. A hang-up while the request runs is noticed asynchronously: the request ends soon
after, and its `nft` is killed, but it may still take the lock and its refill or `nft` run may still start in between. The
answer's write is bounded to 10 seconds.

**A refill cut short.** A hang-up or the bound ends a refill until the Outpost's last check for one, just before it opens the
socket and sends the batch, and nothing changes. One that comes after it stops nothing. The kernel carries out a transaction
within the call that sends it, and nothing but the end of the process cuts that call short. The Outpost waits for its answer,
past the bounds above if it must, and holds the set lock until then. The result is therefore always what the kernel did: a
refill it carried out has its file written, also when Core hung up meanwhile, and one it refused leaves the file as it was.
Only a crash between the refill and the file write, or a write that fails (the request then answers its error), leaves the
set with the new body and the file with the old one, until Core's next reconcile replaces the set again or the platform's
next load fills it from the file. Core's next reconcile also repairs a set that a request it gave up on changed; when the
bouncer stopped, the flush Core sends next runs after that request.

Refused for now, each in the form Core reads its answer in:

- `apply` without `--core-socket`, `localfeed` without `--feed-local-dir`, `settings`, `maintenance`, `metrics`, `counters` and any other program job, with an
  `Outcome` of exit 126 and an error starting with `refused:`;
- listener and platform requests, with an answer whose error starts with `refused:`. Core binds its own
  [listeners](core-api-protocol.md#listeners) beside this Outpost, and the one for HAProxy ([the SPOA socket](core-api-protocol.md#the-spoa-socket)) when it is given
  `--spoa-socket` and the settings have SPOA on.

A `neighbours` request is answered with the kernel's ARP and NDP table as it is then: which MAC address holds each client address and on which interface, for
the Users known by one ([PlatformChanged](core-api-protocol.md#platformchanged)). It needs `AF_NETLINK` sockets in the unit's sandbox, no
capability, and the network namespace the clients are on.

A `pinholes` request opens and closes the pinholes of pfB-ZTA ([Pinholes](#pinholes)). It waits for no `tables` request.

A `hook` job is skipped with exit 126 and the reason `is no Starlark (.star) hook, the only kind this platform runs`, which Core
logs. An Outpost holding only `CAP_NET_ADMIN` runs no administrator's script.

## Pinholes

pfB-ZTA (#5744) marks each new connection of a protected client by whether pfB-DNS gave that address to the client's device, or to a client that
shares with it. The Outpost keeps the pairs of client and address in a table of its own, `inet pfb_zta`, which the platform's reload of its own table leaves alone. It holds the
sets `open_v4` and `open_v6`, whose elements have a timeout, and the chain `forward`, which runs before the platform's filter chains
(priority `filter - 10`). The chain sees forwarded packets only, so a connection to this host itself is never marked; nor is
broadcast or multicast.

| Packet mark bit | Meaning |
| --------------- | ------- |
| `0x40000000` | Allowed: pfB-DNS gave this address to the device or to a client that shares with it, or the connection is exempt. |
| `0x80000000` | Denied: neither. |

One of the two is set on each packet of a new connection from a protected interface, and the other mark bits stay as they are. Without `enforce` the table blocks nothing: a rule of the
platform or the administrator acts on the mark, for example `meta mark & 0x80000000 != 0 drop`. A rule that sets the whole mark after
this chain removes the bits.

A `replace` also names what is exempt. The Outpost looks up the networks of the `internal` interfaces when it carries out the `replace`, and
Core sends another one when the platform document has other addresses for them. They and the networks `exemptTo` and `exemptFrom` are in the sets `exempt_to_v4`, `exempt_to_v6`, `exempt_from_v4` and
`exempt_from_v6`, each of which is there only with something in it. A pair of `exempt` is in sets of its own, `exempt_from_0_v4` with `exempt_to_0_v4` and so on:
those destinations are exempt for those clients only.

Clients that share pinholes (`shared`) are in `shared_from_<ID>_v4` and `shared_from_<ID>_v6`, and the addresses that are open to each of them in `shared_to_<ID>_v4` and `shared_to_<ID>_v6`, whose
elements have a timeout as those of `open_v4` have. A `patch` changes those two sets as it does `open_v4` and `open_v6`.

With clients in `monitor`, which are in the sets `monitor_v4` and `monitor_v6`, the chain also sends the first packet of each connection of theirs that it marks as denied to the NFLOG group of `--log-group`,
and Core gets it as a [firewall event](#firewall-events). A connection that another rule drops from its first packet on is logged at
each attempt. A connection whose first packet was let through is marked as allowed while it lasts, also while nobody has answered it.

With clients in `enforce` (`enforce_v4`, `enforce_v6`), the chain `enforce` of the same table rejects what the chain `forward` marks as denied of theirs, before the platform's
filter chains, and logs what `monitor` logs. TCP gets a reset, everything else an ICMP error.
The table sees only packets that conntrack calls `new`. The platform has to drop those that it calls `invalid` or `untracked` itself, as a client could send some to a
denied address.

Core and this Outpost leave the table as it is when they stop, so Enforce goes on rejecting. While no Core runs, no reply opens an address: the
platform has to suspend Enforce when it stops the service, and when Core cannot keep running. `nft flush chain inet pfb_zta enforce` does that, and leaves the marks. The first
`replace` of the next Core ends it.

Without `--log-group` neither logs anything. The Outpost writes the log rule when it carries out a `replace`: after a change of `--log-group`, restart Core too.

| Operation | What it does |
| --------- | ------------ |
| `replace` | Makes the table again with the interfaces, exemptions, clients that share and pinholes of the request, in one transaction. Without an interface it deletes the table. |
| `patch` | Closes and opens the pinholes of the request, in one transaction. It fails without the table: Core then sends a `replace`. |
| `list` | Answers every open pinhole with the seconds it has left; none without the table. |

## Update hooks

Core runs the Starlark hooks itself, as its own user, at both fire points of an Update (issue #5107;
[Starlark hooks](core-api-protocol.md#starlark-hooks)). The platform has to:

- place the `.star` files in a folder that Core's user can read, and name it with `--hook-dir`;
- list them in the `hooks` projection of the settings it gives Core, named `hook_pre_*.star` or `hook_post_*.star`.

## Local feeds

The `localfeed` job (issue #5092) serves Core a `file://` feed, as [the pfSense Outpost does](core-api-protocol.md#outpost-jobs):
it takes the feed's URL, writes the file's bytes to the job's stdout and ends with exit 0. The file has to be a regular file
directly in one of the `--feed-local-dir` folders, and the URL has to name that folder by its configured path. A symlink in the folder
counts by the file it names. Any other URL gets exit 1 and a reason on the job's stderr, which Core shows. The job ends when Core hangs up.

**Rights.** This Outpost holds only `CAP_NET_ADMIN`, so it cannot read with Core's account, as the pfSense Outpost does. It reads
with its own rights, in this process, serves only a file that everyone may read (the mode's `a+r`), and looks up no URL whose folder
is not a configured one, so that its rights show Core nothing more, given the folders below. It follows a symlink that sits in a feed folder. What the platform has to provide:

- folders that both the Outpost's and Core's user may search, seen by the unit's sandbox, and that Core can neither write nor replace;
- feed files with mode `0644` or another with `a+r`. A file without it is refused, with the same reason as a missing one. An ACL that denies Core is not seen.

## Counters

`tables counters` and `tables set-counters` read the nftables counters that the platform's rules count the blocked packets in (issue #4943,
slice 5h-1). The platform declares them: for each set, one named counter with the set's name in the same table, which the rule that blocks by the set
refers to.

```text
counter pfB_Abuse_v4 { }
ip saddr @pfB_Abuse_v4 counter name "pfB_Abuse_v4" drop
```

- **One read:** each request runs `nft -j list counters table inet andaru` once and lists no set, so its cost grows with
  the number of counters, not with the sets' entries. It takes no set lock and changes nothing: no counter is reset. A
  scheduled IP counter clear (`clearIpCounters`) is therefore not carried out on this platform, and Core logs each one that is due.
- **`counters`** answers as on pfSense, in `counters`: both families, each with the packets and bytes of `crowdsec_v4` or `crowdsec_v6`. A
  missing counter is 0, as a family without a rule is on pfSense.
- **`set-counters`** answers in `setCounters` the counter of every set that Core can name: `pfB_`, 1 to 24 letters, digits or underscores, then
  `_v4` or `_v6`, the aggregates included. A set without a counter is left out, and so is `setCounters` when there is none. The CrowdSec sets are in `counters` alone.
- **Any other counter** of the table is left out.
- **No table** is no counter: the platform's filter is not loaded.
- **A failure is an error, never a 0:** `nft` that fails for another reason, and output that does not read whole.
- **Values** are unsigned 64-bit numbers. `nft` 1.1.3 prints one of 2^63 or more as a negative number, which the Outpost turns back.
- **Resets:** a counter keeps its value when a set is refilled, and when the platform declares the table again over the existing one. It starts
  again from the value that the platform declares, 0, when the platform deletes the table and declares it again. Whoever reads the counters takes a lower value for a reset, as Core's CrowdSec bouncer does.

## Ending connections

A rule that accepts the packets of open connections lets a connection outlive the listing of its address. `tables kill` deletes the
connection's entry in the kernel's connection tracking table, so that its next packet is a new connection's and meets the rules that block
the address. Those rules are the platform's.

- **The list** has one address a line, IPv4 and IPv6 mixed, in any spelling; an IPv4-mapped IPv6 address is the IPv4 one. Every line is
  checked before the kernel is asked anything, and one bad line (a prefix, a zone, an empty line) refuses the whole request. An empty list is done at once.
- **What is ended:** the Outpost reads the table once over netlink (ctnetlink) and deletes each entry that has a listed address as the source or
  the destination of its original or its reply direction. The reply direction holds the far end of a redirected connection.
- **Only the entry that was seen:** the deletion names the entry's original tuple, its zone and its id. An entry that is gone by then is no
  error, and a newer connection with the same tuple stays. The kernel makes the id from the tuple and the entry's place in memory, so a newer
  connection can in rare cases have the old one's id; it then ends too, and it has the same listed address.
- **An incomplete read** ends nothing: the kernel marks its answer as interrupted, its buffer ran over, or a message does not read whole or an
  entry does not show its addresses and id. The table is read up to three times, and then the request fails.
- **What a complete read can miss:** the table changes while it is read, and Linux 6.12 does not mark the answer for that. A connection made meanwhile, or
  an entry that a resize of the table moves, can be left out. Such a connection goes on until it ends by itself or its address is banned anew.
- **A deletion that fails** does not stop the others. The answer says how many connections were not ended, and the kernel's reason for the first,
  unless the request is cut short (Bounds).
- **Bounds:** as for the other operations, but that it takes no set lock and runs no program. A hang-up, or the end of the request's 90 seconds, ends it
  at once; the connections ended by then stay ended. At the end of its time the answer says only that, without a count.

The kernel needs the modules `nf_conntrack` and `nf_conntrack_netlink`. It loads the second by itself on the first request when it may load
modules; without it the request fails with `invalid argument`.

## Kill States after an Update

With `killStates` of [`policy/ip`](core-api-protocol.md#projection-policyip) on, Core asks for `tables kill-listed` after each Update whose apply loaded
sets (issue #4931). It ends every open connection of a listed address, also one that the direction of the list's rule let
through. Each line of the list on fd 0 is one of:

- `set <id>`, a firewall set by its resource id, such as `set ip-set/Abuse/ipv4`;
- `exempt <address or prefix>`, whose addresses end no connection.

Any other line refuses the whole request before the kernel is asked anything.

- **Which sets Core names:** the `ip-set` resources with a Deny action that the apply was asked to load and whose list has `statesRemoval` on. A
  set of a Permit, Match or Alias action and an aggregate are never among them. An Update of the DNSBL side alone names DNSBLIP's sets at most.
  DNSBLIP has no `statesRemoval`, as on pfSense: with a Deny action its loaded sets are always among them.
- **Which addresses count as listed:** those in the sets' files, so what was loaded last, without the addresses a temporary unlock took out. The
  direction of the list's rule does not matter.
- **What is exempt:** the networks of the host's own interfaces, which the Outpost reads itself, and what Core names: the unspecified, private,
  shared (`100.64.0.0/10`), loopback, link-local, multicast and reserved ranges, the suppression lists while Suppression is on (while it is off, the
  sets hold their addresses too), and the custom list of each Permit group as the last Update parsed it. A GeoIP list of the administrator's own country
  also lists the LAN's public IPv6 addresses, whose connections to unlisted addresses therefore go on.
- **A WAN's network is not exempt**, only the host's own addresses in it: a listed neighbour there loses its connections. An interface is a WAN of
  IPv4 or IPv6 when a default route of that family, in any routing table, leaves through it, unless it is a bridge: a bridge puts hosts behind the
  firewall in the same network, so its network is exempt. An interface with a prefix length of 0 exempts its address alone too. When the routes or
  the interfaces cannot be read, the request fails and nothing ends.
- **What is ended:** the Outpost reads the connection tracking table for the four addresses of each entry and tests each address once. When some are
  listed and not exempt, it ends their connections as `kill` does, whatever the other addresses of each are. That reads the table a second time, so a
  connection that such an address made meanwhile ends too. An incomplete read and the bounds are those of `kill`.
- **The answer** has the number of connections ended, `ended`, also beside an error. A set whose file is missing or does not read is
  named in the error, and the other sets are still tested.
- **Its queue** is that of the other `tables` requests, so a request of the CrowdSec bouncer waits for it.

Core writes the number, or the failure, to the Update's log. Beside a failure it writes the number of the Outpost's answer, or that the number is not
known when no answer came. A failure does not fail the Update, and the next Update that loads sets tests them
all again. An Update whose apply was deferred, failed or only recorded pending work asks for nothing, nor does one while pfBlockerNG is off.

How it differs from pfSense's Kill States (`pfb_remove_states()`):

- It tests the connections of every interface. pfSense tests the states made on the interfaces that have pfBlockerNG rules; a floating state counts for
  the interface it was made on.
- It follows a list's action, not the firewall's rules: an alias that an administrator's own rule blocks is not tested.
- The DNS servers of the system are not exempt: nothing names them to Core or to this Outpost. Put a listed one that is in use on a suppression list.
- A WAN is an interface with a default route that is no bridge. On pfSense it is an interface with a gateway, but for an OpenVPN server's
  and one that is a bridge or a member of one.
- Aliases, the targets and external addresses of port forwards, the addresses of outbound and 1:1 NAT, the external prefixes of NPt
  and networks behind another router of the LAN are not exempt beyond the ranges above: a listed public address in one of them ends its connections.
  Such networks belong on a suppression list.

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
2. The Outpost keeps no pending mark: the pending-changes flag stays pfBlockerNG's.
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
8. Each changed set is refilled whole from its new body, and its file written, even when nftables held no such set
   before; then its cursor advances. A refill that
   fails fails its resource with the kernel's reason, and the file and cursor keep the old body, so the next apply fetches the
   change again. An unchanged set is applied without a refill.
9. The result line reports the resources applied at the request's generation, the removals, the aliases refilled
   (`changedAliases`), `ipChanged` (a set with no cursor was loaded, a set was removed, or the reload below was asked for;
   new contents alone leave it `false`), `dnsblChanged` (a DNSBL group changed; not for scope `ip`) and every failure.
   The Outpost does not see the platform's rules: a change from one action to another leaves `ipChanged` `false`.

**The reload.** On nftables a full refill of every set stands for pfSense's filter reload (owner, 2026-12-17). A request
with `reload: true` sends no cursor, so every set is fetched whole and refilled, and the line says `reloadLaunched: true`
when no refill or removal it tried failed and Core's TERM did not stop it, else `false`, which fails the apply (exit 1) and every
resource it would report applied. Without `reload: true`, and for a `dnsbl` Update (it refills DNSBLIP's sets alone, so
the reload stays owed), the line has no `reloadLaunched`.

**Not on this platform:** the expected-alias and table-limit checks (Andaru declares the sets and their rules, and no set
has a size cap), the pending-changes marker and its settle, the due ledger, the install lifecycle record
and the hooks job (Core runs the Starlark hooks itself).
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
the set lock. Where the set has a file, both always refill the set, also when the file already holds the wanted body. They are done
once they hold, so Core may send either again. The set's cursor is left alone: the file no longer matches it, so the next
apply fetches the full body and replaces the set.

| Exit | Meaning |
| ---- | ------- |
| 0 | Done. Also when nft holds no such set (the file is written, and the platform fills the set from it) and when the set has no file: then nothing changes, and the next apply fetches the set whole. |
| 1 | It failed, as the error says: the set's file does not read, the refill failed (the file keeps its old body), or the file could not be written after the refill. Core sends the `restore`, which refills the set from the file, at once only when the unlock punched no table; else when the unlock ends (below). |
| 2 | Refused before any change: anything but `punch` or `restore`, a pfBlockerNG table (`pfB_<name>_v4` or `_v6`) and a plain address of its family, with exactly three descriptors and no environment. |
| 75 | Nothing changed, and Core tries again later: an apply runs, or the set lock could not be had within the request's 90 seconds. |

When the `punch` of one table fails and that of another succeeded, Core keeps the unlock, and sends the `restore` when it ends
(it expires, is locked, or lifts nothing any more after an Update). Until then a set whose file could not be written stays punched in nftables while its file holds
the old body, so a load by the platform blocks the address again.

Jobs run one at a time, in arrival order, so a `restore` never runs before the `punch` it undoes. A hang-up does not stop
one. An apply fetches its bodies before it refills, and would undo a punch made in between: a job that comes while an apply
runs therefore ends with 75, and an apply that starts while a job runs waits for it before it reads its cursors or fetches
anything.

## Firewall events

With `--log-group N` the Outpost reads the kernel's NFLOG group `N` over netlink and sends each packet that one of
pfBlockerNG's rules logged to Core with [FirewallEvents](core-api-protocol.md#firewallevents). It never reads the ruleset:
the log prefix says what the rule is.

### The prefix

`pfB <action> <list> <side> <id>`, with one space between the words and none around them:

| Word | Value |
| ---- | ----- |
| `action` | `block`, `permit` or `match`: what the rule does |
| `list` | the name of the set the rule matches, as `pfB_Abuse_v4`; `pfb_zta` for the rules of [pfB-ZTA's Monitor and Enforce](#pinholes), which the Outpost writes itself |
| `side` | `source` or `destination`: the packet's address that the set is matched against |
| `id` | the platform's lasting name of the rule, the same after each load of the ruleset |

`list` and `id` are printable ASCII without spaces, commas and double quotes, at most 64 characters each. The kernel keeps
127 bytes of a prefix, so the whole prefix must fit in them. One rule for each action, here with group 5:

```text
iifname "eth0" ip saddr @pfB_Abuse_v4 log group 5 prefix "pfB block pfB_Abuse_v4 source 1770001234" drop
oifname "eth0" ip daddr @pfB_Office_v4 log group 5 prefix "pfB permit pfB_Office_v4 destination 1770001235" accept
iifname "eth0" ip6 saddr @pfB_Watch_v6 log group 5 prefix "pfB match pfB_Watch_v6 source 1770001236"
```

A packet whose prefix is not of this form, or whose event Core would refuse, makes no event. The Outpost logs the first such
packet of each prefix with the reason, for at most 100 prefixes in a run.

### The event

- **Time:** the kernel's time of the packet. The kernel gives none in the output and postrouting hooks; those packets get the time they are read,
  which is up to about a second later, as the kernel collects packets before it hands them over.
- **Interface and direction:** the interface the packet came in on, with `in`; for a packet the box itself sends, the one it
  leaves by, with `out`. A forwarded packet is therefore `in`, also when the rule is about where it goes, but for one case: a routed IPv4 multicast
  packet logged at postrouting has no input interface there and is reported as `out`. Log it in the forward hook to get its input interface.
  Names are looked up by index and kept for 10 seconds. An interface that is gone keeps its last name, or is named by its index, as `if7`.
- **Protocol:** the IP protocol after IPv6 extension headers, by its IANA name in small letters (`tcp`, `udp`, `icmp`), but
  `icmpv6` for ICMPv6, which Core's reports know, and `ospf` for OSPF; or its number when the Outpost has no name for it.
- **Ports and TCP flags:** ports for TCP, UDP, UDP-Lite, SCTP and DCCP; flags in pf's letters and order, `FSRPAUEC`.
- **Detail:** `request` or `reply` and the id of an ICMP or ICMPv6 echo; `type<N>` and `code<N>` of any other ICMP message.

The kernel copies at most 256 bytes of each packet. A packet that does not show its ports there, such as a later fragment or
one cut short, makes an event without them. An IPv6 packet whose extension headers run past those bytes has the last header they name as its
protocol, such as `ipv6-opts`. A packet that does not show its addresses makes no event.

### What is lost, and when

The Outpost sends at most 500 events a call, as soon as that many wait, and what waits each second. Reading never waits for
Core. Core learns of these losses in `lost`, which goes with the next
event: `FirewallEvents` takes no call without one, so a loss waits until a later packet makes an event.

- **In the kernel:** packets the group's socket had no room for, because they came faster than the Outpost read them. The gaps in the kernel's sequence numbers count
  them, so a loss is known once a later packet of the group arrives. Every packet of the group counts, also one whose
  prefix makes no event.
- **In the queue:** while Core is down or slow the newest 10000 events are kept beside the call under way, and the older ones dropped.
- **In a call** that Core answers with an error other than `unavailable`, since a repeat would get the same answer.

Not counted: packets refused because of their prefix or their event ([The prefix](#the-prefix)), packets logged while no reader holds the group (the Outpost does not run, or tries again to bind it), and what
the Outpost holds when it stops.

A group that cannot be read, because another process holds it or the Outpost lacks the right, is logged once until that
changes and tried again each second. The jobs go on.

### What the platform must give

- A group that only pfBlockerNG's rules log to and no other process reads: the kernel gives a group to one reader.
- Rules with the prefix above, in chains of an `ip`, `ip6` or `inet` table. Chains of other families can hand over a frame
  that does not start at the IP header. Leave out `snaplen`, or set it to at least 256: a smaller one cuts the headers.
- Interface names of printable ASCII without commas and double quotes. The packets of any other interface make no event.
- `CAP_NET_ADMIN`, `AF_NETLINK` sockets in the unit's sandbox, and the kernel module `nfnetlink_log`.
- Core started with `--firewall-events`. Without it Core answers `unavailable`, and the Outpost keeps the newest events and tries again.
- Optionally a journal for the events, with its native socket in Core's `--firewall-journal`
  ([The journal](core-api-protocol.md#the-journal)). The socket must be there for Core to write to: Core's user needs the right to write to it,
  and the unit's sandbox must show its path and allow `AF_UNIX`. Set the journal's `RateLimitIntervalSec=` and `RateLimitBurst=` for the packets you log, as its defaults drop a
  flood without Core knowing. Without a journal Core writes files in its `--log-dir`. With
  one for `--dns-journal` too, start Core without `--log-dir`: its own logs then go to [its output](core-api-protocol.md#logs-in-the-services-output).

## Set files

- **Path:** `<set-dir>/<set>`, one per set the platform declares: `crowdsec_v4`, `crowdsec_v6`, and the `pfB_*` sets the
  `apply` job loads, each named by its resource's alias (`ip-set/Abuse/ipv4` is `pfB_Abuse_v4`).
- **Format:** one member per line, each line ending in a newline. A member is an address or prefix of the set's family
  in one spelling: a host as Go's `netip.Addr.String()` gives it (a bare address, never `/32` or `/128`), any other
  prefix as `netip.Prefix.Masked().String()` gives it (`address/length` without host bits), as Core's bodies spell them. Members are unique and sorted in byte order, as in Core's canonical bodies. No ranges, comments, blank
  lines, zones or IPv4-mapped IPv6 addresses. An empty file is an empty set.
- **Overlap:** lines may overlap, such as a `/24` and a host inside it. The platform declares each set with
  `flags interval; auto-merge`, so that its own load of the file with `nft` merges overlapping and adjacent members; without `auto-merge`
  `nft` refuses such a list (`Error: conflicting intervals specified`). The Outpost's refill merges them itself (below).
- **Atomic write:** `<set-dir>/.<set>.tmp` is written and synced, renamed over `<set-dir>/<set>`, and the folder is
  synced.

## The refill transaction

The Outpost sends a refill to the kernel itself, over netlink, with `github.com/google/nftables` (issue #5115). The `nft` program
reads the members of every other set of ranges in the table before it adds to one, so a list of 100 addresses took half a
minute beside one of a million.

- **One batch:** the flush of the set, then its new ranges, 1000 a message. The kernel carries out all of it or nothing. It
  names its set alone, so the members of other sets are not read, and changes neither the set's definition nor its counter.
- **Ranges:** the set is given the list's addresses as the fewest ranges, with overlapping and adjacent members merged, as `auto-merge` makes `nft` do when the
  platform loads the file. Both ways give the same set. The kernel refuses overlapping ranges, and `nft add element` on a
  set whose ranges lie next to each other loses some of them. Only the kernel's set is merged: the file, the counts and the cursors keep each
  member as Core sent it.
- **A range** is its first address and, as the end, the address after its last one. One that reaches the last address of its
  family has no end, and is marked as an open interval, without which `nft monitor` does not show it.
- **Errors:** the kernel answers with an error number: `ENOENT` is a missing set or table, any other number a failure. No answer is a
  success. An answer that is lost for lack of memory comes as `ENOBUFS`, which is a failure.
- **The socket** is opened for one refill and closed after it. Its send buffer is raised to the size of the batch, at most 72 bytes a range, over the
  system's limit, which takes `CAP_NET_ADMIN` in the host's user namespace. The library waits for the answer with `select`, which takes
  descriptors up to 1023 only: a refill whose socket gets a higher one, in an Outpost with that many open files, fails before it is sent.

The platform's own unit needs nothing more for it than `AF_NETLINK` sockets and `CAP_NET_ADMIN`, which the other netlink uses
of this page need too, and the system calls of systemd's `@system-service`.

## The lock

`<set-dir>/lock` is taken with `flock(LOCK_EX)`. The Outpost creates it if it is missing, mode `0644`, and opens it
read-only, so the platform can take it the same way whoever created it.

- The Outpost holds it from before it sends a refill until the file is written, for every operation that changes a file. It
  tries it again every 100 ms while another holds it, within the request's bound; then the operation fails, and Core's
  next reconcile covers it.
- The platform holds it from before it reads the set files until its own `nft -f` that loads the table returns, in every
  path that replaces the table. The platform takes its own locks first; the Outpost takes only the set lock, so the two
  cannot deadlock.
- A load therefore reads the newest file, or commits before the next refill starts. It never commits an older body over a
  newer refill.

## What the platform must do

- Declare `crowdsec_v4`, `crowdsec_v6` and the `pfB_*` sets with `flags interval; auto-merge`.
- Declare a named counter with the name of each of these sets, and refer to it in the rule that blocks by the set ([Counters](#counters)).
- Fill each set from its file whenever it declares it or loads the table, under the lock. A missing or unreadable file
  fills the set empty.
- `counts` reads the entries from the files, not from the kernel. A set changed outside this contract, such as one an
  administrator flushes by hand, goes unnoticed until the next change or load.

## Tests and measurements

The unit tests in `go/pfb_nft_outpost` run unprivileged, with a fake nftables and, for the apply job, a fake Core API. `TestLiveNftables` runs the Outpost against
the kernel's nftables, NFLOG and connection tracking in a network namespace of its own (the test binary runs itself again under `unshare -n`); it skips,
saying why, without root, `nft`, `unshare`, or the right to make a network namespace.

`go/pfb_nft_outpost/bench_refill.sh` measures refills of a 1,000,000-address set and of a small set beside one, and one `kill-listed` of such a set
against 200,000 connections. It is no gate.

On Linux 6.12 (amd64, 6 CPUs) a refill of 100 addresses took under 0.1 s beside a set of 1,000,000, and one of 1,000,000 IPv4 addresses
3.1 to 5.2 s, in a benchmark process that peaked at 350 MiB with the making of its lists. 1,000,000 IPv6 addresses, sent in the order of the
addresses and not in Core's byte order, took 7.5 s and 480 MiB. None of them lay next to another, the case with the most ranges.

Ending 10,000 connections out of a table of 200,000 took 0.33 s (Linux 6.12, amd64, 6 CPUs), of which reading the table took about 0.28 s.
On the same host a `kill-listed` of a 1,000,000-address set against 200,000 connections, 2,000 of which it ended, took 0.9 to 1.1 s, and the process
peaked at about 49 MiB.
