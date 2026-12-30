# Running live-VM smoke suite locally on Debian

Dev-only notes for running `tests/smoke/` (ADR-04) on Debian/KVM LXC box, outside
GitHub Actions. These cost real time to relearn; CI workflow
(`.github/workflows/smoke-single.yml`) is source of truth for canonical invocation.

## Prerequisites

### On the orchestrator (your laptop/workstation)

- `ssh` reach to LXC pool (`PFB_BOXES`).
- Git worktree of branch under test checked out locally (orchestrator reads
  HEAD to derive default `--ref`).

### On each LXC box (pre-provisioned once)

Pool is `pfb-box-1` … `pfb-box-8`, Debian 13 (trixie), x86_64.

- `/dev/kvm` present + writable (hardware virtualisation). Everything need KVM.
- Every tool `scripts/smoke-on-box.sh` preflights, in full: `git`, `jq`, `curl`, `uv`,
  `oras`, `python3`, `ssh`, `qemu-system-x86_64`, `qemu-img`, `dig`, `iptables`, `zstd`,
  `tar`, `unzip`, `pgrep`. On Debian those come from `git`, `jq`, `curl`, `qemu-system-x86` +
  `qemu-utils`, `dnsutils` (`dig`), `iptables`, `openssh-client`, `zstd`, `tar`, `unzip`,
  `procps` (`pgrep`) and `python3`. `rsync` is needed too, but only by `test_install_from_repo` (the host runs it in
  `scripts/install-from-repo.sh`; the ci image bakes it), so `smoke-on-box.sh` does not preflight it.
  Dependency package builds use the repository's exact Python and
  packaging toolchain rather than Debian's ambient pip; prepare it with
  `uv sync --locked --group smoke --group dep-pkg-build`.
- Everything but `uv` and `oras` comes from apt. Those two are not packaged for Debian:
  install them from their release tarballs, SHA-256 verified, into `/usr/local/bin`.
  Boxes currently carry **uv 0.12.3** and **oras 1.3.3**. CI uses the uv the ci image bakes;
  the locked environment is what fixes dependency-package bytes.
- Guest SSH key (baked into smoke images) at `/root/smoke-ssh-key`.
- pfBlockerNG clone at `/root/pfBlockerNG`, with its remote named `origin` (the
  default unless `--git-remote`/`PFB_GIT_REMOTE` says otherwise). The orchestrator's
  bootstrap only `cd`s into it, narrows the sparse checkout, fetches `--ref` plus the
  `ci-metadata` ref, and checks out `FETCH_HEAD` — it never clones, so a fresh box
  needs a one-time `git clone https://github.com/pfBlockerNG/pfBlockerNG
  /root/pfBlockerNG` (any branch; every run re-points it at the ref under test).
- FreeBSD-ports checkout under `/root/FreeBSD-ports` (auto-cloned/updated by
  `smoke-on-box.sh`; an absent — or empty — directory self-bootstraps via
  `sparse-clone-ports.sh`, issue #2490).
- Egress to `go.dev`, `dl.google.com`, `proxy.golang.org` and `sum.golang.org` while the source under test carries
  `go/go.mod`: `smoke-on-box.sh` runs `scripts/go_toolchain.py install` before the package build, which
  downloads the pinned Go toolchain, checks its sha256 before extracting a byte and keeps it, with every Go cache,
  in one private directory under the system temp directory. The directory is removed after the whole run (the smoke
  module builds its DoQ client with the same compiler); nothing is installed on the box and the user's own Go
  caches are never touched. A source without the module gets no toolchain and no download.

Image storage is not a box prerequisite. Each workload clears and pulls its selected
pfSense image (and civm image unless `--no-two-vm`) into
`/root/images/{pfsense,civm}` on the box. The directories deliberately do not persist as
a cache: retaining every digest on every box needs eviction and eventually fills the
box storage.

### Shared image registry (recommended for multi-box pools)

Run one pull-through OCI registry outside the smoke boxes when using a multi-box pool,
especially with `--shards`. A shared registry keeps image storage and retention in one
place while every box pulls over the LAN. zot is known to work with this setup.

Put the registry address in `/etc/environment` on every box:

```text
PFB_LAN_REGISTRY=registry.lan:5000
```

The value is a bare `host[:port]`, without a scheme or trailing slash. The registry must
serve the GHCR paths `pfblockerng/pfsense-ce` and `pfblockerng/civm` anonymously over
plain HTTP. `smoke-on-box.sh` rewrites leading `ghcr.io/` image references to this
registry and still resolves and pulls the exact digest selected for the leg. When the
variable is unset, pulls use GHCR and `SMOKE_GHCR_TOKEN` may authenticate them.

## Running (new: via lease + on-box execution)

Orchestrator leases box, runs EVERYTHING on it — images, build, pytest:

**First check whether this box has a `smoke` host.** When `ssh smoke` resolves in the
box's ssh config, that appliance host runs every tier itself and `PFB_BOXES` is not used
at all:

```sh
ssh smoke pfb-test smoke|ui-render|ui-e2e|ui-browser [--ref <sha>] [--filter <expr>]
ssh smoke pfb-test unit [pytest args...]      # no --ref; runs the host's own checkout
ssh smoke pfb-test gates [--diff BASE]        # no --ref; gates a working tree
```

The LAST line of stdout is the results path — cite it in findings.

`--ref` and `--filter` belong to the **live-VM tiers only**; those fetch the ref from origin
on the box, so a tier run only ever sees pushed commits. `unit` and `gates` reject `--ref`
outright: they run where they are invoked, against a checkout that sits on `devel`. Pointing
them at a PR branch silently returns rc=5, "no tests collected" — a zero-test green that
proves nothing. To gate another commit, do what the harness tells you and use a worktree:

```sh
git worktree add --detach /path/to/wt <sha>
cd /path/to/wt && uv run --locked pytest tests -q -k EXPR
```

**Otherwise** `PFB_BOXES` is the pool of ssh targets to lease from. Set it from this box's
own configuration. **No pool address is tracked in this repository** — the boxes belong to
whoever runs them, and a hardcoded pool times out for everyone else. Do not infer a pool
from anywhere else in the tree either: `tests/shell/select_box_spec.sh` uses *fake* boxes
for lease-token assertions, and a run pointed at those fails with `No route to host` and
reads like harness broken.

```sh
export PFB_BOXES="root@<box-1> root@<box-2> root@<box-3> root@<box-4>"   # this box's own pool, never a tracked address

# Full smoke (marker=smoke, current HEAD), four shards on four boxes by default:
scripts/local-smoke.sh

# Specific --filter (pytest -k expression rides as one quoted arg, no word-split):
scripts/local-smoke.sh --filter "test_dns_redirect or test_killstates"

# Different marker (e.g. the reboot-persistence tier):
scripts/local-smoke.sh --marker reboot

# Skip civm (two-VM LAN-client tests will SKIP):
scripts/local-smoke.sh --no-two-vm

# The ADR-14 Web-UI tiers (ui_render / ui_e2e / ui_browser):
scripts/local-smoke.sh --marker ui_render

# A different pkg channel (stable|testing|edge|nightly; default nightly):
scripts/local-smoke.sh --channel edge

# Build against a FreeBSD-ports branch or commit that is not on the default branch yet
# (default pfblockerng/use-github; --ports-repo takes OWNER/NAME or a URL):
scripts/local-smoke.sh --ports-ref 0123abcd0123abcd0123abcd0123abcd0123abcd

# Fetch the ref (and ci-metadata) from a different git source — a local mirror, a
# fork, or an air-gapped copy (issue #2497). Per-run; never repoint a box's origin:
scripts/local-smoke.sh --git-remote git://mirror.lan/pfBlockerNG.git --ref mybranch
```

`--channel` decides which port `.pkg` built from, and port NAMES package
(`pfSense-pkg-pfBlockerNG-<channel>`), so it decides which artifact suite installs. Default
is `nightly`, the port `devel` pairs with and the channel `build-pkg-linux.yml` builds
(issue #2166); `release/X.Y` lines pair with `edge`. Run on any other channel
verifies differently-named package than CI ships (issue #2206). Two defaults kept
in step: `tests/test_issue2166_workflow_channel_inputs.py` pins workflows and
`tests/smoke`, `tests/shell/local_smoke_channel_spec.sh` pins this script's own default.
Nightly's `YYYYMMDDHHMMSS.<7-sha>` version is stamped by `build-leg.sh` from box's
checked-out HEAD; `--pkgversion` overrides it. Pass `--channel` explicit if verifying
specific artifact. Unknown channel refused before box leased,
because `build-pkg-portable.py` would otherwise reject it on box after
lease and ports clone.

UI-tier marker auto-scopes run to `tests/smoke/ui` with 300s per-test ceiling
(matching `ui-tests.yml`); `ui_browser` also installs headless Chromium binary on
box. **webConfigurator admin password must be on box** — UI fixtures log in over
CSRF form, so unset `SMOKE_ADMIN_PASSWORD` FAILS whole tier (never skips — skipped
tier = false green). Put it (and optional `SMOKE_ADMIN_USER`, default `admin`) in box's
`~/.ssh/environment` (needs `PermitUserEnvironment yes`) so on-box pytest inherits it; it
must match password baked into pfSense image box pulls.

All UI tiers also provision the civm LAN client for DDR gateway coverage; do not
use `--no-two-vm` for a full UI run. In CI, `ui-tests.yml` resolves and caches the
client by digest (variables `SMOKE_CLIENT_IMAGE_NAME` / `SMOKE_CLIENT_IMAGE_TAG`,
default `civm:v1`) and exports `SMOKE_CLIENT_IMAGE_DIR`. Set the
`SMOKE_CLIENT_MAC_ADDRESS` secret to the data-NIC MAC matching the image's static
DHCP lease. It is masked and redacted on CE and Plus alike; Plus still requires
its own `SMOKE_PLUS_MAC` / `SMOKE_PLUS_SMBIOS_UUID` secrets. Missing-client skips
are not allowlisted.

```sh
# Explicit ref:
scripts/local-smoke.sh --ref origin/devel
```

EXIT trap in `scripts/select-box.sh` releases lease automatically (Ctrl-C included).
All images, ports, build, sysctl, pytest run ON box — orchestrator only provides
bootstrap command string.

### Sharded runs (issue #797)

```sh
# Lease 3 boxes concurrently, each running one module-level shard of the smoke suite:
scripts/local-smoke.sh --shards 3
```

A full run (no `--filter`, marker `smoke`) defaults to `--shards 4`, because one box runs
past a 2-hour task limit (issue #4558); it refuses to start when `PFB_BOXES` lists fewer
than four boxes. A scoped run defaults to one shard. An explicit `--shards N` always wins,
so `--shards 1` runs a full suite on one box.

`--shards N` leases N boxes at once, one `select-box.sh` invocation per shard,
each forwarding `--shard I --shard-total N` down to `run-smoke.sh` (module round-robin via
`scripts/shard-modules.sh` — same splitter CI's `smoke.yml` uses, so local and CI sharding
same mechanism). Logs land one-per-shard under kept `mktemp` dir (path printed at
start and end); run exits non-zero iff any shard failed, and prints summary plus each
failed shard's last 25 log lines.

Constraints: `--shards N>1` refuses `--filter` and any `--marker` other than default
`smoke` — narrowed run can collect zero tests for given shard, and pytest's exit 5 (no
tests collected) would fail that shard spuriously. An explicit `N` should stay at or under free
`PFB_BOXES` pool; oversized `N` just makes excess shards fail loudly on
`select-box.sh`'s own pool-exhaustion path rather than pre-counting pool.

### Isolated scheduled-maintenance acceptance

Ordinary smoke retains `.pfb_cron_disable` and starts Core's Updates and maintenance explicitly.
Only the owner-approved production-cadence case accepts a bounded exception:

```sh
scripts/local-smoke.sh --scheduled-exception allow --marker smoke --shards 1 \
  --filter test_core_scheduled_maintenance_applies_and_retries
```

Use the configured disposable `PFB_BOXES` pool. Native runs follow the independent
worker model of #4025 (Core starts the maintenance worker, the Outpost does no
scheduling); this document records no further release of the operation-lifetime
integration hold, and the harness is not permission to certify an unsafe runner.

The flag requires literal `allow`, marker `smoke`, one shard (on-box index 0), and
that exact filter. Inherited `SMOKE_SCHEDULED_EXCEPTION` is discarded. Package
install, enabled apply and upgrade retain the sentinel and must leave no pfBlockerNG
crontab entry in config or root crontab: Core runs the tick, the metrics export and the counter clearing.

`SmokeVM.scheduled_maintenance()` refuses a nonowned guest, unreadable job state,
a competing dispatcher or stopped system cron. It never stops, starts, signals or
reconfigures cron and never deletes a job. Only its fixed internal sentinel-removal
command is admitted; ordinary SSH remains guarded. On every exit it restores and
verifies the sentinel **before caller configuration cleanup**, rechecks dispatch
absence, and requires the same running cron identity.

The case skips in ordinary and CI smoke runs (`tests/skip-allowlist.txt` records the skip) and is exercised only by this explicit exception run.
It observes four real guest quarter-hour boundaries (up to 15 minutes each), records guest
timestamps and has a 4500-second body cap. With the sentinel present and a change pending,
Core (restarted so that its first skip is logged) starts nothing. With the sentinel absent, Core
runs the maintenance and starts the `apply` Update for the pending change. Next, with a feed's
`.fail` marker, it starts the `retry` Update that fetches the feed again. With the package
disabled, Core starts nothing. Each phase ends on an event (Core's flip line, a new
`maintenance.log.result` receipt in Core's state dir, or an ended Update), never on a margin
after the boundary. The PHP tick is retired (issue #4599) and the maintenance keeps no duty
ledger (issue #3996). Unexercised native duty effects must be reported separately, not inferred
from timer activity alone.

The other two lanes need no exception: the metrics lane (`test_smoke_metrics.py`) and the
counters lane (`test_smoke_counters_lane.py`, which steps the guest clock and restores it in a
`finally`) ignore `.pfb_cron_disable`. `test_smoke_no_cron_entry.py` and
`ui/test_no_cron_entry_widget.py` assert that no pfBlockerNG entry (`pfblockerng.php` or
`pfb_core_`) exists in root's crontab, `/etc/crontab` or config.xml `cron/item` after install,
upgrade, sync and a widget save.

### How it works

1. `local-smoke.sh` leases one box from `PFB_BOXES` via `select-box.sh -- <bootstrap>`.
2. On box, `smoke-on-box.sh` (invoked by bootstrap) runs in order:
   - `git sparse-checkout` (only `src`, `scripts`, `stubs/python`, `tests/smoke` and `go` —
     about 15 MB of a 74 MB tree by `git ls-tree -r -l`; `go` is the pfB-DNS gateway's source, built into the
     package),
     then `git fetch` + `git checkout FETCH_HEAD`. Ref resolved HERE; the leg
     runs the already-resolved tree and never fetches.
   - `sparse-clone-ports.sh` to bring `/root/FreeBSD-ports` to `pfblockerng/use-github`.
   - when the source carries `go/go.mod`: `go_toolchain.py install` (above), so the build below has Go.
   - the leg on the box itself, after `sysctl -w net.ipv4.ip_unprivileged_port_start=53`.
     `oras` pulls pfSense and civm images into `/root/images/{pfsense,civm}`.
     The shared registry described above is the durable fleet cache when
     `PFB_LAN_REGISTRY` is set; qcow2 directories on the boxes remain workload-local.
   - kill the VMs that a dead run of this checkout left behind, and no other (#6598). Port floor lowered by the caller, not in-script:
     the bootstrap `local-smoke.sh` sends runs
     `sysctl -w net.ipv4.ip_unprivileged_port_start=53` before the handoff, and `smoke-on-box.sh`
     treats the floor as a precondition, refusing to run when above 53 and naming the
     command the caller has to run.
   - `build-leg.sh` → `SMOKE_PKG`.
   - `run-smoke.sh --paths <P> --marker <M> --timeout <T> [--filter <K>]` — `<P>`/`<T>` derive
     from marker (`scripts/lib/smoke-tier.sh`): UI tier → `tests/smoke/ui` + 300s, else
     `tests/smoke` + 30s; `ui_browser` marker also installs Chromium first.
3. `run-smoke.sh` is ONE canonical pytest argv — same script CI uses.

CI `scope=impacted` / min-CE / auto-derived-`-k` defaulting (see
[architecture-notes.md](architecture-notes.md) "Selective dispatch") is **CI-only** — locally
you pick target and `-k` yourself.

All step logic (`select-box.sh`, `smoke-on-box.sh`, `build-leg.sh`, `run-smoke.sh`) lives in
`scripts/` and runs identically on local box and in CI — workflows are thin dispatch
wrappers. Shared `scripts/lib/git-env-scrub.sh` scrubs six GIT_\* vars that
pre-commit hook exports; every script sources it at entry so git fixture repos never
corrupted by inherited GIT_DIR.

## The two-VM topology

Many cases (`test_dns_redirect.py`, anything depending on `lan_interface`) need
**civm** Debian client connected to pfSense LAN, or they SKIP. `smoke-on-box.sh` pulls
civm image automatically (unless `--no-two-vm` passed).

civm OCI image at `ghcr.io/pfblockerng/civm:v1` (~600 MB). qcow2 named
`pfSense-CE-v1.qcow2` and its OCI annotation says "pfSense CE" — **that label is templated
lie**; image is Debian client, not pfSense.

Each `SMOKE_*_IMAGE_DIR` must hold **exactly one** `*.qcow2` after its direct pull. The
leg removes those directories when the workload exits.

A session that collects `tests/smoke/test_ha_topology.py` (fixture `ha_pair`) also boots a SECOND
pfSense guest (2 GiB) from the same image, joined to the first on net3 by a loopback UDP link. It uses
lane ports +3..+5 (lane 0: peer SSH 2227, web 8085, LAN socket 12345, sync UDP 12343/12344) and runs
CE legs only, e.g. `scripts/local-smoke.sh --no-two-vm --filter test_ha_topology`.

Rows that cover a mixed-version pair (a node upgraded from the previous build, or one still running it)
install a second package, the **previous-devel** `.pkg`, on one node. `smoke-on-box.sh` builds it right after
the branch package and exports it as `SMOKE_PREV_PKG`; `smoke-single.yml` does the same in CI for the `smoke`
marker. It is built from the last devel commit before the per-field XMLRPC sync series (#3455), where the
sender still keys off `syncinterfaces`. That commit is pinned in one place, `scripts/build-prev-pkg.sh`;
`sh scripts/build-prev-pkg.sh --print-ref` prints it. It is fetched by SHA when a shallow checkout or a box
clone lacks it.
The same builder, channel (read from the branch package's name) and runtime tuple build it. Its ports
recipe is pinned with the source commit, so only the source differs, and the log carries
`build-prev-pkg: ref=<commit> pkg=<file> version=<v>`. A failed build stops the run before pytest. Fixture
`prev_pkg` fails, never skips, when a leg has `SMOKE_PKG` but no `SMOKE_PREV_PKG`.

Both builds are the same package name and version, so `pkg add` of the other one is a no-op ("the most
recent version ... is already installed") and `helpers.deploy` never switches a node. `tests/smoke/test_ha_policy_versions.py`
(`scripts/local-smoke.sh --no-two-vm --filter test_ha_policy_versions`) swaps a node with `pkg add -f`
(`ha_versions.install_build`; the stored config survives, as in an upgrade) and proves the build from the
installed code, printing `PFB_HA_BUILD node=<A|B> phase=... build=<previous|branch> pkg=... inc_sha256=...`
for every node it touches; it restores the branch build on both nodes before and after every test.

`tests/smoke/test_settings_family_lifecycle.py` (`scripts/local-smoke.sh --no-two-vm --filter test_settings_family_lifecycle`)
installs the **shipped v3.3.13** `.pkg` too, to prove the 3.2 -> 4.x -> 3.3.13 settings round trip on a single VM
(#3710). `smoke-on-box.sh` fetches it right after the previous-devel package and exports it as `SMOKE_LEGACY_PKG`;
`smoke-single.yml` does the same in CI for the `smoke` marker. Those are the exact bytes of the public GitHub Release
asset for the leg's edition and pfSense version (`pfSense-pkg-pfBlockerNG-3.3.13-<CE|Plus>-<major.minor>.pkg`),
downloaded and checked against a sha256 pinned in one place, `scripts/fetch-legacy-pkg.sh`; nothing is rebuilt. The log
carries `fetch-legacy-pkg: tag=<t> leg=<L> pkg=<file> sha256=<h>`. A failed or timed-out download and a hash mismatch each
stop the run before pytest. A leg the release shipped no package for (the script exits 3) does not: the run carries on
without `SMOKE_LEGACY_PKG`, and only this module fails. Fixture `legacy_pkg` fails, never skips, when a leg has
`SMOKE_PKG` but no `SMOKE_LEGACY_PKG`.

Published channel builds all carry the canonical package name, so a real 4.x -> 3.3.13 move is a same-name
`pkg install -f` (`scripts/install.sh` step 9c). The smoke build is named for its channel (`-nightly`), so `pkg add -f` of
the shipped file does not replace it: pkg ignores the file conflict "by forced mode" and registers both packages. The
module therefore goes back with `pkg delete` of the branch build and then `pkg add` of the shipped file, the closest
shape the harness can reach. It stages Netgate 3.2's unmarked settings after `pkg delete`, and puts the branch build,
baseline config and snapshot files back after every test.

## Building the `.pkg` off-FreeBSD (CI reference)

Portable Linux builder builds the nightly package from this repository's `packaging/nightly/`
definition, with no FreeBSD-ports checkout (issue #4322). For CE 2.8 (values from CE 2.8 entry in
ci-metadata matrix):

```sh
python3 scripts/build-pkg-portable.py \
  --channel nightly --local-src . \
  --pkgversion "$(sh scripts/nightly-pkgversion.sh "$(git rev-parse HEAD)")" \
  --abi FreeBSD:15:amd64 --py-flavor py311 --php 8.3 --out out/
```

A release channel (`--channel` stable, testing, edge) still needs `--ports`, a FreeBSD-ports
checkout containing that channel's recipe.
`pkg add` checks dep is PRESENT, not its version, so this `.pkg` installs on
baked-deps image.

`scripts/build-leg.sh` wraps above with run-keyed defaults (ports-dir, out-dir, channel).
On box, `smoke-on-box.sh` calls it automatically.

## Driving the pfSense guest — tcsh vs `/bin/sh`

**pfSense `root`'s login shell is `tcsh`, not POSIX `sh`.** Command sent to bare
login shell over SSH is therefore parsed by **tcsh**, and tcsh is *not* sh-compatible — so
script that works in your terminal can silently mis-parse on guest, producing wrong output
rather than error. This bit real investigation: `grep -E` probe returned false
`rules.debug:0` (rule "absent") purely because tcsh mangled command.

**Rule: always wrap guest commands in `/bin/sh -c`.** Never assume login shell is POSIX.

```sh
# WRONG — runs under tcsh:
ssh root@pf "/usr/bin/grep -nE 'rdr|\\(self\\)|port (53|853)' /tmp/rules.debug"
# RIGHT — force /bin/sh:
ssh root@pf /bin/sh -c "'/usr/bin/grep -nE \"rdr|\\(self\\)|port (53|853)\" /tmp/rules.debug'"
```

tcsh specifically mishandles, vs `sh`:

- redirection — `2>&1` is syntax error in tcsh (it wants `>&`); stray `2>&1` mis-parses;
- here-documents and `$(...)` command substitution differ;
- `grep -E` / `awk` pattern containing `(`, `)`, `|`, `$`, `{` `}` — tcsh's history/glob/var
  parsing can eat them before program sees them;
- quoting rules and `!` (history expansion) differ.

In harness this already handled — `SmokeVM.ssh` routes **every** guest command through
`/bin/sh -c` (remote argv re-quoted into one POSIX-sh command line; see
`tests/smoke/conftest.py`). When you add new on-box command (in harness or by hand),
keep that contract. One exception is **`pfSsh.php`** snippet, which is piped on **stdin**
and ends with `exec` then `exit` (pfSense developer-shell contract) — that is not tcsh
command line at all (see `pfSsh.php` gotcha below).

## Gotchas that cost time

- **Background VM boots get killed.** Plain `nohup boot_vm.sh ... &` from tool/CI
  shell dies when shell returns. Fully detach with `setsid` + stdin from `/dev/null`:
  `QMP_SOCK=/tmp/x.sock setsid sh tests/smoke/boot_vm.sh --role pfsense IMG OVERLAY > log 2>&1 </dev/null &`.
  Setting `QMP_SOCK` also switches `boot_vm.sh` to `-serial stdio` (clean for redirection)
  instead of `-serial mon:stdio`. `OVERLAY` is required and yours to delete once qemu exits:
  `boot_vm.sh` execs qemu, so it cannot clean up after it; keep it in a per-run dir you remove.
- **`pfSsh.php` contract.** Pipe PHP on **stdin**, and last two lines fed to it
  MUST be line `exec` then `exit`, or it hangs and is Killed. When wrapping in shell
  heredoc, QUOTE inner delimiter (`<<'PHP'`) so shell does not expand PHP
  `$variables` before pfSsh sees them.
- **Some pfSense functions are not callable from `pfSsh.php` eval.** `interface_vip_configure`,
  `filter_configure_sync`, etc. need full rc environment (`shaper.inc`/`interfaces.inc`
  globals); bare call throws "undefined function" or builds degraded result. Use
  `/etc/rc.*` entrypoints (e.g. `/etc/rc.filter_configure_sync`) over SSH instead.
- **SSH hangs on `php ... | tail`.** pfBlockerNG `update` restarts daemons that inherit
  command's stdout fd, so piped reader never sees EOF and SSH blocks to its timeout.
  Redirect to file in background and poll: `nohup php ... pfblockerng.php update >/tmp/up.log 2>&1 </dev/null &`,
  or follow with `tail -F`.
- **`pfctl -sn` rendering.** Loaded rdr rule shows **physical device** (`vtnet2`),
  never config name (`lan`), and renders **port 53 as `domain`**. Resolve config to
  device with `get_real_interface()` and match `domain`/numeric — do not grep for
  config name or literal `53`.
- **Wait on signals, not timing.** After config change, force deterministic apply
  (e.g. blocking `/etc/rc.filter_configure_sync`) and read once, rather than polling for
  effect against fixed timeout (a rule-changing `reload()` launches the script detached,
  so apply can lag).
- **Free ports between runs.** A VM left behind holds the host forwards (pfSense ssh 2222 /
  web 8080, civm ssh 2223) and the LAN crossover socket. `smoke-on-box.sh` kills those of its own checkout. By hand,
  kill the pid of your own VM, never by name: a host is shared (#6598).
- Published CE image reports `2.8.1-RELEASE` even though its tag is `2.8`.
