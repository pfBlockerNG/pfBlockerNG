# Launching and waiting on external processes

Scope: launch + wait on external processes, FreeBSD/pfSense. Load when: code runs `timeout(1)`, `mwexec_bg()`, spawned daemon, or live-tail/poll loop.

Running external OS process from PHP or shell then *waiting on it* has non-obvious semantics that bit this package — post-update hook falsely timing out and killing daemon it just (re)started, Update-page live tail hanging. Read before writing or changing code that runs `timeout(1)`, `mwexec_bg()`, spawned daemon / `service` restart, or live-tail / poll loop.

## FreeBSD `timeout(1)` is a process *reaper* by default

Default mode: `/usr/bin/timeout` calls `procctl(PROC_REAP_ACQUIRE)`, becomes **process reaper** (FreeBSD source: `bin/timeout/timeout.c`). Changes two things:

- **Does not exit when direct child exits.** Waits until *every* descendant gone (loop breaks only when reaper status reports `rs_children == 0`), then on alarm signals **whole reaped tree**.
- **Backgrounding cannot escape it.** `&`, `nohup`, even proper double-fork + `setsid` daemonization normally reparent child to `init` (pid 1) and detach from original parent — but reaper *intercepts that reparenting*, so descendant reparents to **timeout** instead and still counts. Daemonizing does **not** detach process from default-mode `timeout`.

**Consequence:** command that deliberately starts long-lived daemon — e.g. HAProxy graceful reload — keeps `timeout` alive whole budget, then reaper-kill on alarm takes freshly-started daemon down with it. Symptom: false `TIMED OUT after <budget>s (killed)` logged *after* command's own work already finished in milliseconds.

## `--foreground` (`-f`): wait on / kill only the direct child

With `--foreground` no reaper:

- `timeout` exits as soon as **direct child** exits, ignoring anything that child backgrounded (those reparent to `init` normally, keep running).
- On overrun, `timeout` sends signal with `kill(child_pid)` — **direct process only**, not tree (genuine overrun still killed, SIGKILL after `-k` grace).

So command under `--foreground` may freely start daemon that survives command.

## Choosing the mode — match the command's intent

| Command pattern | Mode | Why |
| --- | --- | --- |
| Starts a survivor on purpose (service restart, daemon reload) | `--foreground` | let daemon live; finish when command's own work done |
| Transform pipeline / transient helpers that should die on overrun (`curl … \| jq … \| iprange …`) | default (reaper) | hung pipeline killed cleanly as whole tree; `--foreground` would SIGKILL only shell and orphan inner stages (blocked `curl` keeps running, reparented to `init`) |

In-tree, exactly that split:

- **ADR-12 update hooks** (Core's hook runner, `go/pfb_core/hooks`) signal only the hook's own process at its timeout and leave what it started alone — documented HAProxy recipe restarts daemon *meant* to survive.
- **`list_scripts` feed pre/post scripts** stay **default** — transform pipelines, hung `curl | jq` must die as whole tree on overrun, not orphaned. Feed script that starts a service is misuse: use **post-update hook** instead, where daemon case handled right.

### Core's Go process lifetimes

`internal/process` provides three entry points, and each one encodes a separate lifetime policy. `Run` is the strict policy,
`RunIndependent` is the independent policy, and `RunSurvivor` is the survivor policy.

| Entry point | Caller | Leader still running | After the leader exits | Owner (Core) dies |
| --- | --- | --- | --- | --- |
| `Run` (strict) | The feed pre-script and post-scripts (`feedparse.RunPreScript`, `feedparse.PostScript`). No production path calls it yet: the Go Update pipeline will run user scripts and external programs through it. | The command is Core's direct child in a watchdog-led process group. On cancellation or the scripts' 300-second limit, the group receives TERM. If the leader is still running 5 seconds later, the whole group is KILLed. The scripts report the limit as a timeout and the caller's cancellation as `PreScriptCancelled`, never as a timeout; a script that exited by itself keeps its exit status. | The remaining attached group is KILLed before `Run` returns. A child that calls `setsid()` leaves the group and survives. | On Linux and FreeBSD, the watchdog cleans up the group. |
| `RunSurvivor` (survivor) | The ADR-12 update hooks (`hooks.Runner`, issue #4035). No production path calls it yet. | At the hook's timeout, or when the caller's context ends, the hook's own process receives TERM, and KILL 5 seconds later if it is still running. Nothing else is signalled: this is `timeout --foreground`. | The runner returns at once with the exit status. It does not wait for a descendant, even one holding the output file (stdio must be files, never pipes), and signals nothing, so a service the hook started keeps running. | Nothing cleans up: a running hook keeps running, and its timeout is no longer enforced. |
| `RunIndependent` (independent) | The Update's apply program (the holder in `update/worker.go`). | The runner starts the program, waits for it, and returns its real exit status. It never signals the program or its descendants. | The runner returns the status and signals nothing, so descendants keep running. | Core stop, crash or restart ends observation, not the transaction. |

The Update program runs in an independent worker protected by `update.log.lock` and private receipts. Core stop or death
ends observation, not the transaction; a restarted Core observes a live worker or reconciles its completion. There is no
whole-Update cap or process-group kill; each download or script keeps its operation-level bound. Scheduled maintenance is not
present in this worktree: when #3996 integrates, it must use its own independent lane, not this strict runner or the Update lease.

#### User scripts

- Finish feed transforms and all writes to staged data **synchronously**, before returning.
- `&` and `nohup` do **not** detach a process from its process group. `setsid()` or a daemonizing `daemon(8)` launch establishes
  independent session or group ownership.
- Redirect stdio yourself when detaching (see "Don't let a daemon hold an output pipe").
- For an intentional long-lived service, use the **post-update hook** and the service's real daemonizing rc interface, not a
  transform script that backgrounds a process.

PHP's legacy `list_scripts` default-mode `timeout` reaper still captures detached descendants (see the reaper section above);
use the post-update hook.

#### Services the Update's apply can start

Nothing signals the apply's process group any more (PR #4025, issue #4022), so a service that remains in that group is not killed
by Core stop, crash or cancellation. This includes native Kea DHCPv4 and DHCPv6 (started by pfSense `mwexec_bg()`, which does not
leave the group), the firewall reload and the filter-log pipeline. The detach status below still determines what a strict caller
would kill.

The rows below are installed pfSense 2.8.1-RELEASE source and manual findings, plus the controlled native observations named after
the table. They are not a blanket runtime qualification of every service.

Core's `pfb_core_update.sh` execs PHP's `core_update` entry, whose
`pfb_core_update_serve()` runs the Outpost apply (`pfb_outpost_apply()`). Package functions below live in `pfblockerng.inc` or
`pfblockerng_apply.inc`; native functions refer to the captured installed includes.
Conditional starts are in scope even when the source-capture guest did not enable them.

| Reachable leaf / entry | Actual wrapper and target mode | Source-level conclusion / remaining qualification |
| --- | --- | --- |
| `pfb-core` | Generated `pfb_core.sh`: `daemon -r -R 5 -t pfb_core -P … -p … -o … pfb-outpost … -- …`, redirected stdio; the Outpost runs `pfb-core` as its child (#4303), restarts it 5 s after it exits, and on TERM sends it TERM, KILLs it at 4 s and exits | Install calls `restart_service('pfb_core')`; aborted-removal recovery starts it only if absent. An ordinary Update does not restart its owning Core. Explicit daemon wrapper, not a service-runtime proof. |
| pfB-DNS | In `pfb-core`'s process (#4303): Core applies the configuration it derives from its settings in-process (`SettingsChanged`, `InterfacesChanged`), or the generated `pfb_core.sh` start (row above) while Core is down | No process of its own. `pfb_dns_proxy_reconfigure()`'s Core call is bounded by `pfb_core_call()`'s timeout; a restore waits for the ready file to go, at most `PFB_DNS_PROXY_STOP_WAIT`; readiness is the gateway's ready file. In Standalone mode the Outpost stops and starts Unbound while it binds pfB-DNS's listeners, through its own settings job (`{"op":"unbound"}`: `killbypid()`, `services_unbound_configure()`); that job is queued with Core's and has no timeout, as no settings job is ever signalled. Core bounds its wait for the answer by `binderTimeout` (60 s). |
| Unbound supervisor | `pfb_stop_start_unbound()` gives the PHP launcher a verified new PGID, then runs `/usr/local/sbin/unbound -c /var/unbound/unbound.conf` | The launcher group is explicit; group cleanup is not itself daemon detachment. Installed config says `do-daemonize: yes`; installed Unbound 1.24.2 manual identifies `-d` as no-fork, absent here. |
| Unbound direct configuration | Listener-advertisement changes and Resolver moves → `services_unbound_configure(TRUE/FALSE)` → `sync_unbound_service()` → `do_as_unbound_user('start')` → `unbound -c …` | Same native target mode, without the package startup supervisor. `TRUE` also configures DHCP; both enabled-Resolver paths call `system_dhcpleases_configure()`, which returns immediately for Kea and conditionally starts the ISC lease monitor below. |
| `pfb_filter` readers and PHP consumer | `start_service()` / `restart_service()` → generated `pfb_filter.sh`: `{ tail_pfb … \| php_pfb … filterlog ; } >/dev/null 2>&1 </dev/null &` (legacy `clog_pfb` alternative) | Backgrounded brace group with outer stdio redirected; not detached, so the whole pipeline stays in the caller's process group. Not killed by Core: nothing signals the apply's group. |
| Firewall reload | `pfb_filter_reload_exec()` runs `/etc/rc.filter_configure_sync > /dev/null 2>&1 < /dev/null &` through PHP `exec()` | Backgrounded with stdio redirected, not detached: it stays in the caller's process group (a controlled target through the actual helper retained the caller's PGID on pfSense 2.8.1). Not killed by Core: nothing signals the apply's group. The reload can finish after the Update. |
| Native `filterlog` | Reload → `filter_pflog_start()` → `mwexec('filterlog -i pflog0 -p /var/run/filterlog.pid')` when absent | Installed package is 0.1_10. Matching official ports source calls `daemon(0, 0)` unless offline `-P` is supplied; actual argv has no `-P`. |
| Native `filterdns` | Reload → `filter_configure_sync()` → `filterdns -p … -i <interval> -c /var/etc/filterdns.conf -d 1`, or HUP if already running | Installed 2.2 matches official ports source: `-d` sets verbosity; `-f` sets foreground. With no `-f`, `main()` calls `daemon(0, 0)`. Source evidence, not a native runtime claim. |
| Native `xinetd` and on-demand children | Reload → NAT generation → `xinetd -syslog daemon -f /var/etc/xinetd.conf -pidfile /var/run/xinetd.pid`, or HUP | Installed 2.3.15_3 manual says `-dontfork` stays attached; it is absent. Generated services can later launch `nc` reflection helpers and `tftp-proxy`; these are xinetd descendants, not directly Update-launched daemons. |
| After-filter user command / plugin tree | Reload writes `/tmp/commands.txt`, runs `mwexec('sh /tmp/commands.txt &')`, and invokes `/usr/local/pkg/pf/` plugins | Arbitrary configured commands cannot be enumerated as fixed leaves. `&` does not detach them from their caller group; they stay in the reload's process group. No promise that every user command self-daemonizes. |
| ISC DHCPv4 / DHCPv6 | Listener changes → `services_dhcpd_configure()` → native `dhcpd [-6] -user dhcpd -group _dhcp -chroot … -cf /etc/dhcp[d/v6].conf -pf … <interfaces>` through `mwexec()` | Installed ISC 4.4.3P1_5 manual identifies `-f` / `-d` as foreground; neither is supplied. Native rc.d scripts are not the actual launch route here. |
| `radvd` | Same DHCP configure path → `services_radvd_configure()` → `radvd -p … -C /var/etc/radvd.conf -m syslog`, or HUP | Installed 2.20 manual says `-n` prevents daemonization; absent here. Native rc.d script is not this launch route. |
| `dhcpleases6` and prefix callback | ISC DHCPv6 configure → `dhcpleases6 -c "/usr/local/bin/php-cgi -f /usr/local/sbin/prefixes.php" -l …/dhcpd6.leases` through `mwexec()` | Installed 0.1_3 has no captured manual. Matching official ports source calls `closefrom(3); daemon(0, 0)` before initial and later `system(command)` callbacks. Installed `prefixes.php` adds/deletes routes through `/sbin/route` helpers and reads DHCP logs through a cat/decompression command; it starts no additional service daemon. |
| Kea DHCPv4 / DHCPv6 | Same DHCP configure dispatcher → `mwexec_bg('kea-dhcp4 -c /usr/local/etc/kea/kea-dhcp4.conf')` / corresponding `kea-dhcp6` | Stays in the caller's process group: installed 2.6.2 binaries launched with private, port-free configurations retained the caller's PGID (native observation). The native launch is only `nohup … &`. Not a violation since #4025: nothing signals that group, and its native matrix shows both servers surviving Core TERM and SIGKILL. |
| Kea hook helpers | Asynchronous `libdhcp_run_script` hooks invoke installed `kea_run4/6`, which run executable scripts from the first matching `/conf` or `/cf/conf` family script directory through `/bin/sh` | Generated `kea2unbound … sync` queries Kea and uses transient `unbound-control` commands (`get_option pidfile`, `list_local_data`, `reload`, `local_datas`, `local_datas_remove`); it does not start Unbound. `kea2fib6 … sync` queries Kea and uses route add/delete helpers. These supplied scripts do not detach or start another daemon; arbitrary custom scripts remain an open-ended command tree. |
| `cron` | Reload's `filter_tdr_install_cron()` (when schedule entry changes) → `configure_cron()` → `cron -s` if absent, otherwise HUP | Era-matched FreeBSD 15-CURRENT source calls `daemon(1, 0)` unless `-n` or debug flags suppress it; `-s` only enables DST handling. Those suppressing flags are absent from installed source argv. Upstream source qualification, not installed-binary provenance or runtime proof. |
| `dhcpleases` | Enabled Unbound configuration → `system_dhcpleases_configure()` → `dhcpleases -l …/dhcpd.leases -d <domain> -p /var/run/unbound.pid -u /var/unbound/dhcpleases_entries.conf -h /etc/hosts` | Installed definition returns for Kea, and starts only for enabled DHCP plus Resolver/Forwarder lease registration. Matching official 0.5_1 source: `-d` is the domain, `-f` selects foreground (absent), default calls `daemon(0, 0)`. Without `-c`, it updates files and HUPs the existing DNS PID; it does not launch a DNS daemon. |
| `syslogd`, `sshguard` | Update's missing syslog-drop-in gate → `system_syslogd_start(TRUE)`; a missing syslog PID converts HUP into `mwexec_bg('syslogd …')`. Local logging enabled → `daemon -R 60 -P /var/run/daemon_sshguard.pid -t sshguard /usr/local/sbin/sshguard -i /var/run/sshguard.pid` | Both are reachable independently of DHCP configuration. Full installed `syslog.inc` proves the fallback and explicit sshguard wrapper. Era-matched FreeBSD 15-CURRENT syslogd source uses `waitdaemon(30)` → `fork()` → child `setsid()` unless `-F` or `-d` is supplied; neither is in installed source argv. Upstream mode evidence, not installed-binary provenance or runtime proof; nohup itself is not detachment. |

Audit evidence: native run `local-100037-1794709124-6edd2459a6710f59` (full installed includes,
generated rc scripts, target hashes and available manuals). Matching primary source:
[dhcpleases6 0.1_3](https://github.com/pfsense/FreeBSD-ports/tree/084b4ad9f65198720720f84d04eeed7c441ed49c/sysutils/dhcpleases6)
and [filterlog 0.1_10](https://github.com/pfsense/FreeBSD-ports/tree/2169affb228d3b5cb8f2ab9a7cdce298d1dbdf65/sysutils/filterlog),
[filterdns 2.2](https://github.com/pfsense/FreeBSD-ports/tree/0184d70244ece30e0c1c5224f3b881adc7183fe1/net/filterdns).
These version matches do not prove byte-identical builds. Public pfSense master
**2.9-dev** is not a substitute for installed **2.8.1** source.

Additional installed source and controlled-probe evidence: run `local-100031-1794710724-b1d6e97c3d8727f9`.
The controlled Kea observations
use the real installed binaries with private PID/control/log paths and no DHCP interfaces;
they establish that Kea stays in its caller's process group, not a test of the live DHCP service configuration.
[Matching dhcpleases 0.5_1 source](https://github.com/pfsense/FreeBSD-ports/tree/084b4ad9f65198720720f84d04eeed7c441ed49c/sysutils/dhcpleases)
supplies the lease monitor's missing installed manual evidence.

For base-system targets, [cron source](https://github.com/freebsd/freebsd-src/blob/fe590ffe40f49fe09d8275fbf29f0d46c5b99dc7/usr.sbin/cron/cron/cron.c)
and [syslogd source](https://github.com/freebsd/freebsd-src/blob/47785e6a39cdcbf4eb7d02c381a53916774ed991/usr.sbin/syslogd/syslogd.c)
are upstream `main` revisions predating the captured image's 2025-08-28 kernel build,
when it identified as FreeBSD 15-CURRENT. The image's private
pfSense build revision is not available in the public fork; these citations establish
version-appropriate upstream mechanisms, not exact installed build provenance.

Transient helpers are not service daemons: feed transform stages (`curl`, `jq`,
`iprange`), `unbound-control` under `chroot`, readiness probes (`pgrep`),
lock/wait helpers (`lockf`, `sleep`), and bounded nested PHP/shell passes should finish
with their owning operation. Settings-adapter (`settings/adapter.go`) and rsync (`feedfetch/rsync_unix.go`) launchers keep their own process-group kill; they are outside #4020. On pfSense the adapter is the Outpost's `settings` job (#4303), which nothing kills: Core's deadline KILLs only its stand-in, and the job runs to its end (`go/pfb_outpost/jobs.go`).

### Mixed survivor + transient tree: supervise a process group

Unbound startup needs both properties: the resolver that daemonizes successfully must
survive, but a stuck launcher and its ordinary helpers must all die. Neither timeout mode
can provide both: default reaper mode captures the daemon too; `--foreground` kills only
the launcher and orphans helpers.

`pfb_stop_start_unbound()` therefore starts a small PHP supervisor in its own process
group behind a five-second setup barrier. The supervisor executable is the package's
canonical CLI path (`$pfb['php']`, falling back to `PHP_BINDIR . '/php'`), never
`PHP_BINARY`: under a pfSense web request that constant names `php-cgi`, which rejects
the CLI-only `-r` option.

The parent verifies `PGID == launcher PID` before release; only the child's subsequent
start acknowledgement begins the configured command's 30-second deadline, so scheduler
delay while creating the supervisor cannot become a false command expiry. A real daemon's
`setsid()` moves it out of that group; ordinary helpers remain. Completion or deadline
sends TERM, then SIGKILL after the grace, to the negative PGID and explicitly reaps the
supervisor. Stdio targets `/dev/null` plus a regular output file, never a capture pipe.

SIGKILL only queues the signal: a killed member stays in the group until it has exited
and been reaped, usually by init after its parent died too. So after either group SIGKILL the
function polls `kill(-PGID, 0)` every 10 ms until the group is gone, for at most one more
`PFB_HOOK_KILL_GRACE` (5 s); a group still present then is logged and the function returns
anyway (issue #3663). An expired start therefore returns at most two graces after its
30-second deadline: the TERM grace, then this post-KILL wait.

## Don't let a daemon hold an output pipe

PHP `exec()` / `$(command substitution)` read command stdout **to EOF**. A daemon the command spawned can inherit stdout/stderr
and keep a pipe open after the direct command exits, blocking capture. (`timeout` reaper-wait above is a second, independent
way the same hook can hang.)

When output must be retained, give the child a regular file for stdout/stderr and `/dev/null` for stdin:

```text
cmd > /tmp/somefile 2>&1 < /dev/null
```

The script-output runner uses one fresh private regular capture file per invocation. Scripts MUST emit UTF-8 or compatible
ASCII; output is not locale-detected or transcoded. Printable Unicode, LF and TAB stay unchanged. Other ASCII controls and
DEL, malformed UTF-8 bytes, and CR (including the CR in CRLF) become uppercase `\xNN`; Unicode `Cc`/`Cf` becomes `\u{HEX}`.
The full sanitized text goes to the main log and, when distinct, the viewer. The main log is uncapped; the viewer gets at
most 1,000,000 sanitized Unicode code points from combined stdout/stderr. It gets one overflow notice only if more output
exists. Later progress and invocations remain independent.

## Package-page visibility is the mirror image: stream to stdout, not just the log file

Same fd stray daemon must *not* hold is one pfSense **Software page reads** to show install/upgrade/uninstall progress: **stdout**. After Update/Uninstall buttons delegate to native `pkg_mgr_install.php`, that page shows only package-operation stdout. Core's Update viewer instead polls `GetUpdate`, which reads the retained, complete `update.log` transcript; it never tails the rotating main log. That transcript is not the Software page stream, so silence there remains a separate **visibility** gap.

Fix (issue #690, widened by ADR-58): `pfb_logger()` **mirrors main-log lines (cases 1/2) to stdout** so the Software page streams live progress. Gate: `pfb_run_streams_to_stdout()` — mirror only when stdout is **real watched surface**: lifecycle callback (`$pfb['hook_lifecycle']`, pkg `| tee` pipe — original #690 case) **OR interactive terminal** (`pfb_stdout_is_terminal()` = `stream_isatty(php://stdout)`, ADR-58 addition, so hand-run pass streams too). Does **not** print when stdout is **log file logger already writes** — cron tick `>> log`, detached Run-Now `>> runlog`, nested extras dispatch (`dc`/`bls`/…) — neither tty nor lifecycle, printing there would double every line; nor for **web in-process caller** (settings-save that resyncs then `header('Location')`, where stdout is HTTP response). Core captures Update stdout/stderr in the dedicated transcript and `GetUpdate` reads only that transcript; the rotating main log remains separate. Unbound-stop wait logs keepalive dots through the same path, closing that silent gap. Visibility only: fd-detach, `--foreground`, redirect safety above untouched.

**Hook and list-script output** is Core's (`output.Capture`, used by `go/pfb_core/hooks` and the feed scripts): stdout and
stderr share a fresh private regular capture file, not a pipe, sanitized into the logs while the child runs. It never waits
for inherited-fd EOF; the cutoff is the capture size sampled once the child's own process exited and was reaped. A daemon
that outlives a hook cannot hold the runner open. During package lifecycle callbacks (`pfb-core --run-hooks`), the
sanitized output is also copied to stdout, preserving Software-page visibility.

## Following one specific dispatched process — pidfile, not a `ps` pattern or a log string

- **`mwexec_bg()` returns no PID** — only launcher status. Cannot wait on what you cannot name.
- To track *one* process you dispatched, launch under `/usr/sbin/daemon -p <pidfile>` and poll pfSense **`isvalidpid($pidfile)`** — authoritative per-process liveness, pidfile self-clearing when process exits.
- **Do not** decide "is it done?" by grepping `ps` for command pattern (matches concurrent unrelated runs) or by waiting for magic **log string** (brittle: crash that never writes string loops wait forever — bug the `UPDATE PROCESS ENDED` live-tail probe had; the Update page's live view (`?ajax=update`, `pfb_update_view_response()`) takes "done" from Core's `GetUpdate.running`, the one Update's own state, since issue #3941).
- Inherent small **launch-lag** (any process takes nonzero time to become observable). Bound with short grace; if process hasn't appeared within few seconds something already wrong — give up rather than loop.

## A *global* "is anything running?" guard still needs `ps`

Per-run pidfile answers "is process **I** launched alive?" — cannot answer "is **any** instance running?". Scheduled cron tick that fired independently has no per-run pidfile, so guard that refuses second run must scan **`ps`** (sees every process regardless of who launched it). In this package the Update page's anti-double-run guard was `ps`-based for exactly this reason; since issue #3941 Core's singleton Update gate is that guard (`StartUpdate` is refused with `conflict` while one runs), and `pfb_update_pass_running()` is the `ps`-based check left, for the tick's log-maintenance gate.

## Testing: launch detached, never drive-and-wait over SSH

Test that launches work **over SSH** and waits inline hangs on backgrounded child via sshd *own* channel-EOF wait — conflates SSH-channel wait with process stall you test (failure becomes indistinguishable from bug). Launch work **detached** (`nohup … >> log 2>&1 </dev/null &`) and poll on-disk log / markers, so only thing under observation is process behaviour itself.

## Testing: cap every agent run's memory and wall time

Every test an agent runs outside CI (suites, `scripts/agent/run-gates.sh`, mutation runners and probes) runs under a memory and wall-time cap, so a runaway dies in its own cgroup instead of taking the host down:

```sh
systemd-run --scope -q -p MemoryMax=6G -p MemorySwapMax=0 timeout -k 10 <secs> <command>
```

A mutant that raises or removes a size ceiling keeps the cap: that mutant is exactly the run that publishes gigabytes (2026-11-14 OOM, `docs/history/incidents.md`). Never `chmod` or `chown` a shared directory such as `/tmp` recursively; a test run as another user gets a private `mktemp -d` directory.

## See also

- Core's hook runner (`go/pfb_core/hooks`: own-process TERM then KILL, regular-file capture); the PHP runner it replaced landed in PR #634.
- Detached `daemon -p` dispatch of `pfb_software_dispatch()` in `pfblockerng_software.php`. The Update page no longer dispatches a process (issue #3941): Run Now is Core's `StartUpdate` (`pfb_update_start()`), and the live view polls `?ajax=update` (`pfb_update_view_response()`), which relays `GetUpdate`.
- Bounded nested-`pfblockerng.php` re-entry (issue #2016): `pfb_reentry()` in `src/usr/local/pkg/pfblockerng/pfblockerng.sh` uses default (reaper) mode with inherited stdio and names a 124 failure; the PHP seam (`pfb_reentry_exec()`) left with the PHP feed pass (#3977). `scripts/check_reentry_bounds.py` keeps new callers on the seam. The budget is **one global operator setting** since issue #2851 (General → Advanced, *Nested pass timeout*, registered `gen/pfb_reentry_timeout`): each language normalizes the stored value where it enters the process — `pfb_reentry_budget()` in PHP, the init block's `pfb_reentry_timeout()` in shell — accepting whole seconds in `[60, 7200]` and resolving anything else to the finite 1800-second default. A knob can therefore raise the wait for a slow link but never remove it.
- Detached firewall-configuration reload (`pfb_filter_reload_exec()` in `src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc`; owner directive 2026-09-05 supersedes the issue #2878 `timeout --foreground` bound): `rc.filter_configure_sync` is fired `> /dev/null 2>&1 < /dev/null &` and never waited on — pfSense's reload is uncontrollable, and the survivors it starts are its own. The script itself loads the ruleset synchronously under pfSense's `filter` lock (`filter_configure_sync()` → `pfctl -f rules.debug`) before it exits; the rules land after pfBlockerNG's pass returns only because the launch is detached. The only owned failure is the launch: a missing/non-executable script gate returns -1, marks the pass pending, and names itself in the logs.
- Core API service (issue #3908): generated `pfb_core.sh` `start` and `stop` each run themselves once more under `/usr/bin/lockf -k -t 20 /var/run/pfb_core.lock` (the inner run is marked by an environment variable so it does not lock again, and the variable is unset before `daemon(8)` runs), so concurrent starts cannot both pass the "already serving?" check before `daemon(8)` has written a pidfile, and a stop never removes the pidfile of a supervisor that has not written its pid yet; lockf giving up (a holder takes up to 12 s: its stop and the confirmation) logs one error and exits 75. A `daemon(8)` that exits non-zero is logged and fails the start. Inside the lock the start then confirms the supervisor, polling once per `/bin/sleep 1` tick for at most 5 ticks until the daemon pidfile names a process whose command line is the supervisor's (the `daemon -t pfb_core` title, or `daemon(8)`'s own command line until it sets the title); none → one error and exit 1, so the next serialized start finds the supervisor serving. The stop polls both pidfiles the same way (TERM at 0 s, KILL at 5 s, give up at 7 s with `rc_stop` returning 1 and the pidfiles kept); `start` (and the script's own `restart`) fail over a survivor instead of launching over it. **Readiness:** pfSense's `start_service()` backgrounds the start (`mwexec_bg`) and `restart_service('pfb_core')` runs the stop, then that background start, so both return before Core is confirmed, let alone listening, and a failed start is seen only in the system log; a caller that needs the API handles `pfb_core_call()`'s status 0 (the smoke test waits for the socket).
- DNS proxy stop (issues #3515, #3561, #4303): the restore tells Core its settings changed (`pfb_dns_proxy_reconfigure(TRUE)`: Core stops serving the Resolver it no longer finds moved) and polls every 100 ms, at most `PFB_DNS_PROXY_STOP_WAIT` (7 s) under the config lock, for the ready file to go; a pfB-DNS that still serves after that abandons the restore, and Core keeps serving the moved Resolver. A package removal first stops Core through its rc script (`pfb_core.sh stop`, below).
- DNS proxy start (issues #3515, #3560, #3845): telling Core to serve pfB-DNS (`pfb_dns_proxy_reconfigure()`) or starting its rc script returns before pfB-DNS has bound anything, so actual activation and boot confirm through `pfb_dns_proxy_confirm_ready()`. The apply's `pfb_dns_proxy_ensure_running()` uses `pfb_dns_proxy_confirm_started()`, passing whether it started Core itself. Its `pfb_dns_proxy_await_ready()` polls every 100 ms against the `PFB_DNS_PROXY_START_WAIT` `hrtime()` deadline (60 s, longer than the Unbound startup budget because the gateway loads the DNSBL data before it is ready, issue #4302), on `pfb_dns_proxy_serving_ready()`. Serving readiness requires Core's live PID matching the ready marker, a validated applied-status response from the private control socket and, in Unbound mode, a live Unbound (its pidfile, issue #4352; Standalone mode has no upstream). Saved settings are not runtime evidence. The status exchange bounds connect, send and reply separately by `PFB_DNS_PROXY_CTL_TIMEOUT`. A final check can extend the outer deadline only by these bounds. The wait never runs under the DNS config lock. A start that is not serving within the budget is reported by the startup check and changes nothing else: nothing rolls it back and the Resolver stays moved (issue #3848).
- DNS proxy apply generation (issue #4303): `SettingsChanged` answers the generation it queued for pfB-DNS, and an apply that told a serving or starting gateway waits for it in `pfb_dns_proxy_await_applied()`, polling the control socket's applied status every 100 ms for at most `PFB_DNS_PROXY_APPLIED_WAIT` (20 s) while it holds the feed pass lock. The bound is hard: each status read gets at most a third of the time left, as connect, send and reply each take up to its timeout. The wait ends early when Core's pid changes or the gateway logs a stop.
- Outpost listeners (issue #4303): Core asks the Outpost for its listeners one request at a time. pfB-DNS's binder waits at most `binderTimeout` (60 s, `go/pfb_core/dns/main.go`) for listeners-up; the SPOA listener's request waits at most `listenersWait` (60 s, `go/pfb_core/outpost_listeners.go`), at Core's start and after each settings change, in the background: `SettingsChanged` answers first. The Outpost's settings jobs (its own `unbound` op among them) run one at a time and are never signalled, so a wedged one holds the queue; Core's bounds above are what end its waits.
- DNS proxy pass without a start (issues #3845, #3848): failed control-status reads and a missing Resolver backend do not start an activation wait, and nothing gives the Resolver back. Existing startup diagnostics still run; a lost backend makes **Service** say `Resolver backend not answering: <why>` and is a problem of the startup notice. No argv/config fallback or new retry is added here.
- DNS proxy start lock (issues #3515, #4303): the generated `pfb_core.sh` `start` runs itself once more under `/usr/bin/lockf -k -t 20 /var/run/pfb_core.lock` (the lock file is kept between starts; the inner run is marked by an environment variable so it does not lock again), so the boot hook's background start and an apply's start cannot both pass the "already serving?" check before `daemon(8)` has written a pidfile. `-t 20` is the whole wait: lockf gives up with status 75, the script logs one error and exits 75. The lock is held for one run of the script: its stop and the launch (the certificate file, when missing, is written first under `timeout -s TERM -k 5 30`). The `daemon` launch does not inherit the lock descriptor: FreeBSD's lockf(1) closes it before it runs the command.
- DNS proxy boot hook (issues #3515, #4303): `pfb_core_include.inc`, which pfSense's `services_unbound_configure()` `require_once`s while it restarts Unbound, runs `pfb_core.sh start` through core `mwexec_bg()`: detached, never waited on, so `rc.bootup` and the Resolver restart proceed at once; it launches only when Core's supervisor is not live, and the script serializes that start with an apply's (above). The hook backgrounds its own `dns_check` beside that start to confirm it; a later apply confirms only its own start.
- DNS proxy startup check (issues #3538, #3625, #3845): `pfb_dns_proxy_startup_check()` reads the applied-status listener inventory (`FF FF FF FA` on the control socket); since #4303 Core derives the listeners and the Outpost binds them, so only a refusal Core reports is a listener problem. The caller supplies readiness: serving readiness after its activation wait, or marker readiness when it started nothing. Its only wait is that one status exchange, with each step bounded by `PFB_DNS_PROXY_CTL_TIMEOUT`; it polls nothing. Only the not-ready branch reads the log's last `pfb_dns_gateway:` line, bounded to bytes after the pre-start `$since` size. The boot hook backgrounds its start's confirmation through `mwexec_bg()`: `/usr/bin/timeout --foreground -s TERM -k 5 360 /usr/local/bin/php -f /usr/local/pkg/pfblockerng/pfblockerng.inc dns_check <size>`: the confirmation can move Unbound's backend ports (issue #3848), which restarts Unbound and the gateway, daemons meant to outlive the check, so it runs in `--foreground` mode (the table above: a command that starts a survivor on purpose), not in the reaper mode that would kill them when the check exits. Its 360 s cap is an outer salvage deadline, not a proved whole-path completion bound. A tick that restarts nothing runs diagnostics directly.
- DNS proxy config lock (issue #3515): the Save DNS settings save on DNS > General and `pfb_dns_proxy_resolver()` hold one named pfSense lock (`PFB_DNS_CONFIG_LOCK`) from a fresh read of config.xml through `write_config()`, taken by `pfb_dns_config_lock()` with `try_lock()`: a non-blocking `flock()` polled once a second, giving up after `PFB_DNS_CONFIG_LOCK_WAIT` = 10 s and returning NULL. The save then fails with an input error and the Resolver move or restore is abandoned with a notice (snapshot kept, retried by the next apply, the proxy not stopped); nothing waits beyond 10 s, and the kernel drops the lock with the process. The longest hold is a restore's: the proxy's stop (7 s) plus the fresh read and the write, about 8 s, so a settings save that queues behind it still gets the lock inside its 10 s (`DnsProxyConfigLockTest` pins the wait above the stop's give-up tick plus one second). The DNS > DNSBL and General saves also hold it across Core's dry run (`pfb_core_settings_validate()`, issue #3922): that call is bounded by `PFB_CORE_VALIDATE_TIMEOUT` = 3 s, not the 30 s default of `pfb_core_call()`, and a Core that has not answered by then counts as one that could not judge, so the save goes on (`CoreSettingsValidateTimeoutTest` pins the budget plus one second below the wait). pfSense's own `lock('config')` is not used: `write_config()` takes it itself, and a second handle in the same process would wait on the first.
- DNS proxy boot check budget (issue #3848): the readiness wait (`pfb_dns_proxy_await_ready()`, 60 s, holds nothing) plus the startup check's one bounded control exchange. These are component bounds, not a measured whole-path limit or proof of headroom under the outer 360 s salvage deadline.
- DNS proxy config lock check (issue #3515): after the restore, the package removal (`pfb_dns_proxy_deinstall()`) calls `pfb_dns_config_refresh()` and the wizard's reset `pfb_dns_config_lock()`: one more `try_lock()` (at most `PFB_DNS_CONFIG_LOCK_WAIT` = 10 s). The removal holds it only for a fresh read of config.xml; the reset holds it through its in-memory sweep and `write_config()` (issue #3558) and releases it before it clears the package files and restarts Unbound. A lock that stays taken, or a read that fails, counts as a Resolver that is still moved: the removal stops with pkg's abort status and the reset is refused. Nothing waits beyond that.
- Bounded `unbound-control` IPC (issue #2879): `pfb_unbound_control_cmd()` / `pfb_unbound_control_exec()` in `src/usr/local/pkg/pfblockerng/pfblockerng.inc` wrap every request/response control call (`status`, `flush`, `flush_zone`, `flush_stats`) in default (reaper) mode — the control command is a transient helper under `chroot(8)`, so expiry must reap the tree, and `--foreground` would orphan a blocked `unbound-control` still holding the capture pipe. Budget `PFB_UNBOUND_CONTROL_WAIT` = 30 s, the value the sibling resolver waits use; kill grace `PFB_HOOK_KILL_GRACE`. 124 is named in both logs; a non-zero reply is named separately.
- `.agents/policy/waits.md` (bounded waits) and Python "no fixed-time waits to coordinate concurrency" rule — agent/test-side analogue: synchronise on signal, bound every wait, never sleep-poll blindly.
- FreeBSD `bin/timeout/timeout.c` — `PROC_REAP_ACQUIRE`, `rs_children == 0` exit condition, `send_sig()` (`kill(child)` under `--foreground` vs reaper kill by default).
