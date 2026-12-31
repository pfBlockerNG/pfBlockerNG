# Metrics export (node_exporter textfile)

Issue: [#3522](https://github.com/pfBlockerNG/pfBlockerNG/issues/3522)

This file describes pfSense's export. Core's `GetMetrics` (issue #4974, [core-api-protocol.md](../misc/core-api-protocol.md#getmetrics))
is a second source of the same series, for a platform without the PHP job. See [Core's GetMetrics](#cores-getmetrics) for the
differences.

## Goal

Operators who run Prometheus can graph and alert on pfBlockerNG: block rates, table
sizes, stale or failing feeds, and update passes that did not finish. pfBlockerNG
publishes its metrics as a Prometheus text-format file that the existing pfSense
node_exporter package serves. pfBlockerNG opens no listener of its own.

## Fixed constraints

- Transport is the node_exporter `textfile` collector. `pfSense-pkg-node_exporter`
  enables that collector by default, and the FreeBSD `node_exporter` rc script points
  it at `/var/tmp/node_exporter` (`node_exporter_textfile_dir`). pfBlockerNG writes
  `/var/tmp/node_exporter/pfblockerng.prom`. It never creates that directory and never
  changes node_exporter's configuration.
- The package dependency is `pfSense-pkg-node_exporter`. Presence is checked with
  pfSense core's `is_pkg_installed()` (`pkg info -e`).
- The configuration field goes through `PfbConfig` (`docs/misc/config-gateway.md`).
- Collection is read-only. In particular, the DNSBL and resolver statistics come from Core's
  `GetDNSBLStats` and `GetResolverStats`, so a collection never creates, repairs or drops a table.
- Language: PHP only, no appliance Python, matching the rest of the package's scheduled
  entry points.
- DNS counters may label known receiving IPs and address-owner interfaces. Client IP labels are a separate,
  explicit opt-in, off by default (#3757). Other metrics carry no per-client/IP labels; no metric uses hostnames
  or per-domain labels.

## Decisions

### Configuration and UI

- New registered field `gen/pfb_metrics_export`: toggle, default off, `sync => 'local'`
  (each HA node runs its own exporter), with a `no_grandfather` reason.
- The General tab gets a **Metrics Export** checkbox. Its help text says the option
  publishes Prometheus metrics through the node_exporter package's textfile collector.
- When `pfSense-pkg-node_exporter` is not installed:
  - The checkbox is rendered disabled, unless the option is already stored `on`: then it
    stays enabled (and checked), so an operator can turn off an export whose package was
    removed.
  - Red text below it reads "Requires the node_exporter package", linking to
    `/pkg_mgr_install.php?pkg=pfSense-pkg-node_exporter`.
  - Turning the option `on` is rejected with an input error, so a crafted POST cannot
    enable the option without the package. An `on` that is already stored is accepted
    (the enabled box re-posts it with every General save), and saving `off` is always
    accepted.
  - A disabled checkbox is not posted, so a General save with the option stored off
    leaves it off; a stored `on` is never rewritten by an unrelated save, because the
    enabled box posts it again.

### DNS client labels (issue #3757)

`gen/pfb_metrics_client_ip` is one local `PfbToggle`, default off, beside Metrics Export on General.
Receiving labels do not depend on it. Enabling client labels exposes identities to configured scrapers and increases
series counts, especially with changing IPv6 privacy addresses. Logs keep their existing client fields and retention.

Enabling collection takes effect at General Save itself, which starts no Update for it (issue #4800), so new traffic
may acquire client labels as soon as the successful Save returns. What Save could not enable, the next Update applies.
An explicit disable is
reconciled at Save time: each counter database coalesces client dimensions while retaining listener, owner and
aggregate totals, then rotates its privacy epoch before the setting is persisted. A required transition failure
reports that the setting is unchanged; a partial two-database failure may stay more private but never restores
purged identities or loses counts. Unrelated saves, missing databases and DNS startup are not gated by this operation.
Optional apply-time initialization can seed a missing database; failure leaves client collection off without stopping DNS.

The module captures eligible per-database epochs at initialization. Queued, in-flight and retried batches retain
their captured authority; a mode/epoch mismatch strips the client dimension, including after off→on. A publisher
also checks fresh saved policy and epochs before publishing client-bearing output. Normal restarts preserve counters;
the existing explicit statistics clear remains the reset mechanism, with no arbitrary eviction or startup reset.

### Scheduling and lifecycle

- New CLI verb `php /usr/local/www/pfblockerng/pfblockerng.php metrics` runs
  `pfb_metrics_write()`.
- Core runs the program `/usr/local/pkg/pfblockerng/pfb_core_metrics.sh` (`--metrics-cmd`) every minute while the `maintenance` projection
  says `enabled` and `metricsExport` (pfBlockerNG's master enable and the option), and no crontab entry exists (#3996). The wrapper tests
  nothing and runs `/usr/bin/timeout -s TERM -k 5 50 /usr/local/bin/php /usr/local/www/pfblockerng/pfblockerng.php metrics`,
  which sends TERM at 50 seconds and KILL 5 seconds later, so a hung source cannot pile
  up runs even if it ignores TERM. Core skips a minute while the previous run is alive. The one-minute cadence matches
  node_exporter's own `interface-collector.py`.
- The sentinel `/usr/local/etc/pfb_metrics_enabled` is only the publish guard inside the Outpost (it is what lets a publish that began
  before a disable not recreate the file), not a schedule: Core decides from the projection. A sentinel removed by hand makes each run log once
  and publish nothing until the next sync pass recreates it.
- Turning the option off, or turning pfBlockerNG's master enable off, removes the sentinel
  and deletes `pfblockerng.prom`; Core stops calling the program at its next read of the projection. Package deinstall does the same.
- The metrics lane deliberately runs regardless of `.pfb_cron_disable`: that switch
  stops the scheduled download dispatch, and the metrics verb is read-only observability.
- The enable state lives in `/usr/local/etc`, not the pfBlockerNG db directory: `/var` is
  a RAM disk on installs with `use_mfs_tmpvar`, wiped at boot. A sentinel in `/var` would stop the export silently after
  every reboot until a full sync pass ran. The files are `pfb_metrics_enabled` (the
  sentinel), `pfb_metrics.lock`, `pfb_metrics_dir_missing` and
  `pfb_metrics_sentinel_missing` (outage markers), and `pfb_pass_status.json` (see
  below). Deinstall removes them all, with or without keep-settings.
- Enable and disable take an exclusive lock on `pfb_metrics.lock` around the files only:
  enabling creates the sentinel, and disabling removes the sentinel, `pfblockerng.prom`
  and both markers. The lock is released on return, before the sync pass, install and deinstall
  retire the legacy crontab entries, because `install_cron_job()` can start cron, which would inherit a held lock and block
  every publish. `pfb_metrics_write()` collects and renders outside the lock, then takes
  the same lock and publishes only while the sentinel exists and the settings still turn
  the export on, so a run that began before a disable cannot recreate the file after it.
- Lock waits: a publish waits at most 10 seconds and drops its output when it cannot get
  the lock. An enable waits at most 10 seconds and then goes ahead without it, because
  touching the sentinel races with nothing. A disable waits for the lock however long:
  going ahead without it would let a publisher that already passed its sentinel check
  rename its file in after the removal, leaving a stale file exposed once the export
  is off. The wait is bounded because a publisher holds the lock only around the temp
  file sweep, the sentinel check and the rename, and the wrapper's KILL at 55 seconds
  releases it.
- A publish that finds the sentinel missing while pfBlockerNG's master enable and the
  option are both on in the configuration the process loaded at start logs once per
  outage (marker `pfb_metrics_sentinel_missing`, cleared by the next successful publish
  or a disable) and publishes nothing. It never recreates the sentinel, because that
  would undo a disable; the next Update that applies does.
- A publish that finds the sentinel present while the loaded configuration turns the
  export off (the option off, or the master enable off) publishes nothing, removes the
  stale sentinel under the lock and logs that once. A sync pass that returned before it
  reconciled the export (a lock or recovery gate) can leave the sentinel behind after
  a stored disable; the configuration decides, not the leftover. The metrics process loads
  the configuration fresh every minute, so the read is current.
- The sentinel is reconciled wherever pfBlockerNG already reconciles its other state on save and install, and
  those passes remove every legacy pfBlockerNG crontab entry (`pfblockerng_retire_cron_jobs()`), the every-minute `metrics` entry
  of earlier versions included. No separate daemon is added.
- If `/var/tmp/node_exporter` does not exist (node_exporter disabled or never started),
  the verb logs once to the pfBlockerNG error log and exits without writing. A directory
  that is a symbolic link is refused the same way (logged once, no publish): `/var/tmp`
  is world-writable, and root would otherwise write through a planted link. The
  disable-time removal of `pfblockerng.prom` skips a linked directory too.

### Code structure

- `pfb_metrics_render(array $sources): string` is a pure function in `pfblockerng.inc`.
  It turns already-collected source data into exposition text and does no I/O, so tests
  can drive it from fixtures.
- `pfb_metrics_write()` collects each source and calls the renderer, then
  `pfb_metrics_publish()` publishes the file atomically under the lock: a temp file in
  the same directory without a `.prom` suffix (the collector ignores it), `chmod 0644`,
  then `rename()`.
- The per-rule packet aggregation currently inline in `pfBlockerNG_update_table()`
  (`pfblockerng.widget.php`) moves into a shared `pfblockerng.inc` helper. The widget
  and the exporter both call it, and the widget's output does not change.
- Update-pass timing: `sync_package_pfblockerng()` records its start time when an
  Update pass begins and its end time when it reaches `UPDATE PROCESS ENDED`, or when a
  MaxMind failure defers the update. Both go into a new state file,
  `/usr/local/etc/pfb_pass_status.json` (`{"last_start": int, "last_end": int}`),
  written atomically. No other state file records whole-pass timing today. Settings-save
  passes (`$pfb['save']`, which includes the `noupdates` verb) are not counted: the
  start is recorded only after the pass's run plan has fixed `$pfb['save']`, and neither
  the start nor the end is recorded for a save pass.

### Metrics

All names carry the `pfblockerng_` prefix, except the CrowdSec bouncer's `fw_bouncer_*` families, which keep the
official bouncer's names (`docs/specs/crowdsec-integration.md` D6). `# HELP` and `# TYPE` lines are emitted for
every family that has at least one series, and label values are escaped per the
Prometheus text format (`\\`, `\"`, `\n`).

| Metric | Type | Labels | Source |
| --- | --- | --- | --- |
| `pfblockerng_info` | gauge (always 1) | `version` | `pfb_pkg_ver()` |
| `pfblockerng_ip_table_entries` | gauge | `table` | `pfb_pfctl_tables_parse()` addresses, adjusted by `pfb_widget_alias_display_count()` (placeholder-only table = 0) |
| `pfblockerng_ip_rule_packets_total` | counter | `table` | extracted per-rule helper (sum of `pfSense_get_pf_rules()` packets per pfB alias) |
| `pfblockerng_dnsbl_blocked_queries_total` | counter | `group`, `origin`, `qtype`, known `transport`, `listener_ip`, `listener_interface`; opt-in `client_ip` | Historical group aggregate plus separately owned custom/built-in counters in `pfb_py_dnsbl.sqlite` |
| `pfblockerng_dnsbl_group_entries` | gauge | `group` | `dnsbl.entries`; rows marked `disabled` are omitted |
| `pfblockerng_dnsbl_resolver_queries_total` | counter | `qtype`, known `transport`, `listener_ip`, `listener_interface`; opt-in `client_ip` | Resolver aggregate (`totalqueries + queries`) and query breakdowns in `pfb_py_resolver.sqlite` |
| `pfblockerng_feed_last_success_timestamp_seconds` | gauge | `feed` | `lastSuccessfulCheck` per item in Core's `GetSchedule` (issue #3941), without the feeds set to `Never` (issue #5886); `feed` is the feed's type and name (for example `ipv4:Alias_v4`, `dnsbl:Ads`), not the ID that the schedule has since issue #6119 |
| `pfblockerng_feed_failing` | gauge (1) | `facility`, `feed`, `stage` | open entries in `pfb_sync_status.json` (PHP) and the decider's ledger, `dnsbl.ledger` of Core's `GetDNSStatus` (issue #4459); present only while a failure is open |
| `pfblockerng_update_last_start_timestamp_seconds` | gauge | none | `pfb_pass_status.json` `last_start` |
| `pfblockerng_update_last_end_timestamp_seconds` | gauge | none | `pfb_pass_status.json` `last_end` |
| `pfblockerng_metrics_source_up` | gauge | `source` | 1 when that source was collected, 0 when it failed |

`source` values: `pfctl`, `pf_rules`, `dnsbl_db`, `resolver_db`, `schedule_state` (Core's `GetSchedule`: 0 when Core does not
answer), `sync_status`, `py_sync_status` (Core's `GetDNSStatus`: 0 when Core does not answer), `pass_status`, and `crowdsec` while the CrowdSec bouncer should run
(`docs/specs/crowdsec-integration.md` D6, which also names its families).

Semantics operators rely on:

- Counters reset to 0 when the operator clears statistics (widget "clear", or the
  scheduled `cleardnsbl` / `pfctl -z`). Prometheus `rate()` and `increase()` treat that
  as a counter reset.
- DNS query breakdowns cover every query type; types without a known mnemonic use
  `TYPE<number>` below 256 and for the IANA-assigned types from 256 up (256-264, 32768, 32769); every other type
  number is counted as `OTHER`, so the `qtype` label set stays bounded. Detail rows written before this rule keep
  their `TYPE<number>` label until the statistics are cleared. Only known original client transports (`UDP`, `TCP`,
  `DoT`, `DoH`, `DoQ`) receive a `transport` label. Known receiving endpoints add `listener_ip` and their event-time address-owner
  `listener_interface`; unavailable/native observer metadata omits these labels. Neither upstream sockets nor query
  types infer an endpoint or transport. DNSBL decides every query type; accounting does not change DNS decisions.
  Missing upstream-client metadata omits `client_ip`, even where the legacy CSV row displays its loopback fallback;
  an actual known loopback client remains a valid opt-in client identity.
- Each aggregate's pre-upgrade remainder is emitted without new breakdown labels. Existing detail rows retain their
  qtype/transport but migrate with empty endpoint/client dimensions; current configuration never relabels history.
  New blocked series use only `origin="custom"` or `origin="builtin"`; the existing display `group` stays unchanged.
  Multiple custom owners sharing a display group (including feed regex under `DNSBL_Regex`) are summed into one
  series per complete public label set. Owner identities are never exported; client IPs require the explicit opt-in.
- DNS counters persist across normal restarts. Disabling an owner retains its counters
  and re-enabling resumes them. Deleting a configured group removes its provably owned
  counters, including its feed-regex counts, without removing built-in counters. A
  re-created group starts its owned counts from zero; old queued or in-flight events
  cannot count toward the replacement.
- Historical totals already commingled under a custom/built-in name remain unattributed:
  their shares are never guessed from current settings. Deleting a custom group removes
  only its provably owned new share from such a shared aggregate. Exclusively owned
  historical group totals are removed on deletion. Summing all emitted series counts
  each retained query once.
- A failed accounting reconciliation does not hold the new DNSBL lists back: pfB-DNS
  serves them, and the counters and their owners' incarnations stay as they were. The
  Update fails, and the existing reload marker retains an accounting reason so that a
  later Update reconciles them even with unchanged input files; while
  DNSBL remains enabled, that reason is kept until the module converges. Optional
  accounting unavailability during module initialization does not prevent DNS answers.
- If the retry reason cannot be persisted, the apply fails, retains pending changes
  and emits an operator notice to repair the marker or storage and run an Update with **Process Again**.
  That storage-failure path does not claim automatic recovery.
- A pass is hung or was killed when `last_start > last_end`. A pass deferred by a
  MaxMind failure records its end, so a deferral does not read as unfinished.
- Writer freshness comes from node_exporter's built-in `node_textfile_mtime_seconds`, so
  pfBlockerNG adds no metric for it.
- The DNSBL VIP table and aggregated aliases (`pfB_{Deny,Permit,Match,Native}_Aggregated_v{4,6}`)
  are never exported, whatever the dashboard widget's "Show Aggregated Aliases"
  setting is, so a dashboard checkbox cannot add or drop series.
- Label values are scrubbed of invalid UTF-8 (each bad byte becomes `?`) before
  escaping, because the textfile collector drops a whole file that is not valid UTF-8.
- A DNSBL group with more than one row in `pfb_py_dnsbl.sqlite` yields one sample per
  family: the last row wins. A repeated label set makes the whole file invalid, and
  summing would double count `entries`.

### Core's GetMetrics

`pfb_metrics_render()` and Core's renderer (`go/pfb_core/metrics`) run one fixture, `tests/core/fixtures/metrics_render.json`: a family,
a label or a HELP text changes in both, with the fixture. Core's sources are in
[core-api-protocol.md](../misc/core-api-protocol.md#getmetrics). The data differ from pfSense's in these points:

- `pfblockerng_ip_table_entries` counts what Core built. pfSense reads the loaded tables, so the two differ until an apply
  loaded the sets; after one that failed, the kernel can still hold the sets before it.
- `pfblockerng_ip_rule_packets_total` has no CrowdSec table; `fw_bouncer_dropped_packets` counts those. It has every other set the
  Outpost counts, also one with 0 packets. pfSense has only the aliases that its rules name.
- `pfblockerng_feed_last_success_timestamp_seconds` leaves out feeds that are disabled, renamed or removed,
  every feed while scheduled updates are off, and the Extras (`extra:dcc`, `extra:bl`).
- `pfblockerng_info` carries the package's version, as pfSense's does. A Core built without one answers what Go recorded, else `v??`.
- The order of the series may differ.
- `pfblockerng_feed_failing` also has `stage="fetch"`, a resource the apply could not read. It has no `dnsbl` entry of pfSense's own apply.
  A manual Update of one scope keeps the entries of the other, which pfSense's apply closes. A failure of a DNSBL group's custom list
  has `facility="dnsbl"`, where pfSense says `ip`.
- The update times count an Update that found nothing due. pfSense counts an Update only when its apply runs.
- A client grant that Core's last check finds changed leaves the client labels out. pfSense's job publishes nothing then.

### Error handling

Each source is collected independently. A failing source drops only its own families
and sets `pfblockerng_metrics_source_up{source="…"} 0`. A source fails when:

- `pfctl` exits non-zero, even if it printed some tables first (a zero exit with no
  output is up with an empty table set);
- Core does not answer the call for the DNSBL or the resolver statistics, or answers it with an error;
- a DNS detail table (`dns_metric_blocks`, `dns_metric_queries`) holds more than 20000 rows: Core refuses that
  detail read and names the table, so that source (`dnsbl_db`, `resolver_db`) reports `source_up 0` and the other
  sources are still exported. Core's statistics reader logs one line per table per episode (again only after a read of
  it has fit, or once more after Core restarts); `GetMetrics` also logs its once-per-reason source-down line. Detail rows never expire; clearing the DNSBL statistics empties the table;
- a status or state file fails to parse, including `pfb_sync_status.json` that is
  unreadable, is not JSON, or is not an object, or whose read lock times out;
- the source's collection code throws.

A source that is absent because its feature is off (a missing SQLite or status file, an
absent or empty `pfb_sync_status.json`, an empty Python status file) reports
`source_up 1` with no series. While the DNSBL option is off the DNSBL and resolver
databases are not read at all: both sources report `source_up 1` with no series. The one
exception is an absent `pfb_pass_status.json` (no pass recorded yet): it reports
`source_up 1` and both update timestamps as 0. The file is still published. A failed
atomic publish leaves the previous file in place and removes the temp file. A short
write fails the same way: `file_put_contents()` returns `FALSE` when it writes fewer
bytes than it was given. Each publish first removes `.pfbmetrics_*` temp files older
than 300 seconds, which a run killed between creating the temp file and renaming it
leaves behind.

## Acceptance criteria

1. With **Metrics Export** on, `pfblockerng.prom` appears within one minute and the
   Prometheus Python client's text parser accepts it (checked in the smoke suite).
2. With the option off, the sentinel is absent and `pfblockerng.prom` does not exist.
   Toggling on and then off returns the box to that state.
3. Without node_exporter installed, the General tab shows the checkbox disabled, the red
   notice, and the working install link. A POST of `on` is refused with an input error
   and the stored value stays off.
4. Each source failure is isolated: the remaining families are still written and that
   source reports `source_up 0`.
5. The widget's per-alias packet column is byte-identical before and after the helper
   extraction.
6. A blocked DNSBL query increments `pfblockerng_dnsbl_blocked_queries_total` for its
   group on the next write.
7. An update pass that runs to completion sets `last_end >= last_start`. A pass killed
   mid-run leaves `last_start > last_end`.

## Tests

Each behavior is proven red-before-green per `.agents/policy/testing.md`:

- PHPUnit: renderer output against exact expected text (types, HELP lines, escaping of
  hostile label values, invalid UTF-8 scrubbed, `source_up 0` on a failed source, omission
  of disabled DNSBL rows and hidden tables, aggregated aliases included whatever the
  widget's setting is).
- PHPUnit: the extracted rule-packet helper against the widget's current aggregation,
  using fixture rules and pf rule counters.
- PHPUnit: atomic publish (target replaced on success; mode 0644; the previous file is
  preserved on a failure because publishing is a single `rename()`, which is atomic, and
  the failure test puts a directory at the target so `rename()` fails even as root; no
  temp file survives either way).
- PHPUnit: config registry entry, toggle round-trip, the save rejecting `on` without the
  package, sentinel creation/removal on toggle with no crontab call, the state files living outside the RAM-disked
  `/var` and the export still publishing after that directory is wiped, a missing
  sentinel logging once per outage and publishing nothing, and a symlinked textfile
  directory being refused at publish and at disable.
- PHPUnit: a write without the sentinel publishes nothing; a body rendered before a
  disable is not published after it; a write waiting for the lock is refused when the
  export is disabled meanwhile (a second process holds the lock); a publish gives up
  while another run holds the lock; a disable waits out a publish in flight and removes
  what it wrote even when the disable's budget is short; an enable goes ahead when the
  lock is wedged; a stale sentinel under a stored disable (option off, or master off)
  publishes nothing and is removed; enabling and disabling the export never call `install_cron_job()`.
- PHPUnit: source health: a throwing source is down while the others still publish; a
  non-zero `pfctl` exit is down even with output; a damaged, empty, absent, or locked
  `pfb_sync_status.json` and a corrupt resolver database each read as specified;
  DNSBL off skips both databases; a busy database is waited for; two DNSBL rows for one
  group give one sample; a publish removes stale temp files and keeps fresh ones.
- PHPUnit: update-pass timing records Update passes and nothing for a settings-save
  pass.
- UI tier (per architecture-notes "Web UI test tiers"): disabled checkbox, red notice,
  and link target when the package is absent, and a General save POSTing `on` without the
  package is refused with the exact error and the stored value stays off; enabled
  checkbox when present; with the package absent and `on` stored, the checkbox is enabled
  and checked, an unrelated General save keeps the `on`, and unticking stores off.
- Smoke (VM): run the `metrics` verb and assert the published file's families and that it
  parses with the Prometheus Python client's text parser; a settings-save pass leaves the
  pass times alone; the verb publishes nothing while the option is off. The smoke image
  installs packages offline and cannot install node_exporter, so the smoke creates the
  textfile directory itself and enables the option through the config gateway.

## Out of scope

- A pfBlockerNG-owned HTTP endpoint or listener.
- A configurable write interval.
- Per-table pfctl in/out byte and packet counters. Whether pfB tables carry the pf
  counters flag is unverified, and per-rule packets already cover the widget's view.
- Per-domain metrics and client/source-IP labels outside the explicitly opted-in DNS counters.
- Unbound's own statistics (covered by dedicated Unbound exporters).
- Grafana dashboards or alert rule files.

## Open forks

None.
