# CrowdSec integration (pfb_crowdsec bouncer)

Issue: [#1585](https://github.com/pfBlockerNG/pfBlockerNG/issues/1585) · map
[#1577](https://github.com/pfBlockerNG/pfBlockerNG/issues/1577) · implementation
[#4068](https://github.com/pfBlockerNG/pfBlockerNG/issues/4068)

> **Superseded in part (2026-12-06).** Parts of this spec describe the first design, a standalone
> `pfb_crowdsec` daemon. Since #4303 the bouncer runs inside Core (`go/pfb_core/crowdsec`),
> Core starts and stops it from the settings, and it reaches pf through the Outpost's
> Tables port (#4433). Core and the Outpost follow the project's dependency rule
> (`.agents/policy/coding.md` "Third-party libraries"), not a standard-library-only rule.
> The goal, the settings, the Local API contract and the pf rule shape below still hold.

## Goal

An operator who runs a CrowdSec Security Engine elsewhere can have pfSense drop the
addresses that engine bans, on every interface and in both directions, without installing
the CrowdSec package. pfBlockerNG gains a **CrowdSec** tab and `pfb_crowdsec`, a small Go
daemon whose only job is to be a CrowdSec firewall bouncer: it polls the engine's Local API
(LAPI) every 10 s and keeps two PF tables equal to the engine's active bans. pfBlockerNG
generates the rules that use those tables, runs the daemon as a service, shows its status
and exports its metrics.

The daemon's behaviour is modelled on the official firewall bouncer's pf mode
(`crowdsecurity/cs-firewall-bouncer`), without what that bouncer carries for other
platforms and for CrowdSec's generated API client.

pfSense's own logs reach the remote engine through pfSense's built-in remote syslog. The
engine does all parsing and decides; pfSense only enforces.

## Fixed constraints

- **Part of Core.** The bouncer is `go/pfb_core/crowdsec`, built into `pfb-core`; it follows
  the project's dependency rule (`.agents/policy/coding.md` "Third-party libraries").
- **Licensing.** The daemon is pfBlockerNG code under Apache-2.0. Upstream's bouncer is MIT,
  so chunks of it may be adapted; any source file that does keeps upstream's copyright and
  MIT notice at its top, and the package then ships upstream's `LICENSE` beside the binary.
  `crowdsecurity/pfSense-pkg-crowdsec` carries no licence, so none of its PHP is copied; only
  its approach (the settings it offers and the rule shape) is reused.
- **Part of pfBlockerNG, not a feed.** The bouncer runs only while pfBlockerNG's master
  enable and the CrowdSec enable are both on. It never goes through the feed or Update
  pipeline; Core starts and stops it from the settings.
- **Nothing in `config.xml` but settings.** No aliases and no rules are stored, and the
  banned addresses exist only in the daemon's memory and the PF tables. The only `config.xml`
  side effect of the rule hook is pfSense core's own
  `installedpackages/package/<n>/filter_rule_function` registration, which
  `pkg-utils.inc` writes at install from `<filter_rules_needed>`.
- Settings fields go through `PfbConfig` (`docs/misc/config-gateway.md`).
- Appliance code outside the daemon is PHP and POSIX sh only.

## Decisions

### D1. The daemon

**Invocation.** `pfb_crowdsec -c <config>` runs it; `pfb_crowdsec -t -c <config>` validates
the config and exits; `pfb_crowdsec -version` prints the version.

**Config.** A JSON file (D3) with `api_url`, `api_key`, `update_frequency` (default and
minimum `10s`), `table_v4`, `table_v6`, `log_level` and `status_file`. Unknown keys are
an error.

**Start-up.**

1. Validate the config and check that `/sbin/pfctl` and `/dev/pf` exist.
2. Create both tables if missing with `pfctl -t <table> -T add -f /dev/null` (pfctl creates
   a persistent, empty table; see the #4070 amendment), then flush both.
3. Pull the full decision set with `GET /v1/decisions/stream?startup=true`. Until that
   succeeds, retry every `update_frequency`, log each failure, and leave the tables empty.

**Loop.** Every `update_frequency`, `GET /v1/decisions/stream` (without `startup`) and apply
its `deleted` list, then its `new` list:

- Only decisions of type `ban` with scope `ip` or `range` (case-insensitive) are used. Each
  value is parsed with `net/netip` as an address or prefix; anything else is logged once
  per pull and skipped. A value goes to `table_v4` or `table_v6` by family.
- The daemon keeps, per value, the set of decision IDs that ban it. A value is added to its
  table when its first decision arrives, and deleted when its last decision is deleted.
  Expiry needs no local timer: the LAPI reports expired decisions as deleted.
- Adds and deletes are batched: one `pfctl -t <table> -T add|delete -f <file>` per table
  per pull, from a mode-`0600` temp file holding one validated address per line. Values
  never reach a shell; pfctl runs with an argument vector.
- For newly added single addresses only, states are killed as upstream does: the daemon
  reads `pfctl -s states` once per pull and, for each new address found there, runs
  `pfctl -k <addr>` and `pfctl -k 0.0.0.0/0 -k <addr>` (`::/0` for IPv6).
- A failed pull keeps the tables as they are and is retried on the next tick. Enforcement
  continues on the last known set while the LAPI is unreachable. The retry is a full pull
  (#4077 amendment).

**Reconcile.** After every pull, and immediately on `SIGUSR1`, the daemon reads
`pfctl -vvs Tables` once. If a table is missing, it re-creates it as at start-up. If a
table is missing or its address count differs from the in-memory set, it replaces the table's
contents with `pfctl -t <table> -T replace -f <file>`. This is how the tables come back
after a filter reload, which kills them (#4070 amendment; D5).

**Shutdown.** `SIGTERM` or `SIGINT` flushes both tables and exits 0. A stopped bouncer
enforces nothing (fail-open), as with the official bouncer.

**LAPI client.** One `net/http` client with keep-alive and a 30 s timeout per request.
Requests send `X-Api-Key` and `User-Agent: pfb_crowdsec/<version>`. TLS uses the system
trust store. Response bodies are capped at 256 MiB, and a body that is not valid JSON fails
the pull.

**Usage metrics.** Every 15 minutes from start (go-cs-bouncer's default), plus once right after the first successful
pull (#4117 amendment), the daemon posts to
`POST /v1/usage-metrics` a `remediation_components` entry of type `pfb_crowdsec` with its
version, start time, the window, and per window:

- `dropped` packets and bytes per `ip_type`;
- `active_decisions` per `origin` and `ip_type`.

These follow the official bouncer's metric names and units. A failed post is logged and
dropped.

**Counters.** Each pull, the daemon reads `pfctl -v -s rules` and takes the packet and byte
counters of the inbound rule for each table. It finds them the way upstream does, matching
`^block .* from <table> .* label "`.

**Status file.** After each pull (and every `update_frequency` on its own timer, #4117 amendment), the daemon writes
`status_file` atomically (temp file and
`rename()`, mode `0644`, no secrets) as JSON with:

- version and start time;
- time of the last successful pull, and time and text of the last error;
- LAPI request and error counts since start;
- banned values per family and per origin;
- dropped packets and bytes per family.

**Logging.** Plain lines, `level=<lvl> msg=<text>`, filtered by `log_level`, on stdout, or with
`-syslog` (the service's, D4) to syslog at each level's severity (#4158 amendment).

**Left out on purpose.** Everything the official bouncer carries that pf mode on pfSense
does not need:

- the Prometheus listener;
- systemd notification;
- host and OS probing;
- log-file rotation;
- YAML;
- the iptables, nftables and ipset backends;
- the generated API client and JWT machine login;
- TLS client certificates;
- anchors;
- decision types other than `ban`.

### D2. Settings

A new **CrowdSec** tab in pfBlockerNG has two subtabs: **Settings**
(`/pfblockerng/pfblockerng_crowdsec.php`) and **Status**
(`/pfblockerng/pfblockerng_crowdsec_status.php`, D7). The fields mirror the
firewall-bouncer part of the official package and live in a new `PFB_SECTIONS` alias
`crowdsec` (`installedpackages/pfblockerngcrowdsec/config/0`).

| Key | UI | Default | Sync | Validation |
| --- | --- | --- | --- | --- |
| `crowdsec/enable` | Enable checkbox | off | policy | — |
| `crowdsec/lapi_url` | Remote LAPI URL | empty | policy | `http://` or `https://` URL with a host; required when enabled |
| `crowdsec/api_key` | Bouncer API key (password field) | empty | **local** | 1–256 printable ASCII, no whitespace; required when enabled |
| `crowdsec/log_level` | Log level select | `info` | local | `debug`, `info`, `warning`, `error` |
| `crowdsec/rules_all_interfaces` | Apply to all interfaces | on | local | — |
| `crowdsec/rules_interfaces` | Interface selection (multi) | empty | local | each a configured interface; at least one when "all" is off |
| `crowdsec/rules_log` | Log blocked packets | off | policy | — |
| `crowdsec/rules_tag` | Tag | empty | policy | empty, or `[A-Za-z0-9_-]{1,63}` |
| `crowdsec/rule_v4` | Enable the IPv4 rules | on | policy | — |
| `crowdsec/rule_v6` | Enable the IPv6 rules | on | policy | — |

- Sync classes follow `docs/specs/xmlrpc-per-field-sync.md`'s rule: the key is a
  credential, the interfaces are interfaces and the log level is a log setting, so they are
  `local`; the rest is `policy`. `pfblockerngcrowdsec` joins the synced sections in
  allowlist mode. Each node registers its own bouncer on the engine, so the key never leaves
  the node. A peer that receives
  `enable` without having its own key shows that on its Status subtab and does not start the
  bouncer.
- The page tells the operator to register the bouncer with `cscli bouncers add <name>` and
  paste the key, as the official package does.
- The key is never echoed back into the form, logged, or shown on any page. An empty key
  field on save keeps the stored key.

### D3. Config file

- `/usr/local/etc/pfb_crowdsec.json`, owner root, mode `0600`, outside the `/var` RAM disk.
  It is written atomically (temp file in the same directory, `chmod 0600` before the key is
  written, `rename()`), and removed when the bouncer is off.
- Values: `api_url`, `api_key` and `log_level` from D2, `update_frequency` `10s`,
  `table_v4` `crowdsec_v4`, `table_v6` `crowdsec_v6`, and `status_file`
  `/var/run/pfb_crowdsec.json`.
- The table names contain neither each other nor the official package's
  `crowdsec_blacklists`/`crowdsec6_blacklists`. They are outside the `pfB_` prefix that
  pfBlockerNG's table cleanup matches (`grep '^pfB_'`, case-sensitive).

### D4. Service

- New `<service>` entry `pfb_crowdsec` ("pfBlockerNG CrowdSec bouncer"), rc file
  `/usr/local/etc/rc.d/pfb_crowdsec.sh`, status `isvalidpid('/var/run/pfb_crowdsec.pid')`.
- The rc script is generated with `write_rcfile()` the way `pfb_core_service()` generates
  Core's. It picks this machine's binary by `uname -p`, and runs it under daemon(8) with
  restart on exit (`-r -R 5`), supervisor and child pidfiles, std fds detached, the daemon
  logging to syslog itself (`-syslog`), and its output to syslog at `err`
  (`-S -l daemon -s err -T pfb_crowdsec`; #4158 amendment). With no binary for this machine it logs and
  starts nothing. Stop sends TERM, and KILL after 5 s.
- **Should run** = pfBlockerNG master enable on, `crowdsec/enable` on, and a stored key.
  - The Settings subtab's save writes the config file and applies at once: start, restart
    when the file changed, or stop. It reloads the filter when the enable or any rule
    setting changed, and marks pending changes when a policy setting changed, like the
    other settings pages.
  - pfBlockerNG's sync pass (master enable changes, XMLRPC receive, install and upgrade)
    applies the same "should run" decision, so turning pfBlockerNG off stops the bouncer
    and removes its rules.
  - The daemon creates its own tables (D1), so there is no ordering to get right between
    the filter reload and the start.
- Deinstall stops the service and removes the rc file, the binaries, the config file and
  the status file.

### D5. Firewall rules

- `pfblockerng.xml` gains
  `<filter_rules_needed>pfb_crowdsec_rules</filter_rules_needed>`. pfSense calls it for
  each rule type; it returns rules only for `pfearly`, and only while the bouncer should
  run (D4).
- For each enabled family, two rules in the official package's shape. The daemon's counter
  parser relies on the inbound rule's shape:

```text
block drop in  {log} quick {on {ifaces}} inet  from <crowdsec_v4> to any label "CrowdSec IPv4" label "descr=CrowdSec IPv4" ridentifier 177400401 {tag tag}
block drop out {log} quick {on {ifaces}} inet  from any to <crowdsec_v4> label "CrowdSec IPv4 out" label "descr=CrowdSec IPv4 out" ridentifier 177400402 {tag tag}
block drop in  {log} quick {on {ifaces}} inet6 from <crowdsec_v6> to any label "CrowdSec IPv6" label "descr=CrowdSec IPv6" ridentifier 177400601 {tag tag}
block drop out {log} quick {on {ifaces}} inet6 from any to <crowdsec_v6> label "CrowdSec IPv6 out" label "descr=CrowdSec IPv6 out" ridentifier 177400602 {tag tag}
```

- Each rule carries its fixed tracker (`ridentifier`) and repeats its name as a `descr=` label (#4159 amendment).

- `{ifaces}` are the real interface names from `get_real_interface()`, and are omitted
  when "all interfaces" is on. `{log}` and `{tag}` appear only when set.
- The tables are never declared with `table <…>` in the ruleset.
- **Filter reloads.** pfSense kills both tables after every filter reload (#4070
  amendment). When `pfb_crowdsec_rules('pfearly')` returns rules, it also registers a
  shutdown function that sends `SIGUSR1` to the daemon's pid (from
  `/var/run/pfb_crowdsec.pid`, checked with `isvalidpid()`). The shutdown function runs
  after the kill, and the daemon re-creates and refills both tables at once (D1 Reconcile).
  If the signal is missed, the next pull's reconcile restores them within
  `update_frequency`. pfBlockerNG keeps no copy of the addresses.
- A reboot needs nothing: the daemon pulls the full decision set at start-up.

### D6. Logs, telemetry and metrics

- The daemon's log goes to syslog under the tag `pfb_crowdsec` (D4), so it lands in the
  system log and goes wherever the operator's remote syslog sends it.
- pfSense's own logs (filter, pfBlockerNG, HAProxy, nginx) reach the remote engine through
  **Status > System Logs > Settings > Remote Logging**. pfBlockerNG configures none of
  this, and the Settings subtab says so in one line.
- **node_exporter.** pfBlockerNG's metrics export (`docs/specs/metrics-export.md`) gains a
  `crowdsec` source. While the bouncer should run, `pfb_metrics_write()` reads
  `/var/run/pfb_crowdsec.json` and writes these families into `pfblockerng.prom`:
  - `fw_bouncer_dropped_packets`, `fw_bouncer_dropped_bytes` (per `ip_type`) and
    `fw_bouncer_banned_ips` (per `origin` and `ip_type`), under the official bouncer's names
    so its dashboards work;
  - `pfblockerng_crowdsec_lapi_requests_total`, `pfblockerng_crowdsec_lapi_errors_total`,
    `pfblockerng_crowdsec_last_pull_timestamp_seconds` and
    `pfblockerng_crowdsec_last_error_timestamp_seconds`.

  The source reports `source_up 0`, with the rest of the file intact, when the service is
  not running or the status file is missing, unreadable, or more than
  `3 × update_frequency` old. With the bouncer off, the source is absent.
- **LAPI usage metrics** are pushed by the daemon itself (D1).

### D7. Status subtab

The bouncer-only subset of the official package's status page:

- **Service:** running or stopped, or why it does not run (pfBlockerNG off, CrowdSec off,
  no key on this node).
- **LAPI:** the LAPI URL (never the key), the last successful pull, the last error with
  its time, and the request and error counts.
- **Decisions:** banned values per family and per origin, and the contents of each table
  from `pfctl -T show`, paged 100 per page.
- **Lookup:** one address field. The server queries `GET /v1/decisions?ip=<addr>` with the
  bouncer key and shows each matching decision's value, scope, origin, scenario, type and
  expiry. The address is validated as an IP before the request, which has a 5 s timeout.
- **Counters:** dropped packets and bytes per family.
- **Log:** the last 50 system log lines tagged `pfb_crowdsec`.

Everything except the table contents, the lookup and the log comes from the status file.
Everything is read on page load; there is no control socket and no write action. The
engine-side views (log processors, remediation components, alerts, hub, deleting
decisions) stay on the remote engine.

## Acceptance criteria

1. With the bouncer enabled and a reachable LAPI, the service runs, both tables exist,
   and a ban added on the engine is in the matching table within 20 s. Removing it on the
   engine removes it from the table within 20 s. A value banned by two decisions stays
   until both are removed.
2. Traffic from and to a banned address is dropped on the selected interfaces only, and
   the rules carry the configured log and tag options. An established connection from a
   newly banned address is cut.
3. The config file exists with mode `0600` and the D3 values, and is absent with the
   bouncer off. The key appears in no log, page, status file, metrics file or sync payload.
4. After a filter reload (Status > Filter Reload and `/etc/rc.filter_configure_sync`), both
   tables hold the full set again within 2 s. With the signal suppressed, they are back by
   the next pull.
5. Enabling the bouncer on a box that has never had it starts it on the first try.
6. Stopping the service empties both tables. Turning the bouncer off, or pfBlockerNG's
   master enable off, also removes the rules and the config file and stops the process.
7. A reboot brings the service back with the full decision set and no manual step.
8. With the LAPI unreachable, the tables keep their contents, errors are logged and shown,
   and pulls resume when it returns.
9. Nothing listens on a TCP or UDP port for the bouncer (`sockstat -l`).
10. `go/pfb_crowdsec/go.mod` has no `require` lines, and the binary's `go version -m`
    lists no dependencies (#4303 amendment).
11. `pfblockerng.prom` carries the D6 families, with `source_up 1` while the bouncer
    runs, and `source_up 0` (other sources intact) when it is stopped or its status file is
    stale.
12. The LAPI receives usage metrics from the bouncer (visible with `cscli metrics`).
13. The Status subtab shows every D7 item, and the lookup of a banned address shows its
    decision.
14. XMLRPC sync carries exactly the D2 fields marked `policy`, never the key. No address,
    table or rule is synced.
15. Deinstall leaves no rc file, binary, config file, status file or table contents behind.

## Tests

Red-before-green per `.agents/policy/testing.md`:

- Go unit tests, with a fake pfctl runner and an `httptest` LAPI:
  - stream parsing, including hostile input: malformed JSON, oversized bodies, bad and
    mixed-family values, unknown scopes and types, duplicate IDs;
  - per-value reference counting;
  - batching, and the files passed to pfctl;
  - state kills limited to new single addresses found in the states list;
  - reconcile on a missing table, on a short table, and on `SIGUSR1`;
  - start-up retry, shutdown flush, and a failed pull leaving the tables alone;
  - the status file's content and atomic write;
  - the usage-metrics payload against the LAPI schema;
  - log-level filtering;
  - the key never written to logs or the status file.
- PHPUnit:
  - registry entries, sync classes and validation of every D2 field, with hostile values
    for the URL, key, tag and interfaces;
  - config file rendering and its atomic `0600` write;
  - rule text for every combination of families, interfaces, log and tag, and no output
    for other rule types or when the bouncer should not run;
  - the shutdown-function signal;
  - the generated rc script;
  - the "should run" decision on save and in the sync pass;
  - the metrics source, including the stale and missing status-file cases.
- UI tier: both subtabs. Fields and validation messages, the key never rendered, every
  "does not run" reason, and the status sections against a fixture status file and a stub
  LAPI answer.
- Smoke (VM): the built daemon against a stub LAPI in the smoke harness, serving
  `/v1/decisions/stream`, `/v1/decisions` and `/v1/usage-metrics` and able to add and remove
  decisions. It covers criteria 1, 3–9, 11, 12 and 15.

## Out of scope

- Shipping any CrowdSec binary: the Security Engine, log processor, LAPI, parsers,
  scenarios, hub, or the official bouncer.
- Routing decisions through the feed or Update pipeline, or through `pfb-core`.
- CrowdSec change hooks, and a HAProxy, AppSec or captcha bouncer of pfBlockerNG's own
  (HAProxy uses the official SPOA bouncer).
- Decision types other than `ban` (captcha, throttle), and TLS client certificates.
- Migrating settings or state from the official CrowdSec package.
- Configuring pfSense remote syslog.
- CARP-aware behaviour; each node runs its own bouncer with its own key.
- Separate resource or response-time budgets.

## Open forks

None.

## Amendment 2026-11-19 — criteria 4 and 5 verified on pfSense CE (#4070)

Run on pfSense CE 2.8.1 with the upstream cs-firewall-bouncer v0.0.38 FreeBSD binary, the
four D4 rules injected at `pfearly` through a package `filter_rule_function`, and a stub LAPI.
Commands and output: [#4070 evidence](https://github.com/pfBlockerNG/pfBlockerNG/issues/4070#issuecomment-7002188805).

- **D3's table creation is needed.** Tables that only the rules reference are not listed by
  `pfctl -s Tables`, and the bouncer exits with `pf init failed: table crowdsec_v4 doesn't
  exist`. `pfctl -t <table> -T add -f /dev/null` creates each table (persistent, empty, and
  idempotent on a second run), and the bouncer then starts and fills them. The rc script's
  start runs it for both tables on every start, not only on the first enable.
- **D4's save-and-restore is needed.** A filter reload does not empty the tables; it removes
  them. pf's own ruleset load keeps them, but after the load `filter_configure_sync()` runs
  `pfctl -t <name> -T kill` on every table in `pfctl -sT` that is not a configured alias, a
  captive portal alias or a `get_pf_reserved()` name. That happens on both
  `/etc/rc.filter_configure_sync` and Status > Filter Reload (`filter_configure()`), and pfSense
  has no hook that adds a name to the list. A prototype of D4's save-and-restore kept both
  tables' contents on both paths: the shutdown function runs after the kill, in the CLI process
  and in the php-fpm worker that serves `check_reload_status`. The restore must first re-create
  each table with `pfctl -t <table> -T add -f /dev/null`, also when the saved list is empty,
  and then feed the saved addresses through `xargs`.
- pfSense Plus was not tested: the smoke pool has no Plus VM identity outside CI secrets. The
  kill comes from pfSense core's `filter.inc`, so Plus is expected to behave the same, but
  this is unverified until it runs on a Plus box.

## Amendment 2026-11-19 — own daemon instead of the official bouncer

The owner replaced the packaged official bouncer with `pfb_crowdsec`, pfBlockerNG's own
standard-library daemon. The official bouncer pulls in CrowdSec's generated API client and
about 40 modules that pf mode does not use. The bouncer also moved into pfBlockerNG as the
CrowdSec tab, and runs only while pfBlockerNG is enabled. The previous amendment's findings
still hold and are met differently. That amendment uses the earlier numbering: its D3
(service) and D4 (rules) correspond to this version's D4 and D5.

- the daemon creates its own tables at start-up and on every reconcile (D1), instead of the
  rc script;
- after a filter reload, the rule hook signals the daemon, which refills the tables from
  memory (D5), instead of pfBlockerNG saving and restoring them.

## Amendment 2026-11-19 — a failed delta pull is followed by a full pull (#4077)

The owner amended D1's "A failed pull keeps the tables as they are and is retried on the
next tick" ([#4077](https://github.com/pfBlockerNG/pfBlockerNG/issues/4077)). The LAPI moves
a bouncer's stream cursor as soon as it has written a `/v1/decisions/stream` reply. A delta
the daemon then fails to use (body over the cap, invalid JSON, or a timeout while reading it)
is lost, and a retried delta would only ask for the changes after it. A missed delete would
stay banned and a missed ban would stay missing until the next restart.

- A failed pull still changes nothing in pf. Enforcement continues on the last known set
  while pulls fail.
- After any failed pull, the next pull asks for `startup=true` again, and keeps doing so
  until one succeeds.
- A successful `startup=true` reply replaces the daemon's whole in-memory set. Both tables
  are then replaced with `pfctl -t <table> -T replace -f <file>`, and states are killed for
  the single addresses that were not banned before, as for a delta. The start-up pull takes
  the same path, which is the same as adding to the empty tables.
- The pull after a successful full pull is a delta again.

## Amendment 2026-11-19 — the pidfiles and the tab (#4071)

- **Pidfiles.** daemon(8) does not handle `SIGUSR1`, so the signal kills its supervisor (#4069 verification). The rc
  script therefore writes the bouncer's own pid (`daemon -p`) to `/var/run/pfb_crowdsec.pid`, the file D4's service
  status and D5's shutdown function read, and the supervisor's (`daemon -P`) to `/var/run/pfb_crowdsec_daemon.pid`.
  Stop sends TERM to the supervisor, which passes it on to the bouncer.
- **Start condition.** The config file exists exactly while the bouncer should run, so the rc script's start, the boot
  start included, starts nothing without it.
- **Tab.** The CrowdSec tab follows Sync on every top row. Its second row holds Settings, and Status joins it with D7.

## Amendment 2026-11-19 — the rule hook registers itself (#4072)

- **Registration.** pfSense's `install_package_xml()` sets `filter_rule_function` from `<filter_rules_needed>` in memory
  only, and then runs the package's install command. That command's `pfb_global()` re-reads `config.xml`, which drops the
  unsaved registration, so pfSense CE 2.8.1 showed an empty `filter_rule_function` after `pkg add` of the package. The
  update pass, which also runs as the install's resync, therefore writes the same registration itself when it is missing
  (`pfb_crowdsec_register_rule_hook()`), as it already does for the package's `<logging>` block. It is still the only
  `config.xml` side effect of the hook. A registration it writes while the bouncer should run reloads the filter at once,
  since an install or upgrade, and a pass that ends early, never reach the pass's own reload.
- **Tag.** The tag is written quoted (`tag "<tag>"`), as pfSense writes its own rules' tags. Unquoted, pf reads a tag the
  Settings accept, such as `123` or `quick`, as a number or a keyword, and pfSense then drops every CrowdSec rule.
- **Should run in a filter reload.** pfSense calls the hook without loading pfBlockerNG's globals, so "should run" (D4)
  reads the stored master enable when `pfb_global()` has not run in that process.
- **Interfaces per family.** `{ifaces}` is resolved per family (`get_real_interface($name, 'inet6')` for the IPv6 rules), so
  a 6rd or 6to4 WAN gets its IPv6 rules on `<name>_stf`. A family with no selected interface left gets no rules.
- **Signal.** The shutdown function sends `SIGUSR1` with `pkill -F <pidfile> -f <the bouncer's command line>` once
  `isvalidpid()` confirms the pid, so a stale pidfile that names a reused pid signals nothing.

## Amendment 2026-11-19 — the Status subtab and the metrics source (#4073)

- **Staleness.** The status file carries `updated_at` and `update_frequency_seconds`, so D6's "more than
  `3 × update_frequency` old" uses the daemon's own frequency. "Running" is a live process in
  `/var/run/pfb_crowdsec.pid`, the service status D4 uses. A status file written more than one interval in the
  future also counts as stale. Without this rule, a file written before the clock stepped back would stay fresh
  however old it got.
- **Shape.** The page and the metrics source read the status file only after checking every field: counts are
  integers from 0 up to PHP's integer maximum, the update frequency is positive, and both families are present in
  `banned` and `dropped`. Anything else, or a file over 1 MiB, reads as unreadable, so the source reports
  `source_up 0` and the page shows no status.
- **Families.** The `fw_bouncer_*` families are gauges, as in the official bouncer, with an `ip_type` of `ipv4` or
  `ipv6`. `fw_bouncer_banned_ips` has one series per origin. The two `_total` families are counters.
- **Lookup.** The key travels only in the `X-Api-Key` header. Redirects are not followed, because a redirect would
  send the key to another host. The stored URL and key are checked again as the Settings check them before any
  request, because a synced or hand-edited value could otherwise reach curl unchecked. An answer over 1 MiB fails the
  lookup. The LAPI answers `null` when no decision
  matches, and the page shows that as "No decision".
- **Log.** The page reads the last 1 MiB of `/var/log/system.log` and keeps the lines whose program is
  `pfb_crowdsec`, in either the BSD or the RFC 5424 log format. It drops the partial line where that window
  starts. When that gives fewer than 50 lines, the newest rotated log, compressed or not, is read the same way (#5131).

## Amendment 2026-11-20 — two starts at once leave one bouncer (#4123)

At boot pfSense CE 2.8.1 runs two starts of the rc script in the same second: `rc.start_packages`' service start and
pfBlockerNG's own update pass (`sync_package`, which applies D4's "should run" decision). Both found no supervisor in its
pidfile. The start then ran the stop, whose last step removed both pidfiles, and one start's removal landed after the
other's daemon(8) had locked them. daemon(8)'s lock no longer protected an unlinked file, so both launched, the pidfiles
named one pair, and the service's stop left the other running (2 of 3 reboots on the smoke pool).

- **Start.** A daemon(8) that finds the pidfiles locked (exit status 3, "already running") is not a failure: the start
  waits for the running supervisor in its pidfile, as for its own, and fails only if none appears within 5 s. A start
  that runs its stop after the other start's pair is up replaces that pair: still one bouncer, restarted once. A TERM
  that reaches daemon(8) before it handles signals is lost, and that stop KILLs the pair at 5 s.
- **Stop.** TERM, the wait and KILL find the supervisors and bouncers by command line alone, not by pidfile, so every
  bouncer stops, including a pair no pidfile names. A reused pid still never matches.
- **Pidfiles.** daemon(8) removes its own pidfiles when it exits. The stop removes the ones a KILL left with
  `lockf -s -n -t 0 <pidfile> /usr/bin/true`, which removes a file only while no daemon(8) holds it locked. A
  concurrent start's daemon(8) therefore keeps its lock, and the second daemon(8) cannot launch.

## Amendment 2026-11-20 — the bouncer leaves the update pass (#4139)

Owner decision: apart from pfBlockerNG's own enable, the bouncer is the one part of the package that does not depend on the update
pass, and it is run the way Core and pfB-DNS are run. This replaces D4's "pfBlockerNG's sync pass ... applies the same 'should run'
decision", the Settings save's "marks pending changes", the #4072 amendment's registration by the update pass, and the #4123
amendment's start, stop and pidfile rules.

- **Triggers.** Only these apply the "should run" decision, each when it happens: the CrowdSec Settings save; the General save of the
  master enable, and the wizard, which resets every setting; an XMLRPC receive that changed the master enable's section or the CrowdSec
  section, in the receive request itself (`plugin_xmlrpc_recv_done`), in scope `policy` and in the legacy scope `all`, which carries the
  master enable; the installer; boot. The update pass, in save mode or any other, never starts, stops or restarts the bouncer.
- **Rule hook.** Each trigger but boot writes the hook's registration when it is missing (`pfb_crowdsec_resync()`, the save itself), and
  reloads the filter when it wrote it while the bouncer should run. The update pass no longer writes it.
- **Boot.** pfSense's `rc.start_packages` runs every `/usr/local/etc/rc.d/*.sh` with `start` once, and runs no rcorder over that
  folder. On pfSense CE 2.8.1 (smoke pool, one reboot with five planted scripts) the two `.sh` scripts that could start ran once each,
  from the background shell `rc.start_packages` opens; a script without `.sh` never ran, whatever its rc.conf.d enable. The rc script's
  own start is therefore the only boot start, and its config-file check remains the only "enabled" state: no rcvar is kept or toggled.
- **Sync.** The Settings save marks no pending changes. Its page ends like the General save, with `$pfb['save'] = TRUE;
  sync_package_pfblockerng();`, whose `pfblockerng_sync_on_changes()` sends the change to the manual targets at once. In the automatic
  mode, every `write_config()` ends in pfSense's `carp_sync_client()`, which sends `filter sync`, so `rc.filter_synchronize` carries
  the change with no filter reload.
- **Start and stop.** The rc script has Core's shape (`pfb_core_service()`): start and stop each run under one lock
  (`lockf -k -t 20 /var/run/pfb_crowdsec.lock`; restart is stop then start, each locked), so two starts run one after the other, and the second keeps the bouncer the first one
  started. Start keeps a supervisor its pidfile names; otherwise it stops what is left and launches. Restart's stop and start take
  the lock one after the other, and the off path removes the config file before its stop, so a start that falls between them
  launches nothing. Stop signals a pid only while a
  pidfile names it and its command line is the bouncer's or the supervisor's, and removes the pidfiles once nothing runs. The #4123
  stop by command line alone, the start's handling of daemon(8)'s status 3 and the `lockf -s -n -t 0` pidfile removal are gone: under
  the lock no start can race a stop. Package removal leaves the pidfiles to the stop (#4135).
- **Upgrade.** As pfB-DNS's, pfSense's own stop under `rc.packages ... DEINSTALL` with a pkg install, upgrade or reinstall leaves the
  bouncer running (`pfb_rc_package_upgrade_keep()`, the same check). The rc start records the sha256 and path of the binary it runs in
  `/var/run/pfb_crowdsec.sha256` (kept across a stop, rewritten by each start that launches); the installer's apply restarts a running bouncer once when that binary is no longer the installed one,
  when no record exists (a start by an earlier version's rc script), or when its config file changed, and otherwise leaves it alone. A
  `pkg delete` stops it and removes everything.
- **Differences from pfB-DNS and Core**, each kept for a reason: the start runs only while the config file exists (D4's gate, and the
  boot gate); the restart after an upgrade is the installer's, not the next update's (the update pass never touches the bouncer), and it
  compares the binary's recorded hash, as the bouncer publishes no hash of its own; the stop kept across an upgrade makes no copy of the
  rc script as pfB-DNS's does (that copy serves pfB-DNS's next update, which compares rc scripts; the installer regenerates this one).
- **Known limit.** A full config.xml restore marks the packages for reinstall (`/conf/needs_package_sync`), so the next boot's
  reinstall runs the installer's apply. A restore of one area (`installedpackages` alone) reloads the filter, whose rules follow the
  restored settings, but the bouncer process and its config file follow only at the next trigger.

## Amendment 2026-11-20 — the status file has its own timer, and the first usage post follows the first pull (#4117)

The owner amended D1's "Status file" ([#4117](https://github.com/pfBlockerNG/pfBlockerNG/issues/4117), 2026-11-19) and
"Usage metrics" ([#4074](https://github.com/pfBlockerNG/pfBlockerNG/issues/4074), 2026-11-20). With the file written
only after each pull, a pull and a usage post that each ran into the 30 s request timeout left it about 60 s old while
the bouncer ran, and D6's `3 × update_frequency` check reported `source_up 0` for those scrapes.

- **Status file.** The daemon writes it every `update_frequency` on its own timer, as well as after each pull. LAPI
  requests run outside the loop that writes it, so a slow or timed-out request delays no write, no `SIGUSR1` reconcile
  and no shutdown. pfctl work stays on that loop (applying a pull, the reconcile, the counter reads, each bounded by the
  1-minute pfctl timeout), so it can delay a write.
- **Stale.** A stale status file (D6's threshold, unchanged) therefore means the daemon itself is stuck or stopped. LAPI
  trouble shows in `last_error`, `last_error_time` and the age of `last_pull`.
- **Consistent fields.** A request shows in no field until it has ended, so `lapi_requests` and `lapi_errors` count
  ended requests, and a write during a request carries the fields from before it.
- **Requests.** One runs at a time. When one ends and both are due, the usage post runs before the pull: a usage post
  is due at most once per interval, so it cannot hold pulls back, while a pull is due again every `update_frequency`
  and, with requests as slow as that, a pull-first order never posted usage. Ticks that come during a request wait for
  it to end, and several pull ticks make one pull.
- **Usage timing.** The first pull the LAPI answers (a pfctl failure while applying it does not matter) is followed
  at once by a usage post, as the next LAPI request. Apart from that one post, posts follow the 15-minute ticker
  started with the daemon, at 15, 30, 45 … minutes after start, each waiting for a request in flight; a tick that comes
  before any pull has succeeded posts too. A later successful pull is followed by no post of its own. Every post
  reports the 15-minute window, as go-cs-bouncer's and CrowdSec's own start-up posts do.

## Amendment 2026-11-20 — the rules carry fixed trackers (#4159)

[#4159](https://github.com/pfBlockerNG/pfBlockerNG/issues/4159): pfSense's `filterlog` writes a rule's `ridentifier` as the
tracker field, and the four rules had none, so every drop by them was logged with tracker `0`, and Status ▸ System Logs ▸
Firewall could not name the rule. The trackers fix that and let pfBlockerNG match the rules by tracker: the dashboard
widget does (#4161); the Alerts and Reports pipeline, which lists only rules on `<pfB_…>` tables, does not yet (#4164).

- **Trackers.** Each of D5's rules carries a fixed `ridentifier` (`PFB_CROWDSEC_TRACKERS`): `177400401` and `177400402`
  for the IPv4 inbound and outbound rules, `177400601` and `177400602` for IPv6. They never change across reloads or
  upgrades.
- **Range.** Nine digits, in a range no generator uses: pfSense numbers its fixed rules 10000–13999, its negated rules
  from 10000000 and its own rules from 1000000000, and a GUI rule takes its creation time (past 1000000000 since 2001);
  pfBlockerNG's own trackers have ten digits (`pfb_tracker()` from 1700000010, `pfb_managed_rule_tracker()` 176xxxxxxx).
- **Why fixed values.** pfBlockerNG's generators derive a tracker from a description and step past the trackers already
  taken in `config.xml`. The rule hook runs inside pfSense's filter reload, where that set is not built, and a value
  that depends on the other rules would change when they do; the bouncer's four rules are fixed, as pfSense's own fixed
  rules are (its `virusprot` rule is always `1000000400`).
- **Names.** The firewall log names a rule from its labels: pfSense CE takes the first label, and versions with keyed labels
  (pfSense's `master`, Plus 26.03) take only a `descr=` label. Each rule therefore carries its name as its first label and
  again as `descr=<name>`, for example `label "CrowdSec IPv4" label "descr=CrowdSec IPv4"`.
- **Counters.** The daemon's counter parser (D1 "Counters") is unchanged: `pfctl` prints the second label and `ridentifier`
  after the first label, which its pattern allows.

## Amendment 2026-11-20 — each log line at its level's severity (#4158)

daemon(8) sent every line the daemon wrote to syslog at one severity (`-S` defaults to `notice`), so on a live install
(nightly `20261120174303.d007148`) `level=error` lines arrived as `<29>` (daemon.notice), the same as `level=info` ones.
Remote syslog targets and log pipelines that select on severity could not tell them apart. daemon(8)'s `-s` sets one
severity for the whole stream, so the mapping is the daemon's. This changes D1's "Logging" and D4's "output to syslog".

- **Daemon.** With `-syslog`, the logger sends each line to the local syslog (the standard library's `log/syslog`,
  `/var/run/log`) as facility `daemon`, tag `pfb_crowdsec`, at its level's severity: `debug` → debug, `info` → info,
  `warning` → warning, `error` → err. The text is unchanged (`level=<lvl> msg=<text>`), and the tag too, so D7's log
  tail and existing filters keep matching. Without `-syslog` (a run by hand) the lines stay on stdout.
- **Syslog down.** A line syslog does not take (no syslogd yet, or one restarting) goes to stdout, and the next line
  dials again, so syslog gets the lines once it is back. A write that fails on an open connection redials once
  (`log/syslog`'s own retry) before the line falls back.
- **Service.** The rc script runs the daemon with `-syslog` and keeps daemon(8)'s `-S -l daemon -T pfb_crowdsec`, now
  with `-s err`. With the lines in syslog already, the daemon's stdout carries only lines syslog refused, and its
  stderr only what the Go runtime writes when the daemon crashes (a panic or fatal error trace): both are faults, so
  they reach the system log at `err` under the same tag, where the Status subtab's tail shows them. daemon(8) cannot
  split stdout from stderr by severity, so a refused `info` line arrives at `err` too, its text still saying
  `level=info`. When syslogd itself is down, daemon(8)'s own syslog(3) calls fail as the daemon's do, and lines written
  then are lost, as they were before. A file (`daemon -o`, as Core and pfB-DNS log) would keep them, but D6 sends the
  daemon's log to syslog only, and pfSense starts syslogd before the packages, so the window is a syslogd restart.
- **What the system log keeps.** pfSense filters the daemon facility by severity, so `log_level` decides what the
  daemon sends and pfSense what it keeps. CE 2.8 writes `daemon.info` and above to the system log: `debug` lines no
  longer reach it. CE 2.9 and Plus 26.x write `daemon.<level>` and above, `<level>` being **Status > System Logs >
  Settings**' log level, `notice` by default: there only `warning` and `error` lines reach the system log, D7's log
  tail and remote syslog until the operator lowers that level. The rc script's own `logger -p daemon.info` lines were
  already filtered the same way.
- **Owner decision (2026-11-21).** The mapping stays exact (debug → debug, info → info, warning → warning,
  error → err): the bouncer has those levels, and the operator chooses the lowest severity pfSense keeps. Flooring
  debug and info at `notice` would force debug lines on an operator who wants info and above. The Settings subtab's
  log level help says so and points at the System Logs log level.
- **Command line.** `-syslog` follows `-c <config>`, so `pfb_crowdsec_child_pattern()`, which matches the command line
  up to `-c` and the space after it, still finds the bouncer, including one an earlier version's rc script started and a package upgrade left running.

## Amendment 2026-11-21 — the bouncer's drops in Alerts and Reports (#4164)

[#4164](https://github.com/pfBlockerNG/pfBlockerNG/issues/4164): with the trackers of the #4159 amendment, pfBlockerNG's
Alerts and Reports pipeline attributes drops by the bouncer's rules as it attributes its own rules' drops. It still
listed only rules on `<pfB_…>` tables, so the filterlog daemon skipped every line the bouncer's rules logged.

- **Attribution.** `pfb_filterrules()`, which reads the loaded ruleset (`pfctl -vvsr`), lists a rule whose line carries
  one of `PFB_CROWDSEC_TRACKERS` and names that family's table (`pfb_crowdsec_rule_table()`) under the table's name,
  as it lists a pfB rule under its alias. A user's rule on the tables, or another rule carrying one of the trackers,
  stays someone else's. The filterlog daemon's tracker resolution then writes the drop to `ip_block.log`, the unified
  log and the syslog export, with the action, family and direction of any IP block row. Kill States does not take the
  bouncer's interfaces.
- **When.** The ruleset carries the rules only while the bouncer should run (D5), so its drops are attributed then.
  A row already written stays a CrowdSec row: the Alerts page recognizes it by the table it names. A `filter.log` line
  the daemon reads after a reload has removed the rules is skipped, as a removed pfB rule's lines are, but its tracker
  is not kept in the daemon's cache of unresolvable trackers: the rules come back with the same trackers when the
  bouncer is turned on again, and the filterlog daemon is not restarted then. (A one-minute miss was tried and
  dropped: turning the bouncer back on within that minute would lose its drops.)
- **Row.** The alias is the table (`crowdsec_v4`, `crowdsec_v6`), as the dashboard widget names it (#4161); the rule
  number is the rule's tracker, and the Rule cell's tooltip names the rule (`CrowdSec IPv4`, `CrowdSec IPv4 out`, and
  the IPv6 pair). The feed is `CrowdSec`. The matched entry is
  `Unknown`: the log does not say which decision matched (an address or a range), and the decision's origin and
  scenario are not in it either. A pfB feed that lists the address too did not drop it, so it is not consulted; the
  host's IP cache entry keeps its pfB attribution for pfB rules' drops.
- **Direction.** For the bouncer's rules the tracker gives the banned side: the inbound rule's source, the outbound
  rule's destination. The daemon records that side as the host and the direction, instead of guessing from the local
  addresses, so a drop toward a routed subnet on no local interface still names the banned address.
- **Decision origin: considered and declined (owner, 2026-11-21).** The row does not name the decision's origin or
  scenario. Reading them from files the bouncer would write (a LAPI request from the filterlog daemon would hold up the
  log) was built and reviewed, then dropped: the bouncer keeps its own logs, so anyone who needs to know why an address
  was banned can cross-check them, and the Status subtab's lookup, linked from the row, shows the live decision.
- **Alerts page.** The row renders as logged: the bouncer's tables are no feed or alias table, so the render-time
  re-check does not apply. pfBlockerNG's suppress, unlock and whitelist actions are not offered, because the decisions
  live on the CrowdSec engine and the bouncer's rules come before every pfB rule. Beside the Threat Source lookup, the
  external address links to the Status subtab's lookup (D7, `?lookup=<address>`), which shows the matching decisions
  with their origin, scenario and expiry.
- **Dashboard widget.** A CrowdSec table's packet count links to the Alerts tab filtered by the table, as a pfB
  alias row's does (#4161 left it unlinked while Alerts did not report the drops).

## Amendment 2026-11-29 — criterion 10 under the one Go module (#4303)

`go/pfb_crowdsec/go.mod` no longer exists: #4303 put pfB-DNS, Core and the bouncer in one module, `go/go.mod`, whose
requirements are the union of the three. Criterion 10 is now checked by `go/pfb_crowdsec/boundary_test.go`, which
holds the bouncer's code to the standard library, its own packages and `github.com/gaissmai/bart` (since #4309, the
SPOA LPM). The rule stands until slice C of #4303 folds the bouncer into Core.

## Amendment 2026-12-01 — the bouncer runs inside pfBlockerNG Core (#4303 slice C)

Owner decision of 2026-12-01 on #4303: CrowdSec is a module of the one live Core process, as pfB-DNS is. This replaces the
daemon, its service and its files (D1 invocation, D3, D4, the D5 signal, D6's status file, criteria 3, 6, 10 and 15 as
written). What changes:

- **Code.** The bouncer is the package `go/pfb_core/crowdsec`, built into `pfb-core`; `go/pfb_crowdsec`, its command line
  and its binary are gone. Its SPOA code is Core's `internal/spoa`, of which it held a byte-identical copy. Core's boundary
  test holds it to Core's module list (criterion 10).
- **Configuration (D3).** No config file. Core reads a read-only `crowdsec` settings projection (`enabled`, `lapiUrl`,
  `apiKey` as a secret, `logLevel`, `spoa`, `spoaListen`, `appsecUrl`, `appsecTimeout`, `appsecFailureAction`) through its
  settings adapter, from this section. The interval and the table names stay fixed. The bouncer checks the values as before;
  one it refuses keeps it off and is logged.
- **Lifecycle (D4).** No `pfb_crowdsec` service. Core runs the bouncer while pfBlockerNG is on, CrowdSec is on and this node
  holds a key. A Settings save, and every other trigger of D4, tells Core (`SettingsChanged`); Core starts the bouncer, stops
  it, or starts it again with the new configuration. A bouncer that cannot start, or stops on a panic, is started again
  after 30 seconds, and the refusal is logged once, under the bouncer's tag too. A configuration the bouncer refuses (a
  URL it cannot use) counts as the bouncer off: its tables are emptied, and Core waits for the settings to change. `pfb_crowdsec_apply()` keeps `/var/db/pfblockerng/crowdsec_rules.on` while the bouncer should run, so
  that a change of that decision still reloads the filter.
- **The tables across a stop.** Stopping or restarting Core, or the bouncer, no longer empties the tables: they keep what
  they hold until the first pull replaces it, so a restart leaves no window in which banned addresses pass. Turning the
  bouncer off empties them, and so does a Core that starts with it off. Deinstall kills both tables.
- **After a filter reload (D5).** The rule hook's shutdown function calls Core's `FilterReloaded` instead of sending
  `SIGUSR1`; the bouncer then reconciles at once, logging `filter reloaded: checking the tables`. Every reload sends it, with
  the bouncer on or off: the Outpost, which the call passes through, reads pf's rules again on it (issue #4723).
- **Status (D1, D6, D7).** No status file: the bouncer publishes its status in memory, and Core's `CrowdSecStatus` answers it
  (`{"running", "status"}`), with the same fields. The Status subtab and the metrics source read it; `source_up` is `0` while
  Core runs no bouncer or does not answer.
- **Logs.** The bouncer's lines keep the syslog tag `pfb_crowdsec` and their format. Core logs a start that failed.
- **Upgrade.** The installer kills a `pfb_crowdsec` that an earlier version left running, its supervisor first, with `KILL`
  so that it leaves its tables as they are, and removes its rc script, config file, status file, pidfiles, lock and binary
  record.

## Amendment 2026-12-02 — one SPOA listener (#4303 slice D)

Owner decisions of 2026-12-02 on #4303 (comments 7349215318 and 7349502857). SPOA is on no release tag, so nothing migrates.

- **One listener.** Core runs one SPOA listener, on the IP tab's `ip/spoa_listen` (default `127.0.0.1:10090`), while
  pfBlockerNG's SPOA or CrowdSec's (CrowdSec on, and its SPOA on) is on. The bouncer has no listener of its own: the
  CrowdSec `spoa_listen` setting, its field and the projection's `spoaListen` are gone, and the projection's `spoa` only
  says whether the bouncer answers the listener. A CrowdSec save that changes whether the listener runs restarts Core.
- **One handler, two trees.** The listener looks the client address up in pfBlockerNG's lists (when on) and in the
  bouncer's decisions (while it runs with SPOA on), and sets each hit's variables. AppSec runs after the lookups, and not
  when pfBlockerNG's lists already blocked the request.
- **Variables.** One SPOE agent (`var-prefix pfb`) carries both: CrowdSec's are `txn.pfb.crowdsec.remediation`,
  `txn.pfb.crowdsec.origin` and `txn.pfb.crowdsec.scenario` (were `txn.crowdsec.*`). The generated HAProxy snippet declares
  one agent, one message, one backend and one SPOE file.
- **Status.** `CrowdSecStatus`'s `spoa` keeps its counters of the bouncer's own lookups, blocks and AppSec calls; `listen`
  and `errors` are gone, as the listener's protocol errors are Core's (`GetSPOAStatus`).
- **Failure modes.** With one agent, AppSec's `failure_action deny` denies on `txn.pfb.error`, so an agent error fails
  closed for pfBlockerNG's lists too. While no bouncer runs, the CrowdSec check sets nothing and fails open. A listener
  that cannot bind is logged and leaves Core serving: HAProxy loses its checks, DNS and the API do not stop. A save that
  restarts Core waits (at most 10 s) for its API before it starts the Update.

## Amendment 2026-12-06 — the Outpost runs pfctl for the bouncer (#4303)

Owner plan of 2026-12-05 on #4303 (comment 7447901703, "Port 1 / 1a"): Core holds no pfSense tool. The bouncer keeps every
decision of D1 and the amendments above, in the same order, and asks the platform's driver to carry out each table operation.
On pfSense the driver is the Outpost, which already runs as root. This replaces D1's "Start-up" step 1 and the places where D1
says the daemon runs `pfctl`.

- **The port.** `crowdsec.Tables`, keyed by address family: `Counts` (one `pfctl -vvs Tables` for both families; a failed
  read is an error, never a missing table), `Ensure`, `Replace`, `Patch` (deletes, then adds), `Flush` (an existing table
  only), `KillStates` (the driver reads the states once and kills each listed address that has any) and `Counters` (absolute;
  the bouncer keeps the baseline and the window as before).
- **The driver.** The Outpost serves the `tables` request on Core's job link natively in Go, with the pfctl commands of D1.
  It maps `v4` to `crowdsec_v4` and `v6` to `crowdsec_v6` and refuses any other family, operation or request shape before
  pfctl runs. Every listed value must parse as an address or prefix of the table's family. Tables requests run one at a
  time, in arrival order. Without `/sbin/pfctl` or `/dev/pf`, a flush does nothing and every other request fails, so the
  bouncer does not start, as before.
- **Transport.** An address list is the request's fd 0, and its size is the request's last argument. The list is capped at
  256 MiB, the LAPI body cap, and read under a 30-second deadline. A list that ends short of its size is refused. The
  answer is length-prefixed JSON on the request's control channel. Core bounds each request at two minutes.
- **Without the Outpost** (Core run by hand), the bouncer cannot create its tables and does not start, and turning it off
  has no table to empty.

## Amendment 2026-12-16 — the bouncer logs through the platform log port (#4722)

Owner design of 2026-12-16 on #4337. What reaches syslog is unchanged: the bytes, the severity, facility `daemon` and the tag
`pfb_crowdsec`. This replaces the code named by the amendment of 2026-11-20 (#4158).

- **The port** is the standard library's `slog.Handler`. The bouncer gives it a level, a constant message that names its fields
  (`{table}: {values} values added`) and the fields. It never composes a line.
- **The pfSense implementation** is `go/internal/syslogport`. It decides whether a line is written, and only then builds the text.
  A line syslog does not take goes to Core's own log, and the next line dials again. It does not read `gen/log_syslog`.
- **The level** is the bouncer's own `log_level`, set at each start.
- **The API key.** Core replaces the key before it calls the port, in the fields that may repeat it: the LAPI's and AppSec's
  errors, the reason for a refused start, refused ban values, the LAPI URL and a panic's value. It does so only for a line the port takes. As before, a key
  shorter than 8 characters is not replaced.

## Amendment 2026-12-16 — Core logs the bouncer's drops (#4725)

Supersedes the mechanism, not the result, of the 2026-11-21 amendment (#4164). The filterlog daemon, `pfb_filterrules()` and `pfb_crowdsec_rule_table()` are gone; Kill States reads the pfB rules' interfaces with `pfb_rule_interfaces()`.
The Outpost reads the filter log and the loaded ruleset (`go/pfb_outpost/filterlog.go`) and names the bouncer's rules by the same trackers
and tables; Core attributes the drop and writes the rows (`go/pfb_core/eventlog`). The row, the direction and the timing stay as described there.

## Amendment 2026-12-17 — CrowdSec under IP, and one SPOA switch (#4749)

Owner decision of 2026-12-17. This replaces D2's place for the tab, and the switch of the amendment of 2026-12-02.

- **Navigation.** CrowdSec is the last subtab of **IP**, and no longer a tab of the top row. Its Settings and Status pages keep
  their URLs and form a third row.
- **One switch.** `ip/spoa_enable` alone turns Core's SPOA listener on. While it is on, the listener answers from pfBlockerNG's
  lists and, while CrowdSec is enabled, from the bouncer. `crowdsec/spoa_enable` is gone; it was on no release tag, so nothing
  migrates, and a stored leftover is ignored. The `crowdsec` projection's `spoa` is now `ip/spoa_enable`.
- **One section.** The IP page's **HAProxy SPOA** section holds the switch, the listen address, the aliases and the HAProxy
  snippets. AppSec's settings stay on CrowdSec's Settings page.

## Amendment 2026-12-17 — Core's SPOA answers like CrowdSec's own HAProxy bouncer (#4767)

Owner decisions of 2026-12-17: pfBlockerNG's bouncer is the only CrowdSec bouncer a pfSense site needs, so the LAPI needs no
second, HAProxy-only bouncer. Captcha uses Cloudflare Turnstile, hCaptcha and Google reCAPTCHA. This reverses two items of
**Out of scope**: "a HAProxy, AppSec or captcha bouncer of pfBlockerNG's own" and "decision types other than `ban`" (captcha
only; throttle stays out). It settles #4390 case 2 by enforcing captchas.

- **One remediation.** Core's SPOA sets `txn.pfb.remediation` to `ban`, `captcha` or `allow` for every request. A hit in a
  pfBlockerNG IP list is `ban`. A CrowdSec decision keeps the LAPI's type. AppSec's answer counts like a decision. A `ban`
  wins over a `captcha` that covers the same client, whatever the prefix lengths. The variables of the amendment of
  2026-12-02 stay.
- **The pf tables stay ban-only.** A captcha decision is answered only through SPOA and never enters `crowdsec_v4` or
  `crowdsec_v6`: a client that must solve a captcha has to reach HAProxy. A test keeps it so.
- **Captcha settings** (CrowdSec's Settings page): `crowdsec/captcha_provider` (empty, `turnstile`, `hcaptcha` or
  `recaptcha`; default empty; policy), `crowdsec/captcha_site_key` (policy) and `crowdsec/captcha_secret` (a credential:
  local, never echoed, an empty field on save keeps it). Without a provider, or with a key missing, a captcha decision is
  answered `ban`, as CrowdSec's bouncer does for a host without a captcha.
- **Captcha flow**, as CrowdSec's bouncer: a client under a captcha gets the captcha page and a `pending` cookie. The page
  posts the provider's answer to the same URL. Core verifies it with the provider (3-second limit) and, when the provider
  accepts it, sets a `passed` cookie and `txn.pfb.redirect`, and HAProxy redirects the client to the URL with a GET. A valid
  `passed` cookie makes a captcha `allow`; it never lifts a `ban`. A client with a cookie and no captcha decision gets the
  cookie cleared.
- **The cookie** is `pfb_captcha`: an expiry, a status and an id, signed with HMAC-SHA256. `pending` lasts 30 minutes and
  `passed` 24 hours. It is `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` on TLS. It is not bound to the client address,
  as CrowdSec's is not. The signing key is node-local: Core generates it once and keeps it in its database directory,
  mode `0600`. Each node of an HA pair signs its own, so a client that fails over solves the captcha again. A restored
  backup on new hardware does the same once.
- **Pages.** The package ships `ban.html` and `captcha.html` under `/usr/local/pkg/pfblockerng/haproxy/`. HAProxy serves
  them with `http-request return ... lf-file`, so they survive a configuration restore without a step of their own. The
  captcha page reads `txn.pfb.captcha_frontend_js`, `txn.pfb.captcha_frontend_key` and `txn.pfb.captcha_site_key`. A client
  that does not accept HTML gets a short plain-text answer instead.
- **AppSec with the request body.** While AppSec is configured, the message carries the method, URL, HTTP version, all
  request headers (`req.hdrs`) and the TLS flag, and the body when it is at most 51,200 bytes (a second message without the
  body otherwise), as CrowdSec's bouncer sends them. The frontend needs `option http-buffer-request`, and the global section
  `tune.bufsize 65536`. A captcha submission is read from the same body.
- **Snippets.** The generated SPOE file, global text and frontend text carry the above. The frontend serves the pages, the
  plain-text answers, the redirect and the `Set-Cookie`. The listen address, the fail-closed rule and the `processing`
  timeout keep their rules; the timeout covers the captcha check while a provider is set.
- **Status.** `CrowdSecStatus`'s `spoa` adds `captcha_served` and `captcha_solved`.
- **Still out of scope:** CrowdSec's redirect remediation and AppSec's JavaScript challenge, per-host settings, custom page
  templates and the ban page's contact link, custom captcha providers, geo and country decisions, the connection-time
  (`crowdsec-tcp`) message, and a configurable cookie lifetime. A site that needs one runs CrowdSec's own bouncer as before.

## Amendment 2026-12-17 — review of #4767: AppSec past the captcha, frame size, cookie header

- **AppSec past the captcha.** As in CrowdSec's bouncer, a client whose `passed` cookie lets it through a captcha still
  goes to AppSec, and AppSec's answer decides the request. The request that answers the captcha does not: HAProxy redirects
  it, and it reaches no application. A client let through is not counted as blocked.
- **Frame size.** Core's SPOA takes frames of up to 64 KiB, the size `tune.bufsize 65536` gives HAProxy's, so the headers
  and a body of up to 51,200 bytes reach Core in one frame.
- **Cookie header.** The frontend adds the captcha's `Set-Cookie` with `http-after-response add-header`, so the
  application's own cookies on the same response are kept.
- **Timeout.** The `processing` timeout covers AppSec's answer and then the provider's, one after the other.
- **Redirect target.** Core sets `txn.pfb.redirect` to the solved request's path and query, or `/` when that would lead to
  another host (`//host`, an absolute URL's path that starts so), and HAProxy redirects to it.
- **Site key.** The captcha page holds the site key in an attribute as it is, so it is 1 to 256 letters, digits, hyphens or
  underscores: the settings refuse any other, and Core turns the captcha off (answers `ban`) for one.
- **No pending cookie.** Owner decision of 2026-12-17: the captcha page sets no cookie, since a `pending` cookie decided
  nothing (a posted answer is verified with or without it). Only a solved captcha sets `pfb_captcha`, holding its expiry
  (24 hours) signed with the node-local key; any valid one lets the client through a captcha. This replaces the cookie's
  status and id, and the 30-minute `pending` lifetime, of the amendment above.

## Amendment 2026-12-17 — the captcha secret belongs to its provider (#4813)

- **A changed provider clears the secret.** `crowdsec/captcha_secret` is kept only for the provider it was stored for. A
  Settings save that changes the provider without a new secret clears the stored one, and the page says so.
- **HA sync does the same.** The provider is policy and the secret is local. When a received policy changes the provider,
  the receiver clears its own secret: it answers captcha decisions with `ban`, and its Settings page shows no stored secret,
  until the new provider's secret is entered there. A payload that leaves the provider as it is never touches the secret. A
  sender that stores no provider sets the receiver's to none, which is a change.

## Amendment 2026-12-17 — the SPOA while the bouncer is started again (#4805)

This narrows "While no bouncer runs, the CrowdSec check sets nothing and fails open" of the amendment of 2026-12-02.

- **The last bouncer answers.** While Core starts the bouncer again, after a settings change, a failed start or a panic, its SPOA
  listener keeps answering from the bouncer that last ran: its decisions, and the AppSec and captcha settings it ran with. The
  pf tables keep what they hold in the same time. The answers move to the new bouncer once it has started. For as long as the
  starts fail, then, a change of the AppSec or captcha settings (AppSec turned off included) has no effect, and a decision that
  ended at the LAPI stays enforced, as it does in the tables. Turning CrowdSec or the SPOA off ends the answers.
- **When it does not.** The CrowdSec check sets nothing, as before, once the settings name another LAPI address or key, once SPOA
  is off, and once the bouncer is off or its settings are refused. A LAPI URL that differs only in its trailing slash is the same
  address.
- **Status.** `CrowdSecStatus` says that no bouncer runs. `GetSPOAStatus` counts the answers.

## Amendment 2026-12-20 — the SPOA decisions across a restart of Core (#4391)

Owner decision of 2026-12-20 on #4391: Core saves the decisions the SPOA answers from to a file, so that a new Core answers
from them until its first pull. This extends the amendment of 2026-12-17 (#4805) past the end of Core's process: a reboot,
an upgrade or a restart of Core.

- **The file.** `crowdsec_decisions.json` in Core's database folder (`/var/db/pfblockerng/core` on pfSense), mode 0600,
  replaced through a temporary file in the same folder. It holds a format version, the LAPI's decision stream URL (the
  settings refuse credentials in it), and nothing of the key: the stream is the LAPI's, the same for every bouncer key,
  and the first pull replaces the saved set anyway. Then each ban and captcha value with its origin (hidden when it
  repeats the key, as the SPOA tells it), its scenario and the time its last decision expires: the pull's time plus the
  decision's `duration`.
- **When it is written.** Only while the SPOA is on, after a pull that changed the decisions, at most once every ten
  minutes, and when the bouncer stops with a change not yet written. Each write holds the whole set, about 120 bytes a
  value, so the interval bounds the writes to flash. The values are written in a fixed order, and a set that is the same
  as the one the bouncer last wrote is not written again (a full pull counts the expiries again, so it writes once). A
  crash of Core loses the changes not yet written; a stop loses none. A failed write while the bouncer runs is tried
  again ten minutes later; a failed write at its stop leaves the file as it was. A bouncer that has not pulled yet writes
  nothing, so it never replaces the saved decisions with none.
- **When it is read.** When a bouncer starts with the SPOA on and takes no decisions over from a bouncer of the same LAPI
  in the same Core (#4810 compares the address and the key). A file saved under another key of the same address is used.
  Decisions whose expiry has passed are dropped, and so is one whose `duration` did not parse. The first successful pull
  replaces the rest entirely, as it replaces the tables' content. Until then a loaded decision answers even past its
  expiry, as the tables keep their bans while the LAPI cannot be reached.
- **When it is not used.** A file that is missing starts the SPOA empty, as before. One that cannot be read, does not
  parse, has another format version or names another LAPI address is logged once and starts it empty; it never
  keeps the bouncer from starting.
- **Removal.** Turning CrowdSec off (or a configuration it refuses) removes the file, as it empties the tables. So does a
  bouncer started with the SPOA off: its decisions would be stale when the SPOA is turned on again. Deinstall without
  "keep settings" removes it with Core's database folder.
- **pfSense's RAM disk.** With `/var` on a RAM disk, a reboot loses the file: the package's archive, written at an Update,
  holds the alias tables and not Core's database folder, and a copy that old would miss every unban since. After such a
  reboot the SPOA starts empty, as before. A restart of Core without a reboot keeps the file.
- **No database folder.** A Core given no `--db-dir` keeps no file, and never writes or removes one in its working folder.
- **Andaru.** The same, in the database folder Core is given there.
