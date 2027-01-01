# Alerts/Reports pages — attribution pipeline and render-time costs

Scope: Alerts/Reports attribution pipeline, render-time costs. Load when: touch Alerts/Reports render path, log converters, or IP report cache.

How `src/usr/local/www/pfblockerng/pfblockerng_alerts.php` get data, why IP rows still re-query feed/alias state every load even though logs already carry full attribution, where load time go. Read before touching Alerts/Reports render path, log converters, or IP report cache. Perf work on this path tracked in issue #809.

---

## Attribution: DNSBL is one-phase, IP is two-phase

DNSBL rows attributed **once**, at event time, by log writer, rendered as logged (ADR-65). No render-time re-check.

IP rows keep older **two-phase** model:

1. **Event time (write path)** — "which feed/entry caused this, at moment it happened?" Computed once, by log writers, baked into log line.
2. **Render time (read path)** — "is that attribution *still* true right now?" Computed by Alerts page per displayed IP row, against current feed state, to render drift and pick action icons ("not currently listed", unlock, …).

IP logs self-sufficient for rendering complete table; render-time pass is freshness feature layered on top, and it is where virtually all IP tables' load time go (see "Render-time costs" below). DNSBL rows pay none of that cost — see issue #1349 for retirement of now-orphaned DNSBL render-time-recheck helpers this model change left behind.

## Write path — who fills in what

| Log | Writer | Attribution filled at event time |
| --- | ------ | -------------------------------- |
| `dnsbl.log` | pfB-DNS gateway (decider) | full verdict: block type, group, evaluated domain/zone, feed, query type, client transport, receiving IP and address-owner interface |
| `dns_reply.log` | pfB-DNS gateway (decider) | reply type/record, TTL, resolved address, GeoIP iso code, client transport, receiving IP and address-owner interface |
| `ip_block/permit/match.log` | Core's event log (`go/pfb_core/eventlog`), from what the Outpost reads in the filter log | pf tracker → pfB rule/alias, matching feed + IP/CIDR entry, GeoIP, rDNS, ASN (3 CSV columns, issue #1369 — see below) |
| `unified.log` | Core's event log (sole writer) | reformatted IP rows; byte-identical RFC4180 DNSBL and DNS-reply rows |

The logs are in Core's log folder (`/var/log/pfblockerng/core`), which Core owns; the pages read them through Core's `ReadLog` (#4725), never by opening a file: `pfb_core_log()` keeps one private copy of a log per page load. See "The event log" in `core-api-protocol.md`. With a journal flag, which pfSense does not pass, the rows it covers go to a journal instead ([The journal](core-api-protocol.md#the-journal)).

The CrowdSec bouncer's rules (#4164) resolve too: the Outpost knows them under their table (`crowdsec_v4`/`crowdsec_v6`), and Core logs their drops with feed `CrowdSec` and IP evaluated `Unknown` (no feed file holds the bouncer's decisions, and the log does not say which one matched). `pfb_ip_render_attribution()` renders such a row as logged, with no re-check, and `convert_ip_log()` offers the CrowdSec Status lookup instead of the exempt/unlock/whitelist actions. Spec: `docs/specs/crowdsec-integration.md`, #4164 amendment.

pfB-ZTA's mode Log (#5744) logs to `ip_match.log` too, and its mode Reject to `ip_block.log`, as list `pfb_zta` and feed `pfB-ZTA` with IP evaluated `Unknown`: their rules match what pfB-DNS did not answer, not a list. `pfb_ip_row_of_a_list()` keeps such a row out of the re-check, and it has no Exempt, Unlock or Whitelist icon.

Core reconstructs bare pf event into fully attributed record **once**, at event time, from an index of the lists in memory and the open GeoIP databases. The feed is one of the group whose rule matched when one of its feeds holds the address; only otherwise is it another feed of the rule's action (issue #5133). `CheckListed` looks in the same order.

Issue #4053 removed the block-page webserver, its hit attributor (`pfb_log_event()`) and the read-only query channel (`pfb_dnsbl_query()`) it used; Alerts still reads older `DNSBL-Full`/`DNSBL-1x1`/`DNSBL-HTTPS` lines until the log rotates. Issue #1349 retired unconsumed reports-cache SQLite writer/table; event log is sole durable per-block record.

### DNS transport (issue #3751)

Transport is append-only: DNSBL field **11** follows query type at 10; DNS reply field **10** follows GeoIP at 9 (zero-based). Historical DNSBL rows with 10/11 fields and reply rows with 10 fields retain every existing offset. Reports and Unified show a dedicated Transport column; only exact `TCP`, `UDP`, `DoT`, `DoH`, `DoQ` strings are accepted. Absent or invalid metadata stays internally `Unknown` and displays **—**, never a guessed UDP value. The existing regex filters use DNSBL key 21 and reply key 90 against the displayed transport; use `^—$` to select unavailable metadata.

Core copies both DNS CSV rows verbatim into Unified, preserving quoted commas/quotes in names and answers. DNS reply still never emits a syslog event. Stats retain their old indexed fields, and raw log downloads retain original bytes.

### Receiving endpoint (issue #3757)

DNSBL appends receiving IP/interface at indexes **12/13** after transport; DNS Reply appends them at **11/12**.
The existing client and Resolved IP columns keep their meanings. Reports and Unified show Receiving IP and Receiving
Interface columns; regex filter keys are DNSBL **22/23** and reply **91/92**. Missing or malformed metadata displays
**—**, including historical rows and native/observer events without a supported endpoint API; `^—$` selects it.

The gateway snapshots the actual receiving socket address and its pfSense address-owner description at query time.
This is not the client-subnet-derived Interface column or packet ingress. A loopback-owned VIP is `Localhost`, an IP alias on a
CARP VIP is owned by the CARP VIP's interface, a description with a control, format, line or paragraph separator character
(or invalid UTF-8) is no owner, and later VIP moves/renames do not reinterpret stored rows. DNSBL's existing syslog path accepts the new 14-field
rows alongside older 11/12-field rows and adds known `listener_ip`/`listener_interface` tokens.
`listener_interface` is a JSON-quoted, ASCII-escaped string; JSON-decode it to recover the exact Unicode,
quote and backslash value. This avoids FreeBSD syslogd's byte-oriented C1 transformation. CSV, Reports
and Prometheus retain the original UTF-8 values, and other syslog tokens keep their existing escaping.
The separate opt-in client-metrics setting does not remove client addresses from logs.

### Group Policy (issue #1617)

A row that a Group Policy decided ends in more columns: DNSBL index **14** is the policy's ID; DNS Reply indexes **13/14/15** are
the ID, what the policy did (`permit`, `safesearch`, `noaaaa`, `bypass`) and the rule it did it by. Baseline's rows do not have them,
but for the reply rows of the next section.
Reports and Unified name the policy under the group or the domain, with a link to it, or show its ID once it is deleted.

### The block an allow outranked (issue #6189)

A DNS Reply row of a name that DNSBL would block, but an allow or a temporary unlock let through, ends in six columns:

| Index | Value |
| --- | --- |
| **13** | the Group Policy's ID, or empty for Baseline |
| **14** | `permit`, or `unlock` for a temporary unlock |
| **15** | the rule or the domain that allowed it |
| **16**, **17**, **18** | the feed, the group and the entry of the block |

The entry is that of the name asked or, with CNAME Validation, of a CNAME target of the answer. When several layers list the name, it is the
strongest block, and the first of equals. The columns 13 to 15 are of the allow that beat that block, which can be in an earlier layer than a
`Bypass All`. Reports and Unified show it all below the domain (`pfb_allowed_log_note()`). The values are those of the decision, also of a cached one: nothing is looked up for the log.

A row names only a block that the evaluation came across. A Permit of the administrator in a Group Policy ends that of the name before the
later layers are asked. Baseline's TOP1M takes its names out of the lists of the groups that use it when they are built.

### ASN CSV columns, no back-compat for log entries (issue #1369, ADR-38 Amendment 3)

IP feature logs and `unified.log` used to embed ASN metadata as single pipe-delimited blob field (`|ASN:  AS50360 | domain:  4vendeta.com | name:  Tamatiya EOOD |` — flattened `mmdblookup` output of the former `pfblockerng.sh` `iptoasn()`). That field now **three plain CSV columns** — `asn`, `asn_domain`, `asn_name` — RFC4180 quoted, with CR/LF normalized to space first, so row always stays one physical line. Feature-log rows go from 21 to 23 fields; `unified.log` IP rows (leading event-type field included) go from 22 to 24. The syslog `asn=` value (ADR-38 §2.1) keeps the pipe blob; only *log-line* representation changed.

**No back-compat for log entries** (owner decision, 2026-07-18): `convert_ip_log()`, Top ASN statistics pipeline, and Unified view parse **only** current field-count schema. Any other count — including every pre-upgrade legacy row still on disk — skipped silently, zero PHP warnings, until log rotation removes it (`pfb_ip_log_row_schema_ok()`, checked before timestamp-shift reorder in every one of `convert_ip_log()`'s three call sites, plus two-pass buffer's Pass 1). See ADR-38 Amendment 3 for full contract, reader `fgetcsv()` escape-parameter correction it required, and Top ASN `awk` field-count gate's known comma-in-name limitation.

### Reputation column (issue #5134)

A row whose address was blocked by a /24 of Reputation has that /24 in one more column, before the trailing `+` or `-`: 24 fields, 25 in
`unified.log`. All other rows are as before. The row schema check and the Top ASN `awk` gate accept the longer row only when the
column is a /24. A row says one of three things:

| Row | Feed | IP evaluated | Page shows beside the feed |
| --- | ---- | ------------ | ------- |
| a feed lists the address, and Reputation its /24 | the feed | the feed's own entry | Blocked by feed and Reputation: the /24 |
| only Reputation | `Reputation` | the /24 | Blocked by Reputation |
| neither | the feed | the feed's entry | nothing |

The column says what held when the event was logged; `reputation` in Core's `CheckListed` answer says what holds now. When the two
differ, the page strikes the old marker and shows the new one, as it does for a feed that moved. See "The event log" in
[`core-api-protocol.md`](core-api-protocol.md).

## Read path — the Alerts page

Landing view defaults to **Unified** (`pfbpageload` default `'unified'`) with 200 entries (`pfbunicnt`); classic Alerts view renders four tables (DNSBL + Block + Permit + Match, 25 entries each); page auto-refreshes every 60 s (`alertrefresh` default on). Each table render copies the log from Core to a private temporary file, then walks it newest first (`tail -r` through a pipe) with `fgetcsv`, feeding each line to converter:

- `convert_dnsbl_log()` — DNSBL rows. Renders row's own logged fields (group@6, feed@8) directly — no external lookup, no re-check. Also decides whitelist/exclusion/unlock icons: `dnsbl_whitelist_type()` looks for the name the client asked for (index 2), in lower case, in the Custom Lists that a DNSBL group of Baseline uses as Permit (#6162); a CNAME row without an entry for that name also looks for the evaluated domain (index 7), where only an entry with a dot counts when a zone blocked. "+" offers a new entry of such a list, or, where Wildcard Blocking or an Adblock rule of a downloaded feed made the row, the TLD Exclusion List too; a row of a Custom List of TLDs, or of one with a leading dot, offers the name asked for alone; the Unlock icon acts on the name the client asked for (index 2), not on the evaluated domain (#6271): in pfB-DNS an unlock reaches no name below it but its `www.`, and one of the name asked lifts a CNAME target's block for that name alone; a row that a Group Policy decided (index 14, #1617) looks in the policy's own Custom Lists on Permit first (#6111): trash takes the entry out of those, and "+" asks whether the domain is for the clients of the policy or for everyone, which is Baseline (posted as `everyone`, so that nothing leaves a block list); a policy with Bypass All takes no DNSBL group, so its rows get no icon. Baseline's Permit lifts a policy's feed and setting blocks, but not what the user blocks in it: a row whose feed is a Custom List offers the policy alone. The TLD Exclusions are Baseline's, so every row that a Group Policy decided offers the name asked for.
- `convert_dns_reply_log()` — DNS-reply rows. Trash is for the entry of the name itself in a Custom List on Permit: of the row's Group Policy (index 13, #6531) first, then of Baseline; a policy that is gone or has Bypass All counts as Baseline. Any other name has the "+" that blocks it. It never has the trash of a TLD Exclusion: only Wildcard Blocking and Adblock rules read that list, and the row does not say whether they were involved (#6619).
- `convert_ip_log()` — IP rows. Renders Core's answer to whether logged IP/CIDR is still in logged feed's list, or where IP lives *now* (new feed, new CIDR, new alias table), as drift.

The Reports settings form omits controls for disabled DNSBL or DNS reply logging. On save, omitted select fields take their declared defaults before option validation; valid submitted selections remain unchanged.

Because DNSBL rows need no lookup, `convert_dnsbl_log()`'s counter/limit gate runs first, unconditionally, before any per-row work — no "corrected fields" ordering constraint to preserve on DNSBL side anymore. `convert_ip_log` keeps own cheap-first order: filters on raw log fields, so exec cost bounded by accepted rows, and IP filter-match ordering constraint (below) still applies.

### IP filter/lookup ordering

`convert_ip_log()` filters and applies counter/limit gates to raw, timestamp-reordered fields before attribution. Accepted rows then call package seam `pfb_ip_render_attribution()`, which turns Core's answer into values needed for rendering. Bounded Block/Permit/Match path derives same queries in Pass 1.5 for `pfb_ip_prefetch()`; page remains consumer and keeps filter, counter, icon, HTML decisions.

## The IP report cache

No cache on IP side: each load and every 60 s refresh asks Core again, whose index of the lists is in memory. DNSBL rows need none: nothing external read at render time.

## Render-time costs (per displayed row)

DNSBL rows have no render-time cost beyond parsing own logged fields — SQLite cache read/insert, `unbound_py_data`/`unbound_py_zone` grep, TLD-zone grep, external `drill` CNAME chase that used to run per DNSBL row all gone (were `pfb_dnsbl_parse()`/`pfb_dnsbl_parse_compute()` machinery, removed in issue #1349). Likewise no DNSBL-side batched prefetch pass anymore: `pfb_dnsbl_prefetch()` family removed in issue #1349 too.

IP row (`convert_ip_log` via `pfb_ip_render_attribution`):

- one row of a `CheckListed` call (issue #4725): Core answers from its index whether the logged feed still lists the logged entry, else which feed and entry hold the address now, and in which alias;

A row Core cannot be asked about renders as it was logged.

**Batched prefetch (issue #809 Phase 3b), scope-limited:** per-type Block/Permit/Match table (`convert_ip_log()` via `Block`/`Permit`/`Match` branch in `pfblockerng_alerts.php`) runs two-pass render whenever **finite row bound** exists — non-filter mode, or filter mode with real per-row limit (`$ipfilterlimitentries != 0`) *and* real filter fields set. Pass 1 buffers rows render will walk (run-length compressing `'-'` duplicate markers); in filter mode it replays `pfb_match_filter_field()` on copy and compresses each mixed run of dup-marker and REJECTED lines into one gap marker `(had-reject, dups-after-last-reject)` — sound because rejected row's entire streamed-loop effect is constant and field-independent (`$dup = 0` reset plus `$p_query_port = ''`), so only dups after run's last reject survive into next rendered row's badge. That bounds buffer at ≤ (limit + 1) field arrays plus ≤ (limit + 2) scalar/marker entries regardless of log size or filter selectivity — O(rows rendered), never O(rows scanned). Pass 1.5 derives every accepted row's query (`pfb_ip_render_query()` — SAME derivation `pfb_ip_render_attribution()` uses) and hands them to `pfb_ip_prefetch()`, which makes one `CheckListed` call per 2000 rows. For an address that moved, Core's answer also names the alias the last Update published the list in; the page reads no alias table. Pass 2 replays buffer through unchanged per-row loop body; its attribution seam finds the answers already there (`pfb_ip_render_memo()`) and asks nothing. Filter mode with `$ipfilterlimitentries == 0` (genuinely unbounded — log scanned to EOF regardless) and degenerate `empty($filterfieldsarray[0])` case both keep single-pass streaming loop verbatim. Unified table untouched — its own accept/skip decisions converter-internal, so exact pre-collection can't be proven equivalent there.

Page level:

- one full log copy per log per load (`pfb_core_log()`);
- DNSBL and DNS Reply Stats aggregate enabled categories, physical-line totals and hourly timeline buckets in one streaming pass through `pfb_dns_stats()` (#3754). Unquoted rows use direct field splitting; any quoted record is read by PHP's native CSV parser, including embedded newlines. Totals follow raw physical boundaries even if the final quoted record is truncated. Domain/type and domain/IP consumers preserve commas within domains. Counts are sorted after aggregation, and repeated hours are combined even when log rows are out of order. Aggregation counts records in bounded batches (at most 1024 records or 512 KiB of raw log) and merges per-value frequencies; results are unchanged (#3766). Each value is counted under a keyed digest drawn per request, not in a PHP array keyed by the logged string, so the work per row is bounded whatever strings the log holds, and the values themselves are held 1024 to a string rather than one PHP string each, so the count takes less memory than a table keyed by the strings would; each panel then keeps at most 10002 values, the ones it lists first, chosen by a frequency threshold rather than by sorting the whole table (the largest **Max table entries** choice, 10,000, lists 10,000 rows and needs one more to show the cut). Totals and the TLD levels derived from deeper levels still count every row. For a cut table `pfb_dns_stats()` also returns the number of distinct values it held (`distinct`), which the panel shows in its `[ count ]` label and its pie's **Other** slice; under a **Max table entries** limit the panel keeps its limit notice, otherwise (as under **No limit**) it says how many of how many entries it lists.
- Requested domain-suffix categories count each row at its deepest eligible selected depth, then propagate distinct bucket frequencies to shallower selected depths (#3759). This avoids repeated per-row suffix aggregation without caching domains or discarding history.
- IP stat views retain their per-category `cut|sort|uniq|sed` pipelines. Their total is computed once with `pfb_count_lines()`, not once per category.

Both DNS Stats views render a lightweight shell, then make one authenticated, read-only GET to `pfblockerng_alerts.php?view=<view>&stats_data=1&range=<range>`, where `<view>` is `dnsbl_stat` or `dnsbl_reply_stat` (#3759). Authorization remains native; the data request releases the session lock before aggregation and uses `Cache-Control: no-store`. The response contains `total`, request-local `timeline` points and escaped panel fragments with structured pie data. An uncomputed total (all log categories hidden) is `null`, distinct from an empty log's zero. Loading status and explicit failure/Retry states keep navigation usable; off-screen tables and charts mount only when visible or expanded.

The package-side `pfblockerng_stats.inc` and feature asset `pfblockerng_stats.js` share panel/chart rendering across both DNS views and the three synchronous IP Stats views. Native filter-input change handlers preserve field feedback without creating autocomplete widgets for Stats submit buttons. Timelines no longer write or fetch the shared web-root `chart_stats.csv`; installation removes the obsolete generated file. IP aggregation retains its original consecutive-hour grouping and order.

The shared Event Timeline selects native NVD3 x-axis ticks from the available chart width and measured label width, recalculating on resize. Fewer axis labels do not remove event bars or full timestamps from tooltips.

### One time range for every Stats panel (issue #3773)

A single **Time Range** select, in its own pane of the top Statistics panel, drives every panel of all five Stats views and the DNS `stats_data` endpoint: `?range=` counts only if it is a `pfbchartcnt` option (`24`…`8064` hours, or `max` = **All time**), else the saved default, else 24 (`pfb_stats_range()`); the 60 s auto-refresh keeps it. The pane also states the window being shown (`#Alert_Stats_Window`, two `<time>` elements): from `now − range`, or for **All time** from the first dated record of the log (`pfb_log_first_date()`, a 4 KiB-piece read from the start of the file; a log with no dated record shows "No dated records"), to the request time; both ends come from one clock read (`pfb_stats_window()`). A window keeps only rows whose ISO date is at or after `now − range` (local time, string compare), so pre-ISO legacy rows appear only in **All time**. Logs are appended in time order, so `pfb_log_window_offset()` binary-searches for the first line dated at or after the window start minus one hour (wall-clock arithmetic, so it also absorbs small out-of-order tails and a DST fall-back) and reading starts there. The search and the window copy read in 4 KiB pieces, so a newline-free run in a log costs them time, not memory (`pfb_dns_stats()` still reads whole lines). `pfb_dns_stats()` counts only in-window records, and the IP views copy the in-window lines to a private temp file (`pfb_stats_window_log()`, removed after the panels are built, and by a shutdown function it registers itself if the request dies first) that their unchanged `cut|sort|uniq` pipelines and `pfb_count_lines()` read. **All time** reads the log as before.

On DNSBL Block Stats the **Top Groups by Blocks** panel follows the same window: its SQLite source (`dnsbl.counter`) is cumulative, so in a bounded range the group is counted from column 7 of the windowed `dnsbl.log` in the same `pfb_dns_stats()` pass, keyed with the b_type (column 6) so that IDN `Homoglyph_Alert` rows, which are alerts and never reach the counter, are left out (groups SQLite marks disabled keep their "(Disabled)" label; a hidden panel is not scanned for), while **All time** keeps the counter. **Top Groups by Size** (list sizes, not events) always comes from SQLite.

## Why load time varies day to day

- Each IP-side re-check is a call to Core, which looks in the lists it holds in memory. (DNSBL side no longer re-checks at render time — ADR-65 — so cost is IP-only.)
- Logs grew — every `tail -r`, converter walk, stats pipeline scales with log size until rotation trims them.

Quick on-box check: time load of IP tables right after feed update (entries moved/de-listed, so more rows take miss path above) against second load of same view once nothing changed, and `ls -lh /var/log/pfblockerng/core/`.
