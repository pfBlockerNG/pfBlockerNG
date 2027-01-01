# Architecture notes (dev-only)

Scope: subsystem architecture reference (DNSBL/ABP, change detection, aliases,
scheduling, UI tiers, pkg distribution). Load when: the routing table names a section.

Implementation detail extracted from `CLAUDE.md` to keep the always-loaded instructions
lean. This is the mid-level summary; the authoritative design for each item is its
`legacy/ADRs/ADR_NN_*/` directory. Read the relevant section here before touching the code it
describes.

---

## DNSBL/ABP pipeline (ADR-06, ADR-07, ADR-10, ADR-12)

### ADR-06 — DNSBL list preprocessing moved to Python

DNSBL list preprocessing (parse → normalise → classify data/zone → build dicts + feed/group
index + `whiteDB`, then emit `pfb_py_count`) lives in `pfb_unbound.py`'s pure
`dnsbl_build_from_manifest()` / `build()`, fed by the PHP/shell-written manifest
(`/var/unbound/pfb_py_sources.json` + per-feed raw). PHP/shell only download + tag + run the
DNSBL-IP firewall pass. Decision-equivalence is pinned by `tests/test_adr06_*` (golden oracle,
build module, init-from-raw, PHP boundary); the init/peak-RAM kill-gate is
`legacy/benchmarks/spike_adr06_build.py` — it exits non-zero on NO-GO (`--report-only` forces exit 0).
Its synthetic `build()` on a generic runner is NOT the production number, so the CI
`benchmarks` job is **manual-only** (dispatch Tests with `run_benchmarks`, default off); the
real build-time/RAM regression gate is moving to the live smoke VM (timing `updatednsbl`
start→finish + unbound RSS) — see issue #76 and `legacy/ADRs/ADR_06_DNSBL_Preprocessing_To_Python/`.

### ADR-07 — ABP / EasyList support

ABP/EasyList rule shapes are parsed **entirely in Python** — `parse_abp()` is the one DNS-only
ABP parser: it adds `@@` allow exceptions, regex (feed block `regexDB` / feed allow `allowRegexDB`, with
anchored patterns folded to dicts), and `$important`/`$badfilter` precedence resolved by a
6-band numeric scale, with a build-emitted `important_rules` flag preserving a byte-identical
fast path when no ABP precedence feature or user regex is loaded (a loaded Regex List or
Custom_List regex raises the flag, so a user regex outranks a plain feed block). (ADR-62 retired PHP's feed-level detection
that used to route a whole feed here — see below; which lines reach `parse_abp()` is now a
per-line decision, not a feed-level one.) At load, the always-on shared admission gate
refuses feed and user regex outside a bounded grammar (printable ASCII without spaces; literals, classes,
plain or `(?:` groups, `|`, `^ $ \b`, bounded repeats; no backreference, lookaround, flag or
other group form) or over a static bound on the matcher's backtracking steps (search-tree
nodes, `REGEX_COST_MAX`; a quantified atom multiplies the work after it unless a disjoint
mandatory atom follows or only `$` does) or over a bound on the ASCII characters its bracket
classes list (`REGEX_CLASS_WIDTH_MAX`; compile time), judging the pattern text without
compiling or matching it. A pattern the bound counts as anchored only through a leading `.*` /
`.+` is compiled behind a written `^`, with each such run spelled `(?s:.*)` / `(?s:.+)`
(lazy forms likewise), so under the served flags (`REGEX_FLAGS`, IGNORECASE and DOTALL) the
engine skips every later start position without changing which names match, including CNAME targets decoded from Latin-1 that carry a newline. A pattern over
the matching bound only because it is unanchored is refused with the remedy: anchor it with `^`.
Unanchored open runs before a literal tail, such as `\S+\.example\.com` or `ad.*\.example\.com`,
need that anchor. There is no limit on the number of rules or on their summed cost: every rule
the gate admits loads, and each list (including the Regex List) writes at most 20 per-rule
refusal lines plus one summary line. User regex (the Regex List and the
Custom_List `/re/` and `@@/re/` rows) live in their own containers (`userRegexDB` /
`userAllowRegexDB`, apart from the feed ones) and every scan visits them first. The opt-in
"Limit long/complex regex" setting separately caps pattern length. The bound counts steps (about
11-24 ns each on a desktop CPU), so one rule costs at most a few milliseconds; a list scan costs
the sum of its rules and nothing caps it, and an uncached numeric-precedence query scans the
block lists twice and the allow lists once. The always-on runtime guard times every match: it
logs one warning per slow rule per list (user/feed, block/allow) and one line per list whose scan sums over the warn ceiling
(`regex_warn_ms`, 10 ms), and never removes a rule from the live databases. Pinned by
`tests/test_adr07_*` (decision spec/oracle, parser, matcher strata, emit/wire, regex safety, PHP boundary);
the regex/ReDoS kill-gate is
`legacy/benchmarks/spike_adr07_regex.py` — it exits non-zero on NO-GO (`--report-only` forces exit 0),
runnable via the manual-only CI `benchmarks` job. See `legacy/ADRs/ADR_07_ABP_DNSBL_Support/`.

### DNSBL regex case-insensitivity invariant (#2079, #2097, #2098, #2099, #2199)

Domain names are case-insensitive, so **everything that evaluates a domain-matching regex
must be too** — by lowercasing for plain comparison, by `re.IGNORECASE` for a compiled
pattern, never by folding a pattern's own text. Every regex that matches a query name carries
`IGNORECASE` (feed/user regex load and the save-time validator; the admission gate never
compiles or matches pattern text); the domain-literal reduction grammar (prod `pfb_unbound.py`, the
reference oracle `tests/test_adr07_decision_spec.py`, and the benchmark spike
`legacy/benchmarks/spike_adr07_regex.py` — kept in lockstep) admits either case and lowercases the
folded key at fold time, so a mixed-case literal reduces identically to its lowercase twin.
The exact-form fold's optional `(www\.)?` prefix strip is the one fixed-text token in the
grammar that contains a letter (the other prefixes -- `^`, `(.+\.)?`, `(^|\.)` -- are pure
metacharacters, so case never applied to them); that token is matched case-insensitively too
(#2199) -- a source pattern spelling it `(WWW\.)?` folds exactly like the lowercase form. Such a block
rule gives two exact entries, `D` and `www.D` (#5738).
Two constructs stay deliberately case-sensitive because they analyse **pattern text**, not
domains: the admission gate in `pfb_dnsbl_regex_rules.py` (it reads regex syntax punctuation
and the case-significant escape letters), and the plain-domain label charset `_DNSBL_LABEL_CHARS`
(runs strictly after `normalise()`'s own lowercasing, so widening it would be redundant). A
regex can never be safely case-folded when a case-sensitive metacharacter class (`\s`/`\S`,
`\w`/`\W`, `\d`/`\D`, …) would change meaning under the fold — the domain-literal grammar's
charset structurally excludes backslash outside its own escaped-dot separator token, so this
never applies to an extracted literal in practice.

### ADR-62 — per-line parse authority (retires PHP's feed-level ABP classification)

The DNSBL download loop used to maintain **feed-level** ABP state: a one-shot header sniff
(`$easylist`/`pfb_dnsbl_is_abp_header()`, prefix-matching `[Adblock`/`[uBlock`/`! Title:`) set a
flag that routed the WHOLE feed either through raw-verbatim capture (ABP) or PHP's extraction
pipeline (plain) — two parallel per-line paths, one classifier, one `.abp` on-disk marker
recording the decision for a reused (not re-downloaded) feed. ADR-62 deletes all of it:
`$easylist`, `pfb_dnsbl_is_abp_header()`, `$validate_header`, and the `.abp` marker are gone
entirely (issue #1083 later retired the stale-marker sweeps and `format_hint` end-to-end —
the NDJSON row tag carries the per-line discrimination; see the interchange section
below).

**The line itself, not the feed it came from, now decides its parser.** One pure PHP predicate,
`pfb_dnsbl_is_abp_rule_line()`, is the single capture guard — used at the download loop's
verbatim-capture site, the manifest writer (`pfb_unbound_python_sources()`), and mirrored by
Python's per-line routing in `build()` (the ADR-21 `||`/`@@||` short-circuit, broadened to the
full shape set: `||…`, `@@…`, `/regex/…$options`, and the element-hiding family
`##`/`#@#`/`#?#`/`#%#`/`#$#`). A matching line is captured verbatim and reaches `parse_abp()`
regardless of which feed it sits in; PHP never interprets the shapes — it is a capture guard,
not a parser, so `parse_abp()` stays the sole ABP authority. `pfb_dnsbl_is_skippable_control_line()`
gives the plain path the same `''`/`!`/`[…]` comment/control skip the old ABP branch had, with a
bracketed-IPv6 carve-out: `pfb_dnsbl_unbracket_ip6()` runs FIRST, so `[2604:2dc0::]` unwraps and
collects to the DNSBL-IP firewall pass (never treated as an ABP `[section]` comment); only a
non-IPv6 `[…]` is dropped as a control line.

**Amended by issue #4272: an Adblock feed is parsed as Adblock again.** A feed is an Adblock feed
when its first non-blank line is an Adblock-family header (`[Adblock Plus 2.0]`, `[uBlock Origin]`,
`[AdGuard]`; `pfb_dnsbl_feed_has_abp_header()`) or, failing that, when any line is an anchored rule:
`||…`, `@@…`, `/regex/` or `.host^` (`pfb_dnsbl_feed_is_abp()`). Element-hiding and HTML filter rows
alone do not make a feed Adblock (narrowed by issue #5425): `example.com##top` is also a URL without
its scheme. A custom list is an Adblock feed only by its header. In an Adblock feed, each line goes to the capture guard above (which now also knows
AdGuard's `#$?#`, `#@$?#`, `#@?#`, `#@%#` and `#@$#` cosmetic markers) or to
`pfb_dnsbl_abp_feed_line()`, which keeps only an LDH hostname with an ICANN TLD (optionally
`:port` and `/`), a hosts line, or an AdGuard DNS hostname mask, and drops everything else. A kept
hostname re-enters the plain path as a bare host; a mask that becomes `||host^` is written as an
ABP row. IP extraction runs on Adblock rule lines only. The plain path had been cutting Adblock
path rules (EasyPrivacy's `.imgur.com/lumbar.gif`) down to a block of the whole domain.

**Amended by issue #4284: zone entries can leave out their apex.** The capture guard also takes
AdGuard's subdomain-only mask `.host^` (optionally `$options`), in any feed. `parse_abp()` reads
it as a block rule with `apex=False`, and `build()` writes it as a zone entry whose `"apex"` is
the next entry in rank (resolved the same way for the key itself), or `false`. The coverage is
`apex = a.apex or b.apex`, so a `.host^` never unblocks a host that another rule blocks. The
key itself is still decided by that payload, with its own band, attribution and TOP1M
filter. The suffix walk (`_zone_entry_for()`) uses the `"apex"` payload when the matched key is
the query name itself, and keeps walking up when it is `false`. A `.host^` whose key cannot be a
zone is dropped instead of becoming an exact block. That happens on TLD Exclusion, and under the
PSL feed policy's `apex` demotion, which tallies it as `suffix_drop`. The TLD Exclusion drop is
not tallied, because it follows the user's own setting. The `$badfilter` signature of
`.host^` carries a marker, so `.host^$badfilter` prunes only `.host^`, and no `||host^` or
`/re/` badfilter prunes it.

**Amended by issue #4294: rows that collide on a name are ranked, not overwritten.** The higher band
wins and, within a band, the row the manifest lists first: the groups in the order of the DNSBL
page, with the category feeds before them and a `Primary` group before those (of several, the last
one on the page comes first). The winner decides the reply (the group's blocking mode) and the group
the block is logged under. It had been the row written last, so a `Primary` group lost to every
other one, a feed could replace a Custom List entry, and an Adblock rule always replaced a plain
row. A winner that does not block every name of the key (a `.host^`, or a group that TOP1M filters)
leaves the rest to the next in rank. An exact entry is still looked up before a wildcard one. The
whole-TLD entries of the TLD Blacklist are user blocks, so a feed row loses to them. They belong to
no manifest row, so a Custom List at that same band listed first keeps the name.

**Amended by issue #5895: a feed exception does not lift what the user blocked.** The TLD Blacklist,
TLD Allow and IDN Always block at the user band, like the Custom List and the Regex List; an
exception of a feed and a Permit source stay below it. IDN Confusable stays at the feed band,
because it is a guess that a feed can correct. With a feed exception or regex loaded, the strongest
rule is also the one that is logged; without one, the first match is logged, as before.

**Amended by issue #6099: a name IDN Confusable blocks is at the user band too.** A feed exception
and a Permit source stay below it. A name it only reports is unchanged.

**Amended by issue #4286: a `$badfilter` prunes only a rule of its own type.** `reconcile()`
prunes a feed rule whose kind (block or allow) and signature both match a feed `$badfilter`.
A regex's signature key is `/pattern/`, so `||host^$badfilter` never prunes the regex
`/host/`, and an `@@` rule's `$badfilter` never prunes a block rule, nor the reverse. Hosts and
bare-domain lines take the plain path, which `$badfilter` never reaches.

The manifest build is the sole DNSBL classifier in every TLD mode. PHP publishes each feed's
raw rows and metadata, then `pfb_unbound.py` routes plain and ABP rows through the production
matcher build. PHP does not re-read an aggregate feed or rebuild per-group plaintext summaries;
it finalizes widget statistics from counts already computed during feed ingest.

The deliberate behaviour changes are enumerated in the ADR's delta table (D1–D6, ADR.md §2) —
the headline rows: a bare hosts/plain domain line inside a feed that used to be
header-classified ABP now takes the plain `tld_wildcard_classify()` path (registrable parent → wildcard
ZONE, same as before; a deeper sub-domain → exact DATA — delta D1); `/re/`, `@@…` and
element-hiding lines in plain feeds are now honoured via `parse_abp()` (D2); and a plain
feed's `||<IP>^` anchor now collects to the DNSBLIP firewall alias where it previously
vanished (D6). The element-hiding capture requires an ABP cosmetic domain-list prefix
(`[A-Za-z0-9._,~*-]`) before the first marker — a hosts line's mid-line `` ## `` inline
comment, a `#`-led comment, or a CSV row's `#`-fragment URL is never captured — a
comma-first line is never captured either (issue #1067: a leading comma is not valid ABP
syntax; extracting it as a plain domain historically collided with the interchange file's
positional-CSV dialect, and now instead lands as a JSON-quoted NDJSON payload —
immune to comma-collision by construction; see "DNSBL interchange format" below — but the
capture guard's own skip predates and is independent of that format change); the manifest
writer's plain fallback likewise skips non-captured `#`-bearing residue lines instead of
extracting a blockable column-1 "domain") — and `//`-led lines are comments,
never `/re/` regex rules. Every line class outside the delta table is
byte-identical to `origin/devel`, pinned by a corpus oracle (`tests/test_adr62_*`,
`tests/php/Adr62*Test.php`) whose golden fixtures were captured by running the real
functions at the pre-change base and are regenerated only through those same functions.
See `legacy/ADRs/ADR_62_DNSBL_Unified_Line_Parsing/`.

### DNSBL interchange format — compact NDJSON (issues #1083 and #1177)

Every DNSBL interchange file the sync pass writes or reads between PHP stages — the per-feed
staging `.txt` (`{dnsdir}/{header}.txt`) — is NDJSON: one JSON value per physical line. Current
writers use compact two-string arrays with two tags only:

```text
["d",D]
["a",R]
```

`d` carries a cleaned domain; `a` carries a verbatim ABP rule. There is no wildcard tag: the
Python manifest build later classifies each `d` row as an exact domain or wildcard/ZONE entry.
The all-feeds `pfb_dnsbl.raw` concat and the TLD-analysis outputs
`pfb_py_data.txt`/`pfb_py_zone.txt` were retired by ADR-65.

For installed staging files written by issue #1083, the reader also accepts the original
self-describing objects:

```text
{"kind":"domain","domain":D,"log":L,"feed":F,"group":G}
{"kind":"abp","raw":R}
```

Compact rows must contain exactly two non-empty strings. Legacy rows retain their original rule:
every shown field is a required, non-empty string; a numeric/bool/null value or missing key is a
shape violation the reader rejects (returns `NULL`), never a partial read. The current format
supersedes the pre-#1083 positional 6-column CSV dialect (`,domain,,log,feed,group`) and rides
alongside ADR-62's retirement of the file-level `.abp` marker (above). Compact domain rows do not
repeat `log`/`feed`/`group`: the sole translator, `pfb_unbound_python_sources()`, already receives
that authoritative metadata from `$feeds`; no downstream consumer used the staged copies. The
per-feed
`pfb_py_raw.<xxh128>/*.raw` files the
ADR-06 manifest (`pfb_py_sources.json`) references, and `dnsbl_build_from_manifest()`/`build()`
that consume them, are **unaffected** — they stay the old bare-domain/verbatim-ABP-line format;
`pfb_unbound_python_sources()` is the sole translator, reading NDJSON `.txt` and writing plain
`.raw` per feed. The final manifest remains readable, self-describing JSON with its existing
`raw`, `feed`, `group`, `provenance`, `log_flag`, and `mode` fields.

**Emit/parse primitives** (`pfblockerng.inc`): `pfb_dnsbl_ndjson_emit_row()` is the only
writer — its typed `PfbDnsblRowKind` argument serializes directly through `json_encode()`
with a **fixed element order** (tag, payload), `JSON_UNESCAPED_SLASHES |`
`JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE`, no pretty-printing,
exactly one trailing `"\n"`. `pfb_dnsbl_ndjson_parse_row()` is the strict reader every PHP
consumer shares: it normalizes current compact arrays and accepted legacy objects to the same
enum-valued `kind` plus `domain`/`raw` shape, and rejects (returns `NULL`) every other shape.

**Staging-generation guard + lazy rebuild.** The sync loop's verbatim-reuse fork
(`pfb_dnsbl_verbatim_reuse_active()`) additionally requires the staged `.txt` to be
**current-generation**: `pfb_dnsbl_staging_first_line()` reads the first NON-BLANK physical line
(a blank leading line must not mask stale content after it), and
`pfb_dnsbl_staging_is_current_generation()` accepts it only when that line actually PARSES via
`pfb_dnsbl_ndjson_parse_row()` (or the file is absent/wholly blank) — a leading JSON delimiter
alone is not proof (a truncated/corrupt line rejects too). A feed whose `.txt` predates the #1083 flip (a
pkg-upgrade leftover, never redownloaded since) fails that check and is **never verbatim-reused**
— the sync loop instead reparses from the existing `.orig` download cache via the same machinery a
Reload uses (logged `Rebuild`). A Hold row never takes the missing-baseline network fallback:
Hold means
"download once, never again," so a missing baseline logs `Hold: staying held, no baseline to
reparse`, preserves staging, and retries on a later pass. A rebuild that reparses `.orig` and finds
ZERO domains (e.g. a corrupted/HTML-error-page
download) converges staging to empty (`pfb_dnsbl_stale_rebuild_converge_txt()`) rather than
leaving the stale `.txt` in place — otherwise the guard would re-detect stale-generation and
re-log `Rebuild` on every subsequent pass, forever, with the stale lines silently double-counted.
The stale-generation guard runs for every row state, but the missing-baseline network decision
honors Hold inside `sync_package_pfblockerng()`. Pinned live-VM
(`tests/smoke/test_smoke_adr62.py`): `test_adr62_stale_generation_rebuild_hold_row_orig_present`
(`.orig` present → byte-identical reuse, no refetch) and its
`test_adr62_stale_generation_rebuild_hold_row_orig_absent_preserves_staging` sibling
(`.orig` absent → no refetch, byte-identical stale staging preserved); off-appliance reproduction:
`tests/php/DnsblStagingGenerationGuardTest.php`
(`sync_package_pfblockerng()` itself has no PHPUnit harness, issue #993 — the zero-domain
convergence is proven by driving the real guard functions through the loop's exact decision
sequence, not the loop itself).

**No version marker — every future interchange change must be backwards-compatible.** A
deliberate design choice (issue #1083): the schema carries no version field and the codebase has
no migration/back-compat mechanism for a schema bump. Issue #1177 is the model: writers changed
to compact arrays while readers retained the shipped object shapes. Any future change must be
similarly additive/backwards-compatible; a breaking change would need the
staging-generation-guard's rebuild-from-`.orig` pattern again, not a new mechanism.

**Accepted transitional window.** A pkg upgrade does **not** trigger an immediate DNSBL rebuild:
`custom_php_resync_config_command` (`pfblockerng.xml`) calls `sync_package_pfblockerng()` as a
save-only pass (`pfblockerng_install.inc` clears `$g['pfblockerng_install']` before it), which
skips the DNSBL feed loop; the Unbound-integration block still runs, so the issue #3125 module
fingerprint compare below fires on that resync.

The window does **not** reliably close at the first `cron` tick, either. `pfblockerng_sync_cron()`
(`pfblockerng_cron.inc`) only calls `sync_package_pfblockerng('cron')` when at least one in-scope feed's
own Update Frequency check actually ran `pfb_update_check()` this tick (`$pfb['update_cron']`); a
tick where every feed is still within its own frequency window — or simply has nothing new to
fetch — instead calls `sync_package_pfblockerng('noupdates')`, which sets `$pfb['save'] = TRUE` and
skips the entire DNSBL loop (the `!$pfb['save']` gate inside `sync_package_pfblockerng()`) as a
save-only pass.
The window actually closes at the **first pass that enters the DNSBL loop**: a tick where some
feed's frequency is due, an explicit Force (Run Now), or any config-edit-driven sync. On a box
where every DNSBL row is `Hold`/`Never` (or simply never redue), the window can persist
indefinitely — it is not a bounded 15-minute-to-hourly window in that case. Impact stays bounded to
blocking only, and even that is unaffected: the in-memory `dataDB`/`zoneDB` loaded at the last
successful build keep blocking correct throughout. There is no attribution impact either — ADR-65
retired the Alerts page's per-domain feed/group render-time lookup entirely, so a DNSBL row renders
whatever `dnsbl.log` logged for it at block time regardless of this window. Accepted as a
self-healing (if potentially long) window, not a defect.

**Downgrade is unsupported by design (no back-compat rule).** Reverting the package to a
pre-#1083 build while NDJSON-shaped interchange files remain on disk is not supported — the
mirror image of "No version marker" above: schema v1 has no forward-compat mechanism, and
equally no backward one. The old build's `dnsbl_build_from_manifest()`/`build()` read the retired
`format_hint` manifest key via a bare `feed_row["format_hint"]` index (`KeyError` on a NEW-shaped
manifest, which never emits it); `dnsbl_build_from_manifest()`'s own `except Exception` catches
that and returns `None` (fail-closed — no matcher swap). Under a pre-#1083 build the next step
would have been the legacy CSV loaders over `pfb_py_data`/`pfb_py_zone`; ADR-65 retired those
files end-to-end, so on current code they are never written and get opportunistically swept by
`pfb_unbound_clear_work_files()` (`pfblockerng.inc`) — the downgraded build's fallback
loaders find nothing on disk and load `dataDB`/`zoneDB` EMPTY, same net outcome as the old
CSV-vs-NDJSON mismatch (nothing crashes, nothing bogus loads). Net effect is unchanged: DNSBL
blocking on a downgraded box goes silently ineffective (fail-open — the resolver itself stays up,
queries simply stop matching) until every feed redownloads and reparses through the old build's
own dialect again. There is no supported downgrade path; the fix is to stay on, or return to, a
build from #1083 or later.

**Benchmark evidence** (issue #1083, `scripts/bench_dnsbl_line_parsing.py`, 1,000,000 lines,
5 iterations × 2 trials, base = the pre-#1083 merge-base `e9dda731`):

| Surface | base wall | branch wall | Δ wall | base peak RSS | branch peak RSS | Δ RSS |
| --- | --- | --- | --- | --- | --- | --- |
| PHP `pfb_unbound_python_sources()` (per-line `json_decode`) | 1.8409s | 2.4440s | **+32.76%** | 31.7 MiB | 31.9 MiB | +0.44% |
| Python `dnsbl_build_from_manifest()` (unchanged `.raw` reader) | 3.8041s | 3.7889s | −0.40% | 660.2 MiB | 649.0 MiB | −1.69% |

The PHP surface's per-line `json_decode` originally regressed the staging-parse pass by +32.76%
wall-clock, above ADR-62's own SS7 criterion-2 kill-threshold (25%). That threshold governed
ADR-62's build-path change; for issue #1083 the breach was reviewed and accepted as an explicit
owner exception at PR #1178. Issue #1177 resolves that follow-up without batching or changing
the streaming model: each physical line is still read with `fgets()` and decoded independently,
so memory remains bounded by one row.

Issue #1177 evidence from the same benchmark shape (1,000,000 lines, 5 iterations × 2 trials,
base = pre-#1083 merge-base `e9dda731`):

| Surface | base wall | compact wall | Δ wall | base peak RSS | compact peak RSS | Δ RSS |
| --- | --- | --- | --- | --- | --- | --- |
| PHP `pfb_unbound_python_sources()` | 1.8223s | 2.1443s | **+17.67%** | 31.8 MiB | 32.3 MiB | +1.47% |
| Python `dnsbl_build_from_manifest()` | 3.8525s | 3.4916s | −9.37% | 660.9 MiB | 651.3 MiB | −1.45% |

The PHP result is back below the 25% threshold. The Python surface is an unrelated path that
reads unchanged per-feed `.raw` files. For 1,000,000 domain rows with
`legacy/benchmarks/_corpus_raw.py`'s realistic domain-length distribution, legacy CSV occupies
45,719,338 bytes, issue #1083 objects occupy 99,719,338 bytes, and compact `d` rows occupy
29,719,338 bytes (29.72 B/row): **70.2% smaller than objects and 35.0% smaller than CSV**.
This compact representation is staging-only; the final manifest and `.raw` files remain
readable and unchanged.

`legacy/benchmarks/spike_adr06_build.py` (the ADR-06 Phase-1 spike) is unaffected: it drives a
self-contained synthetic corpus (`legacy/benchmarks/_corpus_raw.py`) and never imports
`pfb_unbound.py` or touches the interchange format.

### Feed-at-suffix policy — issue #2371

Two `PfbConfig`-registered selects, `dnsbl/pfb_psl_feed_private_policy` (PSL PRIVATE —
shared domains, e.g. `github.io`) and `dnsbl/pfb_psl_feed_icann_policy` (public suffix),
each a `PfbFeedSuffixPolicy` enum (`ignore`/`apex`/`honor`, absent → Honor), govern what
a **FEED**-provenance block or domain allow does when its normalized name resolves
EXACTLY to its winning public suffix. **USER**-provenance rows (Custom List, sovereign
ABP, the whitelist, Alerts unlock) are exempt in every state. An irreducible regex is
not a suffix name and is left alone.

**Enforcement points** (`pfb_unbound.py`): the plain `tld_wildcard_classify()` loop and
the ABP reconcile-fold block loop, plus permit-mode rows and `allow_domains` (issue #6085),
run every such FEED name through `_dnsbl_suffix_feed_policy()` — `ignore` drops the entry
(tallied `suffix_drop`); `apex` keeps the exact name only: a would-be wildcard ZONE anchor
becomes an exact-apex DATA block (tallied `suffix_demote`). `apex` narrows only an allow
that covers names below the suffix (wildcard), to that exact name (tallied `suffix_demote`).
An exact allow is kept as written, its www name included when the rule writes it out, and
is not counted. `honor` leaves the row alone (pre-#2371 behaviour) — an explicit ABP
wildcard rule can still blanket the suffix even under `honor`. A narrowed allow is merged with the whiteDB
entry already stored for that name, so the earlier entry keeps its band, its wildcard
cover and its www cover. A policy != `honor` is ALSO a third authority load gate in
`_dnsbl_config_from_manifest()`, applying regardless of Wildcard Blocking (ABP zones
exist independently of it, #1255). The two tally buckets ride the existing reject-stats
bucket enumeration (`_tally_reject()`) PHP already consumes.

**Defaults.** A fresh install seeds BOTH selects `apex`/`apex` (owner decision
2026-08-14): `pfb_psl_feed_policy_is_fresh_install()` reads the DNSBL section's
fresh-install-ness BEFORE the registry pass runs, and `pfb_install_psl_feed_policy_seed()`
writes the seed AFTER it — deliberately not a `pfb_migration_registry()` grandfather
map, since #1921's ABSENT map is OLDCFG-only and would misfire on a genuinely-fresh
install too. An existing (upgraded) install is instead grandfathered `honor`/`honor` —
byte-identical to pre-#2371 behaviour — because the registry's absent/empty default for
both keys is `''`, which `PfbFeedSuffixPolicy` reads as Honor.

**UI** (issue #2371 Step 3): both fields render as `Form_Select`s on
`pfblockerng_dnsbl.php`, read/written exclusively through `PfbConfig` (never a raw
`config_*_path`), placed near Wildcard Blocking but NOT gated by any checkbox
show/hide — the policy is feed-wide and independent of Wildcard Blocking. POST
sanitises to a bare word; any token outside the three-value vocabulary normalises to
Honor via the enum's own fail-safe `fromStored()`/`fromLegacy()` fallback (same
principle as `PfbToggle`/`PfbIdnMode`). Pinned by `tests/php/DnsblPslPolicyUiTest.php`.

### ADR-10 — zero-downtime DNSBL data swap

A DNSBL **DATA** update is a **zero-downtime background swap — no Unbound restart**. The module
holds the matcher strata as one frozen `Snapshot` behind a single module ref; a reload-watcher
daemon thread (`kqueue` `EVFILT_VNODE`, mtime-poll fallback) wakes on a generation **sentinel**
(`/var/unbound/pfb_py_reload`), rebuilds off the live snapshot, and **atomically swaps** the
single ref (GIL-atomic → visible to every query thread, no torn read, no dropped queries).
PHP writes and `fsync`s the raw set in a sibling staging directory, renames it to immutable
`pfb_py_raw.<xxh128>`, then **atomically replaces the manifest as the sole visibility commit**.
A folder of that name is used again only when it and its files are root's plain ones; otherwise the set gets
a free name of the same form, and the cleanup removes the other folder.
The sentinel flip (next integer) then notifies the watcher. Only a restart of the module's
host starts the count again. The module reads its starting generation
**before** it loads the lists, so a flip during its start is built too (#5498). After flipping, PHP **waits
(bounded — `PFB_DNSBL_SWAP_WAIT`, 1800 s) for the watcher's applied-generation marker**, so a
**confirmed** swap returns with the new lists LIVE (queries keep flowing on the old snapshot
during the wait — still zero-downtime; this restores the "lists live on return" invariant the
restart had, so the ADR-12 `post` hook sees the new state). An **unconfirmed** wait is NOT a
failure (issue #3200): the swap stays in flight on the previous snapshot and ADR-61 tick
reconciliation re-publishes until it converges. Only **liveness loss** — the Unbound process
exited, taking the reload-watcher thread that applies generations with it — falls back to the
restart. That probe is process-level by design: a watcher thread that died inside a still-live
process is NOT detected, so its generation stays unapplied until the next restart, with the
open apply-stage ledger entry as the only signal.

The full writer and scalar manifest patchers share one publication lock. Old raw generations
and staging directories remain harmless until watcher/restart convergence, then strict-name GC
removes everything except the manifest-referenced generation. Peak temporary disk is therefore
approximately the old raw bytes plus the staged/new raw bytes (about 2× for similar generations),
plus small per-feed metadata and the manifest. RAM-disk save archives final generations with the
manifest and excludes stages; legacy fixed `pfb_py_raw/` manifests remain readable during upgrade.
The archive takes regular files with one name and root's folders. When something in use is not one of these, there is no new
archive: the last one stays as `.old`, the error log names what it is, and each Update tries again.

- **Data = swap; config = restart:** feed/cron updates AND the user custom-list edits (alerts
  Lock/Unlock + "add to whitelist" + customlist add/delete, #51) take the no-restart fast path;
  an `unbound.conf`/mode/Resolver change still restarts.
- **Fallback to restart (fail-safe)** when the swap can't run: a RAM-constrained box (PHP RAM
  gate primary, Python free-page probe secondary — the ~2× transient build/swap footprint is
  `legacy/benchmarks/spike_adr10_swap.py`'s kill-gate), the feature/python mode off, Unbound down, a
  staged config change, or a prior swap/sentinel error.
- **Cache on swap:** `decisionDB` cleared (no stale decision); **block→allow
  immediate** (blocks not C-cached since #43). The default-off `pfb_cache_flush` option lets
  operators clear Unbound's full message and RRset caches with `flush_zone +c .` after the
  applied-generation handshake for bulk feed/cron data updates. Disabled retains cached PASS
  answers until TTL expiry; enabled gives immediate allow→block enforcement at the cost of
  discarding unrelated cached answers.
  Alerts Custom_List add, exact whitelist deletion, and Lock instead flush the validated domain
  plus `www.`; wildcard whitelist deletion clears the full cache; whitelist add and Unlock need
  no flush. Normal settings-page whitelist changes remain config-class updates and restart
  Unbound. A data-path restart fallback never restores the pre-update cache.
- **Fail-closed:** a bad/partial build keeps the last-good snapshot serving.

Pinned by `tests/test_adr10_*` (snapshot equivalence, fail-closed swap, watcher); idle
decision-identity stays guarded by `tests/test_adr06_*`/`tests/test_adr07_*`. See
`legacy/ADRs/ADR_10_Zero_Downtime_DNSBL/`.

### pfB-DNS: the experimental DNS gateway (issues #3515, #3517)

pfB-DNS (the **pfB-DNS** tab; registered toggle `dns/pfb_dns`, runtime mirror `$pfb['pfb_dns']`, `sync` local) runs
the Go gateway `pfb-dns` (UDP, TCP, DoT, DoH, DoQ), with pfBlockerNG's Python decider as its child, on the addresses of
pfB-DNS's own plain DNS interface list (`dns/pfb_dns_interface`, seeded once from the Resolver's) and on loopback (`127.0.0.1`, `::1`) at the Resolver's Listen Port (`unbound/port`, 53 by
default). It is the only DNS front end: there is no Python listener and no fallback to one. It is independent of DNSBL: `pfb_dns_wanted()` (pfBlockerNG
enabled, the toggle on, the Resolver enabled) alone decides the Resolver move, its restore and the service, and the apply
reconciles it whatever the DNSBL `$mode` is.

| pfB-DNS | DNSBL | `pfb_unbound.py` runs in | Unbound runs | The gateway's mode flags |
|---|---|---|---|---|
| off | on | Unbound | the module: devel's behaviour, unchanged | not running |
| on | on | the decider, through the Unbound API shim | the inert observer (it reports upstream blocks while the Resolver forwards) | `--observer` iff the Resolver forwards |
| on | off | nowhere (`--reply-log`: only its row writer, see below) | the inert observer | `--no-module`: every query is forwarded over PROXYv2; `--no-module --reply-log` also writes the DNS Reply log |

Unbound loads `pfb_unbound.py` iff DNSBL is on and nothing fronts it: otherwise neither the `unbound/python*` config.xml keys
(`pfb_unbound_python()`) nor the `unbound.conf` patch (`pfb_unbound_dnsbl()`) carry it. With DNSBL on the decider imports
the shipped module and still reads the ini/whitelist/manifest those passes write. `pfb_dns_proxy_resolver()`
moves the Resolver through config.xml (never `unbound.conf` directly): `active_interface` `lo0`, `enablessl`
removed (DoT then comes from pfB-DNS's own `dns_shared/pfb_dns_dot`, seeded once from it unless an explicit shared choice exists), and a marked `server:` clause appended to `custom_options` (pfSense writes custom options after its
Forwarding `forward-zone:` block, so a bare line there is a syntax error), then `services_unbound_configure(FALSE)`
regenerates `unbound.conf`. `unbound/port` and `lo0` are **not** changed, so pfSense keeps `127.0.0.1` and `::1` in the
firewall's `/etc/resolv.conf` (it does only while the port is 53): the proxy serves that loopback port itself, so the
firewall's own lookups are DNSBL-filtered, and Unbound's own sockets move off it. The clause, between the marker lines
`# pfBlockerNG DNS proxy` and `# end pfBlockerNG DNS proxy`, sets `port: 5354` (a later `port:` overrides the earlier
one for every `interface:` line without its own port, so Unbound's `127.0.0.1`/`::1` listeners land on loopback 5354,
plain and unused), has Unbound also listen on `127.0.0.1@5353` and `::1@5353` for the proxy's PROXYv2
stream (`proxy-protocol-port: 5353`; the IPv4 line is omitted when native `lo0` has no `127.0.0.1`) and grants the IPv6 networks pfSense would no longer grant:
`unbound_acls_config()` derives its IPv6 `access-control` rows from `active_interface` (the IPv4 rows come from
the NAT networks and stay), so `pfb_dns_proxy_acl_networks()` repeats that derivation for pfB-DNS's interface lists of the transports that are on (plain DNS always; DoT, DoH and DoQ each only while its toggle is on)
(non-link-local subnet of each interface without a gateway, plus the enabled static routes through such an
interface; nothing when "disable auto-added access control" is on). Every later apply recomputes the clause and
replaces a stale one in place (a changed delegated prefix); lines the admin put around it are kept. Everything
that finds, replaces or reports the clause keys on the marker lines, never on a user's own PROXYv2 setup.
The presence and value of the three changed keys are saved first in the per-node (`sync` local) registered
marker `dns/pfb_dns_saved` (base64 JSON in config.xml, so it survives reboot and backup restore) and
restored exactly, with the module back in Unbound (DNSBL on), when the toggle is turned off, pfBlockerNG or the Resolver
is disabled, the setup wizard resets the package config, or the package is removed (its disable pass: the apply hands
`pfb_unbound_python()` the `pfb_dns_wanted()` it took from the runtime that computed `$mode`, because a removal pass turns
pfBlockerNG off only there and the function re-reads config.xml). A move that cannot be made safely is refused, before any
write, stop or snapshot, with a log line and a `file_notice`: a Resolver Listen Port of 5353 or 5354; a directive of the admin's
own in `custom_options` that could take a listener, a second port or another file (an `interface`, `port` or `include` word,
comments aside, see below); a quote or a backslash left open at a line's end; pfBlockerNG's marker lines unless they are
exactly one complete start and end pair (a partial pair is never cut, so the admin's text survives byte for byte); values that
cannot be stored verbatim; our block already in `custom_options` with no snapshot, which would save the moved values as the
"previous" ones; or a stored marker that is not a valid snapshot, kept as stored with a notice that recovery is required (the
Resolver's current values are then no evidence of what it was, loopback or not; only an empty marker means never moved, and the
admin empties it by hand once the Resolver is checked: see "recovery required" below). Both module seams, `pfb_unbound_python()` and `pfb_unbound_dnsbl()`, follow the effective takeover (a valid
snapshot), not the requested toggle. A refused move or failed config lock leaves DNSBL running in Unbound as before;
with DNSBL off, Unbound gets no DNSBL module. A takeover already in place keeps only the observer in Unbound. The notice
and pfB-DNS status panel explain when pfB-DNS is not active. The restore is abandoned (snapshot kept, `file_notice`, retried by
the next apply, module kept out of Unbound meanwhile) when either proxy pidfile still names a live process after
the rc script's own stop (run directly: pfSense's `stop_service()` does nothing while the package's service entry is absent, issue #3561),
because that stop reports nothing and Unbound would collide with the proxy on the Resolver's port;
the proxy is then started again through its rc script (once the config lock below is released; `restart_service()` has the same blind spot as `stop_service()`), so the moved Resolver stays served until the retry.
A `config.xml` that refuses the restore's write abandons it the same way, with the proxy the restore stopped started again.

The admin's Custom options are read the way Unbound 1.26.1 reads them, established with `unbound-checkconf -o` in the
`pfb-dns-frontend-unbound:trixie` image rather than from the grammar: a `#` starts a comment only outside quotes and only after
a space, a tab or the start of a line (`a#b port: 5300` and `a\ #x port: 5300` are not comments, and both move the port); `"`
and `'` each open a string that the other quote does not end; a backslash escapes the next character, inside strings and out;
a line ends a comment and a string. Unbound takes `port:` after another value on the same line (`prefetch: yes port: 5300`
moves the port), so `port:` and `interface:` are refused wherever they stand. `include:` and `include-toplevel:` are refused
outright: the file they name can hold any listener, and the proxy neither reads nor checks it. `outgoing-interface:` is refused
too, although it binds nothing, so that one word rule covers every `interface` key. Legitimate includes keep working: the
refusal applies only when the proxy is turned on, and turning it off or restoring the Resolver is never refused. This is a
lexical refusal, not an isolation proof. Not covered: a line the admin saves on the Resolver page takes effect when pfSense
regenerates Unbound, before any pfB-DNS apply runs this check (that pfSense regenerates on save is [INFERENCE], not run here);
Unbound options that open a socket without an `interface`, `port` or `include` word (the image has no man page, so the list was
not read from the binary); other Unbound syntax errors, which Unbound rejects at start (a failure that predates the proxy); and
the Network Interfaces field, which pfSense writes outside the custom text (the Listen Port is refused separately).

An `interface`, `port` or `include` line the admin adds after the move is not refused (a refusal keeps serving, one Resolver
restart away from an address-in-use failure): `pfb_dns_proxy_resolver()` reports it through its `$unsafe_line` argument, writes
the admin's text as it stands (our block cut out) into the snapshot's `custom_options`, and `pfb_unbound_python()` takes the
failed-activation rollback (`pfb_dns_proxy_roll_back()`, see "Readiness and rollback"): pfB-DNS off, the proxy stopped, the
Resolver restored with the admin's line kept in Custom Options, one notice naming the line. A Listen Port of 5353 or 5354 that the
admin sets after the move takes the same rollback, but the move itself raises no notice and changes nothing: the saved keys come
back, the Listen Port stays as the admin set it, and the one notice names that port. While such a rollback cannot run (config.xml
locked, or the proxy outlives its stop) the gateway keeps the rc script it serves with, so the proxy is not restarted onto that port.
The other refusals above (a partial marker pair, a quote left open) stay refusals on a moved Resolver too.

A Resolver the admin disables in Services > DNS Resolver while pfB-DNS fronts it (the toggle on, pfBlockerNG enabled, a
snapshot, `unbound/enable` absent) leaves the proxy on its listen addresses answering SERVFAIL for every allowed name (measured
on CE 2.8.1: Unbound gone, the stale `unbound.pid` left, the proxy serving LAN:53), because pfSense runs no package hook when a
Resolver is disabled and its disabled branch only kills Unbound. `pfb_dns_proxy_stand_down()` runs at the start of every apply
(`pfb_unbound_python()`) and every tick (`pfblockerng_tick()`, unless an update pass is running: that pass runs it itself): it
turns the pfB-DNS toggle Off under the config lock, stops the proxy and restores the saved settings through
`pfb_dns_proxy_resolver(FALSE)` (the Resolver stays disabled), and raises one notice. A restore that does not finish (the proxy
outlived its stop, or config.xml did not take the write) is retried by the next apply's ordinary restore, because the toggle is already Off; a lock that stays taken
or a toggle write that config.xml does not take changes nothing (pfB-DNS stays on, no notice says it was turned off) and is retried by the next apply or tick. With pfBlockerNG itself disabled the ordinary restore runs and the
toggle stays as the admin set it. Pinned by `DnsProxyActivationRollbackTest` (sections E, F and G) and `TickEntrypointTest`; live
in `tests/smoke/test_smoke_pfb_dns_resolver_state.py`. The pass that follows a stand-down (the apply itself, or a pass the tick
dispatches) still has python integration to remove and mounts to unmount, which pfBlockerNG does with an Unbound restart, and
`pfb_stop_start_unbound()` used to start Unbound whatever `unbound/enable` said (live: the start log count rose by one after
each, the stand-down alone left it stopped). It now stops, unmounts and returns without starting while the `unbound` section
exists and is not enabled, for the DNSBL-only path (pfB-DNS off) too; an enabled Resolver restarts as before, pinned by
`DnsProxyActivationRollbackTest::testADnsblReloadWithPfbDnsOffRestartsAnEnabledResolverAndLeavesADisabledOneStopped`.

While the Advanced page's EDNS buffer size is automatic (`unbound/edns_buffer_size` absent, empty or `auto`) and the admin's
Custom Options carry no `edns-buffer-size:` directive (read as above, wherever it stands on a line), the clause carries
`edns-buffer-size: N` with N from pfSense's own `unbound_auto_ednsbufsize()` over pfB-DNS's plain DNS interface list
(`pfb_dns_proxy_edns_line()`). pfSense derives the automatic size from the Resolver's Network Interfaces: the smallest MTU minus
68, floored at 1232 (512 without IPv6), so a Resolver on `lo0` advertises 16316 where its 1500-byte LAN gave 1432 (measured at
the stub upstream on CE 2.8.1), far above the 1232 and 1432 the Advanced page offers. Unbound takes the last `edns-buffer-size:`
and our clause comes last, so the line restores the pre-move size; an explicit size or an admin directive carries no line and
wins as before. N is recomputed whenever the clause is written, so an MTU change or a changed setting rewrites it in place and a
clause from an earlier release gains it. `unbound_auto_ednsbufsize()` takes the interface list from CE 2.8.0 on (pinned
`ed6c2eb8` and master `9363ac5b`); `unbound.inc` is loaded on demand like pfSense's own `services_unbound_configure()` does.

The Resolver page's own save keeps our block: `services_unbound.php` (the same on `ed6c2eb8` and master `9363ac5b` apart from
the validation call) fills the Custom options textarea from the stored `custom_options`, block included, and stores
`base64_encode(str_replace("\r\n", "\n", $_POST['custom_options']))`, so a save that leaves the textarea alone is a round trip.
Only an admin who deletes the block text unmoves the Resolver, and the next apply writes the block again. A raw config.xml write of
Custom Options (the probe that first showed the block dropped and Unbound unable to bind) is not that path; the page's save is
exercised live by `test_the_resolver_pages_own_save_keeps_pfblockerngs_block_and_the_resolver_moved`.

The pfB-DNS page's save writes its own leaves: the toggle, the twelve listener settings and the two DDR toggles in the section that holds the snapshot marker, and the DNS Reply Logging preference in the DNSBL section. The Resolver move
rewrites that section and the unbound keys, each from the copy of config.xml its own process read at start (`write_config()`
writes that whole copy back). Both therefore hold one named lock, `pfb_dns_config_lock()` (the file `pfb_dns_config.lock` in the run folder, mode 0600,
bounded at 10 s), from a fresh `config_read_file()` under it through `write_config()`: `pfb_dns_proxy_resolver()` takes
the lock for the move or restore and, for a restore, stops the proxy only once it holds the lock and has read config.xml
afresh, so a lock that stays taken or a failed read leaves the proxy serving the Resolver that stayed moved. The stop
runs under the lock and waits at most 7 s, so the hold is at most about 8 s (the stop plus the read and the write), inside
the 10 s lock wait of a settings save queued behind it; the restart after an abandoned restore (a stop, up to 7 s,
then the start) runs after the lock is released. A restore takes the lock and reads config.xml afresh whatever this process's copy
says (it can predate a takeover another apply made), and stops nothing when that read shows no snapshot and no block of ours. A lock that stays taken fails the save with an input error, and abandons the
move or restore with a `file_notice` (snapshot kept, retried by the next apply; a restore files it only while this process's copy, with a snapshot, our block or a stored marker, or a running proxy shows pfB-DNS in use, so a box that never enabled it is told nothing, #3559). So does a write that config.xml does not take (pfSense's `write_config()` answers FALSE when it refuses one and -1 when it did not write): `pfb_dns_config_write_failed()` reads the process's copy of config.xml again from the file, so nothing that reads it (the ownership predicates, the wizard, the removal) takes the move, the restore, the kept Custom Options line or the toggle's Off for made. The wizard's reset stops, with an input
error and the package config unswept, whenever a snapshot survived `pfb_dns_proxy_resolver(FALSE)`, or `pfb_dns_config_lock()` (config.xml read afresh under the lock, once more after the restore) could not read config.xml to check. Otherwise it keeps that lock while it removes and rebuilds the package config and through `write_config()` (issue #3558), so a pfB-DNS enable another save makes meanwhile waits for it instead of being overwritten; the package files are deleted only after the lock is released. The package removal stops on the same two conditions (and on those of "A removal ends the Update" below), with pkg's abort status (the restore's return value
is FALSE for "nothing to restore" too). A check that could not run is reported as such, never as a Resolver put back or a saved copy that is invalid: the restore's lock-refused notice (pfB-DNS off, filed only in the in-use case above) says the Resolver's state could not be checked; the removal records it in `$pfb['removal_check_failed']` and `pfb_package_removal_stopped()` then says so before anything else, even when Unbound's python settings also stopped the removal; and the wizard says the saved copy could not be confirmed. A refused Finish stays on the Finalize step (Step 4 of 4), with its Finish and Skip buttons. The DNSBL page's save replaces its whole section and writes the whole config.xml copy
its request read, so it takes the same lock before reading its section, applies the posted fields to the section read under
it and holds the lock through `write_config()`: a DNS Reply Logging Off saved on the pfB-DNS page, or a Resolver move, that
landed while the DNSBL form was open is kept, and a lock that stays taken or a failed read is an input error that saves
nothing. Pinned by `DnsProxyConfigLockTest` and `DnsblSettingsSaveRaceTest`.

While the Resolver is moved and DNSBL is on (`pfb_dns_proxy_hosts_module()`: a snapshot and `pfb_dnsbl_active()`) the proxy, not Unbound, is the module host:
`pfb_unbound_py_mode_active()` is TRUE, and every liveness decision (`pfb_unbound_py_host_running()`: the
swap handshake default, ADR-61 convergence and retry, the zero-downtime fast path and its in-flight
check) and the "module wired" check (`pfb_unbound_py_module_wired()`: `unbound.conf` references
`pfb_unbound.py`; in proxy mode the proxy's liveness, also for the dashboard widget) follow the proxy's
pid file `/var/run/pfb_dns_proxy.pid` instead of the Unbound process and `unbound.conf`. Checks about
Unbound itself (stop/start, `is_service_running('unbound')`, `flush_stats`) are unchanged. With DNSBL off the proxy hosts no module, so
none of this applies and the predicates read Unbound as before.

**Listener settings and their one-time seed (issue #3538).** pfB-DNS's listeners and certificate are its own settings in the `dns` section, all `sync` `local`: `dns/pfb_dns_interface` (plain DNS), `dns/pfb_dns_dot`, `dns/pfb_dns_dot_port`, `dns/pfb_dns_dot_interface`, `dns/pfb_dns_sslcertref`, and the DoH and DoQ interface lists (the DoH and DoQ toggles and ports are not seeded and keep their own defaults). `pfb_dns_proxy_seed()` fills each one not seeded yet, once, from the DNS Resolver: from its saved snapshot when pfB-DNS has moved it (`pfb_dns_proxy_saved()`), else from the live Resolver. The first seed is keyed on `dns/pfb_dns_interface` being `''`, not on absence: the registry pass gives an absent key its registered default, so absence cannot mean "never seeded". While that key is `''`, the plain DNS list takes the Resolver's `active_interface` (`all` when it has none), `dns/pfb_dns_dot` is On iff the Resolver had `enablessl`, the DoT port is the Resolver's `unbound/tlsport` (853 when it is not a port) and the certificate is its `unbound/sslcertref`; each DoT, DoH and DoQ interface list still `''` takes the plain DNS list. Seeding runs on the first load of the pfB-DNS page (under `pfb_dns_config_lock()`, written only when something was seeded) and in the Resolver move, `pfb_dns_proxy_resolver(TRUE)`, which `pfb_unbound_python()` calls on every pass: after the snapshot is taken and before `enablessl` is removed, so a later apply finds nothing unseeded. The service reads the pending seed through `pfb_dns_proxy_setting()`, so its rc script is right even before the seed is written. No seed is taken while recovery is required. Once seeded, the snapshot feeds no listener setting: it stays the restore source and the moved marker.

**Service.** The gateway runs as the supervised rc service `pfb_dns_proxy` (`pfblockerng.xml` `<service>`, status =
`isvalidpid('/var/run/pfb_dns_proxy.pid')`): `pfb_dns_proxy_service()` writes
`/usr/local/etc/rc.d/pfb_dns_proxy.sh` (on every call, like the other rc services) from pfB-DNS's own settings (the saved Resolver only seeds them once: `pfb_dns_proxy_seed()`), and the
script has one launch line:
`daemon -r -R 5 -t pfb_dns_proxy -P /var/run/pfb_dns_proxy_daemon.pid -p /var/run/pfb_dns_proxy.pid
-o /var/log/pfblockerng/dns_proxy.log /bin/sh /usr/local/pkg/pfblockerng/dns_proxy/pfb_dns.sh --listen A ... --listen 127.0.0.1 --listen ::1
--port P --upstream 127.0.0.1:5353 --tls-pem /var/etc/pfb_dns/tls.pem --ctl-socket /var/run/pfb_dns/ctl.sock [--dot-listen T ... --dot-port D] [the DoH/DoQ flags below] [--listen-53 VIP ...] [--dot-listen-853 VIP ...] [--doh-listen-443 VIP ...] [--doq-listen-853 VIP ...] [--dns-name NAME [--ddr [--ddr-doh-443 ADDR ...]] [--dns-name-answer L=A[,B] ...]]
[--no-module [--reply-log]|--observer] --unbound-conf /var/unbound/unbound.conf --user unbound --ready-file
/var/unbound/pfb_dns_ready -- /usr/local/pkg/pfblockerng/pfb_python.sh -u .../dns_proxy/pfb_dns_proxy.py --decision-fd 3
--module-dir /var/unbound --user unbound` (`P` is `unbound/port` when it is a port, else 53;
`--upstream` uses `127.0.0.1:5353` when pfSense reports that IPv4 address on `lo0`, otherwise `[::1]:5353`;
`--no-module` iff DNSBL is off, so the decider boots no `pfb_unbound.py` and every query is forwarded;
`--observer` iff DNSBL is on and the Resolver forwards, so the decider creates the observer's report socket). The gateway
starts the decider as its child and hands the three mode flags on to it. Ordinary `--listen` addresses come from
`dns/pfb_dns_interface`, with internal loopback always added. Enabled encrypted groups use their own interface lists and
`dns_shared` ports, but require a valid DNS Name. Automatically created Resolver VIPs instead use the fixed-port flags below.
`pfb_dns_proxy_listen()` derives the addresses of pfB-DNS's own interface list (`dns/pfb_dns_interface`) the way `unbound.inc` binds them (explicit interfaces that are up
and enabled, an IP entry verbatim, else the interface's IPv4/IPv6 address) and, for `all`, every
address pfSense lists for the box (`get_configured_ip_addresses()` / `get_configured_ipv6_addresses()`, which carry
alias/carp VIPs; a list that names no interface gives none), never loopback (`pfb_dns_proxy_service()` appends `127.0.0.1` and `::1` itself),
at apply time, and bakes them into the script. By default a Resolver VIP joins the configured interface addresses, preserving clients
still using those addresses. Only DoH with a configured port of 443 replaces that family's interface addresses with its available VIP:
443 on the interface may belong to the webConfigurator or reverse proxy. Advertising DoH on 443 changes no listener.
Automatically created Resolver VIPs serve only standard plain DNS 53, DoT/DoQ 853 and DoH 443 for enabled transports; ordinary
interfaces and administrator-managed VIPs retain their configured family ports (#3699). Package-owned VIPs are excluded from all
four interface selectors, including stored-token recovery; administrator-managed VIPs and other unavailable stored tokens remain.
The opt-in `gen/pfb_dns_listen_vip_only` policy, off by default, restricts pfB-DNS's client-facing listeners to the selected Resolver VIPs,
without interface fallback for a missing VIP or family. Internal loopback remains. Its DNS Name answers use the available VIP pair,
including queries on loopback. The mode is dormant with pfB-DNS off and does not restrict standalone Unbound.
Activation checks only the basic pfB-DNS, Resolver-address and selected-family prerequisites. VIP-only is a listener policy,
not certification of DHCP/RA advertisements: native defaults, pool/reservation overrides and custom DHCP configuration remain
the administrator's responsibility. Existing Resolver VIP advertisement and ownership handling remain; custom DNS lists do not
block activation. Clients still using non-VIP DNS addresses may lose plain DNS and DDR until DHCP renewal,
RA DNS refresh or manual reconfiguration. An empty core DNS list is not necessarily silent.
The DNS-list updater remains append-only in both listener modes: it preserves pre-existing interface DNS addresses and records
only the VIPs it adds. Disabling VIP-only mode never removes those original addresses; disabling Resolver addresses removes only recorded VIPs.
Static DNS can use DDR, but those clients must be reconfigured by their administrator. No leases are deleted.
DNS redirection remains independent opt-in bypass prevention, not compatibility machinery, and is not enabled by this mode.
DDR designates the receiving address where that address has bound encrypted listeners. Certificate warnings follow those sets and
do not name public IPv6 addresses. Skipped interface entries are named in the log; down/disabled entries do not raise startup notices,
since their listeners return with the link (#3627). The gateway binds each
`--listen` address on its own: one that cannot be bound (a DHCP/PPPoE/prefix change took the address away, a VIP on a
disabled interface) is logged once and skipped, the others are served, and it exits non-zero only when
no address binds. A DoT/DoH/DoQ setup whose certificate file (written from `dns/pfb_dns_sslcertref`, below) is unusable or absent at start (a passphrase-protected key, no file)
no longer stops the gateway: one line `TLS certificate not loaded: <reason>; ...`, the plain listeners keep serving, and the TLS
listeners are bound with no certificate until one is pushed.
An address added since the last reload gets a listener at the next apply:
`pfb_dns_proxy_ensure_running()` regenerates the script and restarts a live proxy when the script changed. The
script starts only while the moved-Resolver snapshot is set (so a disabled package never starts a proxy against a
restored Resolver), never over a survivor; the toggle and DNSBL are not consulted, because an abandoned restore leaves
the Resolver moved with them off and the proxy must keep serving it. The script bakes in the stored marker: the one it was written for starts at once; another one (a restored configuration leaves it) starts only once PHP's `dns_saved` verb finds it a valid snapshot, else `start` logs one error and exits 1, never starting a proxy on loopback alone. It always listens on loopback as well, so a
interface list on Localhost only, or on an interface with no address, still gets a proxy. Stop sends TERM to the supervisor and child named by the pidfiles (only while their command line is the
proxy's) and KILL after 5 s; it removes the pidfiles once both are gone, and gives up after 7 s with status 1,
keeping the pidfiles, because a process that survived KILL is still alive.

The script never looks for the payload: `pfb_dns.sh` does, when the daemon starts it. A package with no `pfb-dns` this
machine can run (no payload, another architecture's only, no execute bit) makes the wrapper exit with its reason on stderr,
which `daemon -o` writes to `dns_proxy.log`, and the supervisor starts it again every 5 s; no ready marker is ever published,
so the activation's readiness wait fails and rolls pfB-DNS back (see "Readiness and rollback" below). Nothing else
starts a DNS front end instead.

**Certificate for DoT, DoH and DoQ (issue #3515).** The gateway never reads `config.xml` (it is root-only, and a renewal must not
cost a restart), and the key of the pfB-DNS certificate must not be readable by the user a network-facing daemon runs as, nor
by Unbound's. While an encrypted transport is wanted (`pfb_dns_proxy_tls_wanted()`: pfB-DNS's DoT, DoH or DoQ toggle is on)
`pfb_dns_proxy_certificate_export()` writes the certificate selected on the pfB-DNS page (`dns/pfb_dns_sslcertref`, found with
pfSense's `lookup_cert()` and `lookup_ca()`) to `$pfb['dns_proxy_cert']`, `/var/etc/pfb_dns/tls.pem`: the certificate, the
CAs its `caref` leads to nearest first (a missing CA or a loop ends the chain), then the key, mode 0600, in a directory of mode
0700 (made, or closed again, by the export), both root's and outside the Unbound chroot; nothing is `chown`ed to `unbound`.
pfSense writes the Resolver's own `sslcert.crt` and `sslcert.key` the same way in `unbound.inc`
(`unbound_generate_config()`, pfSense master `9363ac5b` and RELENG_2_7_2: `lookup_cert()`, `ca_chain()`, `chmod 0600` for the
key), root-owned and only while the Resolver's own SSL/TLS Service is on, which pfB-DNS moves off. A key that is encrypted, a key
that is not the certificate's, bad base64 and a missing certificate write nothing: the file keeps what it has and one notice per
reason (`pfBlockerNG DNS Proxy certificate`) says why. A file whose content is already right is not rewritten; a changed one
replaces it by rename. The file is written by every `pfb_dns_proxy_service()` call (the apply, a restart, the installer, a
removal's recovery), by the cron tick (`pfblockerng_tick()` calls `pfb_dns_proxy_certificate_sync()`, every 15 minutes) and, when it
is missing (`/var` came up empty on a RAM disk), by the rc script's start (`php -f pfblockerng.inc dns_cert`, under `timeout(1)`,
before the launch; a failure is logged and the start goes on). It is removed, with the record of the last push, by the next apply
or cron tick once no encrypted transport is wanted or pfB-DNS is off, and by a package removal that puts the Resolver back; every
refresh also removes `/var/unbound/pfb_dns_cert.pem` (`$pfb['dns_proxy_cert_legacy']`), the Unbound-readable copy builds of this
branch wrote before the key was made root's alone.

The gateway reads the file once, at start, as root, and never again. A renewal reaches the RUNNING gateway as a **push**: the
gateway makes a Unix socket, `--ctl-socket` (`$pfb['dns_proxy_ctl']`, `/var/run/pfb_dns/ctl.sock`: directory 0700, socket 0600),
before its privilege drop and serves it after, and accepts a push from uid 0 only (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on
FreeBSD: a connection from another user, or whose credential cannot be read, is closed unread). `pfb_dns_proxy_certificate_refresh()`
connects in its own process (an absolute 3 s deadline per step: connect, send, complete reply; partial progress does not extend it),
sends one frame, the length of the PEM as 4 bytes big-endian and then the PEM, and reads one complete reply line, `ok` or `error: <reason>`; it does so
only once the gateway is READY and the file differs from what was last pushed (`$pfb['dns_proxy_cert']`'s sibling `tls.pushed`, a
SHA-256 written after an `ok` and removed by the rc start of a new process). A refused push, a gateway that does not answer and a gateway with no
socket are one notice per reason; the gateway keeps the certificate it has and the next apply or tick tries again. The gateway
serves the pushed certificate through `GetCertificate` from the next handshake on: a renewal needs no restart, fails no
handshake and leaves open connections as they are; a push that does not parse, or whose key does not match, is refused and
logged and the previous certificate stays; a start whose file is unusable binds the TLS listeners with no certificate, so that
the first push is served with no restart. A control socket that cannot be made is logged and costs the renewal (a restart is then
needed), not the service. Confining the gateway to a directory after the drop (`chroot(2)`) is not done here: follow-up #3525.
Protocol, limits and log lines: `docs/misc/dns-gateway-transports.md`. Pinned by `DnsProxyCertificateExportTest`,
`DnsProxyCertificatePushTest`, `DnsProxyCertificateStartTest`, `DnsProxyServiceTest` and the gateway's `ctl_test.go`,
`ctl_wiring_test.go`, `tls_reload_test.go` and `tlsconfig_test.go`.

Lifecycle: `pfb_dns_proxy_resolver(FALSE)` stops the proxy BEFORE it restores the Resolver, under the config lock (toggle
off, pfBlockerNG or the Resolver disabled, wizard, the uninstall disable pass), so Unbound's regeneration finds the Resolver's port free;
`pfb_dns_proxy_deinstall()` runs before the uninstall disable pass, which tears down the DNSBL manifest and raw lists the proxy loads at start, so a refused restore stops the removal with nothing torn down. The pass can move the Resolver again: while no apply has migrated `dnsbl/global_log_mode`, its policy upgrade calls `pfb_global()` again, which re-reads `enable_cb` and undoes the removal's disable for the rest of the pass, so `pfb_dns_wanted()` is TRUE and the Resolver is moved (a config no apply has touched since the key was introduced; `DnsProxyUninstallAbortTest` pins both the removal that finishes and the abort). So the call repeats right after a pass that ran. Either way it never stops the proxy before the restore (a restore that
cannot take the lock would leave the moved Resolver with nothing serving it), and stops it and removes the rc script like the other services only when no snapshot is left. It returns FALSE while a snapshot is left (config locked or unreadable, proxy outlived its stop, config.xml did not take the restore's write), or while Unbound's python settings stay stored after the disable pass (below); `pfblockerng_php_pre_deinstall_command()` then stops the removal before the disable pass, or after it before the live-object teardown and the Keep Settings wipe, which would destroy the recovery path (snapshot, pending-changes marker, generated files, package settings). Only status 3 makes pkg(8) abandon a removal: `rc.packages` discards the hook's return value and exits 0, and pkg only logs a failed DEINSTALL script and removes the files anyway (libpkg `pkg_delete()` aborts on a failed pre-deinstall script in developer mode only), while `pkg_script_run_child()` ends the whole pkg process with exit 0 on a script status of 3 (same code in pkg 1.12 to 2.4; observed against a pkg 2.1.0 build). So `pfblockerng.xml` exits with `PFB_PKG_REMOVAL_ABORT` (3) when the hook returns FALSE, and the package stays installed, with its snapshot, runtime files and settings (pkg of pfSense 26.10 deletes the files all the same, see "A removal ends the Update" below).
pfSense's own half of the removal has already run when the hook starts, and persisted: `delete_package_xml()` stops each registered service (the DNS proxy, the DNSBL web server, the filter daemon), unlinks its rc script, deletes its registration and the package's menu entry, and writes config.xml, and only then loads the package's include and evaluates the hook (pfSense master `9363ac5b`, `pkg-utils.inc` 1002-1097, and RELENG_2_7_2 `ec956d34` 993-1090; the pinned lines and a probe of a real pkg 2.1.0 delete are in the issue-3515 handoff). At the abort the proxy is therefore stopped with the Resolver still pointing at it, nothing is registered that could start it (`start_service()` and `stop_service()` act only on a registered service whose rc script exists), and a retry would find no registered service to stop, so the proxy would survive its stop and the removal would abort again for ever. `pfb_package_removal_recover()` puts that back, from what config.xml stores and without an apply: it drops the removal's masks (`$pfb['install']`, `save` and the lifecycle context) and re-reads `pfb_global()`, so the proxy's rc script bakes in the stored DNSBL state and not the uninstall's `--no-module`; `pfb_package_registration_restore()` appends the menu entry and the three services from the installed `pfblockerng.xml` (`install_package_xml()`'s own append-and-dedupe over config.xml read afresh under the DNS config lock, `write_config()` as pfSense writes its half: other packages' entries are untouched, nothing is registered twice); the three rc scripts and, with DNSBL on, the module's ini are written again; the proxy is started through its registered service and waited for to be READY (`pfb_dns_proxy_await_ready()`, outside the config lock) while a snapshot is stored, and the filter daemon and DNSBL web server are started only when config.xml enables them and they are not running (which of them ran before pfSense stopped them is not recorded). The TOP1M teardown removes the DNSBL manifest and raw lists a restarted proxy loads its blocklists from, so it runs after the abort check and an aborted removal keeps them. Registration that cannot be written (config locked or unreadable) starts nothing, because a start through an unregistered service does nothing and a proxy started past it could never be stopped by a retry; the rc scripts and ini are still written, and the notice names the failed step and the rc script's `start` command. The recovery never throws (a status other than 3 lets pkg delete the files) and never claims success it did not observe. What the removal's disable pass changed beyond that (an auto-created DNSBL VIP, the DNS-redirect and DoT/DoQ block rules, pf rules and tables) is not re-applied. The removal stops the same way when config.xml does not take the write that removes Unbound's python settings (the observer while pfB-DNS fronted the Resolver, or the DNSBL module). The order inside the disable pass matters: `pfb_unbound_python()` makes that write first, then `pfb_unbound_dnsbl()` patches unbound.conf and stages or tears down the scripts (`pfblockerng.sh dnsbl_cache stage|teardown`) by the script Unbound is given, all before the hook's second `pfb_dns_proxy_deinstall()` reads the outcome. A refused write therefore keeps the settings stored, schedules no unmount of the python libraries and sets `$pfb['python_removal_failed']`, and `pfb_unbound_dnsbl()` takes the script config.xml still names as the one Unbound is given: unbound.conf keeps loading it and its files stay staged, where a pass that treated it as removed would have torn them down before the removal stopped. `pfb_dns_proxy_deinstall()` then returns FALSE, before the TOP1M teardown and the hook's own `dnsbl_cache teardown` (the one the abort skips); the Resolver is already back, so the recovery starts no proxy (it has no snapshot to serve, and the pass has already torn down the manifest and raw lists it would load) and the notice says config.xml could not be written (`DnsProxyUninstallAbortTest`, `DnsProxyModuleGatingTest`). Known limit: the removal's last write (`remove package config sections on deinstall`, which persists the Keep Settings off wipe) is not checked, because the hook can no longer abort there (see Known limits). The operator removes the package again once the cause (a config save in progress, a config.xml that cannot be written, a surviving proxy process) is gone;
`pfb_reload_unbound()`'s restart path restarts the proxy after Unbound (the module host re-reads lists and ini at
init) and waits for READY (`pfb_dns_proxy_restart()`, see "Readiness and rollback" below); during a package operation
it instead defers a live proxy's restart to the next update. `restart_service()` returns before readiness, which
the apply ledger reads. The zero-downtime swap never restarts the proxy. Every apply calls
`pfb_dns_proxy_ensure_running()` after its reload branch, DNSBL on or off: it starts a dead proxy and reconciles
changed rc settings and code, deferring restarts during a package operation (see "Package upgrades and per-side restarts"
below). The installer stages the module files into `/var/unbound` (`dnsbl_cache stage`) and regenerates the rc script:
with the Resolver moved it keeps a READY proxy running and restarts one that is not READY; otherwise it stops it.
Before that it registers the package's services and writes config.xml when it added one (`pfb_package_services_register()`,
issue #3562): an upgrade runs the install command after `delete_package_xml()` deleted them and before
`install_package_xml()` adds them back. `start_service()`/`stop_service()` act only on a registered service, so a
required restart would otherwise be a silent no-op that rolls pfB-DNS back. The write makes the registration survive
the rollback's fresh read of config.xml, whose stop must reach the service too. A Resolver that still carries our block while the saved
copy is lost or malformed cannot be put back (a user's own lo0 Resolver or PROXYv2 line has no marker and is left
alone): the apply raises a `file_notice` naming the Resolver settings to check and leaves the proxy running
(stopping it would take LAN DNS down). A stored marker that is no valid snapshot with none of our block is recovery required too, but it is not ownership (`pfb_dns_proxy_recovery_required()` against `pfb_dns_proxy_owns_resolver()`, which decides where Unbound loads the DNSBL module): corruption is no evidence that the Resolver was moved. The move is refused and the marker and the Resolver are kept as stored, the pfB-DNS status and the rc script ask for a manual repair, the DNSBL module stays in Unbound, and the package removal (status 3) and the wizard's reset stop instead of sweeping the marker, the only record of what the Resolver was. The repair: check the Resolver in Services > DNS Resolver, restore a known-good configuration backup if needed, and empty `pfb_dns_saved` in the `pfblockerngdns` section of config.xml only after that check. To start pfB-DNS again, turn it on and apply: this regenerates its refusing service script. Package removal can instead be retried directly after the repair. A Resolver on loopback alone is never taken as proof that pfB-DNS moved it. Pinned by `DnsProxyResolverMoveTest`, `DnsProxyAclTest`, `DnsProxyListenTest`,
`DnsProxyServiceTest`, `DnsProxyLifecycleTest`, `DnsProxyReloadRestartTest`, `DnsProxyApplyStartTest`,
`DnsProxySettingsSaveTest`, `DnsProxyUninstallAbortTest` (the removal after pfSense's own half of it, the abort rows, the
recovery and the retry round trip), `DnsProxyGatewayOnlyTest` (the single launch line and the wrapper's failure for a package it cannot run), `PackageRegistrationRestoreTest` and the gateway's own tests under `go/pfb_dns_gateway` (`process_test.go`: an unbindable address is skipped, none binding exits 1); the live
sockets and resolv.conf are pinned by `tests/smoke/test_smoke_dns_gateway.py` and `tests/smoke/test_smoke_dns_proxy.py`.

A conflicting Listen Port added after the move is a recovery limit. While a snapshot remains and the selected port is
5353 or 5354, service generation keeps the old script when it exists rather than write a colliding gateway listener.
If pfSense has already unlinked that script, the last serving listener cannot be reconstructed: the snapshot does not
record its port. Recovery reports that the proxy did not become ready, and DNS can remain unavailable pending repair.
After resolving the lock or stop failure, turn pfB-DNS off and apply to restore the ordinary Resolver on its currently
selected port, or correct the Listen Port and apply. Retry removal after DNS is restored; no fallback port is guessed.

**Readiness and rollback.** A proxy is READY, not merely alive. `pfb_dns_proxy_ready()` (issue #3560) holds only when the gateway's
child pidfile and its ready marker name the same live PID: the rc script passes `--ready-file /var/unbound/pfb_dns_ready`
(`$pfb['dns_proxy_ready']`), and the gateway writes its own PID there atomically after binding its sockets, dropping privileges
and receiving its decider's READY. The marker is PID-only; the complete startup log ends in `ready upstream <host>:<port> pid <pid>`.
`pfb_dns_proxy_upstream_ready()` additionally requires a live Unbound pidfile and native `sockstat -46lw` TCP and UDP
listeners owned by that Unbound PID on the `--upstream` endpoint of the **running** gateway. That endpoint comes from the gateway's
command line, read with a bounded `ps -ww -o args=` for the marker's PID, which must be the installed
`dns_proxy/bin/freebsd-(amd64|arm64)/pfb-dns` with exactly one `--upstream`. The rc script is not the source: it is the desired
state, and after a deferred restart it can name an endpoint the running gateway does not forward to. Any other command line (none,
a foreign binary, two upstreams) fails closed. A foreign port holder, or Unbound running elsewhere, cannot satisfy it. Only the
selected endpoint is required: dual-stack and `do-ip6: no` hosts using IPv4 need no IPv6 upstream, and a host without `127.0.0.1`
uses IPv6. Port 5354 is not the gateway's upstream.
`pfb_dns_proxy_serving_ready()` is `pfb_dns_proxy_ready()` and `pfb_dns_proxy_upstream_ready()`: what an activation waits for and what
the status panel's Service reads as Running. The frontend listeners, the unlogged check, the active-transport gate, the installer's
keep, the certificate push and the apply's change gate use the gateway-level READY alone.

A deferred package-operation pass (`pfb_dns_proxy_ensure_running()` under a package upgrade or reload) that acted on nothing and finds the gateway READY skips the upstream confirmation: it files the startup problems its log shows, such as a configured listener the gateway did not report, and returns ready (issue #3560, D-a). The tick and the boot check confirm the upstream and roll back a failed one. Every other pass gets the full confirmation.

The socket inventory uses the bounded control-command seam with a one-second budget plus its kill grace; the outer wait
keeps its startup deadline, with at most that final probe's bound beyond it. `pfb_dns_proxy_running()` remains pidfile-only
liveness for the zero-downtime swap and apply ledger. The status shows Starting until the serving predicate holds, but retains
the current gateway's PID-confirmed front-end bindings independently. Listener ownership does not prove successful recursion;
the boot query probe and native rollback smoke prove actual DNS answers. The rc script
removes a previous marker only before a fresh launch (a healthy repeated `start` keeps the serving proxy's), its stop removes
the marker only when it names a process that stop signalled, and `start` runs under
`lockf -k -t 10 /var/run/pfb_dns_proxy.lock` (mode 0600; the script runs itself once more inside the lock, guarded by an environment
variable): the boot hook's background start and an apply's `start_service()` otherwise both pass the "already serving?"
check before `daemon(8)` has written a pidfile and both launch. A start that cannot take the lock logs an error and exits 75.

Every caller that starts or restarts the proxy waits for serving readiness (`pfb_dns_proxy_await_ready()`, which waits on `pfb_dns_proxy_serving_ready()`: 60 s,
`PFB_DNS_PROXY_START_WAIT`, never under a lock): `pfb_dns_proxy_restart()` (the reload's
restart path and the installer) and `pfb_dns_proxy_ensure_running()` (the apply; it also checks a proxy that is alive with an
unchanged script, so a crash-looping listener is noticed). The boot check (`dns_check`, which the boot hook backgrounds) confirms a
stored snapshot's start through the same `pfb_dns_proxy_confirm_ready()`, and so does the cron tick, but only while a gateway pidfile
is live: with none live the tick waits for nothing and rolls nothing back. It may first change the proxy's listeners live, and restart the
pair once only for a change the gateway does not take (issues #3598 and #3599, below). A proxy that is not ready within the budget while
its live gateway child (daemon(8) `-p`) is still the one the start began with is still loading its DNSBL, not failed (issue #4671): the gateway
exits on any failure, and daemon(8) then starts a new child, so a changed PID is the failure signal; the log is never read to decide it. The
startup notice says pfB-DNS is still starting, nothing is rolled back, and the confirmation records that child (`/var/run/pfb_dns_proxy_start_child`)
as soon as its wait sees it live. The confirmation that made the start then backgrounds a follow-up (`dns_follow`,
`pfb_dns_proxy_follow_start()`, capped by `timeout(1)`, told the child the start began with), which polls about every second for at most the gateway's own 300 s ready bound
(`PFB_DNS_PROXY_LOAD_WAIT`): it runs the ready check once the proxy serves, and rolls back at once when that child is no
longer the live one (the gateway exited: a failed load, or that bound), or when the bound runs out with the proxy still not serving
(a READY gateway whose Unbound backend is restarting is waited for like a loading one). An intentional stop or restart ends the start instead: the rc script's stop removes the record before it signals the proxy, so a
follow-up whose record no longer names its child ends without a rollback, and a newer start is judged by its own confirmation. A rollback of a
start with a known child (the follow-up's, or a confirmation's whose child changed) checks the record again under the DNS config lock,
last before it writes Off, since an apply can restart the proxy while the rollback waits for its locks or probes. A later check that made no start of its own (the cron tick) judges from the record too, as it stood when its wait began (a stop or restart during the wait removes it); with no start on record, a
proxy that is not ready has failed. Any other proxy that is not ready within the budget has FAILED its
activation, and `pfb_dns_proxy_roll_back()` runs: under the config lock the requested toggle goes Off (so the next apply
cannot enable it again, and there is no retry or suppression state of its own), then `pfb_unbound_python($mode, FALSE)` stops
the proxy and gives the Resolver exactly its saved settings back and, iff DNSBL is on, puts the DNSBL module back into
Unbound, and `pfb_unbound_dnsbl()` with `pfb_update_unbound()` regenerate `unbound.conf` and restart Unbound as an apply does.
The restore consumes the snapshot, so that reload does not restart the proxy (no recursion), and the restore's own restart of a
proxy that outlived its stop is deliberately not confirmed. The operator gets a notice: pfB-DNS was turned off, the Resolver
was restored, DNSBL runs in Unbound again. A rollback that cannot finish (the config lock stays taken, config.xml does not take the write that turns the toggle off, the proxy outlives its
stop) keeps the snapshot and the moved Resolver, runs nothing destructive after the failure, and says that recovery is needed
(for a failed activation: nothing answers DNS on the Resolver's port until the restore succeeds): it never claims success. The restore's stop is
the rc script's own, so it also ends a supervisor that keeps respawning a decider that never becomes ready while pfSense has no
service entry for the package (an install runs this before pfSense registers it, and the Resolver's start hook starts the proxy without one).
The reload, the apply and the installer each read the result. Pinned by `DnsProxyReadinessTest`,
`DnsProxyActivationRollbackTest`, the marker and lock rows of `DnsProxyServiceTest` and `go/pfb_dns_gateway/readyfile_test.go`
(the marker itself); live by `tests/smoke/test_smoke_dns_proxy.py` (the marker, the lock, racing starts, a rollback with
every client port held, and a decider that exits at every start, with the package's service entry registered or absent)
and `tests/smoke/test_smoke_pfb_dns_resolver_state.py` (TCP and UDP 127.0.0.1:5353 held before enabling:
the real Unbound bind fails, activation rolls back with a notice, and native Resolver DNS works while the holders remain).

**Single-flight recovery and stale ownership (issue #3572).** A rollback of one box never overlaps another: `pfb_dns_proxy_roll_back()` runs entirely under the operation lock `pfb_dns_proxy_rollback.lock` in `$g['varrun_path']` (mode 0600, opened with `pfb_lock_open()`, close-on-exec, `pfb_flock_bounded()`, `PFB_DNS_PROXY_START_WAIT`, 60 s), taken before the DNS config lock, so the order is operation lock, then config lock, and no config lock is held across a full Unbound restart or readiness wait. A rollback that cannot take it changes nothing and files one notice that the operation lock could not be acquired; a recovery may still be running. A recovery never acts on a copy of the stored marker that predates another write: the caller passes the raw marker it saw (`pfb_dns_proxy_confirm_ready()` reads it before its readiness wait; `pfb_dns_proxy_roll_back()` reads it before its operation-lock wait; a NULL argument reads it at entry and goes through the same comparison). Under the config lock, `pfb_dns_proxy_turn_off()` compares the fresh marker with that value and writes the Off only while they match and this box is still owned by pfB-DNS (a snapshot, or our block) or still needs recovery. A different or consumed marker, or an unowned box, makes it return NULL: nothing is written, stopped, restarted or announced, because another save or recovery already resolved the state. The failed start is diagnosed (`pfb_dns_proxy_startup_check()`) only after that guard has won and before the restore consumes the snapshot. `pfb_dns_proxy_stand_down()` uses the same tri-state: NULL is a quiet FALSE, FALSE the existing error, TRUE the existing restore. A recovery that fails part way keeps the snapshot and the moved Resolver, and the next apply's ordinary restore retries from the stored marker. Pinned by `DnsProxyActivationRollbackTest` (the stale-ownership, operation-lock and race rows) and `DnsProxyStartupCheckTest`; the owner and the contender race as two real processes (`tests/php/support/DnsProxyRecoveryWorker.php`) over real `flock()` locks.
The operation lock serializes calls to `pfb_dns_proxy_roll_back()`, including failed starts and unsafe-setting recovery. It does not serialize or coalesce other DNS proxy starts, restarts or GUI service calls.

**Startup check (issues #3538, #3625).** "Ready" requires the gateway and its Unbound upstream; it does not say every client address the rc script names is served (an
address that cannot be bound is logged and skipped, plain.go and tlsbind.go). After every start, `pfb_dns_proxy_confirm_ready()` runs
`pfb_dns_proxy_startup_check()`, which takes the readiness as a `bool`. Ready, it asks the gateway what it serves: `pfb_dns_proxy_listener_list()`, one control-socket exchange (`FF FF FF FC`), is its only wait, bounded by `PFB_DNS_PROXY_CTL_TIMEOUT`, and it polls nothing. Not ready, it reads the log (below). The rollback diagnoses a start that is not ready once its guard has won and before the restore consumes the snapshot. The cron tick confirms the start the same way while a snapshot is
stored, no update pass runs and a gateway pidfile is live (with none live it waits for nothing). The boot hook backgrounds
`php -f pfblockerng.inc dns_check` under `timeout(1)` (certificate sync, then, while a snapshot is stored, the same confirmation),
because boot has no apply to confirm the start. One notice, id
`pfBlockerNG DNS Proxy startup`, names every problem, each as a sentence, in this order: the proxy never became ready (with the last
`pfb_dns_gateway:` line of `dns_proxy.log`); a `--listen`, `--dot-listen`, `--doh-listen` or `--doq-listen` address of the rc
script's command that the list does not give as `listening <kind> <host:port>`, with the `refused` reason the list gives for it or else `the gateway did not report it listening`; and every warning building the command line gives now (`pfb_dns_proxy_plain_listen()` and `pfb_dns_proxy_tls_flags()`, the code
the service uses). Addresses are compared as the gateway prints them (IPv6 compressed and bracketed). An unknown list (NULL: no socket, no reply within `PFB_DNS_PROXY_CTL_TIMEOUT`, an `error:` line, a malformed reply, or one over 64 KiB) judges no listener and closes none of the notice's rows, though the warnings still file. A start with no problem closes the notice, every row of the id: pfSense's `close_notice()` removes ONE row per call and `file_notice()` files a row for every changed text, so rows are closed by key. The notices `pfBlockerNG DNS Proxy` and `pfBlockerNG DNS Proxy certificate` are never touched.
Every caller that makes a start reads the log's size BEFORE it (`pfb_dns_proxy_log_size()`; the boot hook, with core functions only, `filesize()`) and passes it on as `$since`: `pfb_dns_proxy_restart()` and `pfb_dns_proxy_ensure_running()` (when it started or restarted the proxy) through `pfb_dns_proxy_confirm_ready()`, the boot hook to the `dns_check` arm as `argv[2]` (digits only; anything else, or none, and the arm takes the size now). `$since` bounds only the not-ready error lookup: with a `$since` only the bytes after it are searched (a log now shorter than it was cut since, by a trim or a rotation, and is not searched), so an error of an older start is never quoted for this one (none is quoted when this start logged none); with no `$since` (the tick; an apply that restarted nothing) the lookup searches the log's last 64 KiB. A ready start never reads the log for what it serves: the list answers for the gateway running now, so the ready marker, which the gateway publishes before its log lines are relayed, cannot make it judge a previous start. Pinned by `DnsProxyStartupCheckTest`, `DnsProxyStartupCheckCurrentStartTest`, `DnsProxyBootTest` and `DnsProxyActivationRollbackTest`.

**Status panel transports (issues #3548, #3555, #3625).** The pfB-DNS tab's status (`pfb_dns_status()`) has an entry per transport: plain DNS,
DoT, DoH and DoQ. It reads the same two sources as the startup check: `pfb_dns_proxy_listener_list()` (what the gateway lists as served and refused, asked on the control socket) and `pfb_dns_proxy_command_listeners()` (the rc script's addresses).
A transport is `off` when its toggle is off and the gateway has no listeners for it, `no_listener` when it is on and the command gives it none, or a list of rows.
Once the gateway itself is ready, rows name what the list gives as `listening`, then each command address it does not list (`not_listening`, with the `refused` reason, or `the gateway did not report it` when there is none).
These front-end rows remain visible when an unavailable upstream leaves the service Starting. A saved toggle, interface or port change cannot replace that evidence before
an Update applies it. Without a ready gateway (`configured_not_bound`), the rows are the command's addresses. So are they when the list is unknown (NULL: no socket, no reply
within `PFB_DNS_PROXY_CTL_TIMEOUT`, an `error:` line, a malformed reply, or one over 64 KiB): `configured_unconfirmed`, labelled `Configured, not confirmed by the gateway`.

**Status panel tables (issues #3555, #3586).** `pfb_dns_status_panel()` renders that status under the form as sections like the
page's own (the markup of an open `COLLAPSIBLE` `Form_Section`, toggled from its title): `pfB-DNS Status` with the service and the
mode, then one `<transport> Listeners` section per transport holding an Interface | Address | State table in a `table-responsive`
container, so on a phone a wide table scrolls inside its section instead of widening the page; `pfb_dns_status_rows()` groups a transport's addresses
into rows, one per interface and outcome (state and reason), ordered Localhost, then the interfaces in pfSense's order, then each
address that maps to no interface on a row of its own, labelled with the address. The label of an address comes from
`pfb_dns_proxy_address_interfaces()`, which `pfb_dns_status()` asks once per page and hands to the grouping. Loopback is
`Localhost`. Any other address takes the description of the interface that `get_interface_ip()` or `get_interface_ipv6()` ties it
to (the first interface in pfSense's order with a safe label when two carry it), or of the interface a VIP is on
(`pfb_vip_interface()`: an IP alias on a CARP VIP takes the CARP VIP's interface). A description with a control, format, line- or
paragraph-separator character or invalid UTF-8 (`pfb_dns_listener_label_valid()`) is no label: its interface or VIP owns no
address, in the panel's map or in the gateway's `listener-interface` entries. An address `inet_ntop()` spells with both `:` and
`.` (`::ffff:a.b.c.d`) gets no entry either, since the gateway spells it differently. A state is an icon (`fa-check-circle`,
`fa-times-circle`, `fa-exclamation-circle`) with its meaning as hover title and as `sr-only` text, so no colour or shape stands
alone; a refusal also shows its reason. An off transport is its header alone, with no `<tbody>` (pfSense's `pfSenseHelpers.js` fills every empty one with a blank row); the recovery-required and not-in-use states show no
transport. Pinned by `PfbDnsStatusTest` and `PfbDnsStatusPanelTest`; live by the `ui_render` test of the pfB-DNS page,
`test_smoke_dns_gateway.py` (native all-transport tables, also with Unbound stopped while gateway bindings remain) and the
`ui_browser` test in `test_browser_dns.py`.

**DDR advertisement checks (#3702).** The page-only section loads every bound plain DNS listener as pending; the applied DNS Name is shown once in the **pfB-DNS Status** overview, beside the **pfB-DNS** and **DNSBL** on/off icons. Each listener is then checked by its own authenticated, read-only AJAX request, one after another, and the sweep repeats 30 seconds after it finishes. A refresh changes only the State cells: the form, the collapse state, the row elements and the last results stay, even when a refresh fails.
The table has Interface | Address | State columns and uses the listener tables' accessible check/cross icons, never raw
command output. Green requires matching SVCB targets, transport priorities, ALPNs, ports, address hints, DoH paths and the complete
Additional address set. Where the gateway owns the DNS Name, directed A/AAAA queries must also match its per-address answer map,
including an absent family's NOERROR/NODATA response. Unmapped loopback checks only SVCB and states that limitation in its hover
and screen-reader text; other unmapped addresses remain unverified. Disabled DDR, missing encrypted listeners and query failures
never turn green. A failed or interrupted refresh keeps every row, its element and its last results, and shows a small status note until a complete sweep succeeds.
Installed `drill` runs under bounded probe/request deadlines because PHP's standard DNS API cannot select a nameserver.
IPv4 uses a loopback source; IPv6 uses `::1` only for addresses assigned to `lo0`, otherwise the kernel selects the source.
These local checks do not prove client ACL access, certificate acceptance or encrypted endpoint reachability. The widget does
not run them. Coverage includes PHP semantic/collection tests, live render/browser checks and the managed-VIP wire scenario.

**Dashboard widget row (issue #3588).** While pfB-DNS is on, the widget's status header gains a row above the IP and DNSBL rows: the
service, then DNS, DoT, DoH and DoQ, each an icon (green on and working, yellow on with a fault, red off) whose hover title says why.
`pfb_dns_widget_status()` derives the five cells from the same `pfb_dns_status()` the tab renders, so the two never disagree (a
transport is green only when every one of its rows is `listening`), and `pfb_dns_widget_row()` renders them. The AJAX poll sends one
`PFBDNSSTATUS_<cell>||<icon>||<title>` line per cell; titles are stripped of newlines and `||`, and the JS applies only anchors of the
known shape. Pinned by `PfbDnsWidgetStatusTest` and `tests/js/widget_render.test.js`.

Widget settings no longer offer a DNSBL Resolver Query frequency (issue #3646): it had no consumer.
Saving the remaining settings ignores legacy submissions and removes only the stale
`widget-dnsblquery` key. The widget's fixed 15-second refresh is unchanged.

**DNS Reply Logging: one preference, both modes.** The preference is the existing `dnsbl/pfb_py_reply` (mirror
`$pfb['dnsbl_py_reply']`, default On, `sync` local; path and default unchanged), and its control is first on the **pfB-DNS** tab,
which is reachable in either mode; the DNSBL tab no longer has it, and its save never assigns the key, so what the pfB-DNS
tab stored survives every DNSBL save. The experimental pfB-DNS settings follow the logging section, retaining their
experimental notices. DNSBL on (module hosted by Unbound or by the proxy): the ini's `python_reply` carries
it as before and the module writes `dns_reply.log`; `--reply-log` is never passed, and the proxy refuses it without
`--no-module`, so a reply is never logged twice. DNSBL off: `pfb_dns_proxy_service()` adds `--reply-log` to `--no-module` iff
the preference is On, and the rc script (hence the proxy, which reads its flags only at start) changes with the preference, so
the apply's `pfb_dns_proxy_ensure_running()` restarts a live proxy on a change. With the flag the proxy
(`dns_proxy/dns_reply_log.py`) imports the shipped `pfb_unbound.py` from its own source directory (`--module-dir` stays
unread, so no module runtime dir, feed or ini is needed), sets only what that file's `init_standard()` would have set for one
function (the switch, the RCODE table, an empty noAAAA table, the GeoIP reader when the database is installed, the log
pipeline) and logs each relayed reply with the module's own `get_details_reply()`, the same call sequence as the module mode
(the MODDONE row, and the servfail callback for a SERVFAIL, which makes a SERVFAIL Unbound sent two rows in both modes). The
log file, columns, escaping, retention and the Reports/Stats readers are the module mode's. Nothing of DNSBL runs: no feed
is read, no query decided, no watcher or database started. Logging cannot change an answer, and a reply log that cannot
start is one error line and the proxy forwards without it. `dns_reply_log.RCODES` restates the module's `_RCODE_NAMES`,
which `init_standard()` copies into `rcodeDB`, and `GEOIP_DB` a constant inside `init_standard()`; `tests/dns_proxy/test_reply_log.py` holds them equal to the module's, and pins the rows in
both modes against `tests/fixtures/dns_reply_standalone_rows.json`, which `DnsReplyStandaloneRowsTest` reads through the
Reports and unified.log converters. The page contract is `DnsReplyLoggingPreferencePageTest`, the flag `DnsProxyServiceTest`
and `DnsProxyApplyStartTest`.

**Upstream-block observer and the boot hook.** Unbound rewrites RA/AA and drops the upstream's EDE on every client
reply, so a block the upstream signals cannot be classified from what the proxy gets back. While pfB-DNS fronts the
Resolver (a snapshot), in every mode, Unbound therefore runs one tiny python module, `dns_proxy/pfb_upstream_observer.py`,
staged flat into `/var/unbound` with the other shipped files (`dnsbl_cache stage` while Unbound has a python script;
`teardown` keeps the hook), instead of `pfb_unbound.py`: `pfb_unbound_python()` sets `python_script` `pfb_upstream_observer`
(Unbound has one python slot: it replaces an admin's own script, as `pfb_unbound` does), `pfb_unbound_dnsbl()` patches
`module-config: "python ..."` and `python-script: pfb_upstream_observer.py`, and the python bin/lib chroot mounts are kept
(the unmount flag is not set while the observer runs). It relays each raw upstream response over the proxy's
`/var/unbound/pfb_upstream.sock` only when the proxy was started with `--observer` (DNSBL on, the Resolver forwarding):
the proxy creates that socket only then, and the script returns at once without it, so it is inert in every other mode.
With `--observer` the proxy runs the module's own `inplace_cb_query_response` on each report, so `dnsbl.log` and the
Upstream counter keep one writer. With the move refused nothing fronts the Resolver, so Unbound keeps the DNSBL module (DNSBL on) or runs no python script (DNSBL off). `pfb_unbound_py_mode_active()` and
`pfb_unbound_py_module_wired()` read only `pfb_unbound` / `pfb_unbound.py` (or the proxy, while it hosts the module), so
the observer never reads as the module. Pinned by `DnsProxyModuleGatingTest` and `DnsProxyRuntimePredicateTest`.

**Boot: no DNS gap.** pfSense starts Unbound inside `/etc/rc.bootup` (`services_unbound_configure()`, after
`interfaces_configure()`), and runs package rc scripts only afterwards, from `rc.start_packages`, after `pfSense-upgrade
-b 3`. With pfB-DNS on nothing would serve the client port in between, and the firewall's own lookups (`resolv.conf` names
`127.0.0.1`) would fail. `services_unbound_configure()` stops Unbound and then `require_once`s
`/var/unbound/<python_script>_include.inc` whenever Unbound has a python script (pfSense `services.inc`; read in
pfSense master and confirmed on the live box by the reboot smoke), before it starts Unbound again: at boot and at every
Resolver restart. pfB-DNS therefore keeps the python keys naming the observer in every mode, and ships
`dns_proxy/pfb_upstream_observer_include.inc` (in `PFB_PY_SHIPPED`, staged flat into `/var/unbound`), which runs
`pfb_dns_proxy.sh start` in the background unless a pidfile (the proxy's or its supervisor's) is live, and backgrounds beside it a
bounded `timeout --foreground` run (420 s, an outer salvage deadline and not a proved bound on normal completion; `--foreground` so the Unbound a rollback restarts outlives it; see external-process-waits) of `pfblockerng.inc dns_check <size>` (the confirmation and the startup check above, told the log's size from before the start: a start that never becomes ready is rolled back there; the hook itself still waits for nothing), with core
functions only (the non-verbose boot path loads none of pfBlockerNG; the rc script itself refuses without a snapshot). The
same hook keeps the proxy up after any Resolver restart from the GUI. On a RAM-disk `/var` the restore earlyshellcmd
(`pfb_dnsbl_cache('conf')`) is registered while DNSBL or pfB-DNS is on, so the hook is staged before rc.bootup. Pinned by
`DnsProxyBootTest`, `DnsProxyActivationRollbackTest`, `tests/test_dnsbl_chroot_teardown_contract.py` and the reboot test in `tests/smoke/test_smoke_dns_proxy.py`:
a probe it plants in `/etc/rc.custom_boot_early` queries 127.0.0.1:53 from early boot, the first correct answers must come
before `rc.start_packages` begins, and the proxy must keep its pids and keep answering through the package stage. It
prints the daemon launch, the listening socket, Unbound's process start, the first correct answers and Unbound's sync as
separate times; a launch is not an answer.

**Who owns `/var/unbound`.** The folder is `root:unbound` with mode `1775`: Unbound, the DNSBL module and pfB-DNS run as `unbound` and
keep `root.key`, counts, markers and databases there. PHP opens the statistics databases by ATTACH on a memory connection
(schema `pfb`: a CREATE, a PRAGMA or the list of tables without that name works on the memory database, without an error).
A new database is an empty file under another name that gets its name by `link()` and is unbound's before it is opened, one
process at a time; an empty file of root's at the name is an interrupted creation and is replaced. A non-empty database of
root's is kept as `.invalid` and a new one is made. SQLite reads a journal only when its first byte is not 0; beside any
other, or an empty one, the database opens and nothing more is done about it. PHP never rolls such a journal back and never
deletes it: it waits at most 5 seconds for one open, then fails as for a busy database, with nothing on disk changed, and the
module undoes the transaction at its next access. While the database of the groups cannot be opened an Update cannot save
the statistics, so it holds the new lists back and stays pending, as for every accounting failure; a list that is due is
downloaded all the same, and the next Update that can save applies them. Only a journal that nobody has touched for an hour is a leftover: the
database and the journal are kept and a new database is made, and a read-only open leaves both as they are. SQLite does not read a journal under that name. The lock is
`/var/run/pfb_stats_db.lock`. The installed files, `unbound.conf`, the files it includes by name and `leases/` are
root's. `dnsbl_cache stage`, `own` (RAM-disk boot) and `teardown` (DNSBL and pfB-DNS off) see to that; pfSense sets the owner of the
folder only when it creates it. The folders the nullfs and devfs mounts go on (`lib`, `dev`, and the ones below `usr` and `var`) are root's real folders:
the stage, and an Update before it mounts (`dnsbl_cache mounts`), make the missing ones, replace a link or a file there and take over a
folder with another owner where it is. A link or a file at `lib` or on the way to the Python folders is replaced only by `mounts`: Unbound may
use a mount behind the link, so the new mounts have to follow at once, and the Update makes those three itself. The stage leaves it and logs it. None is moved or removed, because a mount can be below it. A mount of `dev`, the log folder or GeoIP
that would land somewhere else is left out and logged; `lib` and the two Python folders are mounted in every case, because Unbound with the
DNSBL module does not start without them. A folder is mounted when its device is not the one of the folder it is in: the stage changes nothing in it or below it,
and no recursive removal takes it. `rm -x` keeps such a removal out of a mount further down. The two hooks and an empty `_include.inc` stay while DNSBL and pfB-DNS are off; the verb `remove` removes
the installed files with the package. A configuration file with another owner is written again with the same content. When one is missing
(`dhcpleases_entries.conf` is only made empty), is no regular file or has a second name, or when `unbound.conf` is empty, all of them
start over: `unbound.conf` then holds only an `include:` of a file that does not exist. Unbound does not start with that (with an empty
file it would, on its defaults), and pfB-DNS reads it as not loaded. A configuration is a file with a `server:` line
(`pfb_unbound_conf_read()`). Without one `pfb_unbound_conf_ensure()` has pfSense write its files again, in the pass and right after the
installer has staged the files; `pfb_stop_start_unbound()` leaves a running Unbound alone; and no backup is made or put back. The patched
`unbound.conf` and its backup wait in `/var/db/pfblockerng/resolver`. `/var/db` and `/var/unbound` can be different file systems, so both
are copied with `pfb_unbound_py_atomic_write()`, never renamed across. A patch that cannot be saved is reported, and the next pass builds
it again. The configuration and the certificate of the DNSBL web server are in `/var/etc`. The files PHP writes for the module (settings,
Whitelist, VIP record, manifest, SafeSearch, TOP1M, reload and control) are root's too, written as a whole and only on a change. A write
that replaces one is mode 0640. One that was root's already, under one name, keeps its mode until its content changes.
`stage` and `own` keep a file of unbound's, and a file of root's when others or the group can read it. The copy runs
while the name stays in use. Anything else at the name is removed. Only the scheduled check starts an Update when the
manifest, its TOP1M list, or the settings are gone. When it does not help, the next try is an hour later.
`stage` keeps the content of a second-named file of the package.
A file that cannot be written keeps the change pending. `stage`, `own` and `teardown` write an older version's file again with the same content.
A `pfb_py_count` that is root's (from 3.x) is removed and the module writes a new one. PHP reads the small files of the module
and of pfB-DNS (applied numbers, counts, records, status, reply, ready file) with `pfb_read_small()`: a regular file up to a size,
and anything else counts as missing. A second name does not matter there: the module writes its counts in place, so it would stay. A file above its size is named once in the error log of a command-line
run. The digests that show a changed list or changed code (`pfb_hash_plain()`) open the file the same way.
It reads its own files with `pfb_own_content()`, which asks for one name. As before: the mount points, and
pfSense's `openvpn.*.conf` and `sslcert.*`.

The named recovery component waits total 400 s before the upstream socket inventory. A readiness check (`pfb_dns_proxy_serving_ready()`)
runs two bounded probes in order: `ps` for the running gateway's command line, then `sockstat` for its owner. Each has a one-second budget
plus the 5 s kill grace (a hung probe was measured to end 6.0 s after it starts). A check that starts before the wait's deadline can finish up to 12 s after it, making the component-budget sum 412 s. This is not a whole-path hard bound: pfSense's core restart path
also runs untimed mount, sync and other OS commands. The 420 s outer deadline (TERM, then KILL after 5 s) is a
salvage limit and can interrupt unfinished core work; it does not guarantee completion or prove 8 s of hard headroom.

**Known limits.**

- Edits made to the Resolver page's Custom options while the Resolver is moved survive until the proxy is turned
  off: the restore returns the options saved at toggle-on, not the edited ones.
- A stopped `pfb_dns_proxy` row shows in Status > Services for every user of the package, also with pfB-DNS off.
- Turning pfB-DNS on moves Unbound off the client port in the apply and starts the proxy right after: lookups fail for
  the seconds in between. In boot the hook starts the proxy before Unbound is up again: until Unbound's process is up
  (the reboot smoke prints both times) a forwarded query gets SERVFAIL, while with DNSBL on a listed name is already
  answered by the proxy.
- A listen address that does not exist yet at boot (DHCP, PPPoE) is skipped by the proxy, which logs it; the next apply
  regenerates the script with the addresses it finds.
- When pfB-DNS's plain DNS list is All (what a Resolver on All seeds), tunnel addresses that are not assigned interfaces (OpenVPN, WireGuard) and
  addresses that are only link-local IPv6 are not served by the proxy; pfSense lists neither.
- A renewed Resolver certificate reaches the gateway at the next apply or cron tick (at most 15 minutes), not the moment it is
  saved; from then on new connections get it with no restart. Root pushes it over the control socket; the key file remains
  root-only and cannot be read by Unbound or the Python decider.
- High availability: pfSense's DNS Resolver XMLRPC sync copies the moved `unbound` section to the secondary, while the
  toggle, the listener settings and the snapshot marker are per-node (`local`). With the sync on, two orders are unsafe:
  - Enabling pfB-DNS on the primary before the secondary: the secondary receives the moved section with no snapshot, so
    it refuses the move with a notice on every apply. pfB-DNS stays inactive there, and DNSBL, if on, keeps its module
    in Unbound.
  - Turning pfB-DNS off on the primary while the secondary still has it on: the restored Resolver settings reach the
    secondary, whose Unbound collides with its running proxy on the client port.
  Enable pfB-DNS on the secondary first, or turn the DNS Resolver sync off before changing either node.
- Queries Unbound answers itself are forwarded unchanged, so the DNSBL does not decide them and the DNS Reply log does not
  record them: a truncated query, one with more than one additional record, a class other than IN or ANY, or an OPT
  other than EDNS version 0.
- The package removal's last write (`remove package config sections on deinstall`, `pfblockerng_php_pre_deinstall_command()`)
  is not checked: the hook can no longer abort there, since the Resolver restore and the teardown are done. With Keep Settings
  off, a refused write leaves the package's config sections (the pfB-DNS toggle included) in config.xml although the removal
  reports "done"; the Resolver is already back and persisted. Delete the `pfblockerng*` sections of `installedpackages` by hand.

**Gateway binary and DoH/DoQ (issues #3513, #3517).** The package ships the Go gateway as `pfb-dns`, one raw binary per FreeBSD
architecture (`dns_proxy/bin/freebsd-amd64/pfb-dns` and `dns_proxy/bin/freebsd-arm64/pfb-dns`, both mode 0555; the package
stays `NO_ARCH`), next to `dns_proxy/pfb_dns.sh`. The wrapper (installed 0644, run as `/bin/sh`) picks the binary for
`uname -p` and `exec`s it, so the `daemon -p` child's pid is the gateway's own; no payload at all fails with status 3, and a
machine it ships no binary for, or whose binary is missing or not executable, with status 1, each with its reason on stderr. The
launch line is the one "Service" above describes, whatever the package ships. The plain `--listen` set and `--port` are the derived addresses, then loopback so the
firewall's own lookups are filtered, at the Resolver's Listen Port. `--ready-file` is optional for the binary and always passed here, ahead of the
decider's `--` and never handed on: the gateway writes its own pid there (mode 0600) once its listeners serve and the
decider has sent READY, and removes the file at stop while it still names it. The activation wait (`pfb_dns_proxy_await_ready()`,
see "Readiness and rollback" above) reads that marker, which names the `daemon -p` child because the wrapper `exec`s the binary. The gateway's ACL is Unbound's own: the `access-control` rows of
`--unbound-conf` and of every file it includes (globs too: `access_lists.conf`, pfBlockerNG's marked clause, an admin's
Custom Options), the last row of identical prefixes winning and the most specific prefix matching, as Unbound does; a
client no row names is refused, as Unbound refuses it, and a config Unbound could not load (a missing include) is logged
once and forwards everything. Forwarded, not mirrored: `deny_non_local`, `refuse_non_local` and `allow_cookie` clients, so the decider can still answer a listed name for them. The twelve listener settings are the pfB-DNS tab's, in the
`dns` section beside the enable toggle: `dns/pfb_dns_interface` (plain DNS), `dns/pfb_dns_dot`, `_dot_port` (853), `_dot_interface`, `dns/pfb_dns_doh`, `_doh_port` (4443), `_doh_interface`, `_doh_trusted`, `dns/pfb_dns_doq`, `_doq_port` (853),
`_doq_interface` and `dns/pfb_dns_sslcertref`, all sync `local`. The DoH and DoQ settings started on the DNSBL page; the feature never shipped, so those old keys are gone with no alias or migration. The save requires at least one entry in each interface list, each one the page offers: `pfb_dns_proxy_interface_options()` gives All, Localhost and the Resolver's Network Interfaces (`get_possible_listen_ips()`: interfaces and virtual IPs as `_vip<uniqid>`, no link-local entry), plus every stored token none of them is, labelled not currently available, so a save that leaves a list alone keeps it (issue #3557). The seed (see "Listener settings and their one-time seed") fills an unseeded DoT, DoH or DoQ list from `dns/pfb_dns_interface`. An interface list (loopback not
among it; one that names no interface leaves its group out with one warning) goes through the same `pfb_dns_proxy_interface_addresses()` derivation as `pfb_dns_proxy_listen()`, and every
group also listens on `127.0.0.1` and `::1` (a stable backend for a local HAProxy; the ports are their own, so nothing
collides), a `--dot-*`/`--doh-*`/`--doq-*`
group appears only while its toggle is on, its stored port is a whole number 1-65535 (else the group is left out with
one warning), and the trusted entries (IPs or CIDRs without zero-padded prefixes, a bare
address passed as a host prefix) are validated again when the script is generated, so a hand-edited `config.xml` cannot
reach the shell or hand the gateway a value it rejects. The pfB-DNS page's save validates with `pfb_validate_dns_proxy_listeners_post()`
(ports 1-65535, a non-empty list of offered entries (`all`, `lo0`, configured interfaces) for each of the DNS, DoT, DoH and DoQ
interface lists, IP/CIDR entries, and an offered SSL/TLS Certificate (`cert_build_list('cert', 'IPsec')`, the Resolver's own
list), required while DoT, DoH or DoQ is on). Stop recognises the gateway child
by `pfb_dns_proxy` in its command line, or by the installed path of the binary the wrapper exec'd
(`/usr/local/pkg/pfblockerng/dns_proxy/bin/freebsd-*/pfb-dns`), with the same 0/5/7 s bounds, and never signals a pid
whose command line is neither. Pinned by
`DnsProxyServiceTest`, `DnsProxyGatewayOnlyTest`, `DnsProxyApplyStartTest` and `DnsProxyListenerSettingsTest`.

**DDR flags and the DNS Name (issues #3583, #3649, #3694).** The pfB-DNS page's DDR section has the toggle
`dns_shared/pfb_dns_ddr`, included only in **All settings (legacy)** and excluded from **Policy and lists** and
**Lists and global settings only (legacy)**, and the multi-select `dns/pfb_dns_ddr_doh_443_interfaces` ("Advertise DoH on port 443", node-local,
never synced: it is drawn from the node's own DoH interface list). They are saved by the same save as the listener settings
(`pfb_dns_proxy_listeners_stored()`; the toggle is on only for a posted `on`, the selection a deduplicated list that must be options of the
posted DoH list, `pfb_dns_proxy_ddr_doh_443_options()`: those interfaces without Localhost and each Resolver VIP the operator chose, never
the one the package created).
The DNS Name (`dns/pfb_dns_name`, a text input right after the certificate selector, `sync` `local`: per node like the
certificate, never seeded) is DDR's target and the one name pfB-DNS answers `A` and `AAAA` for. An enabled pfB-DNS configuration
with DoT, DoH, DoQ or DDR requires a valid name, even with DDR off for the encrypted transports (#3699).
Plain-only operation and disabling pfB-DNS may leave it empty. Format validation requires at least two LDH labels, at most
253 characters, no IP literal and no `resolver.arpa` name; a trailing dot is dropped and case kept.
Runtime command generation also omits each encrypted group with a missing/invalid stored name, reports why and leaves plain DNS
available. There is no generated fallback name or migration.
`pfb_dns_proxy_service()` adds, right after the TLS flags and only while the snapshot is stored (pfB-DNS on)
and a name is set, `--dns-name NAME` (quoted: `pfb_dns_proxy_ddr_flags()`), then `--ddr` while `dns_shared/pfb_dns_ddr` is On, with
one `--ddr-doh-443 'ADDR'` after it for each DoH listen address of a selected entry
(`pfb_dns_proxy_ddr_doh_443_addresses()`: a selected Resolver VIP, and the addresses a selected interface carries, never a VIP that joins
them; each leaves the port out of that address's DDR DoH record; alone they add nothing, as the gateway rejects them without `--ddr`), then one `--dns-name-answer 'LOCAL=ADDR[,ADDR]'` for each address the gateway
listens on (`pfb_dns_proxy_name_answers()`: plain DNS plus each enabled encrypted group): by default an active Resolver VIP is answered
with itself and the other family's VIP, and an ordinary address with its interface's IPv4/IPv6 pair. Unknown addresses and loopback
have no entry in the default mode. VIP-only mode instead supplies the available VIP pair, including on internal loopback.
For a known table entry, a missing requested family returns local NOERROR/NODATA with an SOA, never a public/upstream address.
VIP-only mode retains explicit `LOCAL=` entries for internal loopback when all selected VIPs disappear; an empty whole table
still means no locally owned Name entries. Unknown local addresses without an entry continue through the decider.
No name produces no name/DDR flags. A changed name or DDR toggle restarts the proxy on apply; changed answer tables do not.
The comparison masks the answer/advertisement arguments and all four fixed-port listener flags, as it does ordinary listen addresses.
`pfb_dns_proxy_listeners_sync()` sends the whole table, the name answers and the advertised addresses together, to the running gateway as one
control-socket frame (`FF FF FF FB`, lines `dns-name-answer LOCAL=ADDR[,ADDR]` and `ddr-doh-443 ADDR` in the command's order,
`pfb_dns_proxy_address_table()`), after the listener changes and only when no restart is pending; a gateway that does not take it is the
reason to restart the pair.
Automatically created Resolver VIPs (`pfb_dns_listen_auto_vips()`: a family selected as `auto`) use only fixed standard endpoints:
`--listen-53`, `--dot-listen-853`, `--doh-listen-443` and `--doq-listen-853`, as enabled. They are not also placed in the configured-port
lists. `pfb_dns_proxy_command_listeners()` names the same endpoints, deduplicates them and reconciles additions/removals live.
A refused bind is reported and is not designated by DDR. Managed DoH therefore advertises 443 automatically; it has no custom-port
fallback. Administrator-managed VIPs retain configured ports and their explicit 443-advertisement choice.
The retired Nightly toggles (`dns_shared/pfb_dns_ddr_doh_443`, `_6`) are ignored, never migrated: the selection starts empty and
no notice is filed. The page warns when the selected certificate has no `dNSName` SAN covering the name (`pfb_dns_proxy_ddr_warnings()`). Legacy sync receives store configuration only,
without marking changes pending; the receiver's next manual or scheduled Update regenerates the script.
Use **Run Now** on **Update** at the receiver to apply received settings without waiting.
Pinned by `DnsProxyDdrSettingsTest`, `DnsProxyDdrDoh443InterfacesTest`, `DnsProxyDoh443LiveTest`,
`DnsProxyServiceTest` and `PfbDnsPageWiringTest`.

In forwarding mode Unbound runs
`pfb_upstream_observer.py` (`pfb_unbound_python()` and `pfb_unbound_dnsbl()` key on the saved snapshot, never on the
gateway binary). The decider is the module host only with DNSBL on: `pfb_dns_proxy.py --decision-fd` makes
`/var/unbound/pfb_upstream.sock` before it sends READY, and only with `--observer` (DNSBL on, Resolver forwarding), and
fires the module's `query_response` on each report, so an upstream block is logged for the client the gateway named. pfB-DNS's three modes are the gateway's own flags, handed on to the decider:
`--no-module` (DNSBL off: the decider boots no module, reads no feed and forwards every query through FORWARD/REPLY, the
early Resolver ACL, DoT, DoH and DoQ unchanged), `--no-module --reply-log` (the DNS Reply Logging preference is on: the
decider writes the existing DNS Reply log row for each reply, through the same `dns_reply_log` helper, nothing otherwise)
and `--observer`; `--observer` with `--no-module` and `--reply-log` without it are usage errors. Pinned by
`tests/dns_proxy/test_decision_service.py`, `test_decision_modes.py` (decider), `test_decider_cli.py` (the decider's flags) and `test_gateway_modes.py` (the real
gateway, decider and Unbound), `go/pfb_dns_gateway/cli_test.go` and `DnsProxyServiceTest` (the rc line).

**Client UDP size and the SafeSearch chase.** The decision protocol's QUERY names the client's transport (a datagram client, plain UDP, or a stream one:
TCP, DoT, DoH, DoQ). The decider holds an answer it builds itself to the UDP size a datagram client advertised (512 without EDNS,
at most the 1232 it advertises itself; over it the answer is the question alone with TC set) and to nothing for a stream client; an answer
it relays is Unbound's, which saw the client's size. The gateway never unpacks a DNS message: for a plain-UDP client it asks Unbound the
decider's first FORWARD (the client's own bytes) over UDP only, and every later FORWARD of that QUERY (the SafeSearch chase, whose
answers the decider must read whole) over UDP and, when Unbound truncated the reply, again over TCP behind a stream PROXYv2 header for the same client. A stream client's every FORWARD is asked that way, so a TCP or DoT client opens an upstream TCP connection only for a truncated answer (Unbound's `incoming-num-tcp` is small).
Pinned by `tests/dns_proxy/test_decision_transport.py`, `test_safesearch.py` (decider) and `test_gateway_chase.py` (a real
Unbound), and `go/pfb_dns_gateway/client_transport_test.go`.

**Package upgrades and per-side restarts (issue #3566).** A package upgrade does not interrupt DNS, and an update restarts only the half that changed.

- **The early stop.** pfSense stops each registered service in `delete_package_xml()` before the new files are installed (see the
  removal notes above) and unlinks its rc script. The top-level `stop` of `pfb_dns_proxy.sh` (the dispatch's call, with no argument; its own
  `start` and `restart` pass one and always stop) walks its process ancestry. When an ancestor is `rc.packages ... DEINSTALL` and the
  nearest `pkg`/`pkg-static` ancestor's operation is an install, upgrade or reinstall (classified as `pfb_pkg_operation()` does), it leaves
  the pair running, logs it, and copies itself to `/var/run/pfb_dns_proxy_rc.kept`, because the script is gone once the stop returns.
  No `pkg` ancestor, a delete or an unreadable process table stops it as before. Known limit: the first upgrade **to** a version
  with this probe still runs the old script's stop, so the pair restarts once; the probe takes effect from the next upgrade.
- **Deferral.** Under a package operation (`pfb_dns_proxy_restart_deferred()`) a live proxy is never restarted. `pfb_reload_unbound()`'s tail,
  `pfb_dns_proxy_ensure_running()` (when the rc script changed) and the installer (when the rc script it wrote differs from the kept
  copy, which it then removes; a missing copy counts as different, and a proxy that is not READY is restarted as before) write
  `/var/run/pfb_dns_proxy_restart_pending` (the reason, one line) through `pfb_dns_proxy_defer_restart()` instead. The next pass outside a
  package operation restarts the whole pair once and removes the marker; a dead proxy is always started, and starting it removes the marker too.
- **Change detection on the next update.** `pfb_dns_proxy_ensure_running()` looks only while the proxy is READY and nothing above is
  due. The gateway writes the SHA-256 of its own binary to `/var/unbound/pfb_dns_ready.sha256` just before it publishes the ready marker;
  `pfb_dns_proxy_gateway_changed()` compares it with every installed `bin/*/pfb-dns`, and an absent, unreadable or different record
  restarts the whole pair. The decider writes the concatenated md5 digests of its five `dns_proxy` files and the two staged module files
  (`pfb_unbound.py`, `pfb_dnsbl_regex_rules.py` in `/var/unbound`) to `/var/unbound/pfb_dns_decider.applied` before READY.
  Frontend sources are captured before import and the module pair before boot; publication requires the sources to remain
  unchanged through initialization. Replacement during boot invalidates the record rather than attesting to unloaded code.
  `pfb_dns_proxy_decider_changed()` fingerprints the same seven paths (`$pfb['dns_proxy_decider_src']`), and a different or absent record
  restarts the decider alone. An unreadable installed file is no signal. Unbound's own module-drift check (`$pfb['unbound_py_module_applied']`) is
  asked only while Unbound hosts the module, so code-only drift in proxy mode does not restart the pair a second time.
- **Listen addresses change live (issues #3598, #3599, #3625).** The gateway binds only before it drops root, so a listener added later is bound by root PHP (`pfb_dns_proxy_listener_bind()`: TCP, then UDP, and only for a host `inet_pton()` accepts: a name would be resolved) and handed over on the control socket with `SCM_RIGHTS`, in the one `sendmsg(2)` that carries its frame (`pfb_dns_proxy_listener_add()`: `FF FF FF FE`, a 4-byte big-endian length, `<kind> <host:port>`; `pfb_dns_proxy_listener_remove()`: `FF FF FF FD`, no descriptor). The gateway answers `ok` or `error:` once it has applied the change, and logs `listening <kind> <host:port>` or `stopped listening <kind> <host:port>` for people reading the log; PHP closes its own copies afterwards.
  What is served is asked, not read: `pfb_dns_proxy_listener_list()` sends `FF FF FF FC` (nothing after it) and reads `listening <kind> <host:port>` and `refused <kind> <host:port> <reason>` lines, then `ok`, and requires the gateway to close the connection after it. A reply that is not exactly that wire, or none in time, is unknown (NULL: no socket, no reply within `PFB_DNS_PROXY_CTL_TIMEOUT`, an `error:` line, a malformed or repeated line, any byte after the final `ok`, or a reply over 64 KiB), and an unknown list is never read as an empty one. Every host:port is spelled as the gateway prints it, an IPv4-mapped IPv6 address (`::ffff:127.0.0.1`) as its IPv4 address (Go's `Unmap()`), so that an rc script spelling a host that way matches the reply's line for it, not a remove and a refused add on every pass.
  `pfb_dns_proxy_ensure_running()` masks every `--listen`, `--dot-listen`, `--doh-listen` and `--doq-listen` argument out of the rc script it read before the pass and out of the one the pass wrote: equal remainders are an address-only change, reconciled live while the proxy is READY. Any other difference (a port, a TLS group turned on or off, `--doh-trusted`, DDR, a module flag) restarts the pair, as does an address-only change with the proxy not READY. An address-only change with an unknown list restarts the pair too: there is nothing to compare with, as with no record.
  `pfb_dns_proxy_listeners_sync()` takes the list its caller asked for (the update pass and the cron tick each ask once per pass and hand the same answer to the sync) and compares the command (`pfb_dns_proxy_command_listeners()`) with its `listening`, per kind: it removes the served listeners the command does not name, then adds the ones it names that nothing serves, one frame each, each change one line of the pfB log. An unknown list changes nothing and sends nothing. There is no log wait after a change: the gateway applied it before it answered `ok`, so the startup check that follows reads the list and sees it. An address that cannot be assigned yet (EADDRNOTAVAIL: an interface address that was not there yet, worded `Can't assign` by FreeBSD and `Cannot assign` by Linux) is left for a later pass with nothing logged, any other failed bind is logged and skipped, a restart pending or not, and neither restarts anything. A change the gateway does not take (an `error:` reply, including an older gateway's, a hang-up, no control socket, no `socket_sendmsg()`) stops the reconcile with no further frame and restarts the whole pair once; that start binds every address the box can bind, so no restart loop follows. Every cron tick calls the same sync before its confirmation, under the same guards (no update pass running, READY, no package operation); a reason it returns restarts the pair, and the confirmation then judges the new start through `$since`, not the one it replaced. While a restart is pending the rc script may differ in more than addresses: nothing is removed or added live, and a missing listener that binds now is the reason to restart (the tick leaves the marker, since one written during its restart must not be lost: the next update pass restarts once more for it). Nothing changes live for an rc script that names no plain DNS listener (missing, empty or with no command line: a real one always names loopback, so it is unreadable, not a wish to stop serving). A package operation changes nothing live: an address-only change of the rc script is recorded as a pending restart, as any other.
- **The decider-only restart.** `pfb_dns_proxy_decider_restart()` sends four `0xFF` bytes on the gateway's `ctl.sock`, which is now bound
  in every mode (a certificate push to a gateway with no TLS transport answers `error:`). The gateway starts a new decider with the first
  one's argv on a new socketpair and waits up to 60 s for its READY, then makes it the active one, replies `ok`, lets the old one's
  in-flight queries finish (bounded, see `docs/misc/external-process-waits.md`) and closes it. Any error, including an older gateway, which reads the frame as a bad certificate length, leaves the old decider
  active and becomes the whole-pair restart. The respawned decider runs as `unbound` already, so `drop_privileges()` skips its user
  switch. Both deciders hold the DNSBL database until the old one leaves, so `pfb_dns_proxy_decider_restart_fits_ram()` checks memory
  first (issue #3580). The decider is the gateway's one child whose command line names `pfb_dns_proxy.py`, read with its RSS from one
  `ps -axww -o pid= -o ppid= -o rss= -o args=`. `hw.usermem` must be at least twice that RSS plus `PFB_DNS_PROXY_DECIDER_RESTART_HEADROOM`
  (64 MiB): the swap gate's total-RAM basis and headroom. A box short of RAM, or a pid, RSS or `hw.usermem` that cannot be read, gets the
  whole-pair restart, logged with what was measured. The swap's 320 B/entry projection is not reused: a decider measured about 46.5 MiB
  plus 1.02 KiB per entry (235 MiB at 189,643 entries).

Pinned by `DnsProxyUpgradeStopTest` (the stop's walk, run in a sandbox), `DnsProxyKeepRunningTest`, `DnsProxyKeepRunningPkgTest` and
`DnsProxyInstallKeepRunningTest` (deferral, the marker and the per-side decisions), `DnsProxyLiveListenersTest` (the live reconcile of the
update pass and the tick, and every case that restarts instead), `DnsProxyListenerFramesTest` (the frames and the sockets they carry),
`DnsProxyListenerListTest` (the list probe: its request, its replies and the unknown ones), `tests/dns_proxy/test_decider_applied.py` (the code record), the gateway's Go tests (the binary record, the control-socket verbs and the `list` reply in `live_listen_list_linux_test.go`), `tests/dns_proxy/test_gateway_e2e.py` row `E1` (the real PHP probe against the real gateway) and `tests/smoke/test_smoke_dns_proxy.py` (live).

### ADR-08 — IDN homoglyph protection

DNSBL settings carry an **IDN Blocking** mode — Off | All-IDN | Confusable (replaces the old
on/off checkbox; a stored `pfb_idn='on'` maps to All-IDN, byte-identical). Off takes no IDN
action; All-IDN blocks every `xn--` domain (the blunt legacy behaviour); Confusable runs a TR39
mixed-script analyzer that decodes each `xn--` label and blocks only the deceptive cross-script
ones:

- **Catches:** a single label mixing ≥2 of {Latin, Cyrillic, Greek} (all three pairs), e.g.
  `xn--pple-43d` = `аpple` (Cyrillic `а`) → blocked by default (sub-toggle, default-on). Other
  non-restrictive multi-script mixes (e.g. Latin+Armenian/Cherokee/Coptic) → suspicious →
  alerted (opt-in sub-toggle escalates them to block).
- **Does NOT catch (documented limitation):** whole-script confusables (an all-Cyrillic
  look-alike passes restriction analysis) and pure-ASCII typosquats (`g00gle`) — those need a
  confusables + protected-brand table, deliberately out of scope.
- **Legit IDNs untouched:** single-script (incl. all-Latin/Cyrillic/Greek) and Latin+CJK.
  Analysis is per-label, never unioned across the dot, so a legit ASCII/Latin SLD under an IDN
  ccTLD (`example.рф`, `site.中国`) resolves. Decode runs only on `xn--` queries; malformed
  labels are flagged, never crash the resolver.

The analyzer (inlined in `pfb_unbound.py`) resolves each code point's script from the stdlib
`unicodedata.name()` leading token — no shipped Unicode table, no runtime dependency; the script
names are stable across UCD versions for the in-scope scripts, so the FP/TP result holds across
Python 3.11–3.14. Measured on `tests/fixtures/adr08_corpus/`: 0 false positives on the
legitimate set, 6/6 homographs caught. Guards: the `tests/test_adr08_*` suite. See
[`legacy/ADRs/ADR_08_Homoglyph_Protection/`](../../legacy/ADRs/ADR_08_Homoglyph_Protection/).

### ADR-12 — update hooks (PHP/shell, dependency-derived Python)

Admin-VETTED `pre`/`post` **scripts** run once per update pass from
`sync_package_pfblockerng` in `pfblockerng.inc` — `pfb_run_hooks($when, $ctx)` reads enabled
hooks from `installedpackages/pfblockerng/config/0/hooks` (`{script, when, enabled,
description, timeout}`), runs each **as root** via `/usr/bin/timeout … <script>` in list order,
captures output to the pfBlockerNG log, and **non-zero/timeout → log + continue** (a hook can
never abort/stall an update; no enabled hooks ⇒ byte-identical pass). Security model: `script` is
NOT a GUI-typed command — it is a `hook_<when>_*.{sh,py}` file a shell-access admin places in
the dedicated `hooks/` dir (`PFB_HOOK_SCRIPT_DIR`, created at install, separate from the per-feed
`list_scripts/`); the picker/save/runner all gate on the same allow-list
(`pfb_hook_script_valid()`), so a GUI user can only *select* a vetted file, never inject shell.
Shell hooks execute directly through their shebang and still require an executable bit.
Python hooks execute through the dependency-derived versioned interpreter and do not
require an executable bit or shebang (for example `/usr/local/bin/python3.11`); no
unversioned `python3` symlink is assumed.
Admin-only **Update Hooks** settings tab (`www/pfblockerng/pfblockerng_hooks.php`, same WebCfg
priv as the other settings).

Exported env (only these are promised):

- `PFB_WHEN` (`pre`|`post`)
- `PFB_TRIGGER` (`cron`|`update`|`force-reload` — the ADR's `force-update` collapses to `cron`)
- `PFB_POST_INSTALL` (`1` when the run is the install/upgrade resync — the reconfigure right after
  the package is installed/upgraded, else `0`) and `PFB_PRE_UNINSTALL` (`1` when the run is the
  pre-deinstall teardown as the package is uninstalled, else `0`). **Always emitted as `1`/`0`**
  (#695, like `PFB_IP_CHANGED`), on both `pre` and `post`. Published by `pfb_hook_lifecycle_ctx()`
  from `$pfb['hook_lifecycle']` (set by `install.inc` / the pre-deinstall); a normal cron/manual/force
  update sets both to `0`. The pre-deinstall tears pfBlockerNG down (and fires `PFB_PRE_UNINSTALL=1`)
  ONLY on a genuine removal: `pfb_pkg_op_tears_down()` gates on the detected pkg op (#697) — a real
  uninstall and a MAJOR OS upgrade's mass-removal are `pkg delete` → teardown; a package
  upgrade/reinstall / minor in-place update is `pkg install -f` / `pkg upgrade` → SKIP (pfBlockerNG
  stays live, its resync re-applies). A major OS upgrade is reinstalled after reboot, settings kept
  by `keep=on` (the default; `keep=off` wipes config only when the teardown runs — an uninstall or a
  major OS upgrade, not a normal package update). `''` (undetectable op) fails safe to teardown.
- `PFB_PKG_OP` (`install`|`upgrade`|`reinstall`|`delete`, else `''`) — the actual package-manager
  operation, read by `pfb_pkg_operation()` from the pkg/pkg-static ancestor's argv (#697). It both
  gates the pre-deinstall teardown (above) and rides to hooks so a hook can tell a fresh install
  from an upgrade. The parser skips pkg's arg-taking GLOBAL options (`-o -j -c -r -C -R` + long
  forms) that precede the subcommand — pfSense passes `-c`/`-r` during an OS upgrade. `''` on a
  normal cron/manual pass (not run under pkg).
- post-only `PFB_IP_CHANGED`/`PFB_DNSBL_CHANGED` (`0`|`1`, accurate — guard on these)
- `PFB_CHANGED_IP_ALIASES` (post-only, space-separated `pfB_*` IP firewall aliases updated this
  pass) and `PFB_CHANGED_DNSBL_GROUPS` (post-only, space-separated `DNSBL_*` groups updated this
  pass — split from the IP aliases because DNSBL groups are not firewall aliases); both sourced
  from the signal the pass already computes, Reputation-mode-independent, empty on a no-op pass
- `PFB_STATUS` (the sole remaining stable reserved placeholder: always `ok` — do not branch on
  its value)

The `post` hook sees the new DNSBL state live (ADR-10's bounded wait-for-apply runs before the
pass returns). Hooks live in config ⇒ replicate to a CARP/HA secondary and run on whichever node
updates. The **HAProxy recipe** linked from the README is a user-convenience example (an external
gist, not shipped): a `post` hook guarded on `[ "$PFB_IP_CHANGED" -gt 0 ]` that runs
`/usr/local/etc/rc.d/haproxy.sh restart` — the package rc-script's graceful cycle (its stop
signals `SIGUSR1`, HAProxy's soft-stop, which drains in-flight sessions before the fresh process
re-reads the on-disk ACL files). See
[`legacy/ADRs/ADR_12_Update_Hooks/`](../../legacy/ADRs/ADR_12_Update_Hooks/).

### ADR-11 — aggregate ("Uber") aliases live smoke — `tests/smoke/test_smoke_aggregate.py`

`test_smoke_aggregate.py` (marker `smoke`, same ADR-04 harness/`deployed_vm` shape as the hooks
file) drives the opt-in `pfb_agg_types` multi-select end-to-end on a real pf table: none-selected
no-op, Deny builds the table with **no firewall rule** (Native), cross-type non-leakage
(Permit ∉ Deny aggregate), additive `{Deny}`→`{Deny,Permit}`, never-empty `.lst` on an empty
union, teardown on deselect, the DNSBLIP→Deny fold, and the **post-hook freshness** leg (the
`post` hook reads `pfctl -t pfB_Deny_Aggregated_v4 -T show` + its env after a forced feed change
and sees the **new** IP + the alias in `PFB_CHANGED_IP_ALIASES`). Setter `helpers.set_aggregate_types`
(read-back-guarded CSV scalar) + `aggregate_table`/`aggregate_consumer_path`. The membership
decision is unit-pinned off-box in `tests/php/AggregateMemberListTest.php`; HAProxy
referenceability + the GeoIP/suppress content spot-check stay ADR §7 maintainer-manual. The
General-page `pfb_agg_types` render is covered by the ADR-14 Tier-A gate (next section).

### ADR-40 — content-addressed alias-table reload gating + forward-delta apply

**Reload gate (ADR-40 Phase 3).** Alias tables are reloaded iff their **final membership set**
changed — not iff a member feed was re-fetched. On each pass `pfb_alias_set_different()` compares
the freshly computed canonical set (post-suppression, post-dedup, `LC_ALL=C sort -u`) against the
last-applied mirror `/var/db/aliastables/pfB_<Alias>_v{4,6}.txt` (the update pass's canonical write, its GeoIP copies and the Alerts Permit add publish through `pfb_stage_publish()`, a staged file in the mirror's directory renamed into place, so a reader never sees a partial set; a canonical mirror that could not be written does not queue its alias for reload, while a failed GeoIP copy still queues a full replace from the mirror that remains and drops its `.orig` baseline so the next pass publishes again; GeoIP data not saved whole into the deny folder (a short write) is not copied, nor replaced by the "no unique IPs" placeholder, so the mirror keeps the last good set, and its baseline is dropped the same way; the boot archive restore and pfSense's own urltable rewrite still write in place). Only aliases whose set
actually changed enter `$pfb_alias_lists` and trigger a reload. `PFB_CHANGED_IP_ALIASES` is
driven by this content-diff set — signal-only, no forced `filter_configure()` (same precedent
as #517/#519's ip_unlock path, which applies a real `-T replace` and signals the change without
triggering a rule reload). The empty-mirror case (first load / alias reset) treats the set as
changed (missing mirror → always reload). `filter_configure()` fires for firewall *rule* changes and
for a pass that adds a `pfB_` alias to config.xml: pfSense leaves every rule that names a missing
alias out of the loaded ruleset, and a user's rule over it is no pfB rule change (#5413). On a rule
change the pass first removes loaded `pfB_` tables, but only those whose alias is neither registered
nor named by a filter rule (#5412).

**Forward-delta apply (ADR-40 Phase 4).** For a changed alias table, pfBlockerNG applies the
diff as `pfctl -t <t> -T add -f <adds>` then `-T delete -f <dels>` (lock-hold O(churn) rather
than O(table)), falling back to atomic `pfctl -T replace` when the churn ratio ≥
`PFB_DELTA_CHURN_THRESHOLD` (0.05), when `pfb_alias_delta_mode='replace'` is forced, or on the
boot/enable-disable path, or, in every mode, when a delete is pending and a zero-padded prefix
length (`/024`, `/032`) sits in the delete or the desired set (pf may read the padding as octal, so the
delete could hit the wrong entry). In all cases the **end-state invariant** holds: the networks `pfctl -t <t> -T show` holds are
the canonical desired set's, as after a full replace; a respelled entry may keep its previous text until a replace.
Both IP sanitizers write a zero-padded prefix length without the padding. pf keys
an entry by network and prefix, so the delta compares deletes by `pfb_pf_table_key()` and never
deletes an entry that the desired set still lists under another spelling.

**Config fields** (both registered in `PfbConfig` / `pfb_cfg_registry()`; IP Settings page):

| Key | Type | Default | Notes |
| --- | ---- | ------- | ----- |
| `pfb_alias_delta_mode` | `alias_delta_mode` | `'auto'` † | `PfbAliasDeltaMode` enum: `auto`/`delta`/`replace` |
| `pfb_alias_delta_batch` | `plain` | `'512'` | Chunk size for `-T add`/`-T delete`; clamped to \[64, 4096\] |

† New-install default. An already-configured install is **grandfathered to `'replace'`** (the
pre-ADR-40 full `-T replace`) by the registry entry's `grandfather => [PFB_GF_ABSENT => 'replace']`
map, applied once by `pfb_registry_pass()` at install/upgrade (issue #1921), so an upgrade
preserves the operator's prior apply path instead of silently switching to delta; only a
brand-new install takes the `'auto'` absent-default. A present key short-circuits the map, so
an explicit operator choice (incl. an explicit `'auto'`) is never overridden.

**Cross-list correctness.** When dedup (`enable_dup`) or reputation is active, a feed-A change
that shifts sibling table B's effective membership (through the shared `masterfile` dedup path)
causes B's desired set to be recomputed and diffed this pass, so B reloads when its membership
actually changed. This closes the §1.2(1) eventual-consistency gap from the old feed-fetch model
(where B would defer until a Force Reload). The hybrid-scope guard (`pfb_cross_list_scope()`)
enables the all-aliases recompute only when a cross-list feature is active; with both off, a
single-feed change remains surgical (only that feed's table).

**Smoke coverage** (`tests/smoke/test_smoke_adr40.py`, marker `smoke`, dispatch-only):

- Idempotence (P3): second update over unchanged feed → `PFB_CHANGED_IP_ALIASES=''`; pf table
  unchanged.
- Surgical reload on content change (P3): feed updated → alias in `PFB_CHANGED_IP_ALIASES`; pf
  table reflects new set; old IP absent.
- Delta apply, small churn (P4, mode=delta): one-IP swap → end-state contains only new IP;
  `PFB_CHANGED_IP_ALIASES` fires.
- Replace-mode override (P4, mode=replace): same one-IP swap → end-state also correct; proves
  delta and replace are equivalent (same `pfctl -T show` membership).

Cross-list dedup/reputation and multi-million-entry data-plane latency are deferred to the
maintainer manual-smoke checklist (ADR-40 §7) — the `enable_dup`/`enable_drep` toggles need
additional harness helpers not yet in the fixture set, and real lock-hold measurement requires
live traffic on production hardware.

Issue #3125 adds a package-upgrade restart signal alongside the feed passes: at init the
python module fingerprints the staged shipped files (`pfb_unbound.py` + `pfb_dnsbl_regex_rules.py`,
md5 concat (ADR-42)) into the `pfb_py_module.applied` marker, and `pfb_unbound_python('enabled')`
restarts the Resolver iff that marker drifts from the shipped files' fingerprint.

---

## DNSBL sinkhole VIP (ADR-13)

A DNSBL "VIP" block sinks the queried name to a **sinkhole Virtual IP** that the DNSBL web server
(lighttpd) listens on. The WebServer/VIP response is deprecated but still works. Its DNSBL Webserver Configuration
section is collapsed by default; expand its heading or use Expand all to access the unchanged controls. The VIP must exist
only while there is VIP demand (see *VIP demand* below); `pfb_validate_vips()` force-disables DNSBL
only when that demand exists and the VIP is missing or invalid.
A stored VIP id that no longer exists in Firewall > Virtual IPs (for example after the VIP is deleted and re-created) fails validation with `IPv4/IPv6 VIP <id> no longer exists in Firewall > Virtual IPs`, and the DNSBL page warns in manual mode until the VIP is re-selected (#3456).

**Create VIPs automatically** (`pfb_dnsvip_auto`, default off): when set, pfBlockerNG owns the
sinkhole VIP(s) end-to-end — no manual Firewall > Virtual IPs entry.

- **Address scheme.** A fixed ordered candidate list from `pfb_dnsbl_vip_candidates()` — v4
  `172.16.53.53`, `192.168.53.53`, `10.53.53.53` (least-used RFC1918 range first); v6 the single
  ULA `fd00:53:53:53:53:53:53:53`. The picker takes the first that overlaps no existing VIP or
  configured subnet, and returns null on conflict for the user to resolve. This superseded both the
  original sweep pool and the #487 interim pool (ADR-13 Amendment #473); `DnsblVipCandidatesTest`
  pins the list.
- **Ownership marker.** Auto-created VIPs carry the description `pfB_AUTO_VIP_v4` /
  `pfB_AUTO_VIP_v6`; only VIPs with that exact marker are ever managed or removed — a
  manually-created VIP is never touched.
- **Lifecycle.** Created when DNSBL is enabled (`pfb_create_dnsbl('enabled')`), removed when DNSBL
  or pfBlockerNG is disabled (incl. uninstall). The setting and the stored address survive
  disable/re-enable; the VIP is re-created on the next enable pass.
- **Range full.** If the flag is on and the candidate range later fills, the checkbox renders
  disabled+unchecked with a warning while `pfb_dnsvip_auto` stays `on` until the next save; the
  lifecycle manager no-ops safely (logs, leaves config untouched).
- **IPv6.** When the resolver listens on IPv6, AAAA blocks should sink to a v6 VIP. Auto mode
  provisions the ULA candidate `fd00:53:53:53:53:53:53:53`; manual mode is recommended-but-not-required — with no v6 VIP,
  pfBlockerNG logs a non-blocking warning and keeps running on IPv4 (AAAA simply not sinkholed),
  never force-disabling DNSBL.
- **HA/CARP.** The chosen address syncs as policy `pfb_dnsvip_auto4/6`; the ids, `pfb_dnsvip_auto` and the
  interface stay local. A receiver (a node holding an accepted policy digest, #3453) creates its own IP-Alias
  VIP at the synced address and moves a marked VIP found elsewhere. When the address is not free it removes that
  VIP and creates none; when the delete guard keeps it, it stays. Either way the receiver logs the cause and
  records the Sync finding. With no synced address it picks its own. Any other node (never received policy, or
  its Sync page saved since) picks as before, publishes its address and clears it once it stops managing that
  family. VIP demand inputs are policy, so a primary without demand leaves its receiver without the VIP too.
  No CARP-type VIPs. Conflict facts are scoped to the current apply pass: a no-demand generation hold keeps
  serving resources without replaying an earlier provisioning refusal.

See [`legacy/ADRs/ADR_13_Auto_DNSBL_VIP/`](../../legacy/ADRs/ADR_13_Auto_DNSBL_VIP/).

### VIP demand (issue #3539)

The VIP, lighttpd, its NAT redirect and certificate, and the managed (auto) VIP run only while there is **VIP demand**: an effective DNSBL block that answers with the VIP response. This refines the Lifecycle bullet above, which applies only with demand.

- **Predicate.** `pfb_dnsbl_vip_demand()` is TRUE when a DNSBL group that would deny (not Disabled or Permit, with a blocking row whose normalized header is usable, or custom entries), the Blacklist category (enabled, with a selected provider item carrying a category selection), or an enabled built-in block (regex, IDN, TLD Allow, TLD Blacklist, while the global mechanism is the VIP) resolves to the VIP response. Comment-only or blank TLD Blacklists, and TLD Allow with no selected bucket (as the Python INI writer treats it), do not create demand. Permit-only, disabled or empty groups never create demand, and HSTS mode never removes it. Stored as `$pfb['dnsbl_vip_demand']`.
- **Validation.** The VIP checks (force-disable, notice, IPv6 warning) run only with demand. Without it DNSBL stays On and `dnsbl_vip_disabled` is FALSE.
- **Without demand.** `pfb_create_dnsbl()` strips the DNSBL NAT rules, removes the lighttpd conf and the certificate, and stops `pfb_dnsbl`. `pfb_manage_dnsbl_vip()` runs only its guarded delete path, so only an auto VIP carrying its marker and address is removed. A manual VIP is never touched.
- **Start gate.** The lighttpd conf is the marker apply writes. `pfb_dnsbl_service()` starts lighttpd only when it exists, so every start path (Status > Services, boot, install, restart) is gated. Boot/install resync tears down leftover conf, certificate, NAT and marked auto-VIP when the package, DNSBL or Resolver is off.
- **Generation hand-off.** While DNSBL is enabled and there is no demand, the last published generation may still answer with the VIP. Apply keeps the VIP, NAT, lighttpd, port alias and floating rules when the conf exists, or when `pfb_py_vip` is `1` and the VIP address and both ports are set. Each successful publication records in `pfb_py_vip` (`$pfb['unbound_py_vip']`) whether its generation answers with the VIP (`1`) or not (`0`). Any pass, publishing or not, releases the hold after the reload once that record is `0` and `pfb_dnsbl_converged()` holds. A failed publication leaves the previous record, and a missing record keeps holding while the conf exists. pfSense empties `/var/etc` at each boot, so the pass after a boot writes the conf and the certificate again; `config.xml`, VIP and NAT stay as they are. While held, `pfb_dnsbl_web_hold()` makes a missing file and starts a web server that does not run, for example after an update of the package. A running server is restarted only when both files exist, since the rc script ends it before it looks for the conf. A boot pass that ends early, for example on a lock, writes no files; the next pass does.
- **Ports.** The DNSBL page requires the web server ports only with demand; a port that is given must still be valid, and an empty port saves as the 8081/8443 default. The VIP floating rules and `pfB_DNSBL_Ports` alias remain while demand or the generation hold serves the VIP.
- **Junk tokens.** An unknown mechanism token falls back to `disabled_log` (Null Blocking, logging), never to the VIP.
- **Blacklist.** `blacklist_logging` is projected through the shared resolver. Absent means `default` (follow the global mechanism). `''` or explicit `enabled` means the VIP. Junk means `disabled_log`.

## IP dedup + reputation: batch recompute (issue #1084)

The incremental per-feed `duplicate()`/`reputation_dmax()` masterfile-surgery pass is retired.
`pfblockerng.sh recompute` (`pfb_recompute()`) does one deterministic pass **per family**
(`v4`/`v6`) over pristine per-feed snapshots, owning cross-feed dedup and v4 dMax/pMax
reputation for every caller `pfb_ip_recompute_matrix()` (`pfblockerng.inc`) routes through it.
`reputation_pmax()`/`remove()`/`process255()`/`closingprocess()` are untouched and still run
their own paths where the matrix doesn't route through recompute.

`sync_package_pfblockerng()` also exports `PFB_IP_PLACEHOLDER` and `PFB_REENTRY_TIMEOUT`
once per pass (issue #3140), so each `pfblockerng.sh` invocation's init prefers the
environment over re-reading config.xml via `read_xml_tag.sh` — the reader stays the
fallback for boot-time and hand-run invocations.

**Snapshot store + memberlist contract.** Each v4-Deny feed's post-`_255`/`_agg`/`_rep`
preprocessed output is persisted to `$pfb['snapdir']` as `<header>.snap`
(`pfb_ip_recompute_write_snapshot()`), alongside the `.aggcount` original-count sidecar
`closingprocess()` sums. `recompute`'s memberlist argument lists these snapshot paths, one per
line, in **priority order** — the alias is derived by stripping the directory then everything
from the first `.` onward, and an alias absent from the list is treated as removed (its
masterfile rows and deny file are not carried forward).

**Directions.** Each Deny list blocks `both` (Deny Both), `in` (Deny Inbound), `out` (Deny Outbound), or
`alias:<alias>` (Alias Deny). One list covers another when the scopes are equal, or when it is `both` and the
other is `in` or `out`. A row leaves a list only when one earlier list that covers it keeps the row. The member
list is `<snapshot path> <scope>`; a line with no scope, or a missing file, is `both`. Each list is pruned
against its own scope's set, which holds the kept rows of the lists that cover that scope. When dMax or pMax
puts a /24 in the place of rows, a list that had some of them gives them up and gets the /24, unless a list that
already got it covers it; then it only gives them up, or keeps them when that list is of an earlier kind (feeds,
then resolved, then typed Custom Lists). With De-Duplication on and more than one scope, a row a later list also
holds counts for the first only. The closing report names a repeat when one scope reaches two lists. In the
family load a table keeps an entry for a short table, unless both have a scope and neither covers the other. A
rule narrowed in the advanced settings still stands in for the others.

**Invocation matrix** (`pfb_ip_recompute_matrix()`), gated on the feed-changed trigger
(`$pfb['repcheck'] && !$pfb['save'] && $pfb['enable'] == 'on'` — a quiet pass, e.g. a
DNSBL-only tick, invokes no recompute unless a family's settings record differs).
`$pfb['repcheck']` also flips TRUE on a pure IPv4/IPv6 Deny-list priority reorder
(issue #1173, `pfb_ip_recompute_order_changed()`:
the would-be memberlist compared against the one the last recompute pass wrote), scoped to
`pfb_cross_list_scope()` and, for v6, to dedup-on — so a reorder-only save is picked up by
the next real pass instead of waiting for an unrelated feed change:

| `enable_dup` | reputation (`drep`/`prep`) | invocation |
| --- | --- | --- |
| on | any | full: v4 + v6, cumulative dedup, masterfile/mastercat rebuilt |
| off | on | v4-only passthrough (overlaps retained, no masterfile — parity with today's dedup-off double-counting) |
| off | off | not invoked — parse output stands, unless that family's settings record differs |

Each finished recompute writes `snapshot/recompute_<family>.state`: the words `dedup` and, for
IPv4, `dmax`, then `end`. The next Update runs one pass under the settings that are on now for
each family whose record differs, with no feed change, and a pass that stops is repeated because
the record keeps the previous words until every list is published. A missing record, or one that
does not end in `end`, counts as both, so the next Update gives those rows back whatever is on
now. Before that pass the Update names every alias, and clears the names when it loads the
tables; one that ends after the record is closed leaves them for the next Update.
De-Duplication off does not add a family whose record already matches; pMax still
follows only `pmax.held` / `pmax.applied`.

Both `drep` and `prep` on is a tie-break: recompute applies dMax, then the caller execs the
legacy `reputation_pmax()` over the emitted deny files unmodified (`legacy_pmax_followup`).

**Direct vs offender-subset paths.** Offender detection is a hashmap count straight over the
owned files (no sort). An empty actionmap (no offenders, repmode off, or GeoIP unavailable)
takes the **direct path** — each owned file is blank-filtered and per-alias sorted straight
into its `.txt.new` sibling. A non-empty actionmap takes the **offender-subset path** — only
offender-/24 rows are diverted into one small tagged set, windowed by a priority-attribution
awk after one small sort, and reinjected into their owners' keep sets before the same per-alias
emit runs. Reputation cost scales with offender rows, not class size.

**Masterfile is a regenerated per-family artifact.** `masterfile.new` is pre-seeded with the
live masterfile minus this pass's family-suffixed rows (a sibling family's rows survive
untouched), then every owned alias's surviving rows are appended — never patched in place.

**Full containment only (issue #3606).** Stage A prunes a later feed's row only when one
earlier row of a list that covers it, at least as wide (prefix <= the row's own), contains it.
`grepcidr` 2.0 judges an input row by its address alone and scans only the address families
its patterns name, so `pfb_cidr_dedup()` groups the snapshot's rows by family and prefix and
runs `grepcidr -vf` once per group against just the qualifying patterns (the cumulative file
itself when every same-family pattern qualifies); a group whose family has patterns but none
wide enough is kept as is, and rows of a family no pattern names are dropped as before. A
partially covered row therefore stays in the lower-priority feed: the overlap is retained, no
coverage is lost. Row order, repeats and an unterminated last line come out exactly as one
`grepcidr -vf` call would leave them; a snapshot with no row wider than a host skips the
grouping and gets that one call unchanged.

**Ownership = config priority order.** A row's owning alias is decided by memberlist order
(`pfb_ip_recompute_family_headers()`, following `$pfb['existing']['deny']`'s config order) —
a deliberate delta from the old `duplicate()` accretion, where ownership fell out of whichever
feed's per-run dispatch call happened to run (and therefore land in the masterfile) first.

**v6 joins dedup**, unlike the old incremental path (which only `duplicate()`'d v4):
`recompute` is invoked for v6 when `enable_dup` is on (the "full" row above) and when its
settings record differs. v6 has no reputation to trigger it on its own. v6 never runs
reputation (v4-only): when invoked it always takes the direct path.

**Upgrade seeding fallback.** A header with no snapshot yet (a pre-#1084 install, or a header
never recomputed on this box) seeds one from the live deny `.txt`
(`pfb_ip_recompute_seed_snapshot()`) so an existing alias survives its first post-upgrade pass
instead of vanishing from the memberlist. A failed seed copy is logged, never silent.

**GeoIP-outage keep-previous.** If `mmdblookup`/the GeoIP database is unavailable mid-pass,
dMax's offender classification bails (rides the direct path, no reputation applied) and the
swap's finish arm **keeps every previous match artifact untouched** rather than reconciling a
missing `.new` sibling away as "no match this pass" — that reconcile is only safe when GeoIP
actually ran. A dropped GeoIP feed cannot silently erase yesterday's match files.

**Match-mode multi-alias emission (a deliberate delta).** `ccblack=match` writes
`pfB_Match_Rep_<alias>.txt` (under `matchdir/generated` — issue #1250) for **every** member
alias sharing an offender `/24` window, not just one.
The old `reputation_dmax()` wrote only the first alias in glob order (whichever the filesystem
happened to enumerate first); the recompute window pass iterates every alias present in that
window's `winaliases` set, so a shared offender is now visible to every alias whose rows are in
it — more complete match coverage, not a bug.

**Suppression re-applies whenever recompute ran.** Recompute rewrites every family alias's deny
file whenever it runs at all — including one resurrected only because a sibling alias's feed
changed. The suppression pass and the closing report both key off "recompute ran this family
this pass" (`$pfb_recompute_ran_v4`/`$pfb_recompute_ran_v6`), not "this alias's own feed
changed", so a quiet alias whose content was rewritten by a sibling's trigger still gets
suppression/reporting applied to it.

**Per-feed update-log stats table (issue #1174).** After a successful swap,
`pfb_recompute_render_stats()` renders the pass's own `.counts` artifact as a per-feed
Alias/Original/Final table on stdout (the caller's `{$elog}` pipes it into the update log),
restoring the table the retired `duplicate()` printed. Original comes from the same-pass
`.aggcount` sidecar (falling back to the `.orig` row count, then `?`); the legacy Master
column is retired — recompute appends deny rows to the masterfile verbatim, so Master always
equals Final. Like the legacy table, the numbers are pre-suppression; `closingprocess()`
keeps its own post-suppression re-reads and never consumes `.counts`.

**Both dRep and pRep on: the execution order flipped.** The old incremental path ran pMax's
`exec` first, then dMax's — the reverse of recompute's order: recompute applies dMax to every
family alias first (inside its own `pfb_recompute()` pass), and the legacy pMax `exec` runs
**afterward**, over recompute's already-collapsed deny files. Observable consequence: an offender
window dMax already collapsed to one `/24` is not something pMax discovers again the old way (it
now inherits recompute's collapse instead of independently re-detecting the same offender).

**Swap is a checked sequence, not an atomic batch.** Every recompute artifact's `.new` sibling is
moved into place with its own rc-checked `mv`, in sequence — never one atomic-looking group. A
stage failure *before* the swap starts cleans up every `.new` sibling this pass wrote and aborts
cleanly; a `mv` failure *within* the swap itself cannot be rolled back (earlier moves in that same
sequence may already be live), so it only logs the failing artifact and aborts further swapping —
the family can be left mixed until the next successful pass.

---

## Web UI test tiers (ADR-14) — `tests/smoke/ui/`

The Web-UI suite **reuses** the smoke `smoke_vm` fixture + `helpers.py` (no separate harness)
to drive the live webConfigurator. It is off the default `pytest` like the rest of
`tests/smoke/`. Three tiers, each its own pytest marker:

- **Tier A — `ui_render`** (cheap/hermetic, the **PR gate**): authenticated-HTTP GET of every
  pfBlockerNG page → 200, body free of `Fatal error`/`Parse error`/`Warning`/`Notice`/`Uncaught`,
  a page-specific marker present, **and** no new on-box `php_error.log` diagnostic in a
  **gated class** from a pfBlockerNG file. **Never HTTP 200 alone** — body + marker +
  `php_error.log` is the oracle.

  The guest runs a true `E_ALL` (#1218) — deliberately above every level pfSense ships, since
  `rc.php_ini_setup` gives RELEASE `E_ERROR | E_PARSE` and even dev builds
  `E_ALL ^ (E_WARNING | E_NOTICE | E_DEPRECATED)`, so upstream's own maintainer-facing level
  cannot show an `Undefined array key`. The raise is confined to the disposable smoke guest;
  no shipped file changes.

  What gates is scoped twice. By **originating file**: pfSense-core diagnostics land in the
  same log and never gate (`gating_log_lines`). And by **class**: the defect-smelling ones —
  `Undefined variable`, null passed to a string parameter (deprecated in 8.1, a **TypeError in
  PHP 9**), array-offset-on-null, optional-parameter order — plus the fatal/parse/recoverable/strict levels. The
  endemic `Undefined array key` class is **reported, not gated**: it is emitted at 469 distinct sites, so freezing them all would buy a gate whose next instance is
  indistinguishable from the ones already forgiven. #1712 burns that class down; when it hits
  zero, delete `ENDEMIC_MESSAGE_PREFIXES` and it gates like the rest.

  Pre-existing gated-class sites live in `tests/smoke/ui/php_diagnostic_baseline.txt` (33
  entries, keyed `file|level|message` with no line numbers so edits don't resurrect them). The
  list may only SHRINK: fix the site and delete its line in the same commit — the sweep goes
  red if the diagnostic is still emitted, which is the deletion's own proof. A full sweep also
  reports entries it never observed as removal candidates. Never re-mask a class in
  `helpers.STRICT_PHP_ERROR_REPORTING` to quiet a noisy log — that blinds the gate for our
  code too; scope it in the guard.
- **Tier B — `ui_e2e`** (daily/on-demand): CSRF-POST flows asserting the **effective**
  `config.xml`/`pfctl`/unbound state via `helpers.config_get`, not the HTTP response.
- **Tier B — `ui_browser`** (daily/on-demand): headless Playwright/Chromium reusing the auth
  session (injected `PHPSESSID` cookie — **no second login**), exercising the JS-only UX and
  capturing per-page screenshots. Needs the separately-downloaded Chromium binary
  (`python -m playwright install chromium`); module-level `importorskip` SKIPs cleanly without it.

Run a tier against a smoke VM exactly like the smoke suite — re-enable the package and select
the marker (`SMOKE_ADMIN_PASSWORD` must be set; if unset the UI fixtures FAIL everywhere — CI and
local alike — so a missing secret can't pass the tier by skipping it):

```sh
python -m pytest tests/smoke/ui -m ui_render --override-ini="addopts="
```

The reusable `ui-tests.yml` (`workflow_call` + `workflow_dispatch` + daily `schedule`) is
matrix-parametric on image-ref/version and tier-selectable, **one GH job per (tier × version)**
(`fail-fast: false` → "Re-run failed jobs" re-runs only a flaky leg). Tier A gates PHP/JS PRs
(folded into "All tests passed"); Tier B is schedule/dispatch only (non-PR-blocking);
`release.yml` `needs:` the full suite (`tier: all`, the `ui-suite` job) before publishing, each
leg re-runnable in isolation. The version axis is read from the ci-metadata CI
matrix (the `read-version-matrix` action — the same source `smoke.yml` fans out over), so the
tiers run across every `ci:true` leg (CE + Plus); adding a version is a ci-metadata matrix
change, not a workflow edit (IMAGE_RUNBOOK).
Diagnostics (screenshots + VM logs + smoke snapshot) upload `if: always()` as
`ui-diagnostics-<tier>-<variant>-<version>` (variant = ce/plus, e.g. `ui-diagnostics-browser-ce-2.8`).
The §7 browser reliability numbers are **CI-pending**; the
browser leg has a one-line demote/drop switch (drop `browser` from `DEFAULT_SCHEDULE_TIERS` +
run release `ui-suite` as `tier: functional`). Full design: `legacy/ADRs/ADR_14_UI_UX_Testing/`.

**Selective dispatch (ADR-14 + smoke).** A bare `gh workflow run ui-tests.yml` (and
`smoke.yml`) defaults to **`scope=impacted`**: the **min CE leg only** plus, with no `-f
pytest_filter`, the test modules **changed vs `origin/devel`** (auto-derived by
`scripts/impacted-tests.sh` from the `prepare`/`gen` step). `-f pytest_filter="..."` **overrides** the
auto-derivation — pass it for the tests covering changed *non-test* code, which a live-VM suite
can't map automatically. `-f scope=full` restores the every-ci:true-leg whole-tier run.
`schedule`, `workflow_call` (`test.yml` Tier-A gate, `release.yml` `tier: all`), and
`version-tracker.yml`'s post-bump dispatch (which now passes `scope=full`) all stay **full** —
only a bare `workflow_dispatch` is lean. Local runs are pytest-native: pass `--filter`/`-m`
through (`scripts/local-smoke.sh` forwards them — `--filter` becomes pytest `-k` — and treats `-m smoke` as a default).

**Module sharding (#797).** Orthogonal to selective dispatch (which narrows *which* tests run),
sharding splits an already-selected, full-marker run across N parallel workers. CI's `smoke.yml`
takes a `shards` input (default 3): a CE leg with the default `smoke` marker and no `-k` filter
expands into `shards` matrix entries (`resolve-legs.sh legs`), each running one shard's slice —
module-level, or test-level for an oversized module (issue #855's hybrid split, below); Plus legs
shard exactly like CE — same `shards` count and defaults (issue #856 validated same-identity
parallel Plus boots under the single `SMOKE_PLUS_*` identity — run 28749104142: both shards green,
no license errors); the count is
clamped to the leg's `test_*.py` module count; and a filtered (`pytest_filter` set) or
non-`smoke`-marker leg collapses to 1 shard — the same empty-slice hazard `local-smoke.sh --shards`
guards against (an N-way split can leave a shard with zero matching tests). The residual case — a
plain `smoke`-marker slice made up entirely of repo/reboot-only modules, first reachable around
`shards=20` with today's marker density — is absorbed at the mechanism layer: under
`--shard-total` > 1, `run-smoke.sh` maps pytest exit 5 ("no tests ran") to success as a partition
artifact (the shard union is still the whole run); every other non-zero rc stays fatal, and
unsharded runs keep exit 5 fatal. Locally, `scripts/local-smoke.sh --shards N` leases N boxes
concurrently, one shard each. Both paths are the same mechanism by construction, not a parity
re-implementation: `scripts/run-smoke.sh --shard I --shard-total N` hands its `--paths` dir to
`scripts/shard-modules.sh` over the dir's direct-child `test_*.py` modules (see "Duration-balanced
module sharding (#816)" and "Hybrid test-level split (#855)" below) and splices the resulting
slice in as the leftmost pytest args; `smoke-on-box.sh` forwards `--shard`/`--shard-total`
unchanged and independently refuses N>1 for any non-`smoke` marker, including the UI tier (a
small, non-module-fungible suite that always runs as one unit). Diagnostics stay per-shard: CI
names each leg's artifacts `smoke-diagnostics-<image_name>-<pfsense_version>-s<I>` and
`pfBlockerNG-pkg-<image_name>-<pfsense_version>-s<I>` (`pfBlockerNG-deppkgs-…` likewise; two shards
of one leg each build their own `.pkg` — a shared cross-shard build is a deferred optimisation);
local runs get one log file per shard under the `--shards` run's kept log dir.

**Duration-balanced module sharding (#816).** `shard-modules.sh` splits by measured LOAD, not
blind position, when it can: if `<test-dir>/module-durations.txt` exists it assigns modules by
greedy LPT (longest processing time first) — order the dir's modules by table weight DESC then
path/nodeid ASC under `LC_ALL=C`, and place each in turn into the currently least-loaded shard
(ties break to the lowest shard index) — else it falls back to the original deterministic
round-robin (the fallback `tests/smoke/ui/` and any table-less dir still rides). A module missing
from the table, or carrying a row `<= 0`, is clamped to a 0.01s epsilon weight rather than 0 — the
minimum every module needs so it always adds load, which is what keeps the first
`min(module-count, shard-total)` LPT assignments landing on that many *distinct* shards (same
empty-shard condition as round-robin: only reachable when module-count < shard-total). A stale
table row for a module no longer in the dir is simply never looked up — harmless. The table has
TWO row granularities (issue #855): a module-BASENAME sum row (`<module> <seconds>`) and one
per-test row (`<module>::<test> <seconds>`); `scripts/shard-modules.sh` reads the per-test rows to
decide the hybrid split below. Generated by `scripts/module-durations.sh` from pytest
`--durations=0` CI logs (sum setup+call+teardown at both granularities); regenerate via
`scripts/module-durations.sh <shard-log>... > tests/smoke/module-durations.txt`, feeding the
DISJOINT CE shard logs of exactly ONE leg-version's full run — never a Plus leg (it re-runs the
whole suite, so it is not disjoint and double-counts every test) or a repeated/mixed log.

**Hybrid test-level split for oversized modules (#855).** A module whose table weight exceeds the
per-shard target (`total-weight / shard-total`) AND carries per-test rows is split at TEST
granularity instead of riding whole on one shard (a module lacking per-test rows, or a table-less
dir, still rides whole). The shard with that module's largest summed test weight becomes its
CARRIER: it gets the module's path plus a `--deselect <nodeid>` pair per test assigned elsewhere;
every other shard holding some of its tests gets plain node-ID lines. Because pytest's
`--deselect` matches by nodeid PREFIX (not exact equality), a naive deselect can also strip an
unrelated LONGER sibling id (e.g. `test_cron_detects_changed_local_feed` is a literal prefix of
`..._same_second`) — a prefix-safety fixpoint promotes any such sibling onto the shorter test's
shard before printing. Two residual gaps this can't close, both requiring a stale/incomplete
**committed** table: a test added after the last regen whose id string-extends an off-carrier
known id still runs on no shard (the carrier's deselect strips it too), and a renamed/removed
test's stale row becomes a bare nonexistent node-id arg (pytest exit 4). `tests/test_shard_union.py`
carries a committed-table drift gate for both cases — run it after any table regen or before
adding a test to an oversized module. Both assignment modes are deterministic (same inputs ->
byte-identical output) and end by printing the requested shard's assigned lines — module paths,
bare node IDs, and `--deselect`/node-ID pairs — sorted `LC_ALL=C`, a `--deselect` line always
immediately followed by its node-ID value.

**CI as parallel dispatch (ADR-47 P5).** Workflows are thin dispatch wrappers; all step logic
lives in shared scripts that run identically locally and in CI:

- `scripts/resolve-legs.sh` — seven subcommands covering the inline blocks previously
  repeated across `smoke.yml`, `smoke-single.yml`, and `ui-tests.yml`:
  `legs` (scope ladder + THREE-WAY jq + filter derivation), `image-ref`, `digest`,
  `pull`, `exact-image-name`, `vm-identity`, `scrub`. `legs` prints the resolved JSON to
  stdout for same-step capture and also writes `scope=`, `ci_matrix=`, `pytest_filter=`
  to `$GITHUB_OUTPUT` for cross-step consumption.
- `scripts/lib/git-env-scrub.sh` — sourceable POSIX-sh lib exporting `pfb_scrub_git_env()`,
  which unsets the six GIT_\* vars that the pre-commit hook exports and that corrupt
  git operations in child processes. Sourced at entry by every production script and
  aliased as `scrub_git_env()` in `tests/shell/spec_helper.sh` for the spec suite.
- `scripts/git-env-scrub-guard.sh` — meta-assertion guard enforcing the discipline:
  (1) no raw `unset GIT_DIR` outside the lib; (2) every spec that calls `git` must
  call `scrub_git_env`. Run as part of `scripts/parity-guard.sh`'s sibling checks.
- `scripts/parity-guard.sh` — extended with Rule 4 (direct `python[3] -m pytest
  tests/smoke` bypass) and Rule 5 (inline-derived arg to `run-smoke.sh`). Runs clean
  on the actual `.github/workflows/` directory (`sh scripts/parity-guard.sh .github/workflows`).

---

## Category list reorder UX (ADR-63)

Both category pages reorder rows with **one shared client-side component**
(`pfb_reorder_init` / `pfb_reorder_read_order` in `pfBlockerNG.js`): drag
(jQuery-UI `.sortable()`) **plus** anchor-click (a per-row checkbox + a
`type="button"` anchor; click = move checked rows before it, shift-click = after —
mirroring core `firewall_rules.php`'s UX). Staging is client-side; nothing persists
until the page's normal Save. `system/webgui/roworderdragging` is reused **read-only**
(`config_path_enabled()`) — set ⇒ anchor-click only, no `.sortable()` init. The
component injects a one-time `<style>` lifting `.pfb-reorder-ctl` into its own paint
layer (`position:relative; z-index`) so the injected control stays clickable inside
`category_edit.php`'s float-based `Form_Group` rows (it was otherwise painted behind
the page container and unclickable — a real touch/mobile failure, #1147).

**Two different persistence shapes feed it — deliberate, each page's own:**

- **`pfblockerng_category.php`** (the Summary list): the component's order-read helper
  emits the `ids[]=rN&…` wire format (byte-identical to jQuery-UI
  `sortable('serialize')`, but works when `.sortable()` was never initialised), Saved
  in one AJAX POST to the page's **existing, byte-unchanged** `ids[]` server handler.
- **`pfblockerng_category_edit.php`** (a category's member rows): rows are
  `Form_Group.repeatable` divs. After every staged move `onAfterMove` calls core
  `renumber()` (already load-bearing here for client-side delete) + refreshes the
  visible row-number gutter, so field names stay positional `0..N-1` in DOM order; the
  page's **existing, byte-unchanged** per-field save loop persists that order on the
  normal Save. There is **no `ids[]` concept on this page** — a staged reorder composes
  with core `add_row()`/`delete_row()` by construction (ADR-63 §1.3).

**Retired by ADR-63 (grep landing pad for a future reader):** the old
`pfblockerng_category_edit.php` full-page-POST-per-move mechanism — `$Lmove`, `$Xmove`,
`$pre` (server-side placement math, which carried the live #1145 multi-row bug plus
issue #1149), the `$disable_move` flag, and the `move_anchor` checkbox + `type="submit"`
anchor UI — is **deleted**, not re-fixed. Retiring its array-reject-loop exemption
restored the full #1106 array-field guard. `pfblockerng_category.php`'s `ids[]`
hostile-order validation gap is **deliberately out of ADR-63 scope** (issue #1152); its
GeoIP order-persist was a silent no-op, resolved by issue #1201 (2026-07-12) by disallowing
reorder on the GeoIP tab — `category.php` drops the row `class="sortable"` marker for
`gtype == 'geoip'`.

---

## Alerts/Reports render pipeline — `pfblockerng_alerts.php`

DNSBL rows are attributed **once**, at event time, by the log writer (`pfb_unbound.py` for
`dnsbl.log`; the webserver-hit path via the ADR-65 query channel, `pfb_dnsbl_query()`) — the
page renders exactly what was logged, with no render-time re-check. IP rows keep the older
two-phase model: attributed once at event time by the filterlog daemon (feed match, GeoIP,
rDNS, ASN, incl. the `unified` log, ADR-38 Amendment 1), then **re-validated at render time**
by the Alerts page against the *current* feed state to show drift and pick action icons. The
IP render-time pass is per-row shell pipelines + per-row SQLite cycles and dominates IP-table
load time; the IP render path has no cache in front of it at all (`ipcache` is write-only from
the daemon's perspective). Full model, cost table, IP ordering constraints (the IP filter gate
matches *corrected* fields and cannot be hoisted), and the day-to-day variability mechanics:
[`alerts-reports-pipeline.md`](alerts-reports-pipeline.md). Perf work: issue #809. The
DNSBL-side render-time-recheck helpers this model left orphaned (`pfb_dnsbl_parse()` and the
DNSBL batched-prefetch family) were removed in issue #1349. The same follow-up retired the
unconsumed reports-cache SQLite writer/table; only exact upgrade cleanup for its old files remains.

---

## HTTP mock-feed load smoke (ADR-16 Part C) — `tests/smoke/test_smoke_feeds.py`

`test_smoke_feeds.py` (marker `smoke`) is the **only suite file that drives the real HTTP fetch
path**: each case points an `IpCase`/`DnsblCase` at a URL served by `_MockFeedServer` (the
in-runner stdlib HTTP server reachable by the guest at `http://10.0.2.2:<port>/<name>` over
SLIRP — survives the egress block), runs a real Force Update, and asserts the feed loaded on the
box. Every other smoke case supplies a local file via `write_local_feed`.

**Sample fixtures** live under `tests/smoke/fixtures/` (committed to the repo):

| File | Format | Type |
| --- | --- | --- |
| `ip_plain_cidr.txt` | plain IPv4 + CIDR | IP v4 |
| `ip_range.txt` | IPv4 range `a-b` | IP v4 |
| `ip_ipv6.txt` | IPv6 single + CIDR | IP v6 |
| `dnsbl_plain.txt` | plain domain | DNSBL |
| `dnsbl_hosts.txt` | hosts `0.0.0.0 domain` | DNSBL |
| `dnsbl_abp.txt` | ABP / EasyList (\|\|d^ block, @@ allow) | DNSBL |

All data is inert (RFC 5737 / RFC 3849 IPs; `uuid-<hex>.com` domains). The `mock_feeds` fixture
auto-registers every file in `tests/smoke/fixtures/` when it starts; individual cases call
`mock_feeds.feed_url("<name>")` to get the guest URL.

**How `_MockFeedServer.register()` works.** `register(name, body)` stores the body in an
in-memory dict; the HTTP handler serves it verbatim (plain body, no `Content-Encoding` by
default, no `Content-Disposition`) at `GET /<name>`. The fixture directory variant
(`mock_feeds.feed_url("<filename>")`) reads the file on first access and registers it under its
basename. Conditional-GET behaviour is opt-in per name — `enable_etag()` (ETag +
`If-None-Match` 304), `enable_lastmod_304()` (RFC-conformant `If-Modified-Since`),
`disable_lastmod()` (no validator at all) — so a case picks the branch it means to exercise.
`enable_content_encoding_gzip()` (issue #2634) labels a response `Content-Encoding: gzip`
without touching the body, reproducing the Apache `AddEncoding` origin; pfBlockerNG offers no
`Accept-Encoding`, so the published bytes must survive that label untouched.

**Adding a new format fixture.**

1. Drop the fixture file into `tests/smoke/fixtures/` (inert data — TEST-NET IPs / `uuid-*.com`
   domains; never RFC 6761 TLDs or HSTS-preload names).
2. Update `tests/smoke/fixtures/README.md` with the member/non-member set.
3. Add a case in `test_smoke_feeds.py` using `mock_feeds.feed_url("<filename>")`.

**Kill-gate / gate status (ADR-16 §7).** The Part-C premise is falsifiable: "a Force Update
reliably fetches an HTTP feed from the mock over SLIRP and loads it, in CI". The reliability bar
is **≥ 4/5 clean runs**. This test is `OPTIMISTIC-GO, PENDING-CI` — all 6 representative formats
are authored; the live CI run (the `ui-tests`-labeled PR suite) decides GO vs DEMOTE. If < 4/5
clean, `test_smoke_feeds.py` is demoted to dispatch-only (Part A still ships; the local-file load
coverage in `test_smoke_matrix.py` / `test_smoke_abp.py` remains). The final decision is recorded
in `legacy/ADRs/ADR_16_Feeds_Tabs_And_Feed_Smoke/RESULTS/05_Results.txt`.

## Locale policy (ADR-26)

`pfblockerng.sh` (and any shell added here) sets locale **explicitly, per-command, never
exported process-wide**. Three rules:

1. **Byte-exact machine-data set ops → inline `LC_ALL=C`.** Every `sort -u` / `uniq` / `comm` /
   `join` (and any plain `sort` whose order feeds a downstream compare/diff) over machine data
   (IPs, punycode domains) carries an inline `LC_ALL=C` on that command — e.g.
   `LC_ALL=C sort -u "$f"`. Under a UTF-8/language `LC_COLLATE`, distinct strings can share a
   collation weight, so `sort -u`/`uniq` silently drop one as a "duplicate" — for a blocklist that
   is a silent hole in the block set, with no error. `C` makes uniqueness byte-exact and identical
   on FreeBSD and Linux. The data reaching the shell is already ASCII (IPv4/IPv6 + punycode; the
   ADR-08 IDN work is done in Python), so byte semantics are exactly right here.
2. **Never `export LC_ALL=C` / `LANG=C` script-wide.** A global export poisons every child the
   script spawns (`php`, `host`/`drill`, `mmdblookup`, list pre/post scripts) — ASCII-crippling
   tools that are legitimately UTF-8-aware and changing error-message language, date, and number
   formatting. It also creates a partial-adoption hazard: `comm`/`join`/`diff`/`uniq` need **all**
   inputs in the **same** collation, so a global default silently mismatches any pipeline mixing a
   `C`-sorted file with a locale-sorted one. Keep locale surgical and inline.
3. **Future raw-Unicode text → split the knobs, resolve `LC_CTYPE` at runtime.** No shell path
   today classifies or case-folds raw (un-punycode'd) Unicode — that work lives in Python. **If**
   one ever appears it does **not** use bare `C` (which silently misses non-ASCII); it splits the
   two concerns: `LC_COLLATE=C` on any sort/set op (deterministic order + byte-exact uniqueness)
   and `LC_CTYPE=<UTF-8 locale>` for the classify/case-fold step, where the UTF-8 locale is
   **resolved at runtime** — never hardcoded (`C.UTF-8` is not universal; see the table).

**`C.UTF-8` availability** (why the `LC_CTYPE` value must be resolved, not assumed):

| Platform | `C.UTF-8`? | Note |
| -------- | ---------- | ---- |
| FreeBSD 15 / pfSense CE 2.8 | yes | present |
| glibc Linux | yes (>= 2.35, 2022) | older/minimal images may lack it |
| musl / Alpine | n/a | the `C` locale is already UTF-8 |
| macOS (BSD libc) | **no** | only `en_US.UTF-8` & friends — the main off-appliance dev/CI hole |

**Deferred — resolver is a copy-ready snippet, not shipped code (ADR-26 Phase 2).** There is **no
caller today** (no raw-Unicode shell path), so the runtime resolver is kept here as a snippet
rather than an unused function in `pfblockerng.sh` — that would ship to users (release archives
carry `src/`) as dead code and trip "unused" lints. Drop it in (naming per the `pfb_*` convention)
the day the first `LC_CTYPE` caller lands (space-indented here for Markdown — reindent to tabs
when pasting into `pfblockerng.sh`):

```sh
# Resolve the best available UTF-8 ctype locale ONCE, with a fallback chain. Prefer C.UTF-8;
# else the first *.UTF-8 from `locale -a`; else C (degraded ASCII ctype, never wrong-silently).
# Read by future LC_CTYPE call sites; NEVER exported.
pfb_resolve_utf8_ctype() {
    _avail=$(locale -a 2>/dev/null)
    if printf '%s\n' "${_avail}" | grep -qiE '^C\.(UTF-8|utf8)$'; then
        printf 'C.UTF-8\n'
    elif _u=$(printf '%s\n' "${_avail}" | grep -iE '\.(UTF-8|utf8)$' | head -n 1) && [ -n "${_u}" ]; then
        printf '%s\n' "${_u}"
    else
        printf 'C\n'
    fi
}
# Usage at a (future) raw-Unicode site — split the knobs, never export:
#   _ctype=$(pfb_resolve_utf8_ctype)
#   LC_COLLATE=C LC_CTYPE="${_ctype}" awk '...Unicode-aware...'
```

## Self-hosted pkg distribution — ABI is NOT 1:1 with a pfSense version (varver keying is mandatory)

**Load-bearing invariant. Do not "simplify" it away** (it keeps getting wrongly re-derived). The
self-hosted catalog (ADR-17/20) is keyed by a **varver** — the pfSense edition+version slug
`ce-2.8` / `plus-26.03` (`catalog_name_from_version()` in `scripts/build-repo-portable.py`) —
**never** by the pkg `${ABI}`.

**2026-07-28 update (issue #1806): `arch` is retired — the invariant gets STRONGER, not weaker.**
Every `pfSense-pkg-pfBlockerNG` port is `NO_ARCH`, so a real package's manifest ABI is
CPU-wildcarded (`FreeBSD:<major>:*`) and the catalog is arch-less (`<channel>/<varver>/` directly,
no arch subdirectory — one varver directory serves every arch of its FreeBSD major). This does
**not** change the varver-keying conclusion below — a *box's own* concrete ABI (`pkg config abi`
→ `FreeBSD:<major>:<arch>`) still carries only the FreeBSD major (the arch segment was never the
load-bearing part of the trap; see "Why" next), so the same "multiple editions can share one major"
collision still applies, one field narrower than before. The BUILD matrix
(`scripts/read-version-matrix.sh --print-build`) now dedupes to **one row per exact runtime tuple**
`(freebsd_major, php_version, py_flavor)` (issue #2926; same-major rows with differing PHP/Python
are distinct build targets and keep their own rows) purely as a **build-efficiency** optimization
(one wildcard-ABI `.pkg` build serves every edition/version sharing that tuple) — it changes
nothing about how the catalog is *keyed* or *served*: the CI matrix and ROUTE matrix stay one row
per version, and every served catalog path is still `<channel>/<varver>/`, never
`<channel>/<freebsd_major>/`.

**2026-12-18 update (issue #4836): a box lists both catalogues of its channel.** The conf has two
repositories, `pfblockerng-<channel>` (`<channel>/<varver>/`) and `pfblockerng-<channel>-arch`
(`<channel>/<varver>/<arch>/`), with the same priority. The publisher puts a channel's packages in one
and keeps the other empty. When a channel starts being built per architecture, the next build appears in
the second catalogue and reaches a box as an ordinary upgrade, with no bridge version. Both catalogues
must be published, by a fork or staging site too, because pkg installs nothing while a listed one is
missing; `notes.json` sits beside the architecture's catalogue in every case. The one a package left must
hold no copy of it, because pkg stays on the repository an installed package came from while that
repository still offers it.

**Why (the trap).** A box's own `${ABI}` (`pkg config abi`) carries only the FreeBSD major (+ its
own concrete arch, irrelevant to our NO_ARCH package). It is **NOT in 1:1 correspondence** with a
pfSense version or its package-build inputs (the `php<XY>` / `py3<XY>` flavors). Multiple pfSense
versions/editions can share one FreeBSD major — hence one `${ABI}` major — while shipping
**different** PHP/Python. So `FreeBSD:16` does not tell you whether the box needs the php8.5 build
or some later/other php build; an `${ABI}`-keyed conf would serve the wrong package. The varver
encodes exactly the `(edition, version) → (php, py)` mapping that `${ABI}` cannot.

**Proof (live, 2026-06, Plus 26.03.1).** `pkg config abi` → `FreeBSD:16:amd64`, but **Netgate's own
repo URL** is
`pkg+https://pfsense-plus-pkg.netgate.com/pfSense_plus-v26_03_1_amd64-pfSense_plus_v26_03_1` — it
bakes the **full product version** (`v26_03_1`), not the ABI. Netgate does not key by `${ABI}`
**because `${ABI}` is not unique to a version**; their proprietary `pfSense-repoc` rewrites the whole
version-pinned conf on each upgrade (server-side) instead.

**Do NOT conclude "the current matrix is 1:1, so `${ABI}` suffices."** That 1:1 (CE→FreeBSD15,
Plus→FreeBSD16) is **incidental and not guaranteed** — CE and Plus have shared FreeBSD bases before,
and the supported window can hold two versions on one major with different deps at any time. That
fail-closed grouping now EXISTS: `read-version-matrix.sh`'s BUILD-matrix dedup (issue #2926) merges
only entries whose `(freebsd_major, php_version, py_flavor)` tuple is identical — the same tuple
the Nightly producer and the pkg consumer key build legs on — but the
design **stays varver-keyed regardless**; the tuple keys the *build*, never the served catalog.

**Upgrade consequence (verified — libpkg + `pfSense-upgrade`).** Because the conf is version-pinned it
cannot auto-follow a version-crossing upgrade the way an `${ABI}` template would, and there is **no
third-party pre-solve hook** to rewrite it in time: `pfSense-repo-setup`/`repoc` manage only Netgate's
own `${PRODUCT}.conf` — they enumerate only `${PLUS_CERT_BASE}/pfSense-repo-*.name` (Netgate's own
staging dir) and never rewrite foreign conf content; a `+PRE_INSTALL` runs inside the locked libpkg
transaction where nested `pkg` is impossible; libpkg pins every version at solve time. Foreign confs
(ours) **persist** across upgrades (pfSense leaves them untouched), but a varver conf goes **stale**
on a version change and can only be corrected by a **separate, later** pkg run — a structural
one-pkg-run lag. The boot-time generator hook below closes that lag.

**`rc.d` generator hook (`src/usr/local/etc/rc.d/pfblockerng_repo_generate.sh`, issue #2675: moved
into the shipped tree so the package can install/refresh it).** Installed on-box by
`install.sh` (issue #2416 follow-up: one script, `--channel` parameterized) into
`/usr/local/etc/rc.d/`; runs at every boot. It is a pure conf **regenerator**: for each of the four channel conf files that
exists, it detects the box's `<varver>` (arch-less, issue #1806) and overwrites the conf with
the canonical body (channel-correct URL + a marker comment). The
legacy shared release conf (`pfblockerng.conf`, pre-#2148) is retired by install.sh and
NEVER regenerated — a leftover survives byte-unchanged. **No `pkg` call, no network, no
snapshot, no reconcile** — re-deriving the conf from scratch is
strictly simpler than diffing and patching one in place, and never wrong. Key properties:

- **The catalog BASE is not re-derived (issue #2459):** an explicit `PFB_BASE_URL` wins
  (`install.sh` drives the hook with one precisely to MOVE a box onto another base);
  otherwise the base is read back out of the conf's own `url:`, whose canonical shape is
  `<base>/<channel>/<varver>`. Only the `<varver>` moves, so a fork site, a staging prefix
  and a smoke guest's `file://` catalogue survive a boot with no environment instead of
  being redirected to the primary Pages site. A legacy or manually staged conf with no
  `url:` line falls back to the built-in default; a `url:`
  the hook could not have written — unparseable, foreign channel segment, a varver segment
  carrying a query string, a base that is a bare scheme — leaves the conf byte-unchanged
  with a warning.

- **Self-guarding:** a channel conf is regenerated only if it already exists; if none of the
  four channel confs is present the hook is a complete no-op (an orphaned hook left after
  the user removes our repo is inert, and a channel the user never bootstrapped is never
  created).
- **Ordering:** `REQUIRE: FILESYSTEMS` (so `/usr/local` is mounted) and `BEFORE: NETWORKING` — it
  runs *before* anything that could invoke `pkg` over the network, so the conf is already correct
  by the time the box first reaches for a catalog. Running this early is safe precisely because it
  is local-file-only (no network, no daemon).
- **Folded detection (KISS):** edition = "`/etc/product_label` contains `Plus`" → `plus`, else
  `ce`; version = major.minor of `/etc/version`, with any dash suffix (e.g. `-BETA`/`-RC`)
  stripped FIRST. This **mirrors** `catalog_name_from_version()` in
  `scripts/build-repo-portable.py` exactly, including that strip — a live box's `/etc/version`
  can carry a pre-release suffix the matrix's version never does (issue #1786), and the
  producers strip it identically so a pre-release box and the publisher agree on one catalog
  dir (issue #1965); there is **no** separate `/lib` detection helper (it is
  folded into the one self-contained hook file). **issue #1806:** the catalog is arch-less, so
  the hook never calls `pkg config abi` and needs no `pkg` on the PATH. The conf also lists the
  catalogue for the box's architecture (#4836), named as `uname -p` names it; any architecture but
  `amd64` and `aarch64` has none, so its conf lists one repository.
- **Byte-identical output:** the conf body the hook writes is byte-for-byte identical to
  `build-repo.sh --print-conf` and `build-repo-portable.py --print-conf` (drift-pinned by
  `tests/test_repo_conf_generators.py` across the three producers).
- **Detection-failure safety:** if the version cannot be resolved the hook leaves the existing
  conf **unchanged** (warns) rather than writing a malformed URL.
- **Always `exit 0`:** every code path ends in `exit 0`. A non-zero exit would wedge the rc.d
  chain; this hook must never do that.
- **Verified findings (ADR-39 §1.3):**
  - *Every varver-changing upgrade reboots.* pfSense cannot swap the running ABI / PHP /
    Python interpreters live; any upgrade that changes build inputs rides the staged
    boot-upgrade (kernel `next_stage` annotation → reboot). So the hook is guaranteed a
    turn after every upgrade that could invalidate the conf.
  - *No third-party pre-solve hook exists.* Confirmed on CE 2.8.1 + Plus 26.03.1:
    `pfSense-repo-setup` only symlinks Netgate's own `${PRODUCT}.conf`; the proprietary
    `repoc` rewrites Netgate's conf content (server-side); neither touches foreign confs.
  - *`/usr/local/etc/rc.d/*.sh` survive reboots and BE-clone upgrades.* `/usr/local` rides
    the boot-environment clone, so a non-package hook placed there persists across the very
    upgrade it heals (maintainer-confirmed from long operational use).

**Published one-file bootstrap (`pkg.pfblockerng.com/install.sh`, issue #2416) — the
SOLE client entry point.** The source repository retains `scripts/install.sh` and
`src/usr/local/etc/rc.d/pfblockerng_repo_generate.sh` as package/client inputs.
The `pfBlockerNG/pkg` repository owns the production site source and renderer,
which bake the site base and splice the hook through a single-quoted heredoc.
Source smoke coverage assembles those two inputs directly and exercises the same
published `fetch | sh -s -- --channel <ch>` form without executing pkg code.

Full design: ADR-39.

### Publish pipeline, generators, and repo smoke (ADR-17/20)

- **Ownership boundary (issue #2456):** `pfBlockerNG/pfBlockerNG` produces immutable
  inputs and never checks out, commits, or pushes `pfBlockerNG/pkg`. It mints an App
  token narrowed to `Actions:write` on pkg and dispatches
  `scripts/dispatch-pkg-publication.sh`. The pkg repository checks out only itself;
  its own workflow, publisher, renderer, site source, tests, and `GITHUB_TOKEN`
  perform every catalogue/Pages commit. No floating source ref supplies executable
  publisher or renderer code.
- **Tagged Release intake:** `release-published.yml` and `pkg-republish.yml` call
  the shared `pkg-tagged-ingest.yml` orchestrator with exact Release id/tag, source
  SHA, ordered destinations, channel, and version. pkg queries that immutable
  Release, requires GitHub's `sha256:` digest for every `.pkg`, downloads the exact
  assets, and validates their embedded provenance. New Releases carry the immutable
  tagged handoff; already-published pre-handoff Releases use pkg's checked-in
  compatibility ROUTE matrix and remain republishable without asset mutation.
- **Gate-before-announce for tagged publishes (issue #2389):** pkg first commits
  only `docs/staging/<run-id>-<attempt>/<channel>/<varver>`. The source orchestrator
  derives live-test legs from the exact touched result artifact and runs
  `test_install_from_live_pages_url` against the staged URL. A green gate dispatches
  pkg promotion, which commits the live catalogue and rendered website atomically.
  Every other outcome dispatches discard; failed staging never changes a live
  channel or rendered page. A catalogue NOOP skips gate and promotion.
- **Nightly transport:** `nightly.yml` still builds and validates every BUILD result
  plus `nightly-handoff.json`, then pushes both as one OCI artifact with explicit
  pfBlockerNG media types. The authoritative locator is
  `ghcr.io/pfblockerng/pfblockerng-nightly@sha256:<digest>`; pkg rejects tags,
  validates the manifest/layer types and the complete handoff/payload provenance,
  and atomically commits the Nightly catalogue plus site. Source then performs the
  existing live validation. Ingestion or validation failure retains the exact OCI
  manifest for retry; only a green live validation dispatches exact-digest cleanup
  through pkg.
- **Retry and guards:** pkg's manual workflow dispatch accepts the same exact
  immutable inputs. Source dispatch correlation uses the unique operation/run title,
  bounded dispatch attempts, bounded run lookup, and a validated result artifact.
  pkg reruns the entire publish/render cycle after a genuine non-fast-forward race,
  rejects other push failures, stages only allowed paths, and verifies the renderer
  did not change catalogue input. Catalogue or site NOOPs create no commit.
- **Four-channel catalogue model (issue #2147):** the served tree is
  `<channel>/<varver>/` for `stable`, `testing`, `edge`, and `nightly`, always serving
  the canonical `pfSense-pkg-pfBlockerNG` identity. Tagged destinations still come
  from `scripts/release_version.py:derive_destinations`: final tags fan to
  `(stable, testing, edge)`, nonzero-patch prereleases to `(testing, edge)`, and
  patch-zero prereleases to `(edge,)`. Nightly remains tagless and independent.
  Retention and slower-channel containment are unchanged: each channel keeps the
  newest five canonical packages plus any version a slower channel still retains;
  dependency `.pkg`s are not pruned.
- **Catalogue/site implementation:** the publisher, retention logic, renderer,
  declared site tree, route compatibility manifest, and their tests now live in
  `pfBlockerNG/pkg`. Catalogues are ECDSA-signed (`secp384r1`, private key in
  `PFB_PKG_SIGNING_KEY`); client confs verify fingerprints. The landing/browse
  renderer preserves route-only roles for EOL tables and writes outside catalogue
  paths, while publication promotion/Nightly combines both views in one guarded
  commit. A pkg site-source push rerenders locally without a source checkout.
- **Release assets:** `extra_pkgs` dependency packages remain immutable Release
  assets beside canonical packages. The pkg publisher validates each dependency
  against its exact ROUTE row and suffix. Canonical same-name/different-byte
  conflicts remain hard failures; dependency placement remains place-if-missing.
- **Generators:** `scripts/build-repo-portable.py` (primary catalog gen) and
  `scripts/build-repo.sh` (fallback + `--print-conf` conf template) both emit the client
  repo-conf; `priority: 100` — one equal priority across every project channel repo, above
  Netgate's 0, though a box enables only one project channel repo at a time (issue #2251).
  Both `--print-conf` producers take `--channel <stable|testing|edge|nightly>` (repo
  `pfblockerng-<channel>`, conf `pfblockerng-<channel>.conf`, URL
  `<base>/<channel>/<varver>`, issue #2147; `--catalog-path <varver>/<arch>` adds the
  architecture's repository, #4836). Live bootstrap (`install.sh --channel <ch>`,
  below) covers all four channels plus the legacy default (`pfblockerng.conf`, the old
  bundled release repo, pre-#2148, retired and left untouched — issue #2416), and enforces
  single-repository subscription by retiring every other project conf; the rc.d hook
  regenerates each of the four channel confs that EXISTS, so a channel the box switched
  away from stays gone across a pfSense OS upgrade (issue #2148). The emitted conf is
  byte-identical across the producers (drift-pinned in `tests/test_repo_conf_generators.py`
  and `tests/test_build_repo_portable.py`).
- **Channel switching is one state machine (issue #2416 follow-up):** `install.sh`'s
  `pfb_channel_install()`, parameterized by `--channel` — the SOLE client entry point —
  folds what were once two separate operations — moving the SUBSCRIPTION and moving the
  INSTALLED PACKAGE — into one idempotent run, check-then-act at every step: install/refresh the
  boot hook; resolve THIS channel's conf through it; `pkg update -f -r <repo>` for each repository it lists; pick the
  OFFERED version by reducing `pkg rquery`'s offerings pairwise through `pkg version -t`
  (never catalogue order, issue #2393 residual — the same comparator `pkg install`
  itself uses); only once that target is proven reachable, retire every OTHER project
  conf and delete any OTHER installed identity (legacy suffix, a fork); install or
  force-reinstall (`-f` for a reinstall/downgrade — crossing release families prints a
  WARNING and proceeds) with NO `-r`, so the package's RUN_DEPENDS resolve from every
  enabled repository and the channel repo's priority (100) picks the build (issue #3484;
  `pkg` therefore also refreshes every enabled catalogue and may upgrade out-of-date
  dependencies); then re-read every claim from `pkg`
  and verify identity, `%R`, version, the `pkg info -l` payload, and the surviving
  `installedpackages/pfblockerng` section. A converged box re-run performs zero pkg
  mutations (byte-identical conf + hook). Exit codes: 0 ok (including a reported no-op),
  1 environment, 2 usage, 4 target unavailable (a conf stub THIS run created is removed
  on the way out), 5 a pkg delete/install failed, 6 post-install verification failed.
  `PFB_BASE_URL` (default the Pages root) overrides the catalog base for a fork or a
  staged pre-announce URL.
  On the box, channel provenance is read from the INSTALLED REPO, never the package name:
  `pfb_channel_from_repo_name()` maps `pfblockerng-<ch>` → channel and
  `pfb_software_is_our_build()` accepts all five project repos, so a stable/testing/edge
  subscriber keeps the Software tab, the priv `match[]` line, and the update notice.
  The update notice adds a short "What's new" list (issue #3816): when it fires for a new
  version, the box fetches `https://pkg.pfblockerng.com/<channel>/<varver>/<arch>/notes.json`
  (no `<arch>` where the conf lists only the general catalogue; published by pfBlockerNG/pkg) over verified HTTPS, once per version.
  It uses the file only when its `version` equals the announced one, keeps the text
  printable ASCII (the GUI, e-mail and Telegram show notices as plain text) and rebuilds the
  release or compare link itself. Anything else falls back to the one-line notice.
- **Repo smoke flow:** `tests/smoke/test_repo_install.py` carries its **own marker `repo`** (a
  distribution flow, **deselected from `-m smoke`**) — install-from-our-repo (no `-f`), cross-repo
  precedence (both directions vs a `netgate-decoy`), `pkg upgrade` `_1`→`_9`, and the catalog
  accepted from both generators. The ADR-20 **variant topology** (each leg's ABI / PHP / Python /
  catalog) is **derived entirely from the version matrix** — never hardcoded CE/Plus:
  `tests/smoke/_matrix.py` (unit-tested off-box by `tests/test_smoke_matrix.py`)
  reads `SMOKE_MATRIX_JSON` (smoke-single.yml injects `read-version-matrix.sh --print-ci` at job start —
  issue #1806 W3: never `--print-build`, which dedupes by exact runtime tuple (issue #2926)
  and would hide the SIBLING VERSIONS of a merged same-tuple group (only the last-written
  representative row survives the merge) from this topology — egress open), falls back to running that script, and
  SKIPs the topology cases when neither is
  available. Per-leg `SMOKE_ABI`/`SMOKE_PHP_VERSION`/`SMOKE_PY_FLAVOR` select within it (SMOKE_ABI
  stays a CONCRETE guest ABI); when it matches more than one edition sharing a `freebsd_major`
  (issue #1806 — no `arch` left to disambiguate by), `SMOKE_IMAGE_REF` (already exported by
  smoke-single.yml) breaks the tie by image name, and `_own_entry()` refuses loudly rather than
  silently picking one when it can't. A leg is addressed by its OWN row identity —
  `SMOKE_PFSENSE_VERSION`, exported per leg by smoke-single.yml and ui-tests.yml — and the
  topology carries one Variant per ROW; a bare dispatch that names no leg falls back to the
  matrix's first row, documented as arbitrary. Nothing maps an edition to an ABI, a php version,
  or a release line, and no assertion compares one row against another (issue #2464): rows may
  share a build target (CE 2.9 and Plus 26.03 are both FreeBSD:16 / php85) or an edition and a
  major (Plus 26.03 / Plus 26.07 — keying the topology on (ABI, edition) had silently dropped
  26.07 and pointed that leg at the plus-26.03 catalog). ADR-20's "a package that is not this box's build must
  not install" case survives, re-framed row-locally: the forged package's target is derived from
  THIS leg's row (the next FreeBSD major, a php this row does not use), never from a sibling
  row. Adding a pfSense version needs no edit here.
  (`scripts/install-from-repo.sh` likewise derives its `py3xx-*` deps from the matrix.
  With explicit `SMOKE_PHP_VERSION`/`SMOKE_PY_FLAVOR`, exactly one runtime-tuple row must
  match; zero or multiple matches are hard errors. With no tuple environment, zero or
  multiple matches probe the box's installed `py3xx` flavor, then use `py311` only as the
  last resort (issue #2926). Dispatch: `gh workflow run smoke-single.yml -f
  pytest_marker=repo` (or `repo-install.yml` once it lands on `devel`). The gated
  `test_install_from_live_pages_url` (`SMOKE_REPO_LIVE_URL`) hits the real `pkg.pfblockerng.com`
  URL — post-merge (a new `workflow_dispatch` workflow is only dispatchable from the default
  branch).

## IP autorule reconciliation — immutable user rules (ADR-41)

The IP-side autorule pass in `sync_package_pfblockerng()` reconciles pfBlockerNG's own
`filter/rule` entries each update via the pure helper `pfb_build_autorule_list($existing_rules,
$pfb_generated, $order, $float, $in_ifaces, $out_ifaces)` (pfblockerng.inc). It is a **stable
bucket reorder**: every surviving rule is sorted into one of four buckets — pfB pass/match, pfB
block/reject, user pass/match, user block/reject — and the buckets are concatenated in the
sequence the `pass_order` setting dictates. The pfB-owned rules (descr starts `pfB_`, **excluding**
the DNS-redirect/DoT-block bypass rules, which are kept like user rules) are regenerated unchanged;
user rules pass through verbatim. Whole buckets move — nothing **inside** a bucket is reordered,
and **no user rule is duplicated (#532), dropped, or content-mutated**.
Cross-bucket movement is exactly what `pass_order` means and is allowed.

The reorder is applied **independently to the two pf rule groups**, because pf evaluates them
separately: the **floating** group (always carries the DNSBL/match pass rules; also the pfB
permit/deny when float mode is on, since the call site then builds them from `base_rule_float`) and
the **interface** group (the per-interface pfB permit/deny when float mode is off). Each group
orders its own four buckets by the same ORDER table (GUI `pfblockerng_ip.php`):

```text
order_0 | pfB p/m | pfB b/r | user (not split)
order_1 | user p/m | pfB p/m | pfB b/r | user b/r
order_2 | pfB p/m | user p/m | pfB b/r | user b/r
order_3 | pfB p/m | pfB b/r | user p/m | user b/r
order_4 | pfB p/m | pfB b/r | user b/r | user p/m
absent / unknown → order_0
```

A single before/after anchor for the whole pfB block **cannot** express this: `order_1`/`order_2`
split the user rules (user pass/match in front, user block/reject behind the pfB block), so a pfB
**Permit** list (pass) must precede a user **Block** — putting the whole user block of rules ahead
of the pfB block lets a user Block shadow a pfB Permit. `order_4` likewise places the user's own
**Block** before its **Pass** (intended `pass_order` semantics, not a removable reorder).

The contract (per-order placement incl. the pfB-Permit-vs-user-Block trap, user-rule fidelity,
pfB-rule-set identical, idempotence, and behavioural equivalence to the years-proven `8c4c482`
emission on every dup-free config) is pinned off-appliance in
`tests/php/AutoruleListOracleTest.php`; the live data-plane precedence sweep is
`tests/smoke/test_smoke_autorule_immutable.py` (ADR-04). Design + the corrected pf-precedence
analysis: `legacy/ADRs/ADR_41_Immutable_User_Firewall_Rules/` (`RESULTS/05`).

### Rule direction and firewall-traffic twins (issue #3382)

A floating rule matches on the interface a packet **enters**, so every floating auto-rule
(Deny/Permit/Match, Inbound and Outbound alike) is direction `in`. A client's egress enters LAN
`in`, which makes the Outbound interfaces the client-facing ones; a floating `out` rule scoped to
LAN never saw that traffic, and one left at `any` over-matches (a `from <alias>` rule on WAN also
sees post-NAT egress). Interface (non-floating) rules carry no `direction` key: pfSense forces `in`.

The opt-in **Apply outbound rules to firewall traffic** toggle (`ip/fw_self_outbound`, default off)
covers the firewall's own connections, which never enter an interface. Every outbound auto-rule
(Deny/Permit/Match Outbound and the outbound leg of the Both actions) gets a twin,
`<action> out quick on <each Inbound interface> from (self) to <alias>` (Match: no `quick`), always
floating whatever the Floating Rules setting, carrying no gateway, and skipped when the list has a
Custom Source. `pfb_firewall_rule()` emits the twins into `permit_self`/`deny_self`/`match_self`;
`pfb_build_autorule_list()` places one per Inbound interface entry in the floating group's pfB
pass/match and block/reject buckets. With Floating Rules on that entry is the comma-joined floating
list, as for `permit_inbound`/`deny_inbound`, so it is one rule over all Inbound interfaces.
Floating rules run after NAT, so on IPv4 NAT'd LAN clients leaving those
interfaces match too. Pinned by `tests/php/FirewallRuleTest.php` and `AutoruleListOracleTest.php`;
live in `tests/smoke/test_smoke_3382_float_direction.py`.

## Managed firewall object ownership and teardown (ADR-35)

A small shared ownership-and-teardown layer for pfBlockerNG-managed objects in pfSense-core sections
(`virtualip/vip`, `nat/rule`, `filter/rule`) lives inlined in `pfblockerng.inc` (it originated as
ADR-35's `pfblockerng_fwobj.inc`, since folded into the main include — there is no separate file).
A pfBlockerNG object is **owned** if and only if its `descr` carries a recognised marker. Marker
recognition is the union of the `pfB_` prefix (new convention, already in use on the filter side) plus
the exact legacy strings (`pfB_AUTO_VIP_v4`, `pfB_AUTO_VIP_v6`, `pfB DNSBL - DO NOT EDIT`)
— never rewritten, because stored values are frozen (ADR-28). NAT ownership is the exact `descr`
`pfB DNSBL - DO NOT EDIT`: a NAT rule whose `descr` merely contains `pfB DNSBL` is a user rule and is never
rebuilt or removed. A package rule whose `descr` was hand-edited is no longer recognised, so the next
DNSBL apply adds a fresh managed rule beside it. Three pure helpers express the layer:
`pfb_is_managed_obj()` is the single recognition predicate; `pfb_find_managed_obj($section, $marker,
$guard?)` returns the first owned row matching a marker, with an optional secondary guard (e.g. the
VIP's `subnet == stored IP`); `pfb_remove_managed_obj($section, $marker, $guard?)` filters OUT every
owned row matching a marker and writes the section back — the teardown/sweep primitive. A row that
fails the ownership check is NEVER removed (user-safety invariant).

The remove-by-marker pass runs in two places: (1) **on disable**, as a defensive teardown after
`pfb_manage_dnsbl_vip` and `pfb_create_dnsbl` have already run their own removal — catching any
half-written state those paths may have left; (2) **on deinstall**, before
`pfb_remove_config_settings()` wipes the `installedpackages/pfblockerng*` reference data. This ordering
is load-bearing: the VIP teardown reads the pfBlockerNG config sections to resolve the VIP double-guard
reference; if the config were wiped first, the reference would be gone and the guard would skip orphans.

There is no per-feature registration seam. ADR-36 (DNS redirect) and ADR-37 (DoT/DoQ block)
reuse this layer directly: each owns its reconcile loop and calls `pfb_find_managed_obj` /
`pfb_remove_managed_obj` with its own `pfB_DNS_Redirect_<iface>_{v4,v6}` or
`pfB_DoT_Block_<iface>` marker. User objects (no pfB marker) are **never** touched by any remove
pass — asserted by smoke tests that seed sibling user rows and prove they survive.

Live-VM smoke: `tests/smoke/test_smoke_managed_objects.py` (marker `smoke`).

## Optional NAT DNS-redirection (ADR-36)

When enabled, pfBlockerNG creates and maintains a pair of NAT port-forward (rdr) rules for each
interface the administrator selects (DNSBL > DNS Bypass Prevention: Enable plus the interface
list, empty by default; nothing is inferred from the Resolver, DHCP or listener settings) — one
for IPv4 (`inet`, target `127.0.0.1:53`) and one for IPv6 (`inet6`)
— that redirect all outbound port-53 DNS traffic to the firewall's own resolver. The IPv6 rule
cannot target `::1`: FreeBSD drops a packet redirected to `::1` that arrived on a non-loopback
interface (#3400), but delivers one to an address on `lo0`. `pfb_dns_redirect_target6()` therefore
picks an address the DNS service on port 53 listens on (#3694): pfSense's `<iface>ip` keyword
(which `filter.inc` resolves to the interface's current IPv6 address on every filter reload;
assigned interfaces `wan`/`lan`/`optN` only) when that address is served, otherwise the active
IPv6 Resolver VIP, otherwise what it was before (`<iface>ip` on an assigned interface, `::1` on
`enc0`/`openvpn`/`l2tp`, so IPv6 DNS there fails closed). "Served" is pfB-DNS's plain DNS listen
set while pfB-DNS fronts the Resolver, and the Resolver's own interfaces (an unset list or `all`
is every address) otherwise. IPv4 stays `127.0.0.1`. A redirected client keeps its source address, so
the DNS service's own access control decides whether it is answered: DNS Redirect changes neither
the Resolver's access control nor its listening interfaces, and a client its listeners do not admit is
refused (#3694). The builder also returns
`::1` for WireGuard, but pfSense has no `wireguard` entry in its filter
interface list and skips the rule; that sibling case is tracked in #3403.
`pfb_dns_redirect_rule()` builds each rule. The firewall itself is structurally exempt: every
generated rule carries a negated `(self)` destination so the firewall's own outbound DNS queries
are never intercepted, making upstream resolution immune to the redirect. The two `nat/rule`
config entries per interface carry a `pfB_DNS_Redirect_<iface>_{v4,v6}` marker and
`associated-rule-id='pass'`, which makes pfSense emit an inline `rdr pass` without companion
`filter/rule` entries. They are reconciled / torn down via the ADR-35 managed-object helpers
(`pfb_find_managed_obj` / `pfb_remove_managed_obj`), so their full lifecycle is handled without
bespoke teardown code. The feature is
complementary to DoH/DoT domain-level NXDOMAIN blocking (DNSBL feeds) and to ADR-37's
port-853 blocking: this ADR closes only the plaintext port-53 bypass path.

Live-VM smoke: `tests/smoke/test_dns_redirect.py` (marker `smoke`).

## Optional DoT/DoQ BLOCK on port 853 (ADR-37)

When enabled, pfBlockerNG creates and maintains one `filter/rule` BLOCK entry per selected
interface that drops all TCP and UDP traffic destined for port 853 — the IANA-assigned port for
DNS-over-TLS (DoT, RFC 7858) and DNS-over-QUIC (DoQ, RFC 9250). A single `inet46` rule covers
both IPv4 and IPv6 clients without a per-family split: unlike NAT redirect (ADR-36), a BLOCK rule
carries no family-specific redirect target, so one rule is both simpler and correct. The firewall
itself is always exempt: every generated rule carries a negated `(self)` destination
(`<network>(self)</network><not/>`) so the firewall's own outbound port-853 connections are never
blocked, regardless of any future pfSense DoT/DoQ server role. Each rule carries the
`pfB_DoT_Block_<iface>` marker and is reconciled / torn down via the ADR-35 managed-object helpers
(`pfb_find_managed_obj` / `pfb_remove_managed_obj`) — no bespoke teardown code.

ADR-36 (DNS-redirect) closes the plaintext port-53 bypass; ADR-37 (this feature) closes the
standard-port encrypted-DNS bypass (DoT/DoQ on port 853). For DNS-over-HTTPS (DoH, port 443),
the complementary approach is the DNSBL domain-block layer (known DoH hostnames) together with
IP-alias feeds such as the Dibdot DoH-IP feed that block known DoH resolver IPs — blocking port
443 directly would break all HTTPS traffic and is explicitly out of scope. Non-standard-port
DoT/DoQ also remains uncovered by this rule; that limitation is documented in the UI help text.

Live-VM smoke: `tests/smoke/test_dot_doq_block.py` (marker `smoke`).

## Syslog export of security events (ADR-38)

pfBlockerNG can export IP Block/Permit/Match and DNSBL block events to syslog in `key=value`
form, tagged `pfblockerng`. The feature is **opt-in** (default off) via the **Log Settings →
Send Security Events to System Log** toggle (`log_syslog` — the only syslog config key,
registered in `PfbConfig` / `pfb_cfg_registry()` as a `PfbToggle`). Facility and severity are
**fixed constants** in `pfb_syslog_event()` (`pfblockerng_extra.inc`):
`openlog('pfblockerng', LOG_PID, LOG_LOCAL6)` + `syslog(LOG_INFO, …)` — the old
facility/priority selects are retired and no longer stored in config.

**Dedicated log** — a syslog.d drop-in (managed by `pfblockerng.xml` install/uninstall) routes
`!pfblockerng`-tagged messages to `/var/log/pfblockerng_syslog.log` exclusively, keeping them
out of `/var/log/system.log`. There is **no `<logsocket>` entry**: both emit legs run host-side
in PHP, so nothing needs a chroot-local socket any more.

**Both emit paths live in `pfb_daemon_filterlog()`** (`pfblockerng.inc`) — the single writer of
`unified.log` and the host-side DNSBL syslog emitter — each gated by
`PfbConfig::read('gen/log_syslog') === PfbToggle::On`, with the daemon's config refreshed first so
a LIVE toggle takes effect without a restart:

- **IP events** — `pfb_syslog_event(pfb_syslog_format_ip($fields))` at the pf-filter CSV write
  site. Fields: `act`, `dir`, `if`, `proto`, `src`, `dst`, `sport`, `dport`, `ipver`, plus
  optional enrichment `geoip`, `alias`, `feed`, `host`, `asn` (omitted when absent).
- **DNSBL events** — `pfb_syslog_event(pfb_syslog_format_dnsbl($fields))` on the
  `DNSBL-python,`-prefixed feature-log rows the same stdin carries
  (`tail_pfb -F dnsbl.log dns_reply.log`). `pfb_syslog_format_dnsbl()` is the PHP port of the
  retired Python `syslog_format_dnsbl()` (ADR-38 Amendment 1 — the in-resolver
  `SysLogHandler` emitter is gone). Fixed key order: `act=dnsbl`, `qname`, `qip`, `qtype`,
  `group`/`feed` (omitted when empty), `btype`, `eval`.

**Remote delivery** — no in-package remote syslog target. Use pfSense
*Status → System Logs → Settings → Remote Logging → "Everything"* to forward the facility.

Live-VM smoke: `tests/smoke/test_syslog_export.py` (marker `smoke`).

## Feed content-sanity scan (ADR-49)

**The scan is opt-in and its registered default is OFF.** `gen/pfb_feed_sanity` (a `PfbToggle`,
default `''` ⇒ `Off`) gates both feed gates below, there is no GUI checkbox, and the flag is read
first in each — so on a default install neither gate runs and no feed gets a content verdict from
either. (`pfb_top1m_candidate_valid()` consults the same scanner unconditionally; that TOP1M
semantic check is not gated by this flag.) Turning the flag on is a deliberate operator choice;
the default is an ADR-28 convention-2 decision (an off install pays no cost), and changing it is a
separate decision.

The scanner and its verdicts are ADR-49's record. What moved since: the gate is no longer only
the wire body's MIME type. `pfb_extracted_text_sanity()` applies the same scanner inside each
staged publication of a decompressed `.orig` — gzip, bzip2, zip, plain tar — sampling the
*staged* extraction so a verdict refuses the publication instead of replacing it (issue #2660).
Where an earlier gate already refuses the same bytes (the compressed-inner and ZIP inner-content
MIME checks) that gate keeps its own reason. Deliberately out of the scan: the archive paths that
publish something other than a text `.orig` (GeoIP, ASN, TOP1M, Blacklist category trees), which
are not text lists and keep their own validation, and the ZIP `.xlsx` arm, where `processxlsx()`
emits only matched IPv4 tokens and already refuses an addressless workbook (issue #2682).

Off-appliance limit (issue #2821): the ZIP arm extracts through a `set -o pipefail` pipeline, and
PHP's `exec()` runs `/bin/sh`. A `/bin/sh` without `pipefail` (Debian's dash, so the Linux CI
runner) aborts before `tar` runs, so `DownloadExtractedPayloadSanityTest` skips its zip rows there;
FreeBSD's `sh` has it, and the live-VM tier covers that arm.

## Change detection / content hashing (ADR-42)

Feed change detection is **content-addressed**, not mtime-based. The convention below is policy
of record for every site in the codebase that decides "did this file/feed change". It is a
sibling of ADR-40 (which gates IP **pf-table** reloads on radix-tree set membership, deliberately
*not* file hashing) — different data, different mechanism; cross-reference only, no overlap. The
deferred DNSBL structure-reuse ADR will build on this convention (persist each loaded file's hash
to reuse an unchanged file's in-memory structure on a swap) but is out of scope here.

**Transfer encoding — feed fetches offer no `Accept-Encoding`** (issue #2634). The digest above
covers the RAW fetched bytes, and extraction dispatches on the same bytes' detected MIME type, so
the body on disk must be what the origin published. Offering gzip let an origin that labels an
archive `Content-Encoding: gzip` (Apache's `AddEncoding x-gzip .gz`) have libcurl decode it in
flight: a digest of different bytes, and a `.tar.gz` arriving as `application/x-tar`. Transfers
are therefore uncompressed for plain-text feeds too — re-introducing negotiated compression
requires solving the raw-digest contract first, not just the extraction branch.

**Per-side hash algorithm** — each side uses a hash native to it and compares only its own
digests; **no cross-language digest is ever produced or compared**:

| Side | Algorithm | API |
| --- | --- | --- |
| PHP (detector + download) | `xxh128` | `hash('xxh128', …)` / `hash_file('xxh128', …)` |
| POSIX shell | `xxh128` | `xxh128sum` (writes the `.xxhash128` extension) |
| Python (`pfb_unbound.py`) | `md5` | `hashlib.md5` — **policy only here; no Python code lands in ADR-42** (it ships with its first consumer, the deferred DNSBL structure-reuse ADR). `pfb_unbound.py` is stdlib-only + chrooted, and `hashlib` has no xxhash; `xxh128sum` would have to be copied into the jail. md5 is used only for Python's own self-comparisons. |

PHP `hash('xxh128', X)` is byte-identical to the base-CLI `xxh128sum` (XXH128 frozen since
xxHash 0.8.0). Pinned known-answer vector: `"pfBlockerNG"` → `4a2690170244f2e853151c59fbcb2105`
(asserted in `tests/php/FeedChangeHashHelpersTest.php`; a future divergence is caught there).

**The four comparison scenarios** — pick the lightest primitive that fits:

1. **file-vs-file → `cmp -s`** (shell `cmp -s`; PHP a streamed compare or `cmp -s` shell-out;
   Python `filecmp.cmp(a, b, shallow=False)`). Early-exits on the first differing byte, hashes
   nothing. In-tree: the `pfblockerng.sh` aggregate member-list gate (the `cmp -s` site) — the
   shell side already satisfies the convention this way; no `xxh128sum` call is introduced where
   nothing needs a persisted digest.
2. **memory-vs-file → streamed byte compare**, early-return where the language supports it; else
   hash both.
3. **hash-vs-file → hash the file** (`pfb_content_hash($path)`).
4. **memory-vs-hash → hash the memory** (`pfb_content_hash($data, FALSE)`).

**Persisted digests are self-describing by filename extension** — `{base}.xxhash128` (new) /
`{base}.md5` (legacy). A bare/untagged digest reads as **md5**. The tag is mandatory: md5 and
xxh128 are both 128-bit → both 32 hex chars, so the algorithm **cannot** be inferred from the
digest length.

**Migration — read legacy md5, write xxh128** (mirrors the ADR-28 read-boundary adapter): on read
an `.md5`/untagged digest compares with md5; any new write computes xxh128, writes `.xxhash128`,
and **deletes the superseded `.md5`**. No `config.xml` schema or migration — the digest is a
sidecar file next to `.orig`. **Fail-safe:** an unreadable/unknown tag is treated as
**changed → re-ingest**, never a crash and never a false "unchanged".

**Pre-download rule — conditional GET first.** A remote feed fetch sends a conditional request:
`If-None-Match` (persisted `ETag`, primary) and, when no ETag is stored, `If-Modified-Since`
(persisted `Last-Modified`). A **`304`** skips the body entirely and means "unchanged → no
re-ingest". A **`200`** is hashed (xxh128 of the fetched bytes) against the persisted source hash
and re-ingested **iff** the hash differs — so a spurious `200` (server ignored the validator) does
**not** force a needless rebuild. Validators are persisted as `{base}.etag` / `{base}.lastmod`
sidecars; the conditional request is sent only on the detector probe, so the sync ingest always
receives the full body. **No path ever concludes "unchanged" on changed content; any ambiguity
re-ingests.**

**`xxh128sum` provenance (shell side):** confirmed present on the box, but on FreeBSD it is
port-provided (`misc/xxhash`), not base. ADR-42 introduces **no** new shell `xxh128sum` call (the
only shell change-detection site is `cmp -s`, which needs no binary), so no RUN_DEPENDS is declared
yet. A future shell site that genuinely wants a persisted/portable digest must add a `pathxxh128`
absolute-path var (per the shell standard for add-on binaries) **and** declare `xxhash` in the
FreeBSD-ports RUN_DEPENDS so its presence is contractual, not incidental. PHP needs no binary —
`hash('xxh128')` is native.

**Where it lives:** the detector + download (`pfblockerng.inc` `pfb_content_hash` / `pfb_hash_read`
/ `pfb_hash_write` / `pfb_local_feed_changed` / `pfb_validator_read` / `pfb_validator_write` /
`pfb_conditional_get_decision`; `pfb_download`) and `pfblockerng_cron.inc`
(`pfb_update_check`; `pfblockerng_sync_cron`).

**Normalize layer (issue #1797)** — a second, *processing-level* change-detection point sits
ABOVE the wire-byte sidecar: `pfb_feed_normalize()` derives `{header}.norm` from
`{header}.orig` on demand (iconv UTF-8 validity gate → charset_normalizer conversion only for
invalid files → one `C.UTF-8 sed` control-strip + per-line rtrim), keyed by
`{header}.norm.src.xxhash128` (the xxh128 of the source `.orig`). Both parse loops read
`.norm` (raw `.orig` on failure), and a fresh download whose `.norm` is byte-identical skips
the reparse (`pfb_dnsbl_norm_reuse_skip` / `pfb_ip_norm_reuse_skip`; the IP gate never skips
DNSBLIP on a Reuse-on pass, whose local-copy "download" always reads fresh, so a changed
Suppression CIDR Limit re-filters it — #3726). The wire-byte `.orig.xxhash128` sidecar and
the #946 UTF-16 transcode are unchanged; the ADR-43 Force
clear-hashes sweep also removes the `.norm.src` baselines so a forced pass always reprocesses.
Off-appliance pinned by `tests/php/FeedChangeHashHelpersTest.php` +
`tests/php/ConditionalGetHelpersTest.php`; the live `304`/ETag + same-second detection legs are
ADR-04 smoke (`tests/smoke/test_smoke_feeds.py`).

## Scheduling, trigger API & the Update page (ADR-43)

ADR-43 sits **above** change detection (ADR-42) and apply (ADR-40 IP / ADR-10 DNSBL): it owns
*when the system looks* and *how an operator/cron asks it to*. It does not re-decide detection or
apply — it consumes them. Three reworks: a named trigger request, one cron tick driven by a
due-ledger, and apply-on-change.

### The explicit trigger request (replaces the overloaded `$cron` string)

The reload entrypoint `sync_package_pfblockerng()` now takes a `{scope, force, trigger}` request:

- **`scope`** ∈ `ip` | `dnsbl` | `both` — which side reloads.
- **`force`** ∈ bool — `TRUE` = always reparse (bypass the reuse gate); `FALSE` = respect ADR-42's
  detector (an unchanged feed is reuse-cached, not reparsed — the #517-style "no change" pass).
- **`trigger`** ∈ `cron` | `manual` | `force` — the caller's identity, mapped to the ADR-12 hook env
  `PFB_TRIGGER` by `pfb_req_to_hook_trigger()`: `cron`→`cron`, `manual`→`update`, `force`→`force-reload`.
  It also carries two behavioural roles: `trigger=cron` (with `force=FALSE`) selects the cron-tick
  reuse plan inside `pfb_sync_run_plan()`, and it selects the benign-deferral exit code below
  (issue #2505).

`sync_package_pfblockerng()` accepts the request array **or** a legacy verb string (back-compat).
`pfb_trigger_request($verb)` maps each legacy verb to its request; the string path additionally
emits one deprecation log line via `pfb_verb_deprecation_warning()`. The CLI exposes the new API as
`pfblockerng.php pfb_trigger scope=<…> force=<true|false> trigger=<…>`. HA-sync (`pfblockerng.xml`)
and the smoke harness (`tests/smoke/helpers.py` `reload()`) call the new API directly.

**Deprecated-verb migration map** (each old verb still works through an adapter; the deprecation
line is logged for the three operator-facing verbs):

| Legacy verb | New request | `PFB_TRIGGER` | Deprecation logged |
| --- | --- | --- | --- |
| `cron` | `{both, force=FALSE, cron}` | `cron` | no (internal scheduled pass) |
| `update` (GUI Update) | `{both, force=FALSE, manual}` | `update` | yes |
| `updateip` | `{ip, force=TRUE, force}` | `force-reload` | yes |
| `updatednsbl` | `{dnsbl, force=TRUE, force}` | `force-reload` | yes |
| `noupdates` / `''` (HA) | `{both, force=FALSE, cron/manual}` | `cron` / `update` | no (internal) |

Deprecation line: `DEPRECATED: pfblockerng verb '<verb>' — use explicit request (<hint>); removal
scheduled`. **Removal timeline:** the verb strings keep working through the current major series;
removal is targeted for a future **major** release (announced in its release notes), at which point
callers must use `pfb_trigger` / the request array. External scripts should migrate during this
window. `PFB_TRIGGER` values are unchanged across the migration, so the ADR-12 hook contract holds.

### One trigger-tick + the due-ledger

The four legacy cron families (`cron`/`dcc`/`bl`/`ss_refresh`) collapse to **one** crontab entry —
`*/15 … pfblockerng.php cron-tick` (fixed every **15 min**). `cron-tick` is the
cron-only wrapper: it runs the tick unless `/var/db/pfblockerng/.pfb_cron_disable` exists, in which
case it logs `[ Disabled by … ]` and dispatches nothing (issue #1204 — the smoke suite's scheduler
off switch, installed before the package and never removed; the Update page reports the suppression).
The direct `pfblockerng.php tick` verb is
never gated. The tick carries **no**
scheduling logic: it reads the due-ledger, dispatches each **due** job through the new API
(`pfb_trigger scope=both force=false trigger=cron` for the feed pass), runs `ss_refresh` when its
dedicated zero-jitter 900-second entry is due (cheap DNS re-resolution), then records each completed
job's next due slot. `clearip`/`cleardnsbl` (ADR-30) and
non-pfB cron jobs are left untouched; install/teardown stays idempotent via `pfblockerng_cron_exists`,
and a pre-ADR-43 install's old fleet jobs are removed on the next `sync_package_pfblockerng()`.

**Metrics export cron (#3522):** a separate crontab entry, `* * * * * root /usr/bin/timeout -s TERM
-k 5 50 /usr/local/bin/php /usr/local/www/pfblockerng/pfblockerng.php metrics`, exists only while
pfBlockerNG's master enable and the General tab's **Metrics export** option are both on.
`pfb_metrics_configure_cron()` installs it idempotently from `sync_package_pfblockerng()`, and
removes it together with `/var/tmp/node_exporter/pfblockerng.prom` otherwise and on package
deinstall. Both directions take an exclusive lock on `pfb_metrics.lock` around the `pfb_metrics_enabled`
sentinel and the published files only, and release it before the cron entry changes
(`install_cron_job()` can start cron, which would inherit a held lock and block every publish);
`pfb_metrics_write()` renders outside the lock and `pfb_metrics_publish()` publishes under it only
while the sentinel exists and the settings this process loaded still turn the export on, so a run that
began before a disable cannot recreate the file after it. A sentinel that outlives a stored disable
(a sync pass that returned before reconciling the cron) is removed by the next publish, which logs once
and publishes nothing. A publish and an enable wait at most 10 s for the lock (the enable then goes
ahead, as touching the sentinel races with nothing); a disable, and so deinstall, waits for it however
long, because a publisher that already passed its sentinel check would otherwise rename its file in
after the removal. The wait is bounded: the holder keeps the lock only around the temp-file sweep, the
sentinel check and the rename, and the cron's KILL at 55 s releases it.
The sentinel, the lock, the two outage markers (`pfb_metrics_dir_missing`,
`pfb_metrics_sentinel_missing`) and `pfb_pass_status.json` live in `/usr/local/etc` (`$pfb['metrics_*']`,
`$pfb['pass_status']`), like the pending-changes marker and for the same reason: `$pfb['dbdir']` is
RAM-disked on `use_mfs_tmpvar` while the cron entry survives a reboot in `config.xml`. A publish that
finds the sentinel missing with the option and master enable both on logs once and publishes nothing;
it never recreates the sentinel, which would undo a disable. The `metrics` verb deliberately runs
regardless of `.pfb_cron_disable`: it is read-only observability, not a scheduled download. It
publishes `pfblockerng.prom` (temp file, `chmod 0644`, `rename()`; stale `.pfbmetrics_*` temp files
older than 300 s are swept first) and refuses a textfile directory that is a symlink: a missing or
linked node_exporter textfile directory logs once per outage through `pfb_metrics_dir_missing`, and the
marker stays until a publish succeeds or the cron entry is removed. `timeout -k 5 50` stops a hung run
from piling up behind the next minute's, KILLing one that ignores TERM. A source that fails or throws is
reported through `pfblockerng_metrics_source_up` and never stops the file from being published. With
DNSBL off the DNSBL databases are not read. Aggregated aliases are never exported, whatever the
widget's "Show Aggregated Aliases" setting. Update-pass timing (`pfb_pass_status.json`) counts Update
passes only, never settings-save passes (`$pfb['save']`); a pass deferred by a MaxMind failure
records its end, so `last_start > last_end` means a hung or killed pass.

**Feed-pass serialization (issue #1175):** feed passes are mutually exclusive via a cross-process
flock (`pfb_feed_pass.lock` under `$pfb['dbdir']`; helpers `pfb_feed_pass_*` in
`pfblockerng.inc`). Both funnels — `sync_package_pfblockerng()` and `pfblockerng_sync_cron()` —
acquire it **non-blocking** at entry (`pfb_feed_pass_begin()`) and skip with a logged message when
another pass holds it; the tick pre-checks a busy probe and **defers** (not skips) a busy feed-cron
dispatch via
the existing `pending` mechanism, so the run retries next tick. A lock deferral (dispatcher or
feed-pass) exits **0** for the unattended shapes — the array request `trigger=cron force=false`
(issue #2505) and the bare `cron` verb (issue #2491) — because the pass stands down with its durable
retry state intact; every operator-initiated request (`trigger=manual`/`force`, any `force=true`,
Force Check, the deprecated string verbs) keeps exiting **1**. Dispatcher-lock deferrals in both
funnels also raise a `LOG_NOTICE` syslog line (feed-pass parity), so a wedged holder is visible
outside `pfblockerng.log`. The `bl`/`bls`/`dcc` download verbs
are deliberately unguarded (`bls` runs synchronously inside a pass — a pass-level lock there would
deadlock the parent). The lock is kernel-released on process death; a crashed pass never wedges
scheduling.

**The package install holds it too (issue #3062).** `pfblockerng_install.inc` restages the
Unbound chroot (`pfblockerng.sh dnsbl_cache stage`), drops cache databases, and stops/starts the pfB
services — the same files and daemon a pass publishes into — so it takes the same lock before it
touches any of them (`pfb_install_feed_pass_hold()`, right after `pfb_global()`) and keeps it until
the install process exits, which is what lets the post-install resync reenter the hold. The
package operations are the only holders that **wait** rather
than skipping (the removal in its own way, see below): `pfb_feed_pass_acquire()`'s optional `$timeout_s`
(default `0.0` — the single non-blocking attempt every dispatcher must keep) is set to
`PFB_INSTALL_FEED_PASS_WAIT` (300 s). The wait is bounded and failure is non-fatal, because a
half-installed package is worse than an overlap: on expiry the install proceeds and logs
`Package install proceeding WITHOUT the feed-pass lock` to `pfblockerng.log` and syslog
(`LOG_WARNING`) — so a pass longer than the budget (a large multi-feed download) still overlaps, it
is just no longer silent. While the hold stands, a tick firing mid-install defers exactly like any
other contender. They also take this lock **without** the dispatcher lock first (as the GUI Alerts
live-punch paths do, but those stay non-blocking); that inverts the order every scheduled holder
uses, and cannot deadlock only because every other feed-pass acquire is non-blocking and every
dispatcher acquire is bounded.

**A removal ends the Update and takes both locks (issues #3090, #3107, #6747).** `pfblockerng_php_pre_deinstall_command()`
tears the same state down, and only its disable pass takes the script names out of the DNS Resolver's stored
settings, the `pfB_` aliases out of `config.xml` and their rules out of pf. That pass is skipped while a lock of an Update is
taken, so the teardown must never follow a skipped pass: the Resolver would not start again. On a real removal
(never on an upgrade or reinstall) the hook therefore:

1. ends the running Update (`pfb_removal_update_end()`): TERM, then KILL after `PFB_REMOVAL_KILL_GRACE` (5 s), to the
   processes that hold a lock file open (`fstat`) **and** run the package's own PHP program, and to what they started
   and still runs under them (an update hook too).
   It spares Unbound, web server processes and the package operation itself, and holds pfSense's `config` lock
   meanwhile, so no write of `config.xml` is cut short
   (if that lock stays taken, the removal stops);
2. takes the feed-pass lock and the dispatcher lock, waiting `PFB_REMOVAL_LOCK_WAIT` (60 s) for each;
3. runs the disable pass, once more if it was skipped (`$pfb['pass_entered']` says whether it ran).

If a lock stays taken or the pass stays skipped, the removal stops through `pfb_package_removal_stopped()`, with the
reason and before any teardown. Both ways out start an enabled Resolver that does not run, because the Update can have
been ended in the middle of a restart of it, and say so when it does not run afterwards. A removal that completes also
removes the GeoIP country files when the marker of an unfinished swap is there: it would stop every pass of a later
install, and the files can be of two generations.

pfSense 26.10 runs the removal step twice in one `pkg delete`, and its `pkg` deletes the files whatever the steps answer.
The second step therefore runs like the first one, and completes the removal when nothing blocks it any more. Known
limit there: when something other than pfBlockerNG's own Update keeps a lock through both steps, the files go and the
`pfB_` aliases and rules stay. To clean up, install the package again, then remove it.

**The due-ledger** is a single JSON sidecar `pfb_due_ledger.json` under `$pfb['dbdir']`, one entry
per job/feed: `{last_run, next_due, jitter}`. Pure, clock+seed-injectable helpers in
`pfblockerng_extra.inc` (`pfb_due_ledger_*`); the tick wrapper `pfb_tick_due_jobs()` decides due-ness:

- **Absent entry ⇒ due-now-but-jittered.** A wiped ledger (the issue-#468 MFS-RAM-disk reboot path)
  makes every job due, but each picks up a **stable seeded jitter** (`crc32(seed ':' job_key) % max + 1`,
  seed = `php_uname('n')`) so `dcc`/`bl` spread across the day instead of stampeding upstreams. The
  jitter is deterministic for a fixed `(seed, job_key)` — not re-`rand()`'d each pass (the old model).
- **`next_due` in the past ⇒ due** — free offline catch-up: a window missed during downtime runs
  **once** on the next tick (`mark_ran` advances `next_due` past now, so no double-run).
- **Corrupt/partial ledger ⇒ treated as absent** (fail-safe due).

The ledger rides issue #468's persist/restore set (added to `pfb_aliastables('update')`'s backup),
so a **clean** reboot keeps the schedule; only a true RAM-disk wipe falls back to due-now-jittered.
A missing aliastables archive (when any of its files exists), or a missing DNSBL cache archive (when
a DNSBL manifest exists), is also written by every pass's `'conf'` step and
by the `pfb_filter` / `pfb_dnsbl` rc `stop` that pfSense runs before a GUI or console reboot or halt
(issue #3713), so static feeds that never reach a change still get one.
DNSBL saves hold the existing manifest publication lock through archive capture, including the rc
stop's PHP entry point, so publication and generation GC cannot split a snapshot. Saving does not
stage shipped files before change detection; the normal DNSBL pass and restore still stage them.
Archives are zstd only and publish via a same-directory temporary file. A failed save renames the last
good archive to `<base>.old` (issue #4949): the restore reads it when there is no `.zst` or `.bz2`, and
it does not count as an archive above, so the next pass or rc `stop` saves again.
Known gap: the boot-restore `earlyshellcmd` hooks follow the `use_mfs_tmpvar` config flag, but only a
pfBlockerNG pass registers them. A reboot right after RAM disks are first enabled, with no pass in between,
restores nothing: IP uses pfSense core's `RAM_Disk_Store` copy and DNSBL stays down until the next pass.
Legacy cadence knobs (`pfb_interval`, per-feed `freq`/`updatefreq`; `dcc` daily; `bl` daily/weekly)
are read at the ADR-28/29 boundary and reinterpreted as ledger next-due intervals — **no `config.xml`
migration**.

### Apply-on-change

Because ADR-40/ADR-10 make apply cheap, a due job applies a detected change **immediately** — the
tick dispatches the reload (`force=false`), the ADR-42 detector gates reparse, and ADR-40
(`pfb_alias_set_different` / `pfb_apply_alias_delta`) / ADR-10 (`pfb_reload_unbound` zero-downtime
swap) gate apply. No change ⇒ no apply. The separate "when to apply" schedule is gone, and so is
the optional quiet-hours window that could hold a change back (`pfb_quiet_hours`, the Automatic Apply
Window; removed with issue #5991): a detected change is applied by the pass that finds it, and a saved
one by the next tick.

### Operator surface — the Update page & the knobs

The **Update page** (`www/pfblockerng/pfblockerng_update.php`) is rebuilt on the API: an explicit
**Run Scope** selector (`pfb_scope`: ip/dnsbl/both) + a **Force** radio group (`pfb_force_mode`:
none/parse/download/both) feeding one **Run now**. **None** — plain detector-respecting pass via
`pfb_trigger`. **Parse** — reparse cached lists without re-downloading (`force=true`). **Download**
— clear `.etag`/`.lastmod` sidecars for in-scope feeds, then run the per-feed detector
on-demand (bypassing the hour-gate) via the `forcecheck` verb so every feed is re-fetched; feeds
whose body is unchanged are still skipped. **Both** — also clears `.xxhash128`/`.md5` hash sidecars
so every re-fetched feed re-ingests regardless of content. A read-only **Schedule** view is sourced
from the ledger (last-run / next-due per job); a tidied update-log pane. No raw verb strings in
the UI.

### Tests & DoD

Off-appliance (PHPUnit): `TriggerRequestTest` (verb→request oracle), `TriggerAdaptersTest`
(deprecation + force-vs-detector), `DueLedgerTest` (due/jitter/catch-up/round-trip/corrupt),
`TickCronTest` (single-tick generator + due computation), `CfgGatewayTest` (knob round-trips). Live-VM (ADR-04 / ADR-14, dispatch-only):
`tests/smoke/test_smoke_tick.py` (tick fires a due feed, wiped-ledger jitter, `-m reboot`
persistence), `test_smoke_apply_on_change.py` (apply without Force),
`test_trigger_api.py` (new API + deprecation log + HA), and the Update-page Tier A/B in
`tests/smoke/ui/`. Per CLAUDE.md "ADR acceptance", ADR-43 moves to Accepted on the green CE+Plus
live-VM fan-out of those cases.

## Sync-status ledger (ADR-61)

Before ADR-61, the dashboard widget's health signal was four unrelated ad-hoc checks: an
IP-row yellow gated entirely behind the optional, default-off `enable_dup` dedup feature (so a
box with dedup off could never show IP yellow, no matter what actually failed); a dead
`OUT OF SYNC` log-grep on the DNSBL row (no writer of that substring exists anywhere in the
tree); a **monotonic** `py_error.log` filesize check (one exception ever written keeps the row
yellow forever, until an operator manually clears the log); and a separate `error.log` FAIL-grep
powering the reporting list, decoupled from the icons entirely. ADR-61 replaces all four with
**one PHP-owned, general-purpose open-issues ledger** every failure/success site writes to
directly, plus a **Python-owned** companion for the DNSBL parse stage (a cross-process/chroot
boundary the PHP file cannot safely share), merged read-only by the widget.

### Ledger shape and the two-file boundary

The PHP-owned ledger is `{$pfb['dbdir']}/pfb_sync_status.json`, a nested
`{facility: {item: {stage: {message, first_seen, last_seen}}}}` object (`facility` ∈
`ip`/`dnsbl`; `stage` ∈ `download`/`script`/`publish`/`apply`/`dedup`/`parse`). Pure, clock-injectable, atomic
(temp-write → `rename`, no `fsync` — same as `pfb_due_ledger_*`) read/write/open/close/
list-open helpers live in `pfblockerng_extra.inc` (`pfb_sync_status_*`). The file is
only ever replaced whole by `rename`, so a read takes no lock. A read-modify-write holds
the sidecar `pfb_sync_status.json.lock`. An absent or damaged file reads as an empty
ledger, and config.xml is not involved.

`pfb_unbound.py` runs chrooted inside Unbound's Python loader, a separate process from PHP —
it cannot safely co-write the PHP file (write contention, and PHP is not chrooted so the paths
don't resolve the same way). It instead owns a **second**, structurally-identical file,
chroot-relative `pfb_py_status.json` (mirroring the existing `pfb_py_reload`/`.applied` marker
convention: PHP never writes it, Python never writes the PHP one), via its own pure
`pfb_py_status_open()`/`close()` functions using the identical atomic tmp-then-`os.replace()`
idiom `_reload_write_applied()` already established. A read-only PHP helper,
`pfb_py_sync_status_list_open()` in `pfblockerng_extra.inc`, reads it and returns entries in the
same shape as `pfb_sync_status_list_open()`'s, for the widget's merge — every hostile input
(absent/empty/corrupt/wrong-shape JSON) degrades to "no open entries," never a crash.

**Symmetric ownership (mandatory).** Every code path that can open an entry for a given
`(facility, item, stage)` is paired with the code path that clears that *same* key on its own
next success. Open is idempotent-by-key: opening an already-open key refreshes
`message`/`last_seen` in place, never duplicates.

### Writer sites (what's covered today, and what deliberately isn't)

| Facility | Stage | Writer/clearer site | Notes |
| --- | --- | --- | --- |
| `ip` | `download` | `pfb_ip_download_ledger_update()` (`pfblockerng_extra.inc`) | alias-pass-managed; paired with the whole-alias download success path |
| `ip` | `script` | `pfb_list_script_failure_record()` / `pfb_list_script_failure_close()` (`pfblockerng_apply.inc`) | alias-pass-managed; same alias key shape as download |
| `ip` | `dedup` | `pfb_sync_status_dedup_check()` (`pfblockerng_extra.inc`); the dedup-off branch of `sync_package_pfblockerng()` final reporting clears the same key | global constant key `ip` / `dedup` / `dedup`; never alias-keyed |
| `ip` | `apply` | `pfb_pfctl_table_op()` (`pfblockerng.inc`) | one choke point covers delta apply, force-replace and aggregate build/teardown; the tick's apply reconciliation replays the table from its mirror while the key is open; the dashboard's Clear Failed leaves it open; issue #980 logging level remains unchanged |
| `dnsbl` | `download` | `pfb_dnsbl_download_ledger_update()` (`pfblockerng_extra.inc`) | alias-pass-managed; paired with the whole-alias download success path |
| `dnsbl` | `script` | `pfb_list_script_failure_record()` / `pfb_list_script_failure_close()` (`pfblockerng_apply.inc`) | alias-pass-managed; same alias key shape as download |
| `dnsbl` | `publish` | `pfb_dnsbl_publish_notice()` (`pfblockerng.inc`) | opened when a publication fails for a cause that is told (the new lists do not fit in RAM, a failed write) or a feed is held back for RAM, with the last cause; closed by the next publication, by an Update (full or scheduled, not a Save) that finds what is configured published, and when DNSBL is off; the dashboard's Clear Failed leaves it open; the `apply` entry cannot carry it, because the lists in use are converged |
| `dnsbl` | `apply` | `pfb_dnsbl_apply_ledger_update()` and `pfb_reload_unbound()` (`pfblockerng.inc`) | convergence paths update the key; disabled-mode teardown clears it; the tick's apply reconciliation re-settles the DNSBL apply while the key is open; the dashboard's Clear Failed leaves it open |
| `dnsbl` | `parse` | Python-owned `pfb_py_status_open()` / `pfb_py_status_close()` sites in `pfb_unbound.py` | loader/build failures with stable item identities use the Python ledger; capability and background-thread errors remain free text |

### Tick-driven reconciliation — apply stage only

`pfblockerng_tick()` gains an independent `apply_reconcile` due-ledger job with a fixed
zero-jitter **900-second** interval, placed after conditional SafeSearch handling and before the
log-maintenance tail. It takes `pfb_apply_reconcile.lock`, rechecks due-ness under the bounded
exclusive lock, runs one reconciliation scan, and marks the anchored next slot only after that
scan completes. It never sets `$dispatched`, so it does not interact with the log-trim race
guard. A lock/open failure or thrown scan remains due for the next scheduled attempt. The scan
also takes the feed-pass lock non-blocking (`pfb_feed_pass_begin('apply-reconcile')`) when an open
IP apply entry exists, because a running pass rewrites the mirrors the IP retry replays; while a
pass runs the scan is skipped without marking the slot ran, so it stays due for the next tick. The scan handles every
open `stage=apply` entry:

- **IP:** re-applies the already-persisted mirror directly — `pfb_pfctl_table_op($item,
  'replace', '-f '.escapeshellarg("{$pfb['aliasdir']}/{$item}.txt"))` when the mirror exists
  (or `kill` when it doesn't) — no re-download, no re-parse, no re-dedup. Reuses
  `pfb_pfctl_table_op()`'s own ledger wiring; the tick step makes zero direct ledger calls on
  the IP side.
- **DNSBL:** re-flips the reload sentinel (only when a live Python-mode watcher could actually
  consume it — the same eligibility gate `pfb_reload_unbound()`'s zero-downtime path uses), then
  re-runs `pfb_dnsbl_apply_ledger_update()` to re-settle the entry either way.

**Deliberate narrowing (permanent, not a stopgap):** the DNSBL retry is a sentinel-re-flip only,
**not** a full stop/restart. Re-invoking `pfb_reload_unbound()`'s restart fallback from each
reconciliation attempt would restart a live DNS resolver indefinitely for a condition that stays
genuinely stuck — heavier than this mechanism's own "no network I/O, no feed re-parse" premise.
Consequence: a **genuinely** stuck DNSBL apply condition (Unbound fully down, a real conf/build
failure) does **not** self-heal via the reconciliation job alone — it stays open/yellow until an operator's own
Force Reload/Update pass (which does run the full restart path) or Unbound's own recovery
resolves it. A stuck IP `pfctl` condition, by contrast, self-heals within one reconciliation interval —
the two facilities are not symmetric on this specific point, by design.

Retry is unbounded and uncounted — no attempt-count field, no backoff timer, per direct
instruction (a genuinely un-fixable condition retries forever at the 900-second reconciliation cadence; cheap
per-attempt, accepted as fine). Download/parse-stage entries are never touched by this step —
those failures stay ledger-visible but retry only at their normal fetch/parse cadence.

### The widget — a pure reader

Both dashboard rows read the merged ledger exclusively for their **yellow** trigger; the
existing **red/green "is it live"** gates are completely untouched by this ADR. IP row: yellow
on any open `facility=ip` entry of any stage. DNSBL row: yellow on any open `facility=dnsbl`
entry, PHP ledger merged with the Python file. The reporting list
(`pfBlockerNG_get_failed()`) is rebuilt from the same merged read — each entry's `item` field
already *is* the clean alias name (no more log-line text-parsing), so a recognized
`pfB_*`/`DNSBL_*` item still deep-links to its editor page exactly as before; a Python-side
entry (whose `item` is a raw file path, e.g. `pfb_py_zone.txt`) renders as plain text, never
attempts a link. `py_error.log` is not read anywhere in the widget, and `error.log` only for
today's download failure count (`pfb_failures()`, below) — they stay freetext operator logs,
governed only by their existing rotation, never required to be "cleared" for the icon to go green.

**Clear Failed Downloads:** the trash-can icon closes the open PHP-owned entries except stage
`apply` (`pfBlockerNG_dismissable()`; issue #999 for the close itself). The tick's apply
reconciliation (`pfblockerng_tick()`) replays an `ip/<alias>/apply` entry's table from its mirror,
and re-settles the DNSBL apply for `dnsbl/dnsbl/apply`, only while that entry is open, so a click
before the apply converges must not close them; they close when it does. The Python-owned entries
are `pfb_unbound.py`'s to write and are never closed here. The icon renders while that
dismissable set is non-empty, or while `pfb_failures()` counts a download failure today (the
click also resets that count, which the cron's threshold message points to; issue #5210); with an
empty list that count shows as one line, "N feed(s) at their daily download failure count", with
the icon. Else a list of apply or Python-owned entries shows no icon. The click still flips `FAIL`
in `error.log`.

### Tests & DoD

Off-appliance (PHPUnit): `PfbSyncStatusLedgerTest` (ledger library — open/refresh/close/list/
corrupt-file), `PfbSyncStatusIpWritersTest`, `PfbDnsblConvergedTest` + `PfbSyncStatusDnsblWritersTest`,
`PfbPySyncStatusReaderTest` (PHP-side Python-file reader + hostile inputs), `TickApplyReconciliationTest`
(retry dispatch, Semantics-#5 non-interference, the `$dispatched`-flag guard), `PfbWidgetOracleTest`
(icon/report logic, both rows, both ledger sources). Off-appliance (pytest):
`tests/test_adr61_py_status.py` (Python-side writer/clearer pairs + hostile-input reads).
Live-VM (ADR-04/ADR-14, authored this ADR run but not yet executed against a live box — no VM
was reachable in the implementing session): `tests/smoke/ui/test_render_widget_ledger.py`
(Tier A `ui_render`, both rows' empty/populated states, the reporting list's link/plain-text
cases). Per CLAUDE.md "ADR acceptance", ADR-61 moves to Accepted on the green CE+Plus live-VM
fan-out of those cases, plus the manual smoke checklist below for the scenarios PHPUnit/pytest
structurally cannot reach (a real `pfctl` failure, a real Unbound restart, a real reboot).

## IP suppression set-subtraction (ADR-53)

Replaces the IP-side **Suppression** feature's host-explosion mechanism with genuine CIDR set
subtraction, in both families. Suppression stays **content-level** (it edits the deny member
files feeding every consumer — pf tables, ADR-11 aggregates, HAProxy `.lst`, killstates, the
Alerts/Reports view) rather than a pf rule/table-negation trick (rejected: it would bypass the
user's own block rules and still kill the exempted host's states — see ADR-53 §1.4).

**The covering-CIDR math.** Subtracting a `/b` hole from a containing `/a` block costs exactly
`b − a` covering-CIDR entries — one per prefix-length step from the hole up to the container —
**independent of the hole's exact position** (a standard property of binary CIDR decomposition).
Measured/pinned: `/24 − /32 = 8`, `/16 − /32 = 16`, `/16 − /24 = 8`, `/64 − /128 = 64` (v6). For
`k` holes in one block the bound is `k × (b − a)`. This is the entire fix: the old mechanism
enumerated hosts (`/24 − /32` = 254 lines; a v6 `/64 − /128` would be 2⁶⁴ — impossible), when the
minimal remainder was always a few dozen lines.

**v4 engine — `iprange --except`** (`pfblockerng.sh suppress()`). `iprange` is already a hard
dependency (ADR-11's `pathaggregate`). One call per Deny member file that is suppressed (a typed Custom List takes
four, see below): `${pathaggregate} <member> --except <suppfile>` replaces the old `grep -F` + `seq 255` + awk
explode. `rc=0` publishes (including a legitimately-empty result — a fully-suppressed member is
valid, unlike `grepcidr`'s `rc=1`-means-empty quirk); any other `rc` keeps the previous list and
logs (the same #713 fail-safe shape). **DNS-resolution hazard**: `iprange` is IPv4-only, mangles
v6 input (parses it as a hostname), and — worse — treats any non-IP token as a **hostname and
DNS-resolves it** (`rc=0` regardless, no opt-out flag). The member file, the suppression list and the
typed rows of a Custom List are pre-filtered to strict IPv4/CIDR token shape (`pfb_is_cidr_token` /
`pfb_is_ip_or_cidr_token`) before any of them reaches `iprange`, so a malformed token is dropped, never
DNS-resolved. One dropped from the member file or the suppression list is logged.

**A typed Custom List (issue #5746).** What the user typed into a Custom List stays blocked, suppressed or not, but
a /24 that Max, dMAX or pMAX makes of its rows also holds addresses nobody typed. `suppress <header> <folder>
<on|off> typed` publishes the list without the suppressed addresses, plus the suppressed addresses that are typed.
So `iprange` runs four times: `--except` as above, `--common` for the typed rows that are suppressed, one merge of the
two results, and one of the list for the comparison with it. The typed rows are `snapshot/<header>.typed`, written when
the list is parsed, before `process255()` and Max; without that file (a list an earlier version parsed) the snapshot
stands in for them, and a /24 those two made counts as typed until the list is parsed again. Each list keeps its own typed rows only, so a suppressed
address whose list gave its /24 to another typed list is blocked by its own list. A list with nothing to take out or
give back keeps its file as it is. The recompute publishes its own result for a typed list each time and never keeps
what Suppression left of it (a feed's file is kept while its result does not change), so an entry removed from the
Suppression list takes effect for a typed list at the next recompute, and the pMAX pass after dMAX counts the rows of
the result. The placeholder of a list whose result is still empty is kept. IPv6 has no such /24, so an IPv6 typed list is not suppressed. A Custom List with
**Enable Domain/AS** holds nothing typed: its `.typed` is empty, and it is suppressed like a feed (issue #5431).

**v6 engine — pure PHP** (`pfb_cidr_subtract_v6()` + `pfb_suppress_file_v6()`). `iprange` cannot
take v6 input at all, so v6 is a from-scratch fixed-width 128-bit binary-string set-diff, emitting
the minimal covering-CIDR remainder via pfSense's own `ip_range_to_subnet_array()` (verified at
the min-CE dated ref, faithful PHPUnit double). Every binary-string comparison uses `strcmp()`,
never `<`/`>`/`min()`/`max()` — a 128-char `'0'`/`'1'` string is a PHP "numeric string", and the
normal comparison operators risk silent float-precision coercion on a string that long. Streaming,
atomic tmp+rename publish, same fail-safe-keep-previous contract as v4. Measured perf bound (P5):
1.24 s / 100k lines on the CI runner — comfortably inside the §7 reject threshold (5 s).

**Wiring gotcha (flagged for the maintainer, not fixed in Phase 9):** `$pfb['supp_update']` — the
flag that unlocks BOTH the v4 and v6 suppression sub-passes for a given reload pass — is set
`TRUE` only by a **v4** Deny alias's own genuine reparse (in `sync_package_pfblockerng()`, inside
`if ($pfbadv && $list['vtype'] == '_v4')`). An install with **only** v6 Deny lists configured
would never flip it, so v6 suppression would never fire in isolation even with `v6suppression`
non-empty and a v6 alias genuinely changing. `tests/smoke/test_smoke_suppression.py`'s v6 scenario
works around this (a trivial companion v4 Deny alias rides the same reload pass) rather than
hiding it — a production box with both families configured behaves the same way. Candidate fix:
also set `supp_update` on a v6 Deny alias's change; out of ADR-53 Phase 9's scope (test/docs only).

**Consumer inheritance.** Every downstream reader — pf tables (via the ADR-40 mirror/reload
model), ADR-11 aggregate aliases, HAProxy `.lst` (ADR-12), the Alerts/Reports "is this IP blocked"
view, the widget, and killstates — reads the post-suppression member files, so the content-level
fix reaches all of them with zero consumer-side changes. Killstates' suppression exclusion is
prefix-aware via `pfb_ip_suppressed()` (both families), replacing the old exact-IP hashmap +
`subnetv4_expand` host-materialisation.

**Alerts "+" live punch — a SEPARATE mechanism, not this engine.** `pfb_live_punch_run()`
(`pfblockerng_extra.inc`) mutates the LIVE pf table directly from a single web click, independent
of any reload — the update-time engines above never run for it. Since PR #1503 (ADR-53
Amendment 1; issues #1467/#1470/#1471): the snapshot is live `pfctl -T show` ONLY (the ADR-40
mirror is never read — it goes stale on every punch and made a second same-entry punch revert the
first), streamed as a lazy `\Generator` into `pfb_live_punch_plan()` so the web-UI process never
materializes the table; `pfb_live_punch_apply()` adds the covering-CIDR remainders FIRST and
deletes the containing entr(y/ies) LAST with every exec status checked via
`pfb_pfctl_op_failed()` (fail-closed; never via `pfb_pfctl_table_op()` — its ADR-61 ledger entry
would let the retry sweep mirror-replace the table and revert other valid punches); the whole
sequence is serialized under the issue-#1175 feed-pass lock so a concurrent ADR-40 replace cannot
interleave. An unlock of a not-currently-blocked host, a mid-update punch, or a failed punch
records nothing and says so. Covered by `tests/smoke/ui/test_alerts.py`'s
`test_addsuppress_{v4,v6}_carves_containing_range_and_spares_sibling`, the
`test_ip_unlock_double_punch_{v4,v6}_second_punch_keeps_first_carved` pair, and
`test_ip_unlock_not_currently_blocked_records_nothing`; the update-time proof lives
in `tests/smoke/test_smoke_suppression.py` and is a genuinely different code path, not duplicate
coverage. Remaining unchecked `pfctl` exec sites outside the punch path: issue #1505.

**Alerts un-suppress + row icons (issue #422 follow-up).** The trash-can revert (`delete_ip`)
matches the covering suppression entry prefix-aware via `pfb_ip_suppressed_match()`
(`pfblockerng_extra.inc` — longest prefix wins; also drives the suppressed-row icon detection),
removes exactly that entry (either family, any mask) and `pfctl -T add`s the clicked host alone:
together with the covering CIDRs a live punch left behind that is the original coverage. Other
listed addresses a wider entry kept out come back with the next Update, so the change is marked
pending; the rest of its range is never added (issue #4092). The legacy 255-sibling-host revert loop is gone
(nothing produces exploded state any more; pre-ADR-53 leftovers self-heal on the next reload).
The `entry_delete` gate validates `PFB_FILTER_IP` (both families), and the Alerts suppression
icons render for any Block/non-GeoIP row — v6 and broader-than-`/24` v4 rows included; the
unlock-icon eligibility is deliberately unchanged.

**Tests.** Off-appliance: `tests/shell/pfblockerng_suppress_spec.sh` (real-`iprange` shellspec —
the exact `/16 − /32 = 16` / `/24 − /32 = 8` vectors the smoke module's assertions are grounded
in), `tests/php/V6CidrSubtractTest.php` (the pure-PHP engine, incl. the `/64 − /128 = 64` vector),
`tests/php/SuppressionValidatorTest.php` (mask floors: v4 `/8`–`/32`, v6 `/32`–`/128`),
`tests/php/CreateSuppressionFileTest.php`, `tests/php/KillstatesSuppressionTest.php`,
`tests/php/LivePunchPlanTest.php`, `tests/php/LiveTableSnapshotTest.php`,
`tests/php/AlertsLivePunchApplyTest.php`, `tests/php/LivePunchRunTest.php`. Live-VM (ADR-04, dispatch-only):
`tests/smoke/test_smoke_suppression.py` (this section's headline acceptance proof — both families,
before-state asserted first, plus the whole-token/mask-agnostic upgrade-parity scenarios) and the
Alerts "+" Tier B e2e above. Per CLAUDE.md "ADR acceptance", ADR-53 moves to Accepted on the green
CE+Plus live-VM fan-out of those cases.

## Firewall-alias resolution — config reads, not pfSense alias helpers

Everywhere pfBlockerNG needs a firewall alias's existence, type, members, or config index, it
reads `config_get_path('aliases/alias', [])` (or the package resolver `pfb_alias_type()` in
`pfblockerng.inc`) instead of pfSense's alias helpers. This is a **deliberate, audited
decision** — do not "clean it up" back to the helpers. Evidence base: the 2026-07-07 contract
audit, which extracted every helper body at 7 dated refs of the public mirror (CE 2.8.0
`ed6c2eb8` 2025-05-28, Plus 25.07/25.07.1, CE 2.8.1, Plus 25.11/25.11.1, and
master≙26.03/26.03.1 `9363ac5b` 2026-03-31) and found them **byte-identical at every ref** —
the blockers below are structural, not version drift.

**Why `get_alias_list()` cannot serve (all refs, `util.inc`):**

- Returns **names only** (a `string[]`) — most of our sites need the full entry (`type`,
  `address`, `detail`), the config array **index** (the widget's `alias_info_popup($id)`), or
  **write access** (the alias-reconcile region) — none of which a name list provides.
- `$type` must be a **comma-separated string**; an array argument silently returns `[]`
  (the dead-feature bug found in pfSense-pkg-haproxy — already true at CE 2.8.0, so no
  "old ref" is safe either).
- Merges in the **reserved system table names** and returns `null` (undefined `$result`)
  instead of `[]` when nothing matches — `foreach` warnings on an alias-less config.

**Why `alias_get_type()` / `is_alias()` cannot serve as existence checks:**

- `is_alias()` consults the in-memory `$aliastable` cache that only `alias_make_table()`
  (filter generation) populates — empty on settings pages and in cron syncs, reporting every
  real alias missing (#636, #664).
- `alias_get_type()` gives **reserved system table names precedence** over the configuration
  (`get_reserved_table_names()`, matched case-insensitively). The 8 static reserved entries —
  `bogons`/`bogonsv6` (`urltable`), `sshguard`/`snort2c`/`virusprot` (`host`),
  `vpn_networks`/`negate_networks`/`tonatsubnets` (`network`), identical CE 2.8.0..master,
  extensible at runtime via `add_reserved_table()` — are ALL address-bearing types, so they
  pass any address-field validation while having **no `aliases/alias` entry**: the Advanced
  In/Outbound rule builder (`pfblockerng.inc`) would limit the rule to a system table, and
  `pfb_redirect_exclude_source()` would risk emitting a negated source for a pf
  table that may not exist (`bogons` without block-bogons ⇒ whole-ruleset load failure, the
  #664 class). Save-time validators therefore resolve via `pfb_alias_type()` (returns `NULL`
  for anything not in the configuration — reserved names included) so a reserved name is
  rejected at save, consistent with the autocomplete (`pfb_alias_autocomplete_lists()`, which
  never offers reserved or `pfB_*` names).

**Test-double fidelity.** The off-appliance `alias_get_type()` double
(`tests/php/pfsense_doubles.php`) mirrors the reserved-table precedence — keep it faithful to
upstream `util.inc`, not to what would be convenient: the config-only version it replaced is
exactly what hid the reserved-name defect from the suite. Behaviour pinned by the reserved-name
cases in `tests/php/AdvAliasFieldErrorsTest.php`.

**Audit scope note.** The same audit hash-compared all 104 pfSense functions called from
`src/` across those 7 refs: no call-site contract break anywhere (the 20 upstream body changes
are internal — logging refactors, debug gates, `config_read_file`'s Plus-25.11 cache rework,
which is inert for us because every call passes explicit `(FALSE, TRUE)`).
