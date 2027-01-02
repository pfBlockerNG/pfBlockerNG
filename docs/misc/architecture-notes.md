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

ADR-06 moved this preprocessing into Python; it has since moved to Go, and the appliance runs no Python
(#4322). DNSBL list preprocessing (parse → normalise → classify data/zone → build dicts + feed/group
index + `whiteDB`, then report the entry count Core's `GetDNSStatus` gives as `dnsbl.entries`) lives in the Go decider's pure
`dnsblBuildFromManifest()` / `build()` (`go/pfb_core/dns/decider/`, translated from the removed `pfb_unbound.py`). Core
downloads and parses the feeds and publishes the result as `dnsbl/*` resources (`go/pfb_core/dnsbl`). The Update worker
builds the decider's snapshot from the set it published and the Update's settings, in memory, behind the reload's RAM gate, and writes it to `dnsbl.snapshot` in Core's
state folder (removed while DNSBL is off). When the new lists do not pass that gate, the feeds that grew the most since the last
publication keep their last list, or are left out when they have none, until the rest passes (`DNSBLSet.fitRAM()`, #6032): the choice is
made before the publication and once for Baseline and all Group Policies, and a Custom List never waits. In version 4, the
snapshot starts with the magic and version, followed by streamed Vellum maps keyed by the full name for exact blocks, wildcard
blocks, blocks spared by TOP1M, allows, and TOP1M membership (#6819, #6885), then gob metadata for Baseline and each Group
Policy, a 32-byte footer (big-endian metadata offset, metadata length, and an xxh3-128 digest covering the metadata and span),
and the 16-byte xxh3-128 trailer covering everything before it. Core maps the file read-only via `mmap-go`, verifies the header,
footer, and metadata+footer digest synchronously before answering, opens the Vellum maps in place, serves immediately, and
verifies the full-file xxh3-128 digest by reading the file in the background (keeping `.loading` until verification succeeds,
persisting an unusable mark for that file and falling back to `.previous` or SERVFAIL on mismatch or mapped-page read fault). The metadata preserves per-rule AdGuard `$denyallow` exclusions for blocks and
patterns. Core compiles each stored regex text again on load.
Its tests run the build oracle and the parity corpus through it. Decision-equivalence is pinned by the Go decider's tests (`TestDnsblBuildFromManifestMatchesPython`,
`TestBuild*`, the parity corpus, over the `tests/fixtures/adr06_golden/` and `tests/fixtures/dnsbl_corpus/` fixtures); the init/peak-RAM kill-gate is
`legacy/benchmarks/spike_adr06_build.py` — it exits non-zero on NO-GO (`--report-only` forces exit 0).
Its synthetic `build()` on a generic runner is NOT the production number, so the CI
`benchmarks` job is **manual-only** (dispatch Tests with `run_benchmarks`, default off); the
real build-time/RAM regression gate is moving to the live smoke VM (timing `updatednsbl`
start→finish + unbound RSS) — see issue #76 and `legacy/ADRs/ADR_06_DNSBL_Preprocessing_To_Python/`.

Each Update also keeps a gzip copy of every configured feed's parsed lists, DNSBL and IP, and of DNSBLIP's lists, in `lists/` of
the state folder (`go/pfb_core/update/keptlists.go`, #5002). After a reboot took the feed folders (`/var` on a RAM disk), the next
Update that builds puts the missing lists back once its work list is decided: a feed it runs is still fetched, but for one that keeps its list without a
saved download (`KeepsList`), and one that cannot be keeps its last list. A list put back has no `.orig`, so the work list keeps treating its feed as one to fetch, also one on Hold or in a
group updated Never (#6055). The copy of
a feed no longer configured goes with the next Update that builds its kind.

### ADR-07 — ABP / EasyList support

ABP/EasyList rule shapes are parsed **entirely in the Go decider** — `parseAbp()`
(`go/pfb_core/dns/decider/pfb_unbound_abp.go`, translated from Python's `parse_abp()`) is the one DNS-only
ABP parser: it adds `@@` allow exceptions, regex (feed block `regexDB` / feed allow `allowRegexDB`, with
anchored patterns folded to dicts), and `$important`/`$badfilter` precedence resolved by a
numeric scale (bands), with a build-emitted `important_rules` flag preserving a byte-identical
fast path when no ABP precedence feature or user regex is loaded (a loaded regex of a Custom List
raises the flag, so a user regex outranks a plain feed block; so does a Custom List's block of
a domain with its subdomains, which outranks a feed's entry for one of them, #6264). (ADR-62 retired PHP's feed-level detection
that used to route a whole feed here — see below; which lines reach `parseAbp()` is now a
per-line decision, not a feed-level one.) At load, a feed or user regex rule is served when RE2 (Go's `regexp`) compiles it,
case-insensitively (`regexrules.Compile`, #4322): RE2 matches without backtracking, in time linear in
the name (a rule's cost still grows with its compiled size, and an unanchored rule costs more than one
behind `^`; the per-match timer below logs a slow one), and it refuses what it does not support (lookarounds,
backreferences, atomic groups, conditionals, repeats over 1000). A save of a Custom List of
regular expressions, or of domains with expressions between slashes, is checked the same way by Core's `ValidateSettings`, which skips the patterns that the source already had;
`pfb-core --check-regex` is the live check of its editor. (The Python-era admission gate,
a construct allowlist and a static bound on backtracking steps, is retired: it guarded Python's
backtracking `re`.) A rule over a cap on its own compiled program is not served, and a feed download of too many regex rules, or of too many instructions in them, is refused (see the amendments of 2026-12-13, 2026-12-18 and 2026-12-19 below); each list (a Custom List of regular expressions included) writes at most 20 per-rule
refusal lines plus one summary line. User regex (Custom Lists of regular expressions, and the `/re/` and `@@/re/` rows of those of
domains) live in their own containers (`userRegexDB` /
`userAllowRegexDB`, apart from the feed ones) and every scan visits them first. The opt-in
"Limit Regex Length to 200 Characters" setting caps pattern length. Since the 2026-12-13 amendment below, a rule's compiled program and a feed's regex count are capped too, so a list scan costs the sum of the rules it serves, and an uncached numeric-precedence query scans the
block lists twice and the allow lists once, or twice for a blocked CNAME target: for the target and for the name asked. The always-on runtime guard times every match: it
logs one warning per slow rule per list (user/feed, block/allow) and one line per list whose scan sums over the warn ceiling
(`REGEX_WARN_MS_DEFAULT`, 10 ms; the ini's `regex_warn_ms`, which nothing wrote, is no longer read), and never removes a rule from the live databases. Pinned by
the Go decider's tests (`pfb_unbound_abp_test.go`, `pfb_unbound_abp_gaps_test.go`, `regex_re2_test.go`) and the
reference oracle `tests/test_adr07_decision_spec.py`;
the regex/ReDoS kill-gate is
`legacy/benchmarks/spike_adr07_regex.py` — it exits non-zero on NO-GO (`--report-only` forces exit 0),
runnable via the manual-only CI `benchmarks` job. See `legacy/ADRs/ADR_07_ABP_DNSBL_Support/`.

**Amendment 2026-12-13 (owner decisions of 2026-12-12, "Keep caps, update decision", and 2026-12-13, limits per rule only;
supersedes the 2026-12-02 decision that nothing but the 200-character option bounds a rule).** Each rule is judged on its own,
never against the rules before it, so one oversized rule never pushes another out. A regex rule is served when RE2 compiles it
case-insensitively to a program of at most 5,000 instructions and 32,768 character-range entries (the one-pass copy RE2
makes of an anchored rule counts, each case-folded letter as every rune it folds to; RE2 makes none of a program of 1,000
instructions or more, nor of one whose branches it cannot tell apart by their next rune, and a looped rule's copy can hold
about twice its bound, so each rule is judged by the copy RE2 builds; a rule whose bound is past 8 times the cap is refused
unbuilt, even one RE2 would make no copy of), from at most 32 `\p`/`\P` escapes. The range cap is the bound on a rule's memory: `^\pL{40}$` is 44 instructions but keeps about 380 KiB, which no
instruction count shows; at the cap a rule keeps about what a plain rule at the instruction cap does (about 240 KiB). A rule
over a cap is logged and dropped at build and at Core's load, and the rest loads; the save-time check
(`pfb-core --check-regex`) reports it. The package upgrade never comments out a rule of the former Regex List for its size: it runs
`--check-regex --syntax-only`, which reports what RE2 refuses and the length cap only. There is no budget per feed or for
a Custom List: a feed's size is bounded by the download ceiling, and a set too large for the box by the snapshot RAM gate,
which charges every served rule its compiled program (`Program.Bytes`, after the build's feed `$badfilter` prune) and keeps
the live set. Every query walks every regex rule served, which costs CPU the RAM gate does not see, so the per-feed stage
counts a download's regex rules (those of a downloaded permit feed are never compiled and are not counted; those of a Custom List
work as allows on Permit, and are counted there too): past 10,000 (`REGEX_FEED_MAX_RULES`) the download is refused whole at the parse, and the
feed keeps its whole previous version (its rows, side lists and download), or serves nothing without one, with a log line
and an issue naming the count and the cap; other feeds update as normal. A feed that serves more than 1,000 regex rules or
50,000 instructions of them is warned of in the Update log and as an issue, and served whole. The largest real feeds
measured serve 22 regex rules of at most 1,944 instructions; the 5,000 leaves an anchored alternation of a hundred
eight-letter words (about 1,000 instructions) and `^([a-z0-9-]{1,63}\.){1,8}xyz$` (1,038) five times over.

**Amendment 2026-12-18 (owner decisions of 2026-12-18).** Two bounds are added and one threshold lowered. (1) Parsing a rule
case-insensitively walks each rune of its character ranges that case folding may map (U+0041 to U+1E943) one by one, so a
short class such as `[B-\x{1E942}]` costs milliseconds to parse while it compiles to a few instructions and passes every cap
above. Before parsing, the runes a rule's classes walk (ranges and single runes in that span, and Perl and POSIX classes;
none for a range that holds the whole span, which RE2 keeps as it is) are counted, and a rule of more than 65,536
(`REGEX_MAX_RANGE_WIDTH`) is refused for its size, at build, at Core's load and by the save check, like a rule of too many
class escapes. A served rule is parsed twice, once to judge it and once by `regexp.Compile` (Go builds a `Regexp` only from
the pattern text), and the cap bounds that: a feed at the caps on its rules and instructions, every rule at the cap, loads
in about 18 s on a review worker (about 100 s at two fold spans, 250,374). (2) The per-feed stage also sums the instructions of a download's served regex rules: past 50,000
(`REGEX_FEED_MAX_INSTS`) the download is refused whole, as for the rule count, and the feed keeps its previous version or
serves nothing without one; no rule is dropped for the rules before it. (3) The cost warning is given above 10,000
instructions (`REGEX_FEED_WARN_INSTS`), not 50,000; the 1,000-rule warning and the 10,000-rule cap are unchanged. The largest
real feed measured holds 1,944 instructions: the warning sits at about 5 times it and the ceiling at about 26 times.

**Amendment 2026-12-19 (owner decisions of 2026-12-19).** One cap is added before parsing and two are lowered, all three
sized from the regex rules RE2 accepts in the catalog's feeds and the common ad-block lists (444 rules). (1) A pattern
of more than 1,024 bytes (`REGEX_MAX_PATTERN_BYTES`) is refused for its size, at build, at Core's load and by the save
check, before anything else reads it (after the opt-in 200-character cap, `REGEX_STATIC_LEN_CAP`, when that is on), and
the syntax-only check skips it, as it does a rule over the other caps checked before parsing. The parse of a rule costs
time in its length whatever it compiles to, and more than linearly for some constructs. The longest rule measured is 268
bytes (the longest of any kind, 14,021, is a lookahead RE2 refuses). (2) A rule of more than 4 `\p`/`\P` escapes
(`REGEX_MAX_CLASS_ESCAPES`) is refused unparsed: a large Unicode table costs up to about a fifth of a millisecond to
parse, and no rule measured holds one. (3) A rule whose ranges and classes walk more than 2,048 runes to case-fold
(`REGEX_MAX_RANGE_WIDTH`) is refused unparsed: a rune that folds costs several times one that does not, and the widest
rule measured walks 468. The length and width caps are about four times what the rules measured need; the escape cap is
4, where no rule measured uses any. Within these caps a literal outside a class costs little to parse, so it counts
nothing toward the range width. Measured on a review worker, one feed at the caps on its rules and instructions,
whatever its rules hold, takes at most about 10 s at Core's load of its served rules, and about 1 s when every rule is an
alternation of 1,024 bytes. That is per feed: each feed at the caps adds as much, and no cap bounds the feeds together.

Current caps on each regex rule (2026-12-19), superseding the figures in the amendments above: 1,024 bytes, 4 `\p`/`\P`
escapes, 2,048 runes of range width, 5,000 instructions, 32,768 character-range entries in the program or its one-pass copy.

### DNSBL regex case-insensitivity invariant (#2079, #2097, #2098, #2099, #2199)

Domain names are case-insensitive, so **everything that evaluates a domain-matching regex
must be too** — by lowercasing for plain comparison, by `re.IGNORECASE` for a compiled
pattern, never by folding a pattern's own text. Every regex that matches a query name carries
`IGNORECASE` (feed/user regex load and the save-time check, both RE2 with `(?i)`); the domain-literal reduction grammar (prod the Go decider, the
reference oracle `tests/test_adr07_decision_spec.py`, and the benchmark spike
`legacy/benchmarks/spike_adr07_regex.py` — kept in lockstep) admits either case and lowercases the
folded key at fold time, so a mixed-case literal reduces identically to its lowercase twin.
The exact-form fold's optional `(www\.)?` prefix strip is the one fixed-text token in the
grammar that contains a letter (the other prefixes -- `^`, `(.+\.)?`, `(^|\.)` -- are pure
metacharacters, so case never applied to them); that token is matched case-insensitively too
(#2199) -- a source pattern spelling it `(WWW\.)?` folds exactly like the lowercase form. Such a block
rule gives two exact entries, `D` and `www.D` (#5947).
One construct stays deliberately case-sensitive because it analyses **pattern text**, not
domains: the plain-domain label charset `_DNSBL_LABEL_CHARS` (runs strictly after `normalise()`'s
own lowercasing, so widening it would be redundant). A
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

**The line itself, not the feed it came from, now decides its parser.** One predicate,
Core's `isABPRuleLine()` (`go/pfb_core/feedparse`, ported from PHP's `pfb_dnsbl_is_abp_rule_line()`), is the single
capture guard of the feed parse, mirrored by the decider's per-line routing in `build()` (the ADR-21 `||`/`@@||` short-circuit, broadened to the
full shape set: `||…`, `@@…`, `/regex/…$options`, and the element-hiding family
`##`/`#@#`/`#?#`/`#%#`/`#$#`). A matching line is captured verbatim, but for the
Unicode host of a `||host`, `@@||host`, `@@|host^|` or `.host^` rule (staged as punycode, valid UTF-8 only, issue #4089), and reaches `parse_abp()`
regardless of which feed it sits in. For downloaded `$denyallow` rules, the parser strips inline comments and checks that the rule
can be used before it selects Adblock for the feed or stages that row. The capture guard leaves rule matching to the decider,
not a parser, so `parse_abp()` stays the sole ABP authority. `isSkippableControlLine()`
gives the plain path the same `''`/`!`/`[…]` comment/control skip the old ABP branch had, with a
bracketed-IPv6 carve-out: `unbracketIP6()` runs FIRST, so `[2604:2dc0::]` unwraps and
collects to the DNSBL-IP firewall pass (never treated as an ABP `[section]` comment); only a
non-IPv6 `[…]` is dropped as a control line.

**Amended by issue #4272: an Adblock feed is parsed as Adblock again.** A feed is an Adblock feed
when its first non-blank line is an Adblock-family header (`[Adblock Plus 2.0]`, `[uBlock Origin]`,
`[AdGuard]`) or, failing that, when any line that is not `#`-led
is an Adblock rule or an AdGuard HTML filter (`feedparse.DNSBLFeedIsABP()`). A custom list is an
Adblock feed only by its header. In an Adblock feed, each line goes to the capture guard above (which now also knows
AdGuard's `#$?#`, `#@$?#`, `#@?#`, `#@%#` and `#@$#` cosmetic markers) or to
`abpFeedLine()`, which keeps only an LDH hostname with an ICANN TLD (optionally
`:port` and `/`), a hosts line, or an AdGuard DNS hostname mask, and drops everything else. A kept
hostname re-enters the plain path as a bare host; a mask that becomes `||host^` is written as an
ABP row. IP extraction runs on Adblock rule lines only. The plain path had been cutting Adblock
path rules (EasyPrivacy's `.imgur.com/lumbar.gif`) down to a block of the whole domain.
Core's DNSBL feed stage classifies the feed before it parses it (issue #4273), and the parse mode and the PSL's ICANN
TLD set are part of the stage's parse settings, so a change to either reparses a reused feed. A Custom List keeps a hostname under any TLD but a
number (`feedparse.AnyTLD`), such as `device.lan`, as its save does (issue #6162).

**Amended by issue #4284 (ported to devel by #4287): zone entries can leave out their apex.** The
capture guard (feedparse's `isABPRuleLine()` and the decider's `dnsblIsAbpRuleLine()`) also takes AdGuard's subdomain-only mask `.host^` (optionally `$options`), in
any feed, so it also makes a headerless feed an Adblock feed. The decider's `parseAbp()` reads it as a
block rule that leaves out the apex, and `build()` writes it as a zone entry whose apex payload is the
next entry in rank (resolved the same way for the key itself), or none. The coverage is `apex = a.apex || b.apex`, so a `.host^`
never unblocks a host that another rule blocks. The key itself is still decided by that
payload, with its own band, attribution and TOP1M filter. The suffix walk (`zoneEntryFor()`) uses the
apex payload when the matched key is the query name itself, and keeps walking up when there is none. A
`.host^` whose key cannot be a zone is dropped instead of becoming an exact block. That happens on TLD
Exclusion, and under the PSL feed policy's `apex` demotion, which tallies it as `suffix_drop`. The TLD
Exclusion drop is not tallied, because it follows the user's own setting. The `$badfilter` signature of
`.host^` carries a marker, so `.host^$badfilter` prunes only `.host^`, and no `||host^` or `/re/`
badfilter prunes it.

**Amended by issue #6796: an asterisk in the name of a `||` or `@@|` rule stands for any text, none and dots too.** `parseAbp()` makes such a
rule a `nameMask` (`name_mask.go`), which searches a name for the pieces between the asterisks, at the name's start and below each dot, or for `@@|` at the start and behind one `www.` alone. The masks
are in the same tables as the regex rules and decide at the same bands, but they are no regular expressions: none of the limits of those counts
them (AdGuard DNS Filter has 394: as expressions, over 11,000 instructions and 0.3 ms for a name; as masks, 4 µs), and a block is logged as `<feed>#<name>` with the group and
the Logging of the feed. Conditional masks use a unique `<feed>#conditional-<index>` key so separate conditions keep separate entries. A name that ends in a dot with no `^` or `|` behind it goes on: `||host.` is the mask `||host.*`, which takes in
`host.com` and not `host` (issue #6810). So `||example.com.` is not `||example.com^`, as AdGuard has it too. A feed's `||*.host^` is `.host^`, so that the PSL feed policy, the refusal of a whole TLD
and the TOP1M setting hold for it, and the log names the feed alone; its `@@||*.host^` is dropped for a whole TLD, and where that policy is `ignore` or `apex`. As with a regex, no policy judges any other mask, nor does the TLD Exclusion List narrow one, a Custom List's `||*.host^` included. A name that
cannot be used, such as an unconditional `||*^`, is tallied as `shape`. A rule for a page (a path, or an option that DNS has no use for) is skipped without a tally,
as one without an asterisk is, but a Custom List refuses on save each Adblock rule that the build would skip (`IgnoredRule()`), unless the stored list has the line.

**Amended by issue #4294: rows that collide on a name are ranked, not overwritten.** The higher band
wins and, within a band, the row the manifest lists first: the groups in the order of the DNSBL
page, with the category feeds before them and a `Primary` group before those (of several, the last
one on the page comes first). The winner decides the reply (the group's blocking mode) and the group
the block is logged under. It had been the row written last, so a `Primary` group lost to every
other one, a feed could replace a Custom List entry, and an Adblock rule always replaced a plain
row. A winner that does not block every name of the key (a `.host^`, or a group that TOP1M filters)
leaves the rest to the next in rank. An exact entry is still looked up before a wildcard one. The
whole-TLD entries of the former TLD Blacklist belonged to no row and had a band of their own; a Custom List of TLDs has the row of its group (issue #6162).

**Amended by issue #5943: what the user defines outranks every feed.** The blocks of the settings (TLD Allow, IDN Always and IDN Confusable) have a band of their own (`PRIO_SETTING_BLOCK`),
below the user's Custom Lists and above every feed rule, `$important` included. Only the
user's own allows lift them; the domains of a Custom List that a group uses as Permit are among those,
at the rank of a temporary unlock (issue #6119). A leading dot in a Custom List means the domain with all its
subdomains. As Deny, a name that the Public Suffix List has (`.com`, `.co.uk`, and `.github.io` while Private Domains count) is still that
name alone (`pslListed`), while a TLD that it lacks (`.lan`) is blocked whole. As Permit it covers all below it. Without the dot, a line used as Permit is that name and its `www.` name, and one
used as Deny is that name alone: Wildcard Blocking is for downloaded feeds, and so is the TLD Exclusion List, which still narrows a `||name^` rule of either kind. In a Custom List used as Permit such a rule allows the name with its subdomains. The parser keeps the dot in the row of a Custom List alone
(`subtreeLine`), and drops it for a downloaded feed. A Custom List of regular expressions or TLDs (issue #6162, `content` of its manifest row) skips the parser: its patterns
block or allow at the ranks of the user, in the order of their lines and before the `/re/` rows of other Custom Lists, and its TLDs block or allow all below them at the ranks of a Custom List, on the Public Suffix List or not. On the numeric path they are asked also when a feed's list holds the name.
A Custom List on Deny outranks TLD Allow and IDN Blocking there, so the log names it where they block as well; with
nothing loaded that needs that path (an allow, a regex or an `$important` rule of a feed, a Permit
source, a Custom List's block of a domain with its subdomains or of a TLD, a user's regex, a Group Policy), the first match is still the one logged. As with a Custom List
entry, the rule that wins also gives the answer and the logging. The TOP1M list of a Group Policy is
a downloaded list, so it does not open such a name either, as in Baseline. Version 1 snapshots written before this change
kept the earlier ranks until the next Update. The version 3 upgrade rebuilds those rules using the current ranks.

**Amended by issue #4286 (ported to devel by #4287): a `$badfilter` prunes only a rule of its own
type.** The build (and `reconcile()`, for a list) prunes a feed rule whose kind (block or allow) and signature both match a feed
`$badfilter`. A regex's signature key is `/pattern/`, so `||host^$badfilter` never prunes the regex
`/host/`, and an `@@` rule's `$badfilter` never prunes a block rule, nor the reverse. Hosts and
bare-domain lines take the plain path, which `$badfilter` never reaches.

The manifest build is the sole DNSBL classifier in every TLD mode. Core publishes each feed's
raw rows and metadata, then the gateway's decider routes plain and ABP rows through the production
matcher build.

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
never `/re/` regex rules. Every line class outside the delta table stayed
byte-identical to the pre-change base; Core's feed-parse corpora (`go/pfb_core/feedparse/*_corpus_test.go`) carry those
rows forward.
See `legacy/ADRs/ADR_62_DNSBL_Unified_Line_Parsing/`.

### DNSBL interchange format — compact NDJSON (issues #1083 and #1177)

Core's DNSBL feed stage (`go/pfb_core/update/feedrun`) writes each feed's parsed rows as `<feed ID>.parsed.ndjson`: one
JSON value per physical line, a compact two-string array with one of four tags.

```text
["d",D]
["a",R]
["regex",N]
["tlds",S]
```

`d` carries a cleaned domain; `a` carries an ABP rule, verbatim but for a Unicode host (punycode). The last two are the rows of a Custom List of regular expressions (a line led by its
six-digit number) and of TLDs (issue #6162). All rows of its file have the one tag, which says what they are while a later parse fails. There is no wildcard tag: the decider's build classifies
each `d` row as an exact domain or a wildcard/ZONE entry. The reader (`dnsbl.ReadStaged`, `go/pfb_core/dnsbl`) also takes
the issue #1083 objects (`{"kind":"domain","domain":D,"log":L,"feed":F,"group":G}`, `{"kind":"abp","raw":R}`) and
rejects every other shape. The schema carries no version field, so any change must stay backwards-compatible:
issue #1177 changed the writer to compact arrays while the reader kept the object shapes.

Core's DNSBL publication turns the staged rows into `dnsbl/feed-<name>` bodies (a domain or an ABP rule per line,
as the `.raw` files hold them; for a Custom List of another content, a numbered regular expression or a TLD) and `dnsbl/manifest`; pfB-DNS's Core input writes them out as the manifest and
the `.raw` files the build reads.

### Feed-at-suffix policy — issue #2371

Two `PfbConfig`-registered selects, `dnsbl/pfb_psl_feed_private_policy` (PSL PRIVATE —
shared domains, e.g. `github.io`) and `dnsbl/pfb_psl_feed_icann_policy` (public suffix),
each a `PfbFeedSuffixPolicy` enum (`ignore`/`apex`/`honor`, absent → Honor), govern what
a **FEED**-provenance block or domain allow does when its normalized name resolves EXACTLY to its
winning public suffix. **USER**-provenance rows (Custom_List, sovereign ABP, the whitelist) are
exempt in every state, and an irreducible regex is not a suffix name.

**Enforcement points** (the Go decider): both the plain `tld_wildcard_classify()`
loop and the ABP reconcile-fold loop run every suffix-apex FEED row through
`dnsblSuffixFeedPolicy()` — `ignore` drops the entry (tallied `suffix_drop`); `apex`
demotes a would-be wildcard ZONE anchor to an exact-apex DATA block (tallied
`suffix_demote`); `honor` leaves the row alone (pre-#2371 behaviour) — an explicit ABP
wildcard rule can still blanket the suffix even under `honor`. The rows of a Permit feed (not those of a Custom List on Permit) and
the `@@` allows go through it too (`allowAtSuffix`, issue #6003): `ignore` drops the allow, `apex`
narrows one that covers the names below the suffix to an exact allow, which covers the name and
its `www.` name as every exact allow does; an allow that is exact already is neither changed
nor tallied. A policy != `honor` is ALSO a third authority load gate in
`_dnsbl_config_from_manifest()`, applying regardless of Wildcard Blocking (ABP zones exist independently of it, #1255). The two
tally buckets ride the existing reject-stats bucket enumeration (`_tally_reject()`)
PHP already consumes.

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

A DNSBL **DATA** update is a **zero-downtime background swap — no restart**. pfB-DNS holds the matcher strata as one
frozen snapshot behind a single module reference, builds the next generation off the live one, and swaps the reference
atomically, so no query sees a torn read and none is dropped. A bad or partial build keeps the last-good snapshot
serving. The swap is RAM-gated (`pfb_unbound_reload_ram_*.go`): a build that does not fit keeps the old generation and
retries. The decision cache is cleared on a swap; blocks are never cached, so block-to-allow takes effect at once.

On the Outpost, a data-only apply while pfB-DNS hosts the module and runs, with no new `unbound.conf` made live, does
nothing but record the apply: `pfb_reload_unbound()` logs `pfB-DNS takes the data from Core` and returns (issue #3977).
There is no reload sentinel, no applied-generation marker and no wait. Still restarted: an `unbound.conf`, mode or
Resolver change and a host that is down (`DnsProxyReloadRestartTest`).

**Core hosts pfB-DNS** (issue #4303 slice B-c): `pfb-core` runs the gateway in its own
process (`go/pfb_core/pfb_dns.go`). The decider boots from `<state>/dnsbl.snapshot`, the file the Update worker writes, and
from Core's `dns` and `policy/dnsbl` projections; the temporary unlocks Core holds and those settings are an overlay composed
on the loaded snapshot and swapped in as one generation (`decider/snapshot_host.go`). For a running pfB-DNS installation on pfSense,
the installer asks the new Core to prepare the replacement from local lists while the old Core serves. Preparation and
activation both take the Update lock. The new Core checks the prepared file and its inputs before replacing the old
snapshot. It can rebuild from the published manifest at startup if preparation was unavailable or its inputs changed.
A running Update retains ownership of the snapshot and can supply the replacement. Core loads the file again when an
Update is done, with the settings Core read again for that Update
(a change no page announced, such as a restore or an HA sync, is served then). That load is queued before `GetUpdate` stops
reporting the Update running and can end after it; `GetDNSStatus`'s `snapshot` says when it is over (issue #4850). `SettingsChanged` and `SetTemporaryUnlocks`
swap a new generation with no load, and so does any other read that moves the settings to a new revision, such as the
quarter-hour maintenance's (issue #4623). A missing, damaged or other-version file keeps the generation served,
and a swap that panics keeps the last good one. **At start, and at a reload while none is served** (issue #4986, `decider/snapshot_previous.go`), such a file, or one whose last two loads
never ended (Core ran out of memory, say; `dnsbl.snapshot.loading` counts them, and `dnsbl.snapshot.previous.loading` those of the previous one), gives way to `dnsbl.snapshot.previous`, the snapshot
before it, which the worker keeps when it writes a new one unless that one is damaged or ended Core. With neither, or with settings that do not read, clients get SERVFAIL rather than
an unfiltered answer, until the next Update; the firewall's own queries (plain DNS over loopback) are still answered, as that Update needs them. A box
that has no snapshot at all has not had its first Update, and forwards. All but the last are reported as a degraded `dnsbl` and in the notice
`pfBlockerNG DNSBL snapshot`, which the next good snapshot closes, or pfB-DNS turned off. A quarter hour starts a `retry` Update for a snapshot that is missing or damaged (`manifestMissing`), once a day while it stays so, but not for one that ended Core, as building it again would have it end Core again. A stop of Core during a load does not count. A load has no time limit: at a start nothing is answered while it lasts. There is no poll, no cache folder, no `pfb_unbound.ini`, no
sidecar manifest, no `ReportApplied` and no RAM-disk archive: the coreinput package, `--core-socket`, `--user` (the Outpost
starts Core as `_pfblockerng`) and the `pfb_dns_proxy` rc service and its `pfb_dns.sh` dispatcher are gone. While it hosts pfB-DNS, Core runs a
GC before each load and sets a soft memory limit of half the box's RAM, so a swap's two generations do not take the box.
A DNSBL page save marks its settings pending and tells Core; it starts no Update (issue #4706, owner 2026-12-17, as on 3.3
and 4.0). What the build reads (the PSL feed policies and private switches, TLD Wildcard, TLD Allow, the regex cap) reaches
pfB-DNS through the next Update's snapshot. TLD Allow with its PSL private switch, IDN Blocking with its two Confusable switches,
and CNAME Validation are read at query time, so the file carries the values the build used, and those are served, after a Core
restart too, whatever the settings say meanwhile (issues #4806, #4828). Rebuilding an older format captures those values
from the settings at upgrade. While no file has loaded, TLD Allow and IDN Blocking block nothing.
What the snapshot file leaves to Core's settings (the old bypass list until it is a Group Policy: `snapshot_file.go`)
is served as the last Update had it (issue #6100, "What waits for an Update" below). The decision cache cap (`snapshot_host.go`) takes
effect when Core is told.

**Group Policies** (issue #1617): each policy that is on is a layer of the snapshot, beside Baseline. `PoliciesOf` names the policies of
the client of a query, in order, from the text of the same snapshot; Baseline is always the last layer. `evaluate` merges what the layers
say by strength first and by order second (issue #6096): what the user permits or blocks, then the blocks of settings, then feeds and
TOP1M; of equal rules the first layer's decides. No AAAA and SafeSearch, with the DNS over HTTPS list, change the answer: the first layer
that has one for the name applies it, unless what the earlier layers say together blocks the name (for SafeSearch also the same layer, and the user in any
layer) or the user permits it in an earlier layer. The names of No AAAA are those of the Custom Lists with this action in the DNSBL groups of the layer
(issue #6168); they block and permit nothing, and `noAaaa` `off` of a policy turns off those of the later layers. `Bypass All` ends the
layers: only those before it decide, and what they leave alone gets the upstream's answer. A temporary bypass skips all layers. A feature a layer has off is off in every
layer after it, except Wildcard Blocking, whose Off is for that layer's groups alone. A client without policies asks Baseline alone. A layer's answer is
remembered per name and policies asked so far. A name of a CNAME chain is merged the same way. Only the layers with CNAME Validation on block it, but
what the user permits in any layer lifts a feed's or a setting's block of it. What permits the name asked covers it against the blocks of
every layer that are no stronger, those of its own layer included: a feed's `@@||name^`, `@@/regex/` or Permit row lifts a feed's ordinary block of the target.
Only TOP1M does not count in its own layer, and of Baseline only what the user permits counts in the others. Its block is not remembered: the chain of every answer is judged anew, so the block ends with the CNAME (issue #5932). An
answer that is one CNAME alone is not judged (issue #5147). Temporary unlocks and locks count in every
layer. `dnsbl.log` and `dns_reply.log` name the policy that decided ([alerts-reports-pipeline.md](alerts-reports-pipeline.md)).
`evaluate` only says what is decided; `act` answers, logs and counts. A trace (issue #4299, [dns-trace.md](dns-trace.md)) resolves a
query with the same code in a module of its own, which keeps the verdict of each layer and leaves nothing behind.

The bypass list that versions before this had on the DNSBL page becomes a User Group and a first policy with `Bypass All`
(`settings.MigrateBypass`): the Update builds the policy into its snapshot, and Core stores it and empties the list once it serves that
snapshot, so its clients never lose their bypass. When the policy cannot be built, the Update reports `bypass_migration_refused` and
the list stays in force; a failure to store it is only logged, and tried again.

Boot (issues #4303, #4672): config.xml keeps the DNS Resolver on its Listen Port, and the Resolver hook has `rc.bootup` start Unbound on
loopback instead while pfB-DNS is on, then starts Core, whose gateway takes 53 at its first `ListenersUp` ("Boot: no unfiltered
answer" below).

Pinned by `go/pfb_core/dns_host_test.go`, the decider's snapshot tests and `pfb_unbound_reload_test.go`. See
`legacy/ADRs/ADR_10_Zero_Downtime_DNSBL/`.

### pfB-DNS: the DNS gateway (issues #3515, #3517)

*Since issue #4303 slice B-c (with #4298's forwarder), Core hosts the gateway and decides what it serves. It runs as `pfb-core` from
`/usr/local/etc/rc.d/pfb_core.sh` (service `pfb_core`, pidfiles `/var/run/pfb_core.pid` and `/var/run/pfb_core_daemon.pid`, log
`/var/log/pfblockerng/core.log`, as `_pfblockerng`). The `pfb_dns_proxy` rc service, `pfb_dns.sh`, the `pfb-dns` binaries, `dns_proxy.log`,
the gateway's command-line flags in any script, `RestartDNS`, and the control socket (issue #4459: its status moved to Core's `GetDNSStatus`) are gone:
where the text below names a flag (`--listen`, `--dot-listen`, `--no-module`, ...), read the field of Core's configuration it became.*

*Core derives pfB-DNS's configuration (`dnsConfigOf()`, `go/pfb_core/pfb_dns_config.go`) from its settings (the read-only `pfbdns`
projection: DNS > General's listener, transport, DDR, Mode, DNS servers, Transport and cache settings; `dns`, `policy/dnsbl` and
`maintenance`) and from the platform document the Outpost answers (issue #4448: interface and VIP addresses, the Resolver's state,
port and backend port, the system's DNS servers, host and domain overrides, the Resolver's ACL, static mappings, and Kea's leases, which the Outpost reads). It applies a configuration in
its own process, latest first (`dns.Gateway.Apply`: an unchanged one is a no-op, a start that fails is retried), on its start, on
`SettingsChanged` (every DNS page save, an apply that restarts the Resolver with DNSBL on, and the maintenance when config.xml moved) and on `PlatformChanged` (the Outpost's, once its
document changed), and after each quarter-hour maintenance run (issue #4599, Core's own wake while it hosts pfB-DNS: the maintenance may have rewritten the gateway's certificate; the Outpost's own platform reads, every five minutes, tell Core of an address or a learned DNS server). pfB-DNS serves while pfBlockerNG and pfB-DNS are on and,
in Unbound mode, the DNS Resolver is enabled (in Standalone mode, while a usable server is left to forward to; `dnslisten.PlanOf()`); `pfb_dns_proxy_launched()`
mirrors that decision for Status. PHP keeps the runtime Resolver move (`pfb_core_unbound()`, which the Outpost runs), the startup notice and the status, and reads what pfB-DNS
serves only from its applied status (Core's `GetDNSStatus`, issue #4459): the transports of the status panel list Core's listeners and refusals, and with
no applied status the panel claims no transport.*

*Modes (#4298). **Unbound**: pfB-DNS forwards to Unbound's PROXYv2 loopback port; while Unbound counts as down (#6532), pfB-DNS
forwards itself (the System > General Setup servers, then the DHCP/PPP/OpenVPN ones only when the server list may be overridden, then
Quad9, Cloudflare and Google) and files its own notice through the adapter's `dns_notice` op, closed when Unbound answers again or pfB-DNS stops (a dismissal outlives the stop by 2 s at most, #4441).
A platform that answers `unboundFallback` `false` (never pfSense) has neither: Unbound alone is asked (#6528).
Names that mean nothing outside the network are never forwarded (#4357, `go/pfb_core/dns/forward/own_names.go`): pfB-DNS answers the
zones that Unbound has built in (`localhost`, `.invalid`, `.onion`, `home.arpa`, the reverse zones of private addresses and the like),
and an A or AAAA query for a name without a dot, which costs the address of the few top-level domains that have one. That last answer is "no
data" rather than "no such name", which would deny `example.com` along with `com`; so is the answer for a name that has a local record or a
domain override below it (RFC 8020). A local record goes first, then a domain override. An unknown name of the system's
domain is answered with "no such name" only when the platform document says `system.domainLocal`, which pfSense takes from the
Resolver's **System Domain Local Zone Type**. The DS record of such a zone is still asked for, since it is the parent's to give, unless pfB-DNS answers the parent zone itself. A
DNS server inside the network that pfB-DNS forwards to is not asked for these names either; a domain override sends them there. Unbound mode leaves all of this to Unbound, but for the fallback.
**Standalone**: pfB-DNS forwards to the System defaults or the custom servers, and the Outpost stops Unbound through the adapter's `unbound`
op; Unbound comes back as config.xml has it when pfB-DNS stops or is turned off. The
forwarder (`go/pfb_core/dns/forward`) speaks UDP/TCP, DoT, DoH (HTTP/3, then HTTP/2) and DoQ, keeps per-route health with failover,
resolves a server's host name over plain DNS (bootstrap), and asks the fallback servers over the System Transport too.
Its reply cache is `github.com/maypok86/otter/v2`, bounded by Cache Size and by `min(least TTL of the reply's records, Maximum Cache Time)`, and by the MINIMUM of an SOA in its authority section, keyed by the question, the route and the query's RD, AD, CD and DO; replies from
Unbound are not cached, and Clear Cache on DNS > Status calls `ClearDNSCache`. In both modes pfB-DNS answers local names itself
(`go/pfb_core/dns/local`): host overrides, static DHCP mappings, Kea leases (through Kea's control socket when its `lease_cmds` hook is
loaded, else its lease CSV, read from every file Kea itself loads so that Kea's lease file cleanup drops no valid lease, #4538), the firewall's own name and their PTRs; domain overrides become forwarding routes to their own servers.*

*Pinholes (#5744, pfB-ZTA, in progress). The Mode of Baseline (DNS > DNSBL) turns it on, or a Group Policy for its clients. While `dns/pfb_zta_mode` or the `ztaMode` of a policy is `tag`, `monitor` or `enforce`, `dns/pfb_zta_interfaces` names an interface
and pfB-DNS has a configuration to serve, every new connection that comes in on it is tagged by whether pfB-DNS gave that client's device that address, or it is exempt. `monitor` also logs the denied ones,
and `enforce` rejects and logs them. A change of these settings takes effect with the next Update, as that of a Group Policy does, without a filter reload (issue #6100). Baseline's Mode works while DNSBL is off too.*

- *The table. `go/pfb_core/pinhole` holds, in memory, which addresses each device got in a reply: the A and AAAA records of the answer and the
  address hints of its HTTPS and SVCB records, each for its TTL (a day at most) and 10 minutes more. `0.0.0.0` and `::`, which answer a blocked
  name, open nothing, and one reply opens 256 addresses at most. Every reply with an address in it passes `gateway.replying()` before it is sent,
  whoever made it (the decider, DDR, the DNS name, local records).*
- *The firewall. `pinhole.Keeper` keeps the firewall's pinholes as the table has them, through the Outpost's `pinholes` job
  (`go/internal/link/pinholes.go`): `patch` opens and closes some, `replace` sets up all of them, `list` reads them back when Core starts. A reply
  that opens an address waits until the firewall has it, 250 ms at most. It does not wait for a client on loopback, at the UDP query limit, while
  the Outpost fails, or once a reply waited in vain, until the Outpost answers again. After a failure Core sends the whole table again, but reads
  the list again when that is what failed. Core closes each pinhole by its own timer; the firewall holds each 5 minutes longer, so that a repeated lookup asks for nothing.
  pf keeps no time for a table's addresses: a Core that starts gives the pinholes it finds there the longest time there is, 24 hours and 10 minutes. While Core is down, its pinholes in pf stay open.*
- *Devices. A pinhole is a pair of a client address and a destination, and a lookup opens it for every address of the client's device of the
  destination's family: the addresses with its MAC address in the neighbour table (`neighbours.device()`) on the same interface, those of the last 24 hours (with more
  than 16,384 addresses known, only those with an entry), 64 at most, and one more is a device of its own. So a lookup over IPv4, or over a link-local address, covers a connection over IPv6. A link-local address that the table has on two interfaces belongs to no known device: a lookup over it covers nothing else. The table keeps the destinations of each device beside its addresses, also,
  for a device with a MAC address, destinations of a family that it has no address of yet. An address that moves to another device loses its pinholes once Core sees that in the neighbour table: at a lookup or a logged denied connection of one of the two. What it sees is up to 5 seconds old. The look at the neighbour table
  runs beside the reply, within the same 250 ms. Core
  learns a new address at the device's next lookup, or when Monitor or Enforce logs a denied connection of it (`Keeper.Denied()`): pfSense 2.9 and 26.10 know the
  MAC address of a client whose connection they rejected, but not always after a silent drop. A client without a MAC address, for example behind another router, is a
  device of its own; a router or repeater that shows its own MAC address for its clients makes them one device.*
- *Limits. All devices together have 65,536 pairs at most. At the limit, the device that has the most makes room, with its destination that is closest to
  its expiry. A device with many addresses has as many pairs of each destination, so the clients behind a repeater reach the limit sooner.
  1,024 replies at most have their pinholes opened at once: one more waits for its turn, in every state, before its own 250 ms begin.*
- *Which clients. A client of pfB-DNS gets pinholes and waits for them unless the neighbour table has it on an interface that is not protected. A client without
  an entry there gets them, as a router can stand between them. So does one on a bridge or a member of one: pf sees its connections on
  the member, and the neighbour table has it on the bridge.*
- *Group Policies. `pfbDNS.perClient()` works out the mode of each client: that of its first policy that sets one (`ztaMode`), else `dns/pfb_zta_mode`; Bypass All is `off` at
  its place in the order. The firewall gets networks, not policies: those of the clients that are off (`exemptFrom`), of Monitor and of Enforce (`clientpolicy.Generation.Covered()`), and for each
  policy with exempt destinations (`ztaExempt`) its clients with them (`exempt`). The interfaces are the same for all policies. A policy counts from the Update that brings it, and only
  while DNSBL is on. When an exempt alias does not exist, the policy exempts nothing and the notice about Group Policies names it.
  A new address of a device whose User has a MAC address has the mode that its network gives it, else that of Baseline, until Core reads the neighbour table, a minute at most. Clients that are off get pinholes too, so that they have them when that ends.*
- *Exempt. These are tagged `pfb_zta_allowed` without a lookup: connections to the networks of each interface without a gateway (`internal` in the platform document; pf
  follows the networks itself, and the nftables Outpost looks them up), to the members of the alias `dns/pfb_zta_exempt`, to the members of a policy's `ztaExempt` from its clients, from the clients of a temporary bypass or the bypass list, and from the clients
  whose first Group Policy that sets a mode has the mode off (`Bypass All` counts as off; `Gateway.Bypass()`). `pfbDNS.protect()` puts them together, and any change of them is a `replace`: after a settings or platform change, an Update, a
  change of the bypasses or of a MAC address's addresses, and each minute while a Schedule decides one. While a policy sets a mode or an exempt alias, or exempts its clients, and some User has a MAC address, Core reads the neighbour table each minute: an exempt device may never ask pfB-DNS, and one that took its address is never denied. With DNSBL off, no policy and no bypass applies, so no client is exempt. While pfB-DNS does not serve, the policies it served last stay in force, and a temporary bypass that begins or ends then counts within a minute. After a restart of Core whose pfB-DNS cannot start, no policy applies: each client has the mode of DNS > General. A Core that starts
  leaves the firewall as it is until pfB-DNS serves, or fails to start: before that it does not know who is bypassed.*
- *Closed on failure. The tagging follows the configuration, not the state of the gateway: while pfB-DNS has a configuration to serve but cannot
  start, no reply opens an address, and a new connection is tagged as denied. Nothing is tagged without one: pfBlockerNG or pfB-DNS is off, or
  pfB-DNS needs a DNS Resolver that is disabled. After a boot nothing is tagged until Core has read the platform document.*
- *pf (`go/pfb_outpost/pinholes.go`). The anchor `userrules/pfb_zta` tags a connection
  `pfb_zta_denied`, and one of 64 anchors inside it, which the clients share, tags it `pfb_zta_allowed` when the client's own table holds the
  destination, on the protected interfaces only. A filter reload keeps an anchor's rules and tables. What goes to the firewall itself, broadcast, multicast and IPv6 link-local are
  always `pfb_zta_allowed`. A packet has one tag, and pfSense's own rules need theirs: a Captive Portal blocks a client without its tag, and NAT
  reflection passes what has its. pfSense's ruleset has the anchor `userrules/*` after those rules and right before the administrator's, so nothing
  of ours is in the ruleset. pf sees a destination there after its translation, so a port forward, 1:1 NAT or NAT
  reflection to an internal network is exempt with it. The exempt networks are in tables of `userrules/pfb_zta` itself.
  The package's removal flushes the anchors (`pfb_zta_teardown()`), as pfSense would go on evaluating them.*
- *Monitor. The last rule of `userrules/pfb_zta` logs what is still tagged `pfb_zta_denied` from the clients in the table `pfb_zta_monitor`, only the packet that opens a connection for TCP. It
  is pfB-ZTA's own rule in its own anchor, so Core switches it with a `replace`. The Outpost knows it by its tracker (`link.ZTAMonitorRule`), as
  pfctl lists no anchor's rules with pf's, and Core writes its events to `ip_match.log` with the feed `pfB-ZTA`. Clients of `Bypass All` are exempt, so they are not logged, unless a policy before it sets the mode `monitor` or `enforce`.*
- *Enforce. The anchor `userrules/pfb_zta_enforce`, which pf evaluates after `userrules/pfb_zta`, rejects what is still tagged `pfb_zta_denied` from the clients in its table `pfb_zta_enforce`, before
  any rule of the administrator. It logs what Monitor logs, with a tracker of its own (`link.ZTAEnforceRule`), and Core writes the events to
  `ip_block.log`. It rejects, and does not drop, so that the client stops at once and the firewall learns its MAC address. A `replace` loads the anchor last; while pf refuses the pinholes of a client, it only takes clients off an Enforce that is on already, all of them if none stays, and puts none on it, and one that turns Enforce off empties it before
  anything that can fail. Connections that are open keep their states. A Core that crashes, and safe mode, change nothing in pf: Enforce goes on, though the DNS-only Core of safe mode
  logs nothing and learns no new address from a denied connection. While pfB-DNS cannot start, Enforce rejects every new connection that is not exempt. It is suspended only when no Core opens pinholes for long.
  The stop in Core's rc script empties the anchor once Core and the Outpost are gone, also when the Outpost died first. The Outpost empties it when the DNS-only Core of safe mode spends a
  crash budget too, and tries again at each further exit until pf takes it. The crash file remembers that (`suspended`), and the reset of safe mode ends it. The tagging stays, so the administrator's own rules on the tags do too. An Outpost that suspended Enforce, or that starts with `suspended` in the crash file, loads it for no `replace`; the first one after the reset does.*
- *State. `Keeper.State()` says whether the firewall has the rules: `off`, `pending`, `on` or `refused`, with the error. `GetDNSStatus` carries it as `zta`, and DNS >
  General shows it (`pfb_zta_status()`). After 4 failures in a row Core files the notice `pfBlockerNG Zero Trust` (the adapter's `zta_notice` op) and closes it once the rules are in.*
- *nftables (`go/pfb_nft_outpost/pinholes.go`): packet marks in place of the tags ([nft-outpost.md](nft-outpost.md#pinholes)).*

pfB-DNS (its settings are on **DNS > General**; registered toggle `dns/pfb_dns`, runtime mirror `$pfb['pfb_dns']`, `sync` policy: only the enable syncs, like the DNSBL enable; its listener lists and transports stay node-local) is
the Go gateway hosted by `pfb-core` (UDP, TCP, DoT, DoH, DoQ), which decides DNSBL in its own process (`go/pfb_core/dns/decider`; there is no child), on the addresses of
pfB-DNS's own plain DNS interface list (`dns/pfb_dns_interface`, seeded once from the Resolver's) and on loopback (`127.0.0.1`, `::1`) at the Resolver's Listen Port (`unbound/port`, 53 by
default). It is the only DNS front end: there is no Python listener and no fallback to one. DNSBL runs only through it (issue #3770: the proxy is the only DNSBL host, and with pfB-DNS off DNSBL is off); it does not need DNSBL: in Unbound mode `pfb_dns_proxy_unbound_serves()` (`pfb_dns_wanted()`: pfBlockerNG
enabled, the toggle on, the Resolver enabled; and not Standalone) alone decides whether it serves, and the apply
reconciles it whatever the DNSBL `$mode` is.

| pfB-DNS | DNSBL | The DNSBL decider runs in | Core's module settings |
|---|---|---|---|
| off | on | nowhere: DNSBL is off while pfB-DNS is off (no decisions, no DNSBL runtime) | not serving |
| on | on | the gateway's in-process decider (`go/pfb_core/dns/decider`) | the module is hosted |
| on | off | nowhere | `NoModule`: every query is forwarded; with `ReplyLog` (the DNS Reply Logging preference is On) the decider's row writer logs each reply, see below |

Unbound never loads `pfb_unbound.py` (issue #3770): neither the `unbound/python*` config.xml keys
(`pfb_unbound_python()`) nor the `unbound.conf` patch (`pfb_unbound_dnsbl()`) carry it, and both strip a stored one (if config.xml refuses that removal, `unbound.conf` keeps the stored script while its file is in the chroot, and `dnsbl_cache` keeps `pfb_unbound.py` there while `unbound.conf` names it, #3838, together with its mount hook `pfb_unbound_include.inc`, which it stages only then, #3795); the upstream observer an earlier version stored goes the same way (issue #4303).

**The runtime takeover (issues #4303, #4672).** config.xml never records pfB-DNS's takeover: the Resolver stays on its Listen Port there,
and the package's Resolver hook, `pfb_core_include.inc`, keeps Unbound off it while pfB-DNS is on, in either mode, whether or not the
Outpost runs. The package stages the hook as `/var/unbound/pfb_core_include.inc` and names it as the Resolver's `python_script` (python
off; "The Resolver hook" below), so pfSense's `services_unbound_configure()` `require_once`s it before every regeneration: the boot's, the
package's own, and pfSense's (a Resolver or Access Lists save, Status > Services, an interface event, `rc.newwanip`/`rc.newwanipv6`,
OpenVPN changes). At each one the hook asks `pfb_dns_resolver_takeover()` for the takeover: the interfaces pfB-DNS serves (its plain DNS
list and the lists of the TLS transports that are on), Unbound's backend port and the loopback address Unbound listens on for pfB-DNS.
When Core's gateway takes over (the Outpost's `ListenersUp`, `go/pfb_outpost/listeners.go`), the Outpost binds plain DNS first, then runs
the settings adapter's `unbound` op: `stop` (Standalone) or `move` (Unbound mode). Given a takeover the hook, in that process's
memory only, sets `active_interface` to pfB-DNS's interfaces and has pfSense's own `unbound_acls_config('/pfb')` write the grants for
them to `/var/unbound/pfb/access_lists.conf` (every automatic row, honouring "disable auto-added access control", plus the Access
Lists), takes `unbound_auto_ednsbufsize()` over them while the Advanced page's size is automatic, then hands pfSense the moved Resolver
and puts the copy back once the regeneration returns; nothing calls `write_config()`. The moved Resolver has `active_interface` `lo0`,
no `enablessl` (DoT comes from pfB-DNS's own `dns_shared/pfb_dns_dot`, seeded once from it unless an explicit shared choice exists), the
automatic EDNS size of pfB-DNS's interfaces (a Resolver on `lo0` would advertise 16316 where a 1500-byte LAN gives 1432, measured at the
stub upstream on CE 2.8.1; an explicit size, or an admin's own `edns-buffer-size:` in Custom Options, which pfSense writes after its own
line, still wins), and a marked `server:` clause appended to `custom_options` (pfSense writes custom options after its Forwarding
`forward-zone:` block and the domain overrides' include, so a bare line there is a syntax error, and every admin line keeps the clause
stock pfSense puts it in). After its include of the grants (below) the clause repeats the admin's own `access-control`,
`access-control-tag`, `access-control-tag-action`, `access-control-tag-data` and `access-control-view` rows, verbatim and in their
order, so they still win as they win over pfSense's own grants unmoved (Unbound applies the last row for a netblock;
`test_unbound_clause_shape.py` asks a real Unbound). Repeating them in `server:` changes nothing a working Resolver relies on: Unbound
rejects such a row outside `server:`. An `include:` in Custom Options, whose rows the repeat could not see, refuses the move. `unbound/port` and `lo0` are **not** changed, so pfSense keeps
`127.0.0.1` and `::1` in the firewall's `/etc/resolv.conf` (it does only while the port is 53): the proxy serves that loopback port
itself, so the firewall's own lookups are DNSBL-filtered, and Unbound's own sockets move off it. The clause, between the marker lines
`# pfBlockerNG DNS proxy` and `# end pfBlockerNG DNS proxy`, sets `port: P+1` (a later `port:` overrides the earlier one for every
`interface:` line without its own port, so Unbound's `127.0.0.1`/`::1` listeners land on loopback P+1, plain and unused), has Unbound
also listen on `127.0.0.1@P` and `::1@P` for the proxy's PROXYv2 stream (`proxy-protocol-port: P`; the IPv4 line is omitted when
native `lo0` has no `127.0.0.1`), where P is 5353 (`pfb_dns_proxy_backend_port()`, see "Unbound's backend ports" below), and includes
`/var/unbound/pfb/access_lists.conf`: pfSense derives its IPv6 rows from `active_interface`, so with the Resolver on loopback its own
`access_lists.conf` no longer grants the LAN's IPv6 clients, whose address Unbound learns from the PROXYv2 header. The grants are as
fresh as pfSense's own at every regeneration (static routes, outbound NAT and IPsec mobile pools regenerate nothing in stock pfSense
either, and `services_unbound_configure()` skips an interface event on an interface the Resolver's own `active_interface` lacks, so a
prefix change there reaches the grants at the next regeneration or the next takeover change); an earlier version recorded a clause with the grants of its last Up and replayed it, so a grant changed between two Ups was
stale until the next one. Unbound accepts the include inside its chroot and the rows both lists repeat (the loopback ones, the Access
Lists), checked with `unbound-checkconf` and a live start on CE 2.8.1 and 2.9.0. Everything that finds or reports the clause keys on the
marker lines, never on a user's own PROXYv2 setup.

`pfb_core_unbound('move')` regenerates Unbound unless it runs with this takeover already: the clause's `# takeover {...}` line in
`/var/unbound/unbound.conf` says what it was made from, so a pfB-DNS interface change reaches Unbound at the Up that serves it, and
pfSense's own regenerations, which the hook moves, keep everything else current. A regeneration that leaves the marker out of
`unbound.conf` (pfSense did not load the hook) refuses the move. A Resolver that cannot be moved safely keeps its port, at boot too, with
the reason (`pfb_dns_proxy_move_refusal()`, and a script of the admin's in the hook's slot):
the Resolver disabled; the Python Module on (pfSense then loads that script's hook instead of pfB-DNS's); a Listen Port on Unbound's loopback pair (5353 or 5354, "Unbound's backend ports"); a directive of the admin's own in
`custom_options` that could take a listener, a second port or another file (an `interface`, `port` or `include` word, comments aside,
see below); a quote or a backslash left open at a line's end. Each regeneration and each Up checks again, so a line the admin saves
while pfB-DNS serves is refused at once. The notice `pfBlockerNG DNS Resolver move` says why, filed by whichever check finds it first, the
boot's included (there it is not sent to the remote notification services, which nothing resolves yet), and closed once the Resolver can
be moved or pfB-DNS is off. A script that an earlier pfBlockerNG version stored (`pfb_unbound_python_ours()`) also refuses the move, until
the next Update that includes DNSBL removes it and closes the notice; as every such upgrade passes through this, the notice then stays local and links to
the Update page (issue #6181). In Unbound mode the Outpost then binds no DNS listener, reports each as refused with that reason (pfB-DNS's
status lists them) and asks `start`; DNSBL does not block until the cause is corrected. In Standalone pfB-DNS serves all the same, and
the notice says that Unbound answers at each boot until pfB-DNS starts.

A Core that exits while it serves leaves the DNS sockets open in the Outpost (#4986): queries wait on them, and the next Core's Up gets
the same sockets. They close when that Core says that it does not serve, or when the settings turn pfB-DNS off meanwhile; a page that
saves with no Core running has the Outpost close them before it gives Unbound back itself.

When the gateway stops serving (`ListenersDown`, the Outpost's stop) the Outpost closes the DNS sockets, then asks `start`.
While pfB-DNS is on and the Resolver can be moved, `pfb_core_unbound('start')` keeps Unbound as it is, moved or stopped, and answers
`held`: port 53 is silent until pfB-DNS serves again, a gateway restart for changed settings included, rather than unfiltered. An
Unbound that runs unmoved is moved. Otherwise (pfB-DNS or pfBlockerNG off, the package removed, a Resolver the move refuses) Unbound is
given back as config.xml has it: started when stopped, regenerated when it runs moved, never while the Resolver is disabled. While
Unbound is held the Outpost asks again at every reconcile, and Core asks for one at each settings change, so turning pfB-DNS off gives
Unbound port 53 back with no gateway running; with Core down the page or the maintenance that could not tell it does so itself
(`pfb_core_settings_changed()`). The Outpost keeps `unbound.taken` in its run directory while it has Unbound, and reads the marker in
`unbound.conf` at its start, so a successor gives back what a predecessor or the boot took. Core's rc stop always runs
`php -f pfblockerng.inc dns_unbound` (the same `start`; its failure does not fail the stop) for an Outpost that died first; a stop of the
admin's, not the one inside a restart, passes `stopped`, and the notice `pfBlockerNG pfB-DNS stopped` says that nothing answers, until
pfB-DNS serves again or is turned off.

**Standalone with no server to forward to** (#4672: none configured, or a learned one not learned yet) serves Unbound mode until one
appears: `PlanOf()` and `pfb_dns_proxy_unbound_serves()` both say so, and Core restarts the gateway in Standalone when its platform data
names a server. With the Resolver disabled nothing can answer, and pfB-DNS does not serve.

Before #4303 the move was written to config.xml with a snapshot of the previous values (`dns/pfb_dns_saved`); the one-time
migration `issue4303-resolver-runtime-takeover` puts such a Resolver back (`docs/misc/config-gateway.md`). Pinned by
`DnsProxyRuntimeMoveTest`, `PfbCoreIncludeHookTest`, `DnsProxyUnboundModeServesTest`, `DnsResolverUnmoveMigrationTest` and the Outpost's
`listeners_*_test.go`.

**Crash-loop safe mode** (#4451). The Outpost starts Core again at once after its only exit within 10 minutes and 5 s after a
further one, until Core has exited 5 times within that time;
the Outpost's own stop of Core is no exit. It counts them in its crash file (`--crash-file`, `$pfb['core_crash_file']`), so daemon(8)
restarting the Outpost keeps the count; a reboot clears it. Then safe mode: the Outpost runs Core with `--dns-only`
(#4986), started again the same way without a limit, since nothing else filters DNS. That Core is pfB-DNS alone, with the snapshot
on disk: no Update, maintenance, metrics or counters, no CrowdSec, SPOA or firewall event log, and every mutating API method but pfB-DNS's own is `unavailable`;
`SettingsChanged` works, so turning pfB-DNS off still gives Unbound port 53 back. The Outpost closes the earlier Cores' job links and the SPOA socket, and
refuses every job but the settings job, the DNS listeners and the platform document, so no apply, settings write or hook runs and existing pf
tables stay as they are (a job Core requested before it is not stopped: a settings or apply job killed half done is worse). An
Update worker that outlived Core stops with its process group once its link hangs up, as it does on any Outpost stop. The
Outpost files the notice `pfBlockerNG Core safe mode` with Core's last exit (the adapter's `core_notice` op), and once more, saying that DNS may not
answer, when the DNS-only Core spends the same budget, which also suspends pfB-ZTA's Enforce (#5744); the General tab shows
it with a reset button. A reset (that button, `php -f pfblockerng.inc core_reset`, or a package install) removes the crash file,
closes the notice and restarts the service. The crash file is the pfSense driver's own: Core never reads it. Pinned by
`supervisor_*_test.go`, `crashes_test.go`, `dns_only_test.go`, `CoreSafeModeTest` and `GeneralCoreSafeModeUiTest`.

**A panic in one part of Core** (#4986, `go/pfb_core/internal/contain`) does not end the process that pfB-DNS runs in. It is logged with
its place, that step is lost, and the part goes on: the scheduler and what follows an Update, the minute clock, the event log, a SPOA
connection and SPOA's lists, CrowdSec, the feed catalog, the temporary unlocks, and pfB-DNS's log and statistics writers. An Update whose
start panics has failed, and its log says why. A panic of pfB-DNS's own workers still ends Core, which the Outpost starts again: they have
state that only a start makes whole.

The admin's Custom options are read the way Unbound 1.26.1 reads them, established with `unbound-checkconf -o` in the
`pfb-dns-frontend-unbound:trixie` image rather than from the grammar: a `#` starts a comment only outside quotes and only after
a space, a tab or the start of a line (`a#b port: 5300` and `a\ #x port: 5300` are not comments, and both move the port); `"`
and `'` each open a string that the other quote does not end; a backslash escapes the next character, inside strings and out;
a line ends a comment and a string. Unbound takes `port:` after another value on the same line (`prefetch: yes port: 5300`
moves the port), so `port:` and `interface:` are refused wherever they stand. `include:` and `include-toplevel:` are refused
outright: the file they name can hold any listener, and the proxy neither reads nor checks it. `outgoing-interface:` is refused
too, although it binds nothing, so that one word rule covers every `interface` key. Legitimate includes keep working: the
refusal applies only to the move, and giving Unbound its port back is never refused. This is a
lexical refusal, not an isolation proof. Not covered:
Unbound options that open a socket without an `interface`, `port` or `include` word (the image has no man page, so the list was
not read from the binary); other Unbound syntax errors, which Unbound rejects at start (a failure that predates the proxy); and
the Network Interfaces field, which pfSense writes outside the custom text (the Listen Port is refused separately).

**Unbound's backend ports (issues #3848, #4352).** Unbound's backend lives on a loopback pair: PROXYv2 on P, plain on P+1, where
P is the constant 5353 (`pfb_dns_proxy_backend_port()`; since #4303 nothing in config.xml stores it). It names the clause, the upstream
Core forwards to (`dnsConfigOf()`) and the ports `pfb_dns_proxy_listen_port_conflict()` tests the Listen Port against: a Listen Port on
P or P+1 refuses the move (above). Nothing checks which process holds P or P+1, and
the pair is never moved (owner decision, 2026-12-01, #4298): Unbound binds its port or fails, and the gateway forwards to P while Unbound runs
(`pfb_dns_proxy_upstream_ready()`: its pidfile names a live process). Once Unbound counts as down (three queries in a row and a probe without an answer) pfB-DNS forwards to the fallback servers itself (#4298,
Core's own notice). A query it leaves unanswered before that gets `SERVFAIL` (#6532). When Unbound is not running, the Service line and the startup notice say `the DNS Resolver is not running, so pfB-DNS forwards to the fallback DNS servers`. Pinned by `DnsProxyBackendPortTest`
and `DnsProxyReadinessTest`.

A Resolver the admin disables in Services > DNS Resolver ends Unbound mode: Core's plan needs the Resolver enabled, so the gateway
stops serving, the Outpost closes the DNS sockets, and its `start` leaves a disabled Resolver stopped. The status panel says pfB-DNS
is not active because the Resolver is disabled, and DNSBL does not block. `pfb_stop_start_unbound()` does not start a disabled
Resolver either (live, before that fix: the start log count rose by one after each DNSBL pass): it stops, unmounts and returns
without starting while the `unbound` section exists and is not enabled, for the DNSBL-only path (pfB-DNS off) too; an enabled
Resolver restarts as before, pinned by
`DnsProxyMovedResolverTest::testADnsblReloadWithPfbDnsOffRestartsAnEnabledResolverAndLeavesADisabledOneStopped`.

The one **Save DNS Settings** save on **DNS > General** (issue #3856) writes the pfB-DNS leaves (the toggle, the twelve listener settings, the DNS Name and the DDR settings), the DNS Reply Logging preference in the DNSBL section and the Resolver address settings, in one `write_config()`; only after that write succeeds does it run `pfb_dns_listen_vips_apply()` (Resolver VIPs and their advertisements), so config.xml always holds what the page reports: an apply write that fails leaves the settings saved, and the quarter-hour maintenance (`pfb_dns_listen_vips_upkeep()`) or the next save retries it. pfB-DNS is a service apart from the Update (issue #4798): after the write the save re-reads `pfb_global()` and runs `pfb_dns_proxy_ensure_running()` while pfB-DNS serves (rc script, certificate file, Core told, its reconfigure awaited and the startup notice filed), else writes the rc script (`pfb_core_service()`) and tells Core. A save that changes a setting an Update applies (`pfb_dns_update_settings()`: the pfB-DNS switch, which DNSBL, the Unbound integration, the DNS-redirect NAT rules and the DoT/DoQ block rules follow; the mode, the plain DNS interfaces and the Resolver VIP settings `pfb_dns_redirect_target6()` reads; the Protected Interfaces; or a synced setting the apply sends to the HA peers, see "Other entry points") marks the change pending. Only a change of the switch also starts the apply Update, with `pfb_apply_update_start()`, as the General page's save does, and renders its message when Core did not start it (the change stays pending; "What waits for an Update" below). Any other save marks nothing pending. Every pfBlockerNG writer of config.xml (that save, the DNSBL page's save, the wizard's reset, the registration a removal's recovery writes, Core's settings adapter and the background writers) does what pfSense's own pages do (issue #5330): it changes the copy its process read at start and calls `write_config()`, which writes that whole copy back. It takes no lock of its own, makes no fresh read before writing and does not retry, so the last writer wins, with the whole file: a write another process makes between this one's read and its write is replaced by this copy. A GUI save reads config.xml when its own request starts, so it keeps a change made while the form was open to a setting the form does not submit. The settings the form submits take the posted values, so a change another session made to one of them while this form was open is replaced. A write that config.xml does not take (pfSense's `write_config()` answers FALSE when it refuses one and -1 when it did not write) makes `pfb_dns_config_write_failed()` read the process's copy of the configuration again (`config-gateway.md`), so nothing that reads it takes the change for made; a page reports it as an input error and a background writer logs it. The wizard's reset deletes the package files only after its write (issue #3558), and a write that fails stops it before it clears the lists (#4818). Pinned by `DnsSettingsSaveTest`, `DnsblSettingsSaveTest` and `ConfigWritesTakeNoLockTest`.

pfB-DNS is a parent switch of DNSBL exactly as the pfBlockerNG enable is (issue #3770): `pfb_dnsbl_active()` is true only while the
pfBlockerNG enable, the pfB-DNS enable and DNSBL are all on, and every site that gated on the enable together with DNSBL (the apply's
`$mode` and its DNSBL passes and DNSBL IP aliases, the install's web server start, the metrics export, the widget's DNSBL statistics,
Core's `NoModule`) goes through it; the widget's DNSBL row open-codes the same three conditions, because its oracle test
extracts that expression with a `$pfb` of its own. DNSBL stored On with pfB-DNS Off is handled like DNSBL On with pfBlockerNG Off:
neither save is refused, DNSBL does not run, and every status surface shows DNSBL off. Pinned by
`DnsblActiveNeedsBothParentSwitchesTest` and `DnsblSaveWithPfbDnsOffTest`.

While pfB-DNS serves and DNSBL is on (`pfb_dns_proxy_hosts_module()`: `pfb_dns_proxy_unbound_serves()` or `pfb_dns_proxy_standalone_serves()`, and `pfb_dnsbl_active()`) the proxy is the only module host:
Unbound never is (issue #3770). Every liveness decision (`pfb_unbound_py_host_running()`: `pfb_dns_proxy_hosts_module()` and
Core's pid file `/var/run/pfb_core.pid`; the swap handshake default, ADR-61 convergence and retry, the zero-downtime fast
path and its in-flight check, and the dashboard widget) follows the proxy, never the Unbound process, `unbound.conf` or the
`unbound/python*` keys. Without a host nothing blocks: the apply ledger then says "DNSBL is not blocking: pfB-DNS is not active yet".
Checks about Unbound itself (stop/start, `is_service_running('unbound')`, `flush_stats`) are unchanged. With DNSBL off the proxy
hosts no module, so none of this applies.

**Listener settings and their one-time seed (issue #3538).** pfB-DNS's listeners and certificate are its own settings in the `dns` section, all `sync` `local`: `dns/pfb_dns_interface` (plain DNS), `dns/pfb_dns_dot`, `dns/pfb_dns_dot_port`, `dns/pfb_dns_dot_interface`, `dns/pfb_dns_sslcertref`, and the DoH and DoQ interface lists (the DoH and DoQ toggles and ports are not seeded and keep their own defaults). `pfb_dns_proxy_seed()` fills each one not seeded yet, once, from the DNS Resolver as config.xml keeps it (issue #4303: config.xml never holds it moved). The first seed is keyed on `dns/pfb_dns_interface` being `''`, not on absence: the registry pass gives an absent key its registered default, so absence cannot mean "never seeded". While that key is `''`, the plain DNS list takes the Resolver's `active_interface` (`all` when it has none), `dns/pfb_dns_dot` is On iff the Resolver had `enablessl`, the DoT port is the Resolver's `unbound/tlsport` (853 when it is not a port) and the certificate is its `unbound/sslcertref`; each DoT, DoH and DoQ interface list still `''` takes the plain DNS list. Seeding runs on the first load of **DNS > General** (written only when something was seeded). The settings projection Core reads goes through `pfb_dns_proxy_setting()`, so it carries the seed even before the seed is written.

**Listeners.** Core derives the listeners from pfB-DNS's settings and the platform's addresses (`dnsConfigOf()`); the gateway decides
DNSBL in its own process (`go/pfb_core/dns/decider`) and has no child. Ordinary plain DNS addresses come from
`dns/pfb_dns_interface`, with internal loopback always added. Enabled encrypted groups use their own interface lists and
`dns_shared` ports, but require a valid DNS Name. Automatically created Resolver VIPs instead use the fixed standard ports below.
`dnsConfigOf()` derives the addresses of pfB-DNS's own interface list (`dns/pfb_dns_interface`) the way `unbound.inc` binds them (explicit interfaces that are up
and enabled, an IP entry verbatim, else the interface's IPv4/IPv6 address) and, for `all`, every
address pfSense lists for the box (`get_configured_ip_addresses()` / `get_configured_ipv6_addresses()`, which carry
alias/carp VIPs; a list that names no interface gives none), never loopback (Core adds `127.0.0.1` and `::1` itself),
at each apply; PHP's `pfb_dns_proxy_listen()` makes the same derivation for the startup notice's warnings. By default a Resolver VIP joins the configured interface addresses, preserving clients
still using those addresses. Only DoH with a configured port of 443 replaces that family's interface addresses with its available VIP:
443 on the interface may belong to the webConfigurator or reverse proxy. Advertising DoH on 443 changes no listener.
Automatically created Resolver VIPs serve only standard plain DNS 53, DoT/DoQ 853 and DoH 443 for enabled transports; ordinary
interfaces and administrator-managed VIPs retain their configured family ports (#3699). Package-owned VIPs are excluded from all
four interface selectors, including stored-token recovery; administrator-managed VIPs and other unavailable stored tokens remain.
The opt-in `gen/pfb_dns_listen_vip_only` policy, off by default, restricts pfB-DNS's client-facing listeners to the selected Resolver VIPs,
without interface fallback for a missing VIP or family. Internal loopback remains. Its DNS Name answers use the available VIP pair,
including queries on loopback. The mode is dormant with pfB-DNS off and does not restrict standalone Unbound. While pfB-DNS is off,
a save refuses only a VIP-Only Mode newly turned on and stores an already stored one with its VIP settings unchecked; every check runs again once pfB-DNS is on (#3856).
Activation checks only the basic pfB-DNS, Resolver-address and selected-family prerequisites. VIP-only is a listener policy,
not certification of DHCP/RA advertisements: native defaults, pool/reservation overrides and custom DHCP configuration remain
the administrator's responsibility. Existing Resolver VIP advertisement and ownership handling remain; custom DNS lists do not
block activation. Clients still using non-VIP DNS addresses may lose plain DNS and DDR until DHCP renewal,
RA DNS refresh or manual reconfiguration. An empty core DNS list is not necessarily silent.
The DNS-list updater remains append-only in both listener modes: it preserves pre-existing interface DNS addresses and records
only the VIPs it adds. Disabling VIP-Only Mode never removes those original addresses; disabling Resolver Addresses removes only recorded VIPs.
Static DNS can use DDR, but those clients must be reconfigured by their administrator. No leases are deleted.
DNS redirection remains independent opt-in bypass prevention, not compatibility machinery, and is not enabled by this mode.
DDR designates the receiving address where that address has bound encrypted listeners. Certificate warnings follow those sets and
do not name public IPv6 addresses. Skipped interface entries are named in the log; down/disabled entries do not raise startup notices,
since their listeners return with the link (#3627). The gateway binds each
listen address on its own: one that cannot be bound (a DHCP/PPPoE/prefix change took the address away, a VIP on a
disabled interface) is logged once and skipped, the others are served, and it exits non-zero only when
no address binds. A DoT/DoH/DoQ setup whose certificate file (written from `dns/pfb_dns_sslcertref`, below) is unusable or absent at start (a passphrase-protected key, no file)
no longer stops the gateway: one line `TLS certificate not loaded: <reason>; ...`, the plain listeners keep serving, and the TLS
listeners are bound with no certificate until a usable one is handed over.
An address that comes or goes reaches pfB-DNS with the next `PlatformChanged` or `SettingsChanged`: Core applies the new
configuration in its own process.

**Certificate for DoT, DoH and DoQ (issue #3515).** The gateway never reads `config.xml` (it is root-only, and a renewal must not
cost a restart), and the key of the pfB-DNS certificate must not be readable by the user a network-facing daemon runs as, nor
by Unbound's. While an encrypted transport is wanted (`pfb_dns_proxy_tls_wanted()`: pfB-DNS's DoT, DoH or DoQ toggle is on)
`pfb_dns_proxy_certificate_export()` writes the certificate selected on **DNS > General** (`dns/pfb_dns_sslcertref`, found with
pfSense's `lookup_cert()` and `lookup_ca()`) to `$pfb['dns_proxy_cert']`, `/var/etc/pfb_dns/tls.pem`: the certificate, the
CAs its `caref` leads to nearest first (a missing CA or a loop ends the chain), then the key, mode 0600, in a directory of mode
0700 (made, or closed again, by the export), both root's and outside the Unbound chroot; nothing is `chown`ed to `unbound`.
pfSense writes the Resolver's own `sslcert.crt` and `sslcert.key` the same way in `unbound.inc`
(`unbound_generate_config()`, pfSense master `9363ac5b` and RELENG_2_7_2: `lookup_cert()`, `ca_chain()`, `chmod 0600` for the
key), root-owned and only while the Resolver's own SSL/TLS Service is on, which pfB-DNS moves off. A key that is encrypted, a key
that is not the certificate's, bad base64 and a missing certificate write nothing: the file keeps what it has and one notice per
reason (`pfBlockerNG DNS Proxy certificate`) says why. A file whose content is already right is not rewritten; a changed one
replaces it by rename. The file is written by every `pfb_core_service()` call (the apply, a restart, the installer, a
removal's recovery), by the quarter-hour maintenance (`pfblockerng_maintenance()` calls `pfb_dns_proxy_certificate_sync()`) and, when it
is missing (`/var` came up empty on a RAM disk), by the rc script's start (`php -f pfblockerng.inc dns_cert`, under `timeout(1)`,
before the launch; a failure is logged and the start goes on). It is removed by the next apply
or maintenance run once no encrypted transport is wanted or pfB-DNS is off, and by a package removal; every
refresh also removes `/var/unbound/pfb_dns_cert.pem` (`$pfb['dns_proxy_cert_legacy']`), the Unbound-readable copy builds of this
branch wrote before the key was made root's alone.

Core never reads the file. The Outpost, root, is given it as `--tls-pem` and reads it whenever it hands Core pfB-DNS's sockets
while DoT, DoH or DoQ is wanted (bound or refused): at Core's start and at every reconcile (the apply's `SettingsChanged`, and Core's wake of pfB-DNS
after each quarter-hour maintenance run, which follow the file's refresh). Its content travels in the listener reply's `cert` (at most 64 KiB), or
the reason it cannot be read in `certErr`. Core serves it through `GetCertificate` from the next handshake on: a renewal needs no
restart, fails no handshake and leaves open connections as they are; one that does not parse, or whose key does not match, is
logged and the previous certificate stays; a start with no usable certificate binds the TLS listeners with none, so that the first
usable one is served with no restart. The gateway has no control socket (issue #4459): its applied status is served by Core's
`GetDNSStatus`, on Core's API socket. Confining the gateway
to a directory after the drop (`chroot(2)`) is not done here: follow-up #3525.
Protocol, limits and log lines: `docs/misc/dns-gateway-transports.md`. Pinned by `DnsProxyCertificateExportTest`, the Outpost's
`listeners_cert_test.go` and the gateway's `ctl_status_test.go`, `tls_reload_test.go` and `tlsconfig_test.go`.

Lifecycle: the package removal does not touch the Resolver (issue #4303): config.xml never holds it moved, and Core's stop gives Unbound back (the Outpost, then the rc stop). `pfb_dns_proxy_deinstall()` runs before the uninstall disable pass and again after it: it removes the certificate file, and returns FALSE only while Unbound's python settings stay stored after the disable pass (below); `pfblockerng_php_pre_deinstall_command()` then stops the removal before the live-object teardown and the Keep Settings wipe, which would destroy the recovery path (pending-changes marker, generated files, package settings). Only status 3 makes pkg(8) abandon a removal: `rc.packages` discards the hook's return value and exits 0, and pkg only logs a failed DEINSTALL script and removes the files anyway (libpkg `pkg_delete()` aborts on a failed pre-deinstall script in developer mode only), while `pkg_script_run_child()` ends the whole pkg process with exit 0 on a script status of 3 (same code in pkg 1.12 to 2.4; observed against a pkg 2.1.0 build). So `pfblockerng.xml` exits with `PFB_PKG_REMOVAL_ABORT` (3) when the hook returns FALSE, and the package stays installed, with its runtime files and settings (pkg of pfSense 26.10 deletes the files all the same, see "A removal ends the Update" below).
pfSense's own half of the removal has already run when the hook starts, and persisted: `delete_package_xml()` stops the registered service (Core, which hosts pfB-DNS and the CrowdSec bouncer), unlinks its rc script, deletes its registration and the package's menu entry, and writes config.xml, and only then loads the package's include and evaluates the hook (pfSense master `9363ac5b`, `pkg-utils.inc` 1002-1097, and RELENG_2_7_2 `ec956d34` 993-1090; the pinned lines and a probe of a real pkg 2.1.0 delete are in the issue-3515 handoff). At the abort the proxy is therefore stopped, nothing is registered that could start it (`start_service()` and `stop_service()` act only on a registered service whose rc script exists), and a retry would find no registered service to stop, so the proxy would survive its stop and the removal would abort again for ever. `pfb_package_removal_recover()` puts that back, from what config.xml stores and without an apply: it drops the removal's masks (`$pfb['install']`, `save` and the lifecycle context) and re-reads `pfb_global()`, so Core is given the stored DNSBL state and not the uninstall's; `pfb_package_registration_restore()` appends the menu entry and the service from the installed `pfblockerng.xml` (`install_package_xml()`'s own append-and-dedupe over the copy `delete_package_xml()` just wrote, `write_config()` as pfSense writes its half: other packages' entries are untouched, nothing is registered twice); the rc script is written again; Core is told to serve pfB-DNS (`pfb_dns_proxy_reconfigure()`) and waited for to be READY (`pfb_dns_proxy_await_ready()`) while pfB-DNS serves (`pfb_dns_proxy_unbound_serves()` or Standalone), and Core is started when it is not running. The TOP1M teardown removes the DNSBL manifest and raw lists a restarted proxy loads its blocklists from, so it runs after the abort check and an aborted removal keeps them. Registration that cannot be written starts nothing, because a start through an unregistered service does nothing and a proxy started past it could never be stopped by a retry; the rc script is still written, and the notice names the failed step and the rc script's `start` command. The recovery never throws (a status other than 3 lets pkg delete the files) and never claims success it did not observe. What the removal's disable pass changed beyond that (an auto-created DNSBL VIP, the DNS-redirect and DoT/DoQ block rules, pf rules and tables) is not re-applied. The removal stops when config.xml does not take the write that removes Unbound's python settings (an earlier version's observer or DNSBL module). The order inside the disable pass matters: `pfb_unbound_python()` makes that write first, then `pfb_unbound_dnsbl()` patches unbound.conf and stages or tears down the scripts (`pfblockerng.sh dnsbl_cache stage|teardown`) by the script Unbound is given, all before the hook's second `pfb_dns_proxy_deinstall()` reads the outcome. A refused write therefore keeps the settings stored, schedules no unmount of the python libraries and sets `$pfb['python_removal_failed']`, and `pfb_unbound_dnsbl()` takes the script config.xml still names as the one Unbound is given: unbound.conf keeps loading it and its files stay staged, where a pass that treated it as removed would have torn them down before the removal stopped. `pfb_dns_proxy_deinstall()` then returns FALSE, before the TOP1M teardown and the hook's own `dnsbl_cache teardown` (the one the abort skips), and the notice says config.xml could not be written (`DnsProxyUninstallAbortTest`, `DnsProxyModuleGatingTest`). Known limit: the removal's last write (`remove package config sections on deinstall`, which persists the Keep Settings off wipe) is not checked, because the hook can no longer abort there (see Known limits). The operator removes the package again once config.xml can be written;
`pfb_reload_unbound()`'s restart path tells Core to reconfigure pfB-DNS after Unbound's restart and waits for READY
(`pfb_dns_proxy_restart()`, see "Readiness" below); the apply ledger reads the result. The zero-downtime swap never restarts
pfB-DNS. The apply runs no pfB-DNS service step except that reload restart and the release of a held Mode or DNS Interfaces (issues #4798, #6100): the DNS > General save calls `pfb_dns_proxy_ensure_running()`, which
writes Core's rc script and tells Core to serve pfB-DNS as config.xml says now (`pfb_dns_proxy_reconfigure()`; Core applies it in its own
process, so nothing is restarted from here), confirming only a start it made (see "Package upgrades and restarts" below). The installer regenerates Core's rc script and restarts Core on the new binary (see below).
Before that it registers the package's services and writes config.xml when it added one (`pfb_package_services_register()`,
issue #3562): an upgrade runs the install command after `delete_package_xml()` deleted them and before
`install_package_xml()` adds them back. `start_service()`/`stop_service()` act only on a registered service, so a
required restart would otherwise be a silent no-op, and Core would not be restarted on the new binary. The write makes the registration survive
a later fresh read of config.xml.
Pinned by `DnsProxyRuntimeMoveTest`, `DnsProxyMovedResolverDirectivesTest`, `PfbCoreIncludeHookTest`, `DnsProxyListenTest`,
`DnsProxyLifecycleTest`, `DnsProxyReloadRestartTest`, `DnsProxyApplyStartTest`,
`DnsProxyUninstallAbortTest` (the removal after pfSense's own half of it, the abort rows, the
recovery and the retry round trip), `PackageRegistrationRestoreTest` and the gateway's own tests under `go/pfb_core/dns` (`process_test.go`: an unbindable address is skipped, none binding exits 1); the live
sockets and resolv.conf are pinned by `tests/smoke/test_smoke_dns_gateway.py` and `tests/smoke/test_smoke_dns_proxy.py`.

**Readiness.** A proxy is READY, not merely alive. `pfb_dns_proxy_ready()` (issues #3560, #4459) holds only when Core's `GetDNSStatus`
(`pfb_dns_core_status()`, bounded by `PFB_DNS_STATUS_TIMEOUT`) reports the outcome `serving` and an applied status whose `ready` is true: the
gateway is ready once its in-process decider has booted and its listeners serve. A Core that does not answer, or a gateway still starting,
stopped or whose start failed, is not ready. The complete startup log ends in `ready upstream <host>:<port> pid <pid>`.
`pfb_dns_proxy_upstream_ready()` is Unbound running: its pidfile names a live process (issue #4352: no socket of P or P+1 is looked at).
`pfb_dns_proxy_serving_ready()` is `pfb_dns_proxy_ready()`, `pfb_dns_proxy_upstream_ready()` (in Unbound mode; Standalone has no upstream) and an answered
applied status (`pfb_dns_proxy_applied_status()`, the `status` of `GetDNSStatus` while the outcome is `serving`, issues #3845 and #4459;
a missing or malformed status fails closed): what an
activation waits for and what the status panel's Service reads as Running. The apply's change gate uses the
gateway-level READY alone.

The save's `pfb_dns_proxy_ensure_running()` uses one guard, `pfb_dns_proxy_confirm_started()`: a start made
by that call is an activation to confirm. Otherwise startup diagnostics run, and nothing else, for failed status
reads or a missing Resolver backend, regardless of which read fails (owner decisions,
2026-11-11; issues #3845 and #3848): no pass or save gives the Resolver back.
`pfb_dns_proxy_backend_problem()` gives the one reason the Service line and the startup notice share (see "Service line and
degraded parts"). A running gateway whose Resolver backend is down stays up.

The controlled Unbound restart waits for old
`unbound` processes to exit and refuses a second start while one survives.

`pfb_dns_proxy_running()` is the same READY test: Core serving pfB-DNS (the zero-downtime swap and the apply ledger use it). The Service line is Running only while the serving predicate holds, but retains
the current gateway's front-end bindings independently. A running Unbound does not prove successful recursion;
the boot query probe and the smoke tests prove actual DNS answers. A healthy repeated `start` of Core's rc script keeps the serving Core, and `start` runs under
`lockf -k -t 20 /var/run/pfb_core.lock` (the script runs itself once more inside the lock, guarded by an environment
variable): two starts (a DNS > General save's and the package stage's at boot, say) otherwise both pass the "already serving?"
check before `daemon(8)` has written a pidfile and both launch. A start that cannot take the lock logs an error and exits 75.

Every caller that starts or restarts the proxy waits for serving readiness (`pfb_dns_proxy_await_ready()`, on
`pfb_dns_proxy_serving_ready()`: 60 s, never under a lock): `pfb_dns_proxy_restart()`
(the reload and installer), and `pfb_dns_proxy_ensure_running()` only when it started or restarted the gateway. The installer does not
wait while the Resolver still runs a script of an earlier pfBlockerNG version, unless Core's restart failed: only the Update after the
install can hand pfB-DNS the port (issue #6181).
The quarter-hour maintenance only keeps the certificate in step (`pfb_dns_proxy_certificate_sync()`).
A proxy that is not serving within the budget changes nothing (owner decision, 2026-11-11; issue #3848): pfB-DNS never
fails to start, and the Outpost gives Unbound its port back only when the gateway stops serving (pfB-DNS turned off, pfBlockerNG
or the Resolver disabled, the package removed).
`pfb_dns_proxy_confirm_ready()` runs `pfb_dns_proxy_startup_check()` with the gateway-level readiness and returns FALSE: the stored
enable, `unbound.conf` and Unbound are untouched, config.xml is not written, and the proxy keeps
running (or its supervisor keeps starting it). The operator gets the startup notice ("pfB-DNS is not serving: it did not
become ready within N s", with the error Core reports; a start Core still reports `starting` with no error gets "pfB-DNS is
still starting" instead, issue #4671) and the Service line says why the proxy does not serve (see "Service line and
degraded parts"). A gateway that is ready with a backend that does not serve is checked too: the notice names the backend and why. A cause
that stands is not fixed by pfB-DNS (a gateway that exits at every start is started again by its supervisor every 5 s): the admin
corrects it, or turns pfB-DNS off, which gives Unbound its port back. The reload, the apply and the installer each read the result. Pinned by
`DnsProxyReadinessTest`, `DnsProxyMovedResolverTest`, `go/pfb_core/dns_status_api_test.go` (`GetDNSStatus` itself); live by `tests/smoke/test_smoke_dns_proxy.py` (the status, the lock,
racing starts, a proxy that cannot serve with every client port held, and a gateway that exits at every start, with the package's
service entry registered or absent).

**Startup check (issues #3538, #3625).** "Ready" requires the gateway and its Unbound upstream; it does not say every client address Core's configuration names is served (an
address that cannot be bound is logged and skipped, plain.go and tlsbind.go). After every start, `pfb_dns_proxy_confirm_ready()` runs
`pfb_dns_proxy_startup_check()`, which takes the readiness as a `bool`. Ready, it asks the gateway what it serves through
its applied status (`GetDNSStatus`), bounded by `PFB_DNS_STATUS_TIMEOUT`, with no polling.
Not ready, it reads the start's outcome from the same status (below); the check runs whether or not the wait ended ready, and changes nothing either way. One notice, id
`pfBlockerNG DNS Proxy startup`, names every problem, each as a sentence, in this order: the proxy never became ready (with the
outcome's `error`); a ready gateway whose Unbound backend does not serve it (`the DNS Resolver backend does not answer: <why>`, issue #3848); an address Core's configuration listens on that the list gives as `refused`, as `<kind> is not served on <host:port>: <the reason the list gives>`; each part of the status's `degraded` list, worded as the panel words it; and every warning of the listen derivation (`pfb_dns_proxy_plain_listen()` and `pfb_dns_proxy_tls_warnings()`: warnings only). Addresses are compared as the gateway prints them (IPv6 compressed and bracketed). An unknown list (NULL: Core does not answer within `PFB_DNS_STATUS_TIMEOUT`, the outcome is not `serving`, or the status is malformed) judges no listener and closes none of the notice's rows, though the warnings still file. A start with no problem closes the notice, every row of the id: pfSense's `close_notice()` removes ONE row per call and `file_notice()` files a row for every changed text, so rows are closed by key. The notices `pfBlockerNG DNS Proxy` and `pfBlockerNG DNS Proxy certificate` are never touched.
No PHP path reads the gateway's log for a state (issue #4707): Core's `GetDNSStatus` outcome is the one source. Its `error` is why the last start failed; Core keeps it while it retries that start (the outcome is `starting` again), so a start that keeps failing is never called slow, and drops it when a newer reconfigure generation or another configuration is asked for, or the gateway serves. Pinned by `DnsProxyStartupCheckTest` and, in Core, `gateway_outcome_retry_test.go`. `DnsProxyStartupCheckCurrentStartTest` and `DnsProxyNeverRollsBackTest` pin the rest of the startup check.

**Status panel transports (issues #3548, #3555, #3625).** The pfB-DNS status panel on **DNS > General** (`pfb_dns_status()`) has an entry per transport: plain DNS,
DoT, DoH and DoQ. One applied-status response supplies bound/refused inventory, the DNS Name, DDR advertisements and
upstream endpoint; no process argument scraping or automatic DNS queries are needed for those fields.
Core derives the listeners from its settings, so only its applied status says what they are: the rows are the status's bound and refused
addresses, and with no applied status the panel claims no transport. A transport with neither reads off (its toggle is off) or no listener.
These front-end rows remain visible when a lost backend leaves the service not Running. An unavailable applied DNS Name never falls back to saved intent.

**Service line and degraded parts (issue #3848).** `pfb_dns_status_service()` reads the applied status, first match wins: `Running` (status
readable, Unbound runs on the clause's pair); `Resolver backend not answering: <why>` (status readable, and not so: the DNS Resolver is
disabled, the gateway still forwards to a pair the clause no longer names (`the DNS Resolver moved to another local address; pfB-DNS follows it within five minutes`), or `the DNS Resolver is not running, so pfB-DNS forwards to the fallback DNS servers`);
`Not serving: <error>` (the gateway lives, and Core's outcome is `failed` with this error, issue #4707); `Starting`; `Stopped`. A ready gateway that gives no status is `Starting`: there is no upstream to name. The
status's `degraded` list (absent is none; a list that breaks the contract makes the whole status unavailable) is a row
`pfb-dns-status-degraded-<part>` under Service, a line of the widget's service title (which stays yellow) and a problem of the startup
notice (but `dnsbl`, which Core tells of itself: `dnsbl_notice`), all worded by `pfb_dns_proxy_degraded_text()`. `dnsbl` also turns the mode into `On, with DNSBL: DNSBL is not blocking:
<reason>; pfB-DNS forwards every query`, or `On, with DNSBL: <reason>` when the previous snapshot or SERVFAIL is served (issue #4986), and `tls_certificate` turns each listening DoT, DoH and DoQ row into `not_served`. Pinned by
`PfbDnsStatusDegradedTest`, `PfbDnsAppliedStatusDegradedTest`, `PfbDnsStatusPanelTest`, `PfbDnsWidgetStatusTest` and
`DnsProxyStartupCheckDegradedTest`.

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
address, in the panel's map or in the gateway's `listener-interface` entries. Every other address gets an entry, keyed as
`pfb_dns_proxy_host_port()` spells its host (an IPv4-mapped one as its IPv4 address): the gateway compares addresses by value (issue #3849). A state is an icon (`fa-check-circle`,
`fa-times-circle`, `fa-exclamation-circle`) with its meaning as hover title and as `sr-only` text, so no colour or shape stands
alone; a refusal also shows its reason. An off transport is its header alone, with no `<tbody>` (pfSense's `pfSenseHelpers.js` fills every empty one with a blank row); the not-in-use and not-active states show no
transport. Pinned by `PfbDnsStatusTest` and `PfbDnsStatusPanelTest`; live by the `ui_render` test of **DNS > General**,
`test_smoke_dns_gateway.py` (native all-transport tables, also with Unbound stopped while gateway bindings remain) and the
`ui_browser` test in `test_browser_dns.py`.

**Applied DDR advertisements (issues #3845, #4459).** The DNS General page reads the applied status from
Core's `GetDNSStatus` for its initial status and each authenticated, read-only refresh. The applied DNS Name appears
in **pfB-DNS Status**, independently of pending form edits. In-use/expected-running status failure is unavailable, not no name
or the saved setting. Off/not-in-use/on-but-not-active returns retain the original empty name; a still-running turning-off
gateway shows its actual name. Each plain listener's DDR records and local A/AAAA answers come from the same snapshot.
The gateway builds advertisements with `ddr.designate()`, the actual DNS reply builder, so loaded certificates, live listener
changes and DoH-443 advertisement overrides have the same effect in the panel and in query replies.
The status is built from the gateway's applied state under the gateway's lock, not on the DNS query path; Core's API serves it
to root only (the API socket's own permissions).
The panel reports **advertised** state, not a successful external DNS/TLS verification or a match against saved intent.
Explicit directed DNS diagnostics remain available in the test/probe helpers. Client ACL access, certificate trust and
encrypted endpoint reachability require independent checks; a status response does not establish them.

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
`$pfb['dnsbl_py_reply']`, default On, `sync` local; path and default unchanged), and its control is in the DNS General form on **DNS > General**,
which is reachable in either mode; the DNSBL tab no longer has it, and its save never assigns the key, so what the DNS General
save stored survives every DNSBL save. The pfB-DNS settings are a
separate form above it on the same page. DNSBL on: the gateway's decider hosts the module, which writes `dns_reply.log` as before; Core sets `ReplyLog` only with `NoModule` (DNSBL off) and the preference On, so a reply is never
logged twice. A change of the preference reaches the running pfB-DNS with the next `SettingsChanged`, with no restart. With `ReplyLog` the gateway's decider
(`go/pfb_core/dns/decider/pfb_dns_proxy_replylog.go`) leaves the module directory unread (so no module runtime dir, feed or ini is
needed), sets up only what the module's `init_standard()` sets for its row writer (the switch, the RCODE table, an empty noAAAA
table, the GeoIP reader when the database is installed, the log pipeline) and logs each relayed reply through the module's
row writer, the same call sequence as the module mode (the MODDONE row, and the servfail callback for a SERVFAIL, which makes
a SERVFAIL Unbound sent a client two rows in both modes; a query of the firewall itself gets one). What the gateway answers without the
decider (local records, the DNS name, DDR) it hands to the same row writer (`Frontend.Answered`, issue #6640), so these replies are logged in
both modes, with the type `local`, and counted with DNSBL on (a query of the firewall itself has the type `resolver` and is not counted); what the ACL refuses is not. For UDP the read loop does this itself, which costs it tens of
microseconds for each such answer. The log file, columns, escaping, retention and the Reports/Stats readers are
the module mode's. Nothing of DNSBL runs: no feed is read, no query decided, no watcher or database started. Logging cannot
change an answer: a log directory that cannot be written costs one "Failed to write" line and the gateway keeps forwarding.
The rows are pinned against `tests/fixtures/dns_reply_standalone_rows.json` by `pfb_dns_proxy_replylog_test.go` (which also
holds the RCODE names equal to the module's) and `tests/dns_proxy/test_gateway_modes.py` (the real gateway and Unbound);
`DnsReplyStandaloneRowsTest` reads the same rows through the Reports and unified.log converters. The page contract is
`DnsReplyLoggingPreferencePageTest`, Core's `ReplyLog` `go/pfb_core/pfb_dns_config_test.go`.

**No upstream-block observer (issue #4303).** Unbound runs no pfBlockerNG python: the observer module `pfb_upstream_observer.py`, its
`/var/unbound/pfb_upstream.sock` and its include hook are gone, and `pfb_unbound_py_host_running()` asks Core only
(`pfb_dns_proxy_hosts_module()` and a launched Core), so nothing else reads as the module host. Pinned by `DnsProxyRuntimePredicateTest` and
`DnsblHostIsPfbDnsOnlyTest`.

**Boot: no unfiltered answer (issues #4303, #4672).** pfSense starts Unbound inside `/etc/rc.bootup` (`services_unbound_configure()`,
after `interfaces_configure()`), and runs package rc scripts only afterwards, from `rc.start_packages`, after `pfSense-upgrade -b 3`.
While pfB-DNS is on the Resolver hook moves that first Unbound to loopback, so port 53 answers nothing rather than unfiltered, and starts
Core in the background (`pfb_core.sh start`) as soon as `services_unbound_configure()` returns, Unbound running; the gateway's first
`ListenersUp` then binds 53. `rc.start_packages` finds Core running and keeps it. Core's own start and its settings job regenerate
Unbound as `pfblockerng.inc`, which starts nothing, so there is no loop. The early shell command
`pfblockerng.sh dnsbl_cache restore`, registered while pfB-DNS is on, puts the hook back before `rc.bootup` starts Unbound: a RAM-disk
`/var` boots without it, from the boot that turns the RAM disk on. The hook stays named while the Resolver is disabled, as enabling it in
pfSense runs nothing else of the package's; the Outpost reads the settings again at once when a disabled Resolver's `unbound.conf` is
written (`platformSource.run`), so that Core is told. A save of pfSense's DNS Resolver page deletes the name: the Outpost's next request about
Unbound, a second after the page's Apply, names it and moves Unbound again, and the quarter-hour maintenance names it after a save that
was not applied (`pfb_dns_resolver_hook_keep()`); with the service stopped neither runs (Known limits). A Resolver the move refuses keeps answering on
its port from boot on, unfiltered, with the notice. Before #4303 the takeover lived in config.xml and Core was started by a boot hook
that `unbound/python_script` named; the migration `issue4303-resolver-runtime-takeover` puts the Resolver back and keeps that name, which
now names the Resolver hook.

**The Resolver hook (issues #4303, #4672).** pfSense's `services_unbound_configure()` require_once's
`/var/unbound/<python_script>_include.inc` before it writes `unbound.conf`, with python off too. While pfB-DNS is on
`pfb_dns_resolver_hook_set()` names `pfb_core` there and stages the package's `pfb_core_include.inc` (the General and DNS > General saves
in their own write, before Core is told, which would refuse the takeover without it; the install; the HA receive; the apply's
`pfb_unbound_python()`); `pfb_core_unbound()` stages it again before a regeneration it asks for. It is staged by rename, as pfSense runs
`php -l` on the hook and then `require_once`s it. The hook asks the package in a process of its own, for at most 30 s (35 s when it ignores TERM)
(`pfblockerng.inc resolver_takeover`: `{"wanted", "takeover"}`), because a fault of pfBlockerNG's inside `rc.bootup` must not end the boot
(#468). When that process gives no answer it moves the Resolver with the Resolver's own interfaces: silence is better than unfiltered
answers. With `pfblockerng.inc` gone (a removal, a pfSense upgrade before it reinstalls the packages) it moves nothing. Given a takeover
it hands pfSense the moved Resolver (loopback only, no DoT of its own, the clause last). The change is in memory only, and an object local
to `services_unbound_configure()` restores the Resolver when that function returns: a `write_config()` later in the same request stores
the Resolver as config.xml has it. The hook runs once per PHP process (`require_once`): a second regeneration in the same process
(`rc.linkup`, an interface apply, pfB-DNS's VIP apply) is generated as config.xml has it, and its Unbound binds the wildcard `:53` and
`:853`, so it gives unfiltered answers (probed on CE 2.8.1). The Outpost looks at `unbound.conf` each second while it has Unbound, serving
or not, and has one without the clause taken aside again, by a regeneration in a process of its own (`listeners.recheck`); with no
Outpost running that second regeneration stands until the next one. An Update with DNSBL on that has to restart Unbound for pfB-DNS while its `unbound.conf`
is not moved, as the one after an upgrade from a version whose module Unbound ran, moves it at once (`pfb_core_unbound('move')` in
`pfb_reload_unbound()`, #6326): started from that file, Unbound would answer on port 53 with nothing blocked. A move that is refused leaves that start. Pinned by `DnsResolverTakeoverTest`, `DnsProxyReloadRestartTest`,
`PfbCoreIncludeHookTest`, `go/pfb_outpost/listeners_hook_test.go` and the gateway smoke's ACL test. Live: the reboot test in
`tests/smoke/test_smoke_dns_proxy.py` queries 127.0.0.1:53 from early boot (a probe it plants in
`/etc/rc.custom_boot_early`) through the package stage.

**Who owns `/var/unbound`.** pfSense runs the hook and starts Unbound from that folder as root, and Unbound's user writes there too
(`root.key`), so `dnsbl_cache stage` makes the folder `root:unbound` `1775`: with the sticky bit, that user makes files and replaces its
own, never root's. It could still take a name that is free, so each name root trusts is always taken: the hook stays staged while pfB-DNS
is off (an empty file holds its name after the package goes, should config.xml still name it), an empty `_include.inc` holds the name
pfSense runs when the Resolver names no script, and `leases/`, which pfSense's `kea2unbound` writes to as root, is a folder of root's. Only root writes in
`/var/unbound/pfb`, where the staged `unbound.tmp`, the rollback copy `unbound.bk` and the accounting retry marker are. pfSense sets the
folder's owner only when it creates it, so this lasts; staging the hook takes over a folder pfSense made again, and so do the DNSBL
pass, on or off, and the boot command that restores the alias tables to a RAM disk. Not covered: a RAM-disk boot with pfB-DNS off and
without that command (the folder is pfSense's own then, until an Update or pfB-DNS takes it over), and the hook name of an
administrator's own Resolver script that ships none.

**Known limits.**

- Giving Unbound back (Core stops, pfB-DNS off) closes the client port before Unbound is regenerated onto it: lookups can fail
  for the moment in between.
- With the service stopped, a save and Apply of pfSense's DNS Resolver page gives unfiltered answers until Core starts: the save deletes
  the hook's name, and nothing of the package's runs to name it again. A reboot after such a save, or before the quarter-hour maintenance
  found one that was not applied, starts Unbound on its port, until Core starts with the packages: `rc.bootup` read config.xml before any early shell command, so a name put back there comes too late.
- An unmoved regeneration (a second one in a PHP process, or one that started just before the Outpost took Unbound over and wrote
  its `unbound.conf` after the move) has Unbound share port 53 with pfB-DNS for up to a second plus the Outpost's own regeneration,
  until the recheck moves it again. A Resolver that runs python, or names a script of the admin's own, never runs the hook: its
  move is refused (the Python Module on, or the marker missing from the regenerated `unbound.conf`), and Unbound keeps its port.
- A listen address that does not exist yet at boot (DHCP, PPPoE) is skipped by the proxy, which logs it; the next
  `PlatformChanged` or apply configures the addresses Core then finds.
- When pfB-DNS's plain DNS list is All (what a Resolver on All seeds), tunnel addresses that are not assigned interfaces (OpenVPN, WireGuard) and
  addresses that are only link-local IPv6 are not served by the proxy; pfSense lists neither.
- A renewed Resolver certificate reaches the gateway at the next apply or maintenance run (at most 15 minutes), not the moment it is
  saved; from then on new connections get it with no restart. The Outpost, root, reads it and hands it to Core; the key file
  remains root-only and cannot be read by Unbound or Core.
- High availability: config.xml never holds the Resolver moved (issue #4303), so pfSense's DNS Resolver XMLRPC sync copies the
  `unbound` section as the admin set it, and each node's Outpost moves its own Resolver at runtime. The listener settings are
  per-node (`local`). The toggle syncs with the DNSBL enable (#3770: scope Policy and lists, and All settings (legacy) over the
  pfSense HA sync only), so the primary's setting replaces the secondary's at its next sync.
- Queries Unbound answers itself are forwarded unchanged, so the DNSBL does not decide them and the DNS Reply log does not
  record them: a truncated query, another opcode, answer or authority records, an additional section that is more than one
  OPT of the root, an EDNS version other than 0, or a class other than IN or ANY (`dnswire.ParseQuery`). Only Unbound is sent these. Where
  pfB-DNS forwards by itself (Standalone, a domain override, the fallback), it refuses them, and zone transfers, with the
  error Unbound gives, with two exceptions: NOTIFY gets NOTIMP, not REFUSED, and `version.bind` and the like (class CH), which
  Unbound can be set to answer, are always refused.
- The package removal's last write (`remove package config sections on deinstall`, `pfblockerng_php_pre_deinstall_command()`)
  is not checked: the hook can no longer abort there, since the teardown is done. With Keep Settings
  off, a refused write leaves the package's config sections (the pfB-DNS toggle included) in config.xml although the removal
  reports "done". Delete the `pfblockerng*` sections of `installedpackages` by hand.

**Gateway and DoH/DoQ (issues #3513, #3517).** The gateway ships inside `pfb-core` (`core/bin/pfb-core`); there is no `pfb-dns`
binary, no `pfb_dns.sh` wrapper and no gateway command line. The plain listen set and port are the addresses `dnsConfigOf()` derives, then loopback so the
firewall's own lookups are filtered, at the Resolver's Listen Port. The activation wait (`pfb_dns_proxy_await_ready()`, see "Readiness" above) reads Core's `GetDNSStatus`: the gateway is ready once its
in-process decider has booted and its listeners serve (issue #4459). The gateway's ACL is Unbound's own (issue #4448): the Outpost walks the `access-control` rows of
`/var/unbound/unbound.conf` (its `--unbound-conf`) and of every file it includes (globs too: `access_lists.conf`, pfBlockerNG's marked clause, an admin's
Custom Options) every second (`go/internal/unboundacl`, reading again only when a file it read changed), and sends them to Core as the platform document's
`acls` section; Core reads no Unbound config. Relative includes follow Unbound's `directory:`. After startup, a changed ACL goes into effect when a subsequent
check finds its source files stable. A continued `access-control` row whose required words span lines fails the walk and logs the reason (#5340, #5357, #5537).
The last row of identical prefixes wins and the most specific prefix matches, as Unbound does; a
client no row names is refused, as Unbound refuses it (but on an address that the platform names in `openListeners`, issue #6569), and Unbound's localhost allows sit beneath the rows. A config Unbound could not load (a missing include), one that is no regular file or one over 256 MiB with its includes is logged
once and fails the section: Core keeps its last good rows, and before it ever had them takes nothing over, so Unbound keeps port 53. A platform with
no client ACL sends the section `absent`, which allows every client. Core hosts pfB-DNS on its `--dns-host` flag. Forwarded, not mirrored: `deny_non_local`, `refuse_non_local` and `allow_cookie` clients, so the decider can still answer a listed name for them. The twelve listener settings are pfB-DNS's own, on **DNS > General**, in the
`dns` section beside the enable toggle: `dns/pfb_dns_interface` (plain DNS), `dns/pfb_dns_dot`, `_dot_port` (853), `_dot_interface`, `dns/pfb_dns_doh`, `_doh_port` (4443), `_doh_interface`, `_doh_trusted`, `dns/pfb_dns_doq`, `_doq_port` (853),
`_doq_interface` and `dns/pfb_dns_sslcertref`, all sync `local`. The DoH and DoQ settings started on the DNSBL page; the feature never shipped, so those old keys are gone with no alias or migration. The save requires at least one entry in each interface list, each one the page offers: `pfb_dns_proxy_interface_options()` gives All, Localhost and the Resolver's Network Interfaces (`get_possible_listen_ips()`: interfaces and virtual IPs as `_vip<uniqid>`, no link-local entry), plus every stored token none of them is, labelled not currently available, so a save that leaves a list alone keeps it (issue #3557). The seed (see "Listener settings and their one-time seed") fills an unseeded DoT, DoH or DoQ list from `dns/pfb_dns_interface`. An interface list (loopback not
among it; one that names no interface leaves its group out with one warning) goes through the same `pfb_dns_proxy_interface_addresses()` derivation as `pfb_dns_proxy_listen()`, and every
group also listens on `127.0.0.1` and `::1` (a stable backend for a local HAProxy; the ports are their own, so nothing
collides), a DoT, DoH or DoQ
group appears only while its toggle is on, its stored port is a whole number 1-65535 (else the group is left out with
one warning), and the trusted entries (IPs or CIDRs without zero-padded prefixes, a bare
address passed as a host prefix) are validated again when Core's configuration is derived, so a hand-edited `config.xml` cannot
hand the gateway a value it rejects. The Save DNS Settings save validates with `pfb_validate_dns_proxy_listeners_post()`
(ports 1-65535, a non-empty list of offered entries (`all`, `lo0`, configured interfaces) for each of the DNS, DoT, DoH and DoQ
interface lists, IP/CIDR entries, and an offered SSL/TLS Certificate (`cert_build_list('cert', 'IPsec')`, the Resolver's own
list), required while DoT, DoH or DoQ is on). Pinned by
`DnsProxyApplyStartTest` and `DnsProxyListenerSettingsTest`.

**DDR flags and the DNS Name (issues #3583, #3649, #3694).** The DDR section of the pfB-DNS settings on **DNS > General** has the toggle
`dns_shared/pfb_dns_ddr`, included only in **All settings (legacy)** and excluded from **Policy and lists** and
**Lists and global settings only (legacy)**, and the multi-select `dns/pfb_dns_ddr_doh_443_interfaces` ("Advertise DoH on Port 443", node-local,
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
Core's configuration (`dnsConfigOf()`) carries the DNS Name only while pfB-DNS is on and a name is set, and with it `DDR` while `dns_shared/pfb_dns_ddr` is On,
the DDR DoH 443 addresses (a selected Resolver VIP, and the addresses a selected interface carries, never a VIP that joins
them; each leaves the port out of that address's DDR DoH record; alone they add nothing, DDR being off) and the name answers for each address the gateway
listens on (plain DNS plus each enabled encrypted group): by default an active Resolver VIP is answered
with itself and the other family's VIP, and an ordinary address with its interface's IPv4/IPv6 pair. Unknown addresses and loopback
have no entry in the default mode. VIP-Only Mode instead supplies the available VIP pair, including on internal loopback.
For a known table entry, a missing requested family returns local NOERROR/NODATA with an SOA, never a public/upstream address.
VIP-Only Mode retains explicit entries for internal loopback when all selected VIPs disappear; an empty whole table
still means no locally owned Name entries. Unknown local addresses without an entry continue through the decider.
No name produces no name or DDR configuration. Core applies a changed name, DDR toggle or answer table with the listeners, in its own process (issue #4303).
Automatically created Resolver VIPs (`pfb_dns_listen_auto_vips()`: a family selected as `auto`) use only fixed standard endpoints
(plain DNS 53, DoT 853, DoH 443 and DoQ 853, as enabled: Core's `Listen53`, `DoTListen853`, `DoHListen443` and `DoQListen853`). They are not also placed in the configured-port
lists, and Core deduplicates them.
A refused bind is reported and is not designated by DDR. Managed DoH therefore advertises 443 automatically; it has no custom-port
fallback. Administrator-managed VIPs retain configured ports and their explicit 443-advertisement choice.
The retired Nightly toggles (`dns_shared/pfb_dns_ddr_doh_443`, `_6`) are ignored, never migrated: the selection starts empty and
no notice is filed. The page warns when the selected certificate has no `dNSName` SAN covering the name (`pfb_dns_proxy_ddr_warnings()`). Legacy sync receives store configuration only,
without marking changes pending; the receiver's next manual or scheduled Update applies it.
Use **Run Now** on **Update** at the receiver to apply received settings without waiting.
Pinned by `DnsProxyDdrSettingsTest`, `DnsProxyDdrDoh443InterfacesTest`, `PfbDnsPageWiringTest` and
`go/pfb_core/pfb_dns_config_test.go`.

Core's module settings are `NoModule` (DNSBL off: no module is built, no feed is read and every query is forwarded, the
early Resolver ACL, DoT, DoH and DoQ unchanged) and `ReplyLog` (with `NoModule` and the DNS Reply Logging preference On: the
decider writes the existing DNS Reply log row for each reply, nothing otherwise). Pinned by
`tests/dns_proxy/test_gateway_modes.py`, `go/pfb_core/dns/decider/pfb_dns_proxy_open_test.go` and `pfb_dns_proxy_replylog_test.go`.

**Client UDP size and the SafeSearch chase.** Every query names the client's transport (a datagram client, plain UDP, or a stream one:
TCP, DoT, DoH, DoQ). The decider holds an answer it builds itself to the UDP size a datagram client advertised (512 without EDNS,
at most the 1232 it advertises itself; over it the answer is the question alone with TC set) and to nothing for a stream client; an answer
it relays from Unbound is held to the client's size by Unbound, and one from another server, which is told 1232 (#6544), by the gateway (`FitUDP`). The gateway never unpacks a DNS message: for a plain-UDP client it asks Unbound the
decider's first forward (the client's own bytes) over UDP only, and every later forward of that query (the SafeSearch chase, whose
answers the decider must read whole) over UDP and, when Unbound truncated the reply, again over TCP behind a stream PROXYv2 header for the same client. A stream client's every forward is asked that way, so a TCP or DoT client opens an upstream TCP connection only for a truncated answer (Unbound's `incoming-num-tcp` is small).
Pinned by `go/pfb_core/dns/decider/pfb_dns_proxy_chase_test.go` and `pfb_dns_proxy_test.go` (the UDP size and the chase),
`go/pfb_core/dns/client_transport_test.go` and `tests/dns_proxy/test_gateway_chase.py` (a real Unbound).

**A SafeSearch target without an address (issue #4688).** A SafeSearch name that redirects to a target (`duckduckgo.com` to
`safe.duckduckgo.com`) is answered with the alias and the target's live answer. When the target has no address, the reply is the target's:
its rcode (a SERVFAIL when it gives no reply, as when the redirected name itself gets none), and for a negative answer the alias with the target's authority section, whose SOA a client
caches it by. No address is stored to answer with instead: an outage stops a redirected name as it stops any other (owner, 2026-12-19,
which replaced the stored addresses of issue #4388). Pinned by `go/pfb_core/dns/decider/pfb_dns_proxy_chase_test.go` and
`tests/dns_proxy/test_gateway_safesearch.py` (a real Unbound).

**Package upgrades and restarts (issues #3566, #4303).** A package upgrade does not interrupt DNS: Core hosts pfB-DNS, and the install restarts it once, on the new binary.

- **The early stop.** pfSense stops each registered service in `delete_package_xml()` before the new files are installed (see the
  removal notes above) and unlinks its rc script. While pfB-DNS is on (`dns/pfb_dns`), the top-level `stop` of `pfb_core.sh` (pfSense's call, with no argument; its own
  `start` and `restart` pass one and always stop) walks its process ancestry (`pfb_rc_package_upgrade_keep()`). When an ancestor is `rc.packages ... DEINSTALL` and the
  nearest `pkg`/`pkg-static` ancestor's operation is an install, upgrade or reinstall (classified as `pfb_pkg_operation()` does), it leaves
  Core running and logs it. No `pkg` ancestor, a delete or an unreadable process table stops it as before.
- **The install.** After the package's services are registered again, the installer stops the `pfb-dns` an earlier version left serving
  (through the copy `/var/run/pfb_dns_proxy_rc.kept` its rc stop made) and removes the retired files (its rc script, pidfiles, lock, binary record and the
  Core input's cache folder). In Unbound mode (`pfb_dns_proxy_unbound_serves()`) it then restarts Core through its rc script and waits for it to become READY
  (`pfb_dns_proxy_confirm_ready()`); otherwise it restarts the `pfb_core` service. A Core that does not become ready stays running, and the
  startup notice says why.

Pinned by `DnsProxyUpgradeRestartsCoreTest`, the gateway's Go tests (`GetDNSStatus`'s status), `tests/dns_proxy/test_gateway_e2e.py` (the real PHP reading the real gateway's applied
status) and `tests/smoke/test_smoke_dns_proxy.py` (live).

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

The analyzer (`go/pfb_core/dns/decider/pfb_unbound_idn.go`) resolves each code point's script from the leading
word of its Unicode name (`golang.org/x/text/unicode/runenames`) — no shipped Unicode table, no runtime dependency; the script
names are stable across UCD versions for the in-scope scripts, so the FP/TP result holds across
Go toolchains. Measured on `tests/fixtures/adr08_corpus/`: 0 false positives on the
legitimate set, 6/6 homographs caught. Guards: the Go `TestAnalyzer*` tests and `tests/test_adr08_decision_spec.py`. See
[`legacy/ADRs/ADR_08_Homoglyph_Protection/`](../../legacy/ADRs/ADR_08_Homoglyph_Protection/).

### Text is UTF-8 only, NUL fails closed

Nothing guesses an encoding (issue #5053): `mb_detect_encoding()` with ISO-8859-1 in its list scored some valid UTF-8 names as
Latin-1 and so produced another domain. `pfb_sanitize_text()` and `pfb_sanitize_text_area()` replace each invalid
UTF-8 sequence with `?`, so the text after them is valid UTF-8 and goes to `pfb_idn_to_ascii_wildcard()` as it is. Feed text is
Core's (`go/pfb_core/feedparse`): a plain or hosts line whose name is not UTF-8 is a parse failure, and a feed line
holding a NUL is dropped.

A NUL never reaches the conversion. `pfb_sanitize_text_area()` drops every row holding a NUL (a
browser cannot type one; for a whitelist-style field that blocks more, for a blocklist-style field less), and
`pfb_text_area_decode()` and Core's settings projection (`pfb_core_table_text_lines()`) re-apply it on every read of a
stored list, with no migration of the stored text; each read that drops rows writes one line to the pfBlockerNG and
error logs (`pfb_text_area_log_nul_rows()`, count only). `pfb_sanitize_text()` returns `''` for a scalar
holding a NUL, so each field's existing empty/invalid path handles it. The hook and list-script editors refuse a Save
holding a NUL (`pfb_script_nul_error()`), name the offending lines and leave the script untouched, because silently
dropping a line of a script would change what it does. New and Delete never write the posted buffer; they show the
refusal only when their own action fails and the editor is shown again.

`tests/php/MbEncodingCallSiteTest.php` pins the rule at source level: every `mb_detect_encoding()` call is strict and may
only ask whether text is ASCII.

### ADR-12 — update hooks (Starlark, shell, Python)

Admin-VETTED `pre`/`post` **scripts** run once per Update. Core's runner drives them (`go/pfb_core/hooks`, from the Updater's
stages; issue #3977): it reads the enabled rows of the `settings/hooks` projection of
`installedpackages/pfblockerng/config/0/hooks` (`{script, when, enabled, description, timeout}`) and runs each with its
timeout, in list order. A Starlark hook runs in Core on every platform, as a child of the Update's worker and as Core's user, **never as
root** (issue #5107): Core reads it in the folder `--hook-dir` names, so `pfb_hook_editor_permit()` writes it `root:_pfblockerng` with mode
0640. On pfSense a
shell or Python hook runs **as root** as the Outpost's `hook` job (issue #4303,
`go/pfb_outpost/jobs.go`): Core sends only the fire point, the hook's name and its `PFB_*` environment, and the Outpost vets
the file and its `#!` interpreter and runs it from its own fixed hook folder, or says why not, which Core logs (#4452). Outside an Update (the pre-deinstall and the `runhooks` test verb),
`pfb-core --run-hooks` runs them itself: shell and Python ones as root like the PHP that starts it, Starlark ones as
the account `--hook-user` names, or not at all when it cannot drop to it. On a platform with the nftables Outpost only Starlark hooks
run; a shell or Python one is logged and skipped. The runner
captures output to the Update's log, and **non-zero/timeout → log + continue** (a hook can
never abort/stall an update; no enabled hooks ⇒ byte-identical pass). Security model: `script` is
NOT a GUI-typed command — it is a `hook_<when>_*.{sh,py,star}` file a shell-access admin places in
the dedicated `hooks/` dir (`PFB_HOOK_SCRIPT_DIR`, `/usr/local/pkg/pfblockerng/hooks`, created at install, separate
from the per-feed `list_scripts/`); the picker/save, Core's runner and the Outpost's `hook` job all gate on the same
allow-list (`pfb_hook_script_valid()`, `hookfile.Vet()`): a bare name, no `/`, of a regular file directly
in that folder (a symlink to a file there counts), so a GUI user can only *select* a vetted file, never inject shell.
A `.star` hook runs as a `pfb-core --star-script --hook` child (Starlark: no interpreter, executable bit or shebang needed).
`.sh` and `.py` hooks are deprecated: each needs the executable bit and runs through the interpreter its `#!` line names
(a `.sh` without one falls back to `/bin/sh`); pfBlockerNG provides no Python (#4322), and a hook whose `#!` names a missing
interpreter is logged and skipped.
Admin-only **Update Hooks** settings tab (`www/pfblockerng/pfblockerng_hooks.php`, same WebCfg
priv as the other settings).

Exported env (only these are promised):

- `PFB_WHEN` (`pre`|`post`)
- `PFB_TRIGGER` (`cron`|`update`|`force-reload` — the ADR's `force-update` collapses to `cron`)
- `PFB_POST_INSTALL` (`1` when the run is the install/upgrade resync — the reconfigure right after
  the package is installed/upgraded, else `0`) and `PFB_PRE_UNINSTALL` (`1` when the run is the
  pre-deinstall teardown as the package is uninstalled, else `0`). **Always emitted as `1`/`0`**
  (#695, like `PFB_IP_CHANGED`), on both `pre` and `post`. The install resync fires its hooks in the one Update it starts
  (`pfb_resync_update_start()`: a `manual` `StartUpdate` with `lifecycle: install` and its `pkgOp`); the pre-deinstall fires
  them outside an Update through `pfb-core --run-hooks` (`pfb_core_run_hooks()`; core-api-protocol.md "Hooks outside an
  Update"); any other Update sets both to `0`. The pre-deinstall tears pfBlockerNG down (and fires `PFB_PRE_UNINSTALL=1`)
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

The `post` hook runs once the Outpost has applied the Update; pfB-DNS takes the new DNSBL data from Core on its next
poll, so the `post` hook may run before it serves the new generation. Hooks live in config ⇒ replicate to a CARP/HA secondary and run on whichever node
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
(Permit ∉ Deny aggregate), additive `{Deny}`→`{Deny,Permit}`, teardown on deselect, the DNSBLIP→Deny fold, and the **post-hook freshness** leg (the
`post` hook reads `pfctl -t pfB_Deny_Aggregated_v4 -T show` + its env after a forced feed change
and sees the **new** IP + the alias in `PFB_CHANGED_IP_ALIASES`). Setter `helpers.set_aggregate_types`
(read-back-guarded CSV scalar) + `aggregate_table`. The never-empty `.lst` consumer is retired
(#3977): HAProxy lists are configured on pfSense's HAProxy page, and the build removes a `.lst` an earlier
version left. The membership
decision is pinned off-box by Core's `ipset.Union` corpus (`go/pfb_core/ipset/corpus_groups_test.go`, group `union`); HAProxy
referenceability + the GeoIP/suppress content spot-check stay ADR §7 maintainer-manual. The
General-page `pfb_agg_types` render is covered by the ADR-14 Tier-A gate (next section).

### ADR-40 — content-addressed alias-table reload gating + forward-delta apply

**Reload gate (ADR-40 Phase 3).** Alias tables are reloaded iff their **final membership set**
changed — not iff a member feed was re-fetched. Core computes each group's canonical set (without the exempt addresses,
post-dedup) and publishes it as `ip-set/<group>/<family>` (`go/pfb_core/update/ipsets.go`); the Outpost's v2 apply
(`pfb_outpost_apply()`) compares it with the last-applied mirror `/var/db/aliastables/pfB_<Alias>_v{4,6}.txt` and pushes
only the tables whose set changed. `PFB_CHANGED_IP_ALIASES` is the apply result's `changedAliases` — signal-only, no forced `filter_configure()` (same precedent
as #517/#519's former ip_unlock path, which applied a real `-T replace` and signalled the change without
triggering a rule reload; issue #1508 retired it: temporary IP unlocks are Core's, carved out of each Update's sets). The empty-mirror case (first load / alias reset) treats the set as
changed (missing mirror → always reload). `filter_configure()` still fires only for actual
firewall *rule* changes.

**Forward-delta apply (ADR-40 Phase 4).** For a changed alias table, pfBlockerNG applies the
diff as `pfctl -t <t> -T add -f <adds>` then `-T delete -f <dels>` (lock-hold O(churn) rather
than O(table)), falling back to atomic `pfctl -T replace` when the churn ratio ≥
`PFB_DELTA_CHURN_THRESHOLD` (0.05), when `pfb_alias_delta_mode='replace'` is forced, or on the
boot/enable-disable path. In all cases the **end-state invariant** holds: `pfctl -t <t> -T show`
membership is the canonical desired set — identical to what a full replace would load.

**A failed update keeps the last generation (issue #5132).** The Outpost apply keeps the mirror it replaces as
`<mirror>.old` until that table is updated, when pf held it: a cursor or a filled table says so, a failed first load has
neither. It replaces no mirror it cannot keep, and an `.old` that an interrupted apply left stays. When a batch or the replace fails, no further batch is sent, and that mirror goes
back in place and into the table by one `-T replace`, whether the table's lists block or permit. A table is then never left
between two generations, and a filter reload loads the last good one. The failure stays reported, the cursor stays, and the
open `ip/<table>/apply` entry makes the next run start with a replace, which no delta follows when it fails. A failed first
load has nothing to go back to: its mirror stays for the next run's replace.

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
that shifts sibling table B's effective membership (through the shared masterfile) causes B's
set to be recomputed in the same Update (Core's `ipset.Pipeline`), so B reloads when its membership
actually changed.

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

Issue #3125 added a package-upgrade restart signal alongside the feed passes: the python module fingerprinted
its staged shipped files into the `pfb_py_module.applied` marker. #3791 retired that fingerprint with
`pfb_unbound.py`; the gateway's own executable SHA-256 record replaces it.

---

## DNSBL WebServer/VIP response: removed (issue #4053)

Issue #4053 (2026-11-17) removed the DNSBL WebServer/VIP blocking response, deprecated by #3539: the lighttpd block page
and its `pfb_dnsbl` service, the DNSBL sinkhole VIP and its auto-created form (ADR-13), the NAT redirect, the block-page
certificate, the web server ports, the VIP floating rules and the `pfB_DNSBL_Ports`/`pfB_DNSBL_VIPs` aliases, the
lighttpd log daemons and the read-only query channel they used (ADR-65). Every block answers `0.0.0.0` / `::`, NXDOMAIN or
NODATA.

- **Upgrade.** The `issue4053-remove-vip-mechanism` migration turns every stored VIP marker (a global or group `enabled`,
  an absent or empty group logging after #3288's fold, an explicit Blacklist `enabled` or `''`) into Null address
  (logging), `disabled_log`. The resolver reads a VIP marker the migration never saw (a restored old backup) the same way.
- **Two settings since #6583.** The answer (`block_response`: `null`, `nxdomain`, `nodata`) and the logging (`block_log`: `on`, `off`) are stored
  apart, in the DNSBL settings and in each group, where both can also be `default`. `pfb_dnsbl_block_migrate()` splits the one value of before
  (`global_log`, `logging`) after the migration above: on an upgrade, on a restored backup and on settings that a sync peer sends. A receiver of
  before #6583 does not know the new cells, so the receiver of a sync pair is upgraded first.
- **Cleanup.** `pfb_dnsbl_webserver_retire()` runs on install and on every apply: it removes the exact pfB DNSBL NAT rows,
  the lighttpd conf, the certificate, the retired generation marker and the service, and `pfb_dnsbl_vip_retire()` deletes
  the auto-created VIP through the ADR-13 guard (the `pfB_AUTO_VIP_v4/v6` marker AND the address the stored id resolves
  to) and drops the retired keys (`PFB_DNSBL_RETIRED_KEYS`). A VIP the operator created is never deleted.
- **HSTS list (#4056, 2026-11-18).** The HSTS preload list existed only so the VIP answer became a null answer for
  preloaded names, so it went too: `pfb_py_hsts.txt` and its weekly refresh (#4057), the `dnsbl/pfb_hsts` setting and its
  page control, the ini `python_hsts` flag, Core's `settings/dns` `hstsNullBlocking` field and the decider's HSTS lookup.
  The cleanup above also drops the stored `pfb_hsts` key and the staged `/var/unbound/pfb_py_hsts.txt` (listed in
  `PFB_PY_RETIRED` in `pfblockerng.sh`, which also keeps it out of the RAM-disk archive save and restore). Old
  `dnsbl.log` rows keep the `HSTS` type they were written with.
- **RAM-disk archive.** The DNSBL archive write at shutdown (#3713) moved from the `pfb_dnsbl` rc stop to the `pfb_filter`
  rc stop, which runs at the same times.
- **Kept.** The DNS listener VIPs of pfB-DNS (`pfb_manage_dns_listen_vip()`, #3688) are a different feature and stay.

See [`legacy/ADRs/ADR_13_Auto_DNSBL_VIP/`](../../legacy/ADRs/ADR_13_Auto_DNSBL_VIP/) for the removed design.

## IP dedup + reputation: batch recompute (issue #1084)

Core owns the IP set algebra (issue #4033): `go/pfb_core/ipset` ports the retired `pfblockerng.sh` verbs (`recompute`,
`pmax`, `suppress`, `remove`, `closing`, `cidr_aggregate`) and their PHP helpers, and `ipset.Pipeline` runs them in the
old stage order for each Update (`go/pfb_core/update/ipsets.go`). One deterministic pass per family over the per-feed
lists owns cross-feed dedup and v4 dMax/pMax reputation; the parity corpus in `go/pfb_core/ipset/testdata/` pins every
result, member for member. The pipeline's state lives in Core's state folder; the lists the Outpost's pages read are
copies. The PHP recompute pass, its snapshot store and its invocation matrix were removed by the cutover (#3977).

**Directions (issue #5119).** An address leaves a Deny list only for one earlier list that keeps it and blocks at least the same
directions (`ipset.Scope`): Deny Both stands in for every rule action, Deny Inbound and Deny Outbound for their own, and an Alias
Deny group for itself alone, since the administrator's own rules decide what its alias blocks. Two lists that block both
directions only together do not stand in for a Deny Both list. The /24 that dMax or pMax puts in the place of rows is in the
first list that held one, and in each later one no earlier holder of it stands in for; feeds go before Custom Lists here (below), and
DNSBLIP comes last, since a dnsbl Update builds its set from its own list alone. With De-Duplication on, the same row kept
in two lists for two directions counts once towards the /24's limit; a host in one list and a network that holds it in another
count as two rows, and with De-Duplication off every row counts. The closing check reports a repeated row only within one
scope. A continent and DNSBLIP follow their own action. The networks of a continent, and of a GeoIP row in a list, neither
count towards the limit of Max, dMax and pMax nor are replaced by a /24 (`Country`, issue #5862): they say where addresses
are, not that they misbehave. De-Duplication still removes a network that an earlier list covers, also with a /24 of that
list's Max. The other feeds of such a list still count, whatever their name (issue #5753). Core does not know a group's
advanced rule settings (ports, protocol, addresses, gateway), so a group whose rule they narrow still stands in for another
one.

**Custom Lists (issues #5316, #5332, #5516, #5552, #5746).** A Custom List holds addresses that the user typed, or, when its text has
domain names, what those resolve to. `ipset.Kind` tells the two from each other and from a feed:

| In a Deny list | Feed | Resolved Custom List | Typed Custom List |
| --- | --- | --- | --- |
| De-Duplication takes a row that an earlier list covers | yes | no | no |
| Keeps its rows instead of getting the /24 of dMax or pMax | no | when a feed that gets it covers its directions | when a feed or a resolved list that gets it does |
| The Exempt groups take their addresses out | yes | yes | only those not typed, from a /24 that Core made |
| The filter leaves out private and reserved addresses | yes | yes | no |
| The CIDR Limit applies | yes, but for a GeoIP row (issue #5861) | no | no |

The rows of a Custom List still count for the lists after it: a feed gives up a row that an earlier Custom List covers. A row that a
Custom List keeps although an earlier list covers it does not count towards the limit of dMax or pMax (`RecomputeOut.Covered`), and
the closing check does not report it as repeated. Otherwise the /24 goes by the rules under Directions (`share24`): beside a feed that
blocks only outbound, the typed list of a Deny Inbound group gets the /24 too.

An Exempt group opens a typed list only where Core added to it (`suppressTyped`): the /24 of Max, dMax or pMax, or of a full /24, stays
blocked without the addresses of the Exempt groups, except those that the list itself holds, as an address or in a network. When
the /24 of one typed list took a row of another one, an exempt address of that row goes back to the list it was typed in. A typed
list that this does not change keeps its rows as they are. The /24 counts towards the limits before the Exempt groups open it.

An unlock opens neither kind of Custom List. One of domain names left without an address is published empty, but a domain that
resolves to `0.0.0.0` alone leaves the last IPv4 list in place. Permit, Match and Native lists, and an inverted Deny group, whose
list is Native, are not filtered.

Lists stored by a Core without these rules change by themselves. The first Update that builds the IP lists recomputes every Deny
list, as the stored digest of each names no kind and does not say whether it is a country's. The private and reserved addresses leave a Custom List of names when it is next
resolved: when its lookup is due, or its text changed; a Reload filters the stored answer. The parse setting is new in the
digest of every IP feed, so each is parsed once more from its stored download by the next apply or when it next runs, a held one too (issue #5909).

**A table that did not load (issue #5214).** A Deny group whose set the last apply reported as failed stands in for no
list of another group, a custom list included: from the next Update on, a list that gave up an address for it alone
holds that address again. The other groups go on standing in for each other. The failed group itself still yields to the
lists before it whose tables loaded, so what it shares with them does not come back into its own set. Two groups that
failed do not yield to each other. `ipset.Scope` says so with a group number beside the directions. IPv4 and IPv6 sets
fail each on their own, and the /24 that dMax or pMax puts in the place of rows follows the same rule. The saved state
notes the failure, so the lists are recomputed when it begins and when it ends; one that lasts recomputes nothing. Once
an apply has reported no failure for the set, the next Update that builds the IP lists takes the shared entries out of
the other lists again.

- **What counts as failed** is any failure that the last apply reported for the set, not only a refusal by the firewall:
  a body that the Outpost could not read, an action that changed since the snapshot, or a cursor that could not be
  written count too. In the last case the table did load, and the other lists only hold more entries than they need
  until a later Update takes them out. The record is `openFailures` of `updater.json`, by alias.
- **What no apply reports is not seen:** a firewall reload that fails after it was launched, a set that nftables does
  not declare yet, or the result of an apply whose Update was killed before it saved it. Core goes by the last result it
  saved, until another apply names the failure or its end.
- **Why not the resource store.** After an apply that was deferred, crashed or was refused as a whole, no new set has an
  applied generation, and taking them all as failed would give other sets a new generation for nothing. A set that was
  loaded before keeps its applied generation when an apply fails to load it again, such as after a boot that left its
  table empty.
- **There is no second request within an Update.** From the first failure to the next Update's apply, an address that
  moved to the failed table can be in no table.
- **A limit on the entries** can make a refusal last, or reach another table, which keeps its last good generation: a
  set that is over the limit by itself stays refused, and the other lists grow by what they share with it. With a limit
  on all tables together they also take room that the failed table may need. A higher limit or fewer lists end it.
- **A firewall reload that could not be launched** makes the apply report every set it was asked to load as failed, so
  the next Update de-duplicates none of their groups against another one. A dnsbl Update asks for DNSBLIP's sets alone.
- **Reputation** counts as with any lists of several scopes (above): a host in one list and a network that holds it in
  another are two rows. A /24 can therefore reach the limit just while a table fails, which changes the lists that hold
  its rows, the failed one too. With an exempt address in that /24, the failed set can grow by it.

**Networks wider than a /24 (issue #5128).** A pass that replaces the rows of a /24 by one `x.y.z.0/24` row (the full /24 of a
feed, a feed's Reputation, dMax, pMax) takes only the rows inside that /24: hosts and prefixes of 24 bits or more. A wider network
that starts there stays in its list. It still counts as one row towards the limit.

**Which /24s are Reputation's (issue #5134).** `IPSets.Build` compares each table's lists as the pipeline left them with the same
lists as the Update read them (`ipset.ReputationIn`). Every other step only takes addresses away, and a feed's full /24 is applied
to the read side first, so a /24 of the lists that holds an address no feed of the table had was put there by the feed's
Reputation, dMax or pMax. The result goes to `ip_lists.reputation` for the event log, with the feeds' own entries inside those
/24s. An Exempt group's cut writes a list as the fewest networks, so a /24 of Reputation can be a part of a wider one; the comparison is by
address and finds it there. Nothing of it is in the pipeline's state. The file has a key for each alias, a digest of the alias's lists as
read and as published: an Update compares only the aliases whose key is another one, or that the file does not have, as after an
upgrade. An Update of scope `dnsbl` replaces DNSBLIP's entry alone. The file is for the logs: when it cannot be
written, it is removed and reported (`reputation_not_recorded`), and the lists are published all the same.
One case gets no marker: a /24 of which
the Exempt groups left nothing but single addresses, besides what the feeds list.

**Without the country database (issue #5159).** While it is missing or cannot be opened, an Update that has nothing to recompute
leaves the lists as they are, so a /24 that dMax blocks stays blocked as a whole. One that recomputes them cannot tell the
countries apart: dMax blocks no whole /24, and neither does Max while countries are excluded (issue #5864), in the IPv4 feeds that
changed, the only ones it reads. The listed addresses stay blocked. With no country excluded, Max does not need the database
(`Settings.NeedsCountry`). The state then says that a list was built without the database, and the first Update that builds the IP
lists with it again recomputes them all once, with dMax on, or Max and a country excluded. A DNSBL Update, or a scheduled one that finds nothing due, does not
build the IP lists. While dMax or Max needs the database and there is none, `country_database_missing` is open; it closes once the IP
lists were built with one.

**A new country database (issue #5907).** The state names the release of the database, by its build time, that the last recompute of
all lists used. An Update that builds the IP lists with another release recomputes them all once, when dMax or Max needs the
database, so dMax and Max decide again in the Update that downloads it. The same release, downloaded again, recomputes nothing.

**Match lists (issue #5158).** With ccwhite or ccblack Action set to Match, an Update writes the /24s concerned, each with the
rows inside it behind a `!`, to `match/generated/` in Core's database folder, for an Alias Match group to take as its source. A
wider network that starts in the /24 is not among them (issue #5128):

- `pfB_Match_Exempt_v4.txt`, the file the Reputation page names: the excluded countries' /24s, with dMax and ccwhite Match.
- `pfB_Match_Rep_<feed>_v4.txt`: a feed's /24s of the other countries, with dMax and ccblack Match. With Max and no dMax it holds
  the feed's /24s of the excluded countries instead, with ccwhite Match.

They are part of the pipeline's state, so a deleted one comes back with the next IP Update. A list goes when its setting, its
feed or its last /24 does, and the excluded countries' list goes with the last Deny feed. While the country database is missing
the last lists stay, unless the settings no longer ask for them: a feed's list also goes when the settings switch between dMax
with ccblack Match and Max with ccwhite Match, as it would be read in the other meaning. A dnsbl Update and one that fails
before it removes or writes them leave them alone. An Update downloads its feeds before it writes the lists, so the group gets new
content with the first Update after that one in which it is due. While there is no list the group's download fails, and the group
keeps its last one; such a failure counts toward the daily retry cap, which can put off the next download to another day. A
group's parse skips the `!` rows: its set holds the whole /24. An Update removes only the lists the last one wrote: any other file
of the folder, as ET IQRisk's `pfB_Match_ET_v4.txt` or one moved there by the upgrade from 4.0, stays.

**CIDR Aggregation (issue #5132).** `IPSets.Build` merges each table, across its feeds, into the fewest networks that hold the same
addresses (`ipset.Merge`), as the last step before the publication: after the recompute, the Exempt groups and the unlocks, and
after the address guard, so that no network is lost with a refused one it would merge with. The feeds' lists keep the provider's own
entries, which the logs, Alerts and Reports name, so an entry of a list may be no row of its table. IPv4 Deny lists are the
exception: each feed and DNSBLIP (`_agg` in `ipset.Preprocess`) and a continent (`IPSets.groups`) are still merged before the recompute, because
Reputation counts the rows of a /24 and De-Duplication compares rows. Example, De-Duplication on and a pMax limit of 3: feed A
holds `192.0.2.5` and `.7`, feed B `192.0.2.4` to `.7`. Merged, B is the one row `192.0.2.4/30`, which A does not stand in for, and
the /24 has 3 rows. Unmerged, B loses the two addresses A has, the /24 has 4 rows, and the whole /24 is blocked. Counting on merged
copies does not help, as De-Duplication has removed other rows by then.

**Refused rows (issue #5132).** A row whose network the address guard refuses, such as `1.2.3.4/1` (it is `0.0.0.0/1`), leaves its
list before the recompute (`withoutRefused`; a continent's file, which the GeoIP stage owns, keeps it), and the group's table and the aggregated alias each report it with a `member_refused`
issue. A DNSBLIP row is held to the CIDR Limit before that, so there a network wider than the limit is the one address
it is written with. In the list a refused row would take the rows it holds out of later lists and merge with its neighbors, and
they would be left out with it, or an Exempt group would cut it into networks that are published.

**Aggregated aliases (issue #5130).** The publication merges the union of a class's lists (`ipset.Union`) into the fewest networks that
hold the same addresses, as it does a table, in both families, with CIDR Aggregation on or off.

---

## Web UI test tiers (ADR-14) — `tests/smoke/ui/`

The Web-UI suite **reuses** the smoke `smoke_vm` fixture + `helpers.py` (no separate harness)
to drive the live webConfigurator. It is off the default `pytest` like the rest of
`tests/smoke/`. Three tiers, each its own pytest marker:

- **Tier A — `ui_render`** (cheap/hermetic): authenticated-HTTP GET of every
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
- **Tier B — `ui_e2e`**: CSRF-POST flows asserting the **effective**
  `config.xml`/`pfctl`/unbound state via `helpers.config_get`, not the HTTP response.
- **Tier B — `ui_browser`**: headless Playwright/Chromium reusing the auth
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
matrix-parametric on image-ref/version and tier-selectable, **one GH job per (tier × version)**,
two shards for the functional tier (`SHARDS_INPUT` in its `gen` step)
(`fail-fast: false` → "Re-run failed jobs" re-runs only a flaky leg). A PR runs the
tiers only with the `ui-tests` label: then all of them run and block (folded into "All tests
passed"); without it none runs. The daily schedule and a dispatch run all tiers by default;
`release.yml` `needs:` the full suite (`tier: all`, the `ui-suite` job) before publishing, each
leg re-runnable in isolation. The version axis is read from the ci-metadata CI
matrix (the `read-version-matrix` action — the same source `smoke.yml` fans out over), so the
tiers run across every `ci:true` leg (CE + Plus); adding a version is a ci-metadata matrix
change, not a workflow edit (IMAGE_RUNBOOK).
Diagnostics (screenshots + VM logs + smoke snapshot) upload `if: always()` as
`ui-diagnostics-<tier>-<variant>-<version>` (variant = ce/plus, e.g. `ui-diagnostics-browser-ce-2.8`; a shard adds `-s<index>`).
The §7 browser reliability numbers are **CI-pending**; the
browser leg can be demoted (the comment above `ui-suite` in `release.yml` has the steps). Full design: `legacy/ADRs/ADR_14_UI_UX_Testing/`.

**Selective dispatch (ADR-14 + smoke).** A bare `gh workflow run ui-tests.yml` (and
`smoke.yml`) defaults to **`scope=impacted`**: the **min CE leg only** plus, with no `-f
pytest_filter`, the test modules **changed vs `origin/devel`** (auto-derived by
`scripts/impacted-tests.sh` from the `prepare`/`gen` step). `-f pytest_filter="..."` **overrides** the
auto-derivation — pass it for the tests covering changed *non-test* code, which a live-VM suite
can't map automatically. `-f scope=full` restores the every-ci:true-leg whole-tier run.
`schedule`, `workflow_call` (the labeled `test.yml` gate, `release.yml` `tier: all`), and
`version-tracker.yml`'s post-bump dispatch (which now passes `scope=full`) all stay **full** —
only a bare `workflow_dispatch` is lean. Local runs are pytest-native: pass `--filter`/`-m`
through (`scripts/local-smoke.sh` forwards them — `--filter` becomes pytest `-k` — and treats `-m smoke` as a default).

**Module sharding (#797).** Orthogonal to selective dispatch (which narrows *which* tests run),
sharding splits an already-selected, full-marker run across N parallel workers. CI's `smoke.yml`
takes a `shards` input (default 4): a CE leg with the default `smoke` marker and no `-k` filter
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
local UI run is always one unit; only `ui-tests.yml` splits functional). Diagnostics stay per-shard: CI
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
until the page's normal Save. The page gives the component its texts (`pfb_reorder_texts()`).
`system/webgui/roworderdragging` is reused **read-only**
(`config_path_enabled()`) — set ⇒ anchor-click only, no `.sortable()` init. The
component injects a one-time `<style>` lifting `.pfb-reorder-ctl` into its own paint
layer (`position:relative; z-index`) so the injected control stays clickable inside
a float-based form (it was otherwise painted behind
the page container and unclickable — a real touch/mobile failure, #1147).

**Two different persistence shapes feed it — deliberate, each page's own:**

- **`pfblockerng_category.php`** (the Summary list): the component's order-read helper
  emits the `ids[]=rN&…` wire format (byte-identical to jQuery-UI
  `sortable('serialize')`, but works when `.sortable()` was never initialised), Saved
  in one AJAX POST to the page's **existing, byte-unchanged** `ids[]` server handler.
- **`pfblockerng_category_edit.php`** (a group's entries): each entry is a row of the
  `#pfb_entries` table and posts `entry-N` with its own `state-N`, `action-N` and script
  fields. The save reads the entries in the order in which they were posted, which is the
  DOM order, so a staged move needs no renumbering. There is **no `ids[]` concept on this
  page**: the normal Save stores the order.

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

DNSBL rows are attributed **once**, at event time, by the log writer (the pfB-DNS gateway for
`dnsbl.log`; issue #4053 removed the webserver-hit path and its ADR-65 query channel) — the
page renders exactly what was logged, with no render-time re-check. IP rows keep the older
two-phase model: Core attributes them once at event time (feed match, GeoIP, rDNS, ASN, incl. the
`unified` log; "The event log" in [`core-api-protocol.md`](core-api-protocol.md), issue #4725), then they are
**re-validated at render time** by the Alerts page against the *current* feed state to show drift and
pick action icons. The page asks Core (`CheckListed`) about the rows of a Block, Permit or Match table with a row limit in
calls of up to 2000, elsewhere (Unified, no limit) about each row it has not asked about yet; Core's answer also names the
alias of an address that moved. After each Update's IP sets Core writes `ip_lists.xxhash128`
beside the deny, permit, match and native folders: the xxh128 of each list's class, name and xxh128 in that
order, and those of `ip_lists.groups` (the lists behind each alias, issue #5133) and, when there is one, of
`ip_lists.reputation` (the /24s Reputation blocks, issue #5134), rewritten
(rename-atomic) only when one of them changed; the event log reads the lists again when that
file was replaced. Full model, cost table, IP ordering constraints (the IP filter gate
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
   domains; never RFC 6761 TLDs).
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
   ADR-08 IDN work is done in Core's Go decider), so byte semantics are exactly right here.
2. **Never `export LC_ALL=C` / `LANG=C` script-wide.** A global export poisons every child the
   script spawns (`php`, `host`/`drill`, list pre/post scripts) — ASCII-crippling
   tools that are legitimately UTF-8-aware and changing error-message language, date, and number
   formatting. It also creates a partial-adoption hazard: `comm`/`join`/`diff`/`uniq` need **all**
   inputs in the **same** collation, so a global default silently mismatches any pipeline mixing a
   `C`-sorted file with a locale-sorted one. Keep locale surgical and inline.
3. **Future raw-Unicode text → split the knobs, resolve `LC_CTYPE` at runtime.** No shell path
   today classifies or case-folds raw (un-punycode'd) Unicode — that work lives in Core's Go decider. **If**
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

**2026-12-03 update (issue #4322): Nightly is built per architecture.** A Nightly package ships one
architecture's `pfb-core`, so its ABI is `FreeBSD:<major>:<cpu>` and each architecture gets its own
catalogue, `nightly/<varver>/<arch>/` (`<arch>` as `uname -p` names it: `amd64`, `aarch64`), because
pkg refuses a whole catalogue holding another CPU's package. The tagged channels stay NO_ARCH and
arch-less until they are built the same way. The varver keying below is unchanged.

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
NEVER regenerated — a leftover survives byte-unchanged. Regeneration makes **no `pkg` call,
no network, no snapshot, no reconcile** — re-deriving the conf from scratch is
strictly simpler than diffing and patching one in place, and never wrong. Only the restore
step below, run by the unowned copy at boot, calls `pkg`. Key properties:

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
- **Ordering (corrected by issue #4586):** pfSense does not run `/usr/local/etc/rc.d/*.sh`
  through rcorder at boot, so the `BEFORE: NETWORKING` line the hook used to carry never
  applied. `/etc/rc.start_packages` runs each script with `start`, in the background, after
  `pfSense-upgrade -b 3` has already called `pkg`. The conf is therefore NOT correct before the
  first `pkg` call of a boot. In particular, the pkgbase migration of a 26.07 → 26.10 upgrade
  (`pkg upgrade -f -r pfSense`) replaces our package with Netgate's build long before the hook
  runs. The restore step below repairs that afterwards.
- **Restore after a pfSense upgrade (issue #4586):** every run of the owned hook writes or
  refreshes `/usr/local/etc/rc.d/pfblockerng_repo_restore.sh`, a byte-identical copy that no
  package owns, so it survives our package being replaced or removed while each package
  version still updates its logic. The package's install step runs the hook, and `install.sh`
  writes the copy from its own hook once an install succeeds (the build it installed may ship
  an older hook), so the copy exists right after install. The copy must exist before the
  pfSense upgrade: a box still running a build from before #4586 has none, and after the
  migration it gets our build back by running `install.sh` again. At boot the copy regenerates the conf for the
  box's current edition, version and architecture. Then, when exactly one channel conf exists
  and it was just regenerated, it checks `pfSense-pkg-pfBlockerNG`: when the package came from
  another repository than `pfblockerng-<channel>`, or its `pfb_build_record` route names
  another catalogue (only the catalogue half is compared, since a slower channel may serve a
  faster channel's build; Nightly skips the route, because one Nightly build serves every
  catalogue sharing its runtime tuple, #2926), it runs `pkg update -r` for each repository of the
  conf (one call each: pkg 1.x uses only the last of several `-r`) and a forced,
  version-qualified install of that repository's newest build. A build added from a file
  (`pkg add`, which pkg reports as `unknown-repository`) is left alone. The install takes no
  `-r`, which would confine the dependencies to our repository (#3484); the exact version
  and our repository's priority 100 select our build. It runs without `timeout(1)`, because
  its post-install step starts pfBlockerNG's daemons and FreeBSD's `timeout` reaps every
  descendant; only the catalogue update is bounded. The repair runs in the background, at
  most once per boot (the marker `/var/run/pfblockerng_repo_restore.boot`, created
  atomically; pfSense empties `/var/run` at every boot), logs to
  `/var/log/pfblockerng_repo_restore.log` (outside `/var/log/pfblockerng`, which the
  replaced package's uninstall step deletes), and never blocks or fails the boot.
- **Opting out of the restore:** without a channel conf the copy writes nothing at all, the
  trust store included, so removing our repository conf is enough. To drop the copy itself, delete
  `/usr/local/etc/rc.d/pfblockerng_repo_restore.sh`; the next run of an installed package's
  hook writes it again.
- **Folded detection (KISS):** version = major.minor of `/etc/version`, with any dash suffix
  (e.g. `-BETA`/`-RC`) stripped FIRST; edition = `pfsense` from 26.10 on (one unified catalogue,
  whatever the product label still says during the first boot after the upgrade), otherwise
  "`/etc/product_label` contains `Plus`" → `plus`, else `ce`. This **mirrors** `catalog_name_from_version()` in
  `scripts/build-repo-portable.py` exactly, including that strip — a live box's `/etc/version`
  can carry a pre-release suffix the matrix's version never does (issue #1786), and the
  producers strip it identically so a pre-release box and the publisher agree on one catalog
  dir (issue #1965); there is **no** separate `/lib` detection helper (it is
  folded into the one self-contained hook file). **issue #1806:** release catalogues are arch-less, so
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
  Only installs on released pfSense versions decide. A failed install on a beta still
  promotes, but the run does not end green (issue #5706).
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
  (`scripts/install-from-repo.sh` installs the package from a leg's repo. Dispatch:
  `gh workflow run smoke-single.yml -f pytest_marker=repo` (or `repo-install.yml` once it
  lands on `devel`). The gated
  `test_install_from_live_pages_url` (`SMOKE_REPO_LIVE_URL`) hits the real `pkg.pfblockerng.com`
  URL — post-merge (a new `workflow_dispatch` workflow is only dispatchable from the default
  branch).

## IP autorule reconciliation — immutable user rules (ADR-41)

The IP-side autorule pass in `pfb_apply_objects()` (called by the Outpost apply) reconciles pfBlockerNG's own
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

The opt-in **Apply Outbound Rules to Firewall Traffic** toggle (`ip/fw_self_outbound`, default off)
covers the firewall's own connections, which never enter an interface. Every outbound auto-rule
(Deny/Permit/Match Outbound and the outbound leg of the Both actions) gets a twin,
`<action> out quick on <each Inbound interface> from (self) to <alias>` (Match: no `quick`), always
floating whatever the Floating Rules setting, carrying no gateway, and skipped when the list has a
Custom List. `pfb_firewall_rule()` emits the twins into `permit_self`/`deny_self`/`match_self`;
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
**fixed constants** in `go/internal/syslogport`: program `pfblockerng`, facility `local6`, severity
`info` — the old facility/priority selects are retired and no longer stored in config.

**Dedicated log** — a syslog.d drop-in (managed by `pfblockerng.xml` install/uninstall) routes
`!pfblockerng`-tagged messages to `/var/log/pfblockerng_syslog.log` exclusively, keeping them
out of `/var/log/system.log`. There is **no `<logsocket>` entry**: Core sends the
events on the host, so nothing needs a chroot-local socket any more.

**Core's event log sends the events** (`go/pfb_core/eventlog`, through the platform's log port below), as it writes
the rows of the block, permit, match and `unified` logs. `settings/events` carries the toggle: a page save tells
Core, so a LIVE toggle takes effect without a restart. Events that a journal flag sends to a journal go there instead, whatever the
toggle says ([The journal](core-api-protocol.md#the-journal)):

- **IP events** — `act`, `dir`, `if`, `proto`, `src`, `dst`, `sport`, `dport`, `ipver`, plus
  optional enrichment `geoip`, `alias`, `feed`, `host`, `asn` (omitted when absent).
- **DNSBL events** — fixed key order: `act=dnsbl`, `qname`, `qip`, `qtype`,
  `group`/`feed` (omitted when empty), `btype`, `eval`.

**Remote delivery** — no in-package remote syslog target. Use pfSense
*Status → System Logs → Settings → Remote Logging → "Everything"* to forward the facility.

Live-VM smoke: `tests/smoke/test_syslog_export.py` (marker `smoke`).

## Platform log port (issue #4722)

Core exports a log line through a `slog.Handler`, the platform's log port: a level, a constant message that names its fields in
braces, and the fields. Core always calls the port. The implementation decides whether the line is written and where, and builds the
text. Core's packages may not import `log/syslog` (`go/pfb_core/boundary_test.go`).

pfSense's implementation is `go/internal/syslogport`, one `Handler` per log: the CrowdSec bouncer's
(`docs/specs/crowdsec-integration.md`, amendment of 2026-12-16) and the security events (above). A secret is removed before the port is called, never in the
implementation (`logFiltered` in `go/pfb_core/crowdsec/log.go`).

## Feed content-sanity scan (ADR-49)

**The scan is opt-in and its registered default is OFF.** `gen/pfb_feed_sanity` (a `PfbToggle`,
default `''` ⇒ `Off`) gates the feed scan, there is no GUI checkbox, and on a default install no download is refused for
its text before the parse. The TOP1M candidate check consults the same scanner unconditionally. Turning the flag on is a deliberate
operator choice; the default is an ADR-28 convention-2 decision (an off install pays no cost).

Core runs the scanner (`go/pfb_core/feedfetch/sanity.go`, ported from PHP's `pfb_text_sanity()`): on a text or HTML
body as served, and on the staged extraction of a gzip, bzip2, zip or plain tar archive, so a verdict refuses the
publication instead of replacing it (issue #2660). Where an earlier gate already refuses the same bytes (the
compressed-inner and ZIP inner-content MIME checks), that gate keeps its own reason. Deliberately out of the scan: the
archives that publish something other than a text list (GeoIP, ASN, TOP1M, Blacklist category trees), which keep their
own validation, and a ZIP workbook, whose list is the addresses of its shared strings and which already refuses an
addressless workbook (issue #2682).

**The parse has a verdict of its own, whatever the flag says** (issue #5126): a feed with content lines of which none is
an entry fails at `parse` with `no_usable_entry` (`feedparse.Reading`). It is judged on what the feed's list script
leaves, so a script may turn a web page into a list. Comments, blank lines and a script that returns nothing are no
content, and an entry that the filter for private and reserved addresses or DNSBL IP leaves out still counts as read, as does an address of the other
family where a line opens with it. Like any failed parse it publishes nothing of the run: the last list and download
stay, so the next check of the source, or a forced download, takes a repaired list. A manual Update without force checks
no source, and a Blacklist category waits for its provider's next archive. A header line that opens the feed, a line
without a letter or digit (`[]`), an XML list without elements, `Array` above an opening bracket (the ISC threat lists'
text, also when the answer is cut short right there) and an address that stands for nothing (`0.0.0.0`) are no failure; any other form of an empty list, such as `{"prefixes": []}` or a lone metadata line, is one, and needs a list
script. An error of bare words between commas, such as `error,forbidden`, reads as a header and is no failure when it is
all the feed holds. One entry is enough to pass, so a page that holds a bare address or domain is still taken as a list
while the setting below is off. Ordinary Adblock rules can count as entries even when pfB-DNS skips them. A downloaded
`$denyallow` rule counts only if it passes conditional rule validation, including the active regex length cap for patterns that need compilation.

**A feed that is no plain text needs a converter script** (issue #5136) while `gen/pfb_require_converter_scripts`
(`requireConverterScripts`) is on. A fresh install and the setup wizard store it on; a configuration without it (an upgrade, a restore) reads as off, and the
adapter tells Core so, which takes a document that does not name the field as on. `feedparse.NotPlainText`
judges the normalized download, so decompressed and decoded, before the reuse rule and the parse, and only when no
pre-script is configured; one that is configured but missing fails the feed at `script` instead (issue #4381). A feed judged no plain text fails at `parse` with `converter_script_needed`,
and as for `no_usable_entry` nothing of the run is published. The two never come together: this one ends the run before the parse. Because the stored download is judged on every run, a switched
setting takes effect at the next Update that runs the feed, without a download. Not every Update does: an apply-only one leaves out a
feed it already has, and a feed on Hold with a list and no script waits for a Reload, unless a setting that the list was made with
changed too (issue #5909). A custom list is no download and is not judged; the text Core
makes itself (whois, ASN, GeoIP, a workbook's addresses) is in lines. The MIME gates and `pfb_feed_sanity` are as before and come first.

- **A web page** opens with `<!doctype html>`, `<html>` or another tag that opens a page (`<head>`, `<title>`, `<div>`, ...), after
  blanks, comments or an XML declaration. A page within a list, and a list in `<pre>`, are text.
- **XML** opens with an element behind an XML declaration or another document type, or ends with the closing tag of the
  element it opens with, whatever blanks and comments follow. One without elements is no plain text either, though it is no `no_usable_entry`.
- **JSON** is one whole object or array, with nothing after it, that spans lines or holds another. A ZIP member that opens as JSON keeps
  its commas, which the extraction turns into line ends in a list. A value on each
  line is text in lines, as Spamhaus serves it, whatever the values hold; so is one flat value on one line, and an empty one.

**A CSV list needs its script** (issue #6138), whatever that setting is, because Core reads no columns. `feedparse.CSVScript` compares the first row of a
DNSBL download with the four formats that have a shipped pre-script (PhishTank, AlienVault OTX, ET IQRisk, Bambenek). Without a pre-script such a feed fails at
`parse` with `converter_script_needed`, kind `csv`, and the error names the script. In any other DNSBL list a row of three or more columns
is a parse error, as Core cannot know which column has the domain; only a row that opens with an address such as `https://` and has no blank is read, since its path may hold commas. A comment starts only at
a blank and a `#`, so commas behind a `;` make the line fail too.
The conversion to shared feeds selects the script for a DNSBL feed at an address of the catalog's feed, a former one included (`catalogRow()`), but
not for one that only shares its name, whose address may be a mirror with plain domains.

Anything in doubt is plain text: a wrong verdict would cost a good list its updates. So JSON cut short is, and XML cut short that has
neither a declaration nor a document type: the parser then takes the entries it finds in it. So is a page or a document behind more than
64 KiB of blanks and comments.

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
| Core (download, Go) | `xxh128` | `go/pfb_core/internal/digest` |
| PHP | `xxh128` | `hash('xxh128', …)` / `hash_file('xxh128', …)` |
| POSIX shell | `xxh128` | `xxh128sum` (writes the `.xxhash128` extension) |
| Python (`pfb_unbound.py`, removed in #3791) | `md5` | `hashlib.md5` — **policy only here; no Python code lands in ADR-42** (it ships with its first consumer, the deferred DNSBL structure-reuse ADR). `pfb_unbound.py` is stdlib-only + chrooted, and `hashlib` has no xxhash; `xxh128sum` would have to be copied into the jail. md5 is used only for Python's own self-comparisons. |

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
sidecars. They belong to one source: `{base}.src` holds a digest that names it, and a feed that has another source, or no such record, is
asked for without them (issue #5692). **No path ever concludes "unchanged" on changed content; any ambiguity
re-ingests.**

**`xxh128sum` provenance (shell side):** confirmed present on the box, but on FreeBSD it is
port-provided (`misc/xxhash`), not base. ADR-42 introduces **no** new shell `xxh128sum` call (the
only shell change-detection site is `cmp -s`, which needs no binary), so no RUN_DEPENDS is declared
yet. A future shell site that genuinely wants a persisted/portable digest must add a `pathxxh128`
absolute-path var (per the shell standard for add-on binaries) **and** declare `xxhash` in the
FreeBSD-ports RUN_DEPENDS so its presence is contractual, not incidental. PHP needs no binary —
`hash('xxh128')` is native.

**Where it lives:** Core's download (`go/pfb_core/feedfetch`: the conditional GET in `remote.go`, the digest and
validator sidecars in `store.go`; issue #3977 retired PHP's `pfb_download()` and `pfb_update_check()`). PHP keeps
`pfb_content_hash()` for its own comparisons.

**Last new content — `<feed ID>.orig.changed`** (issue #4708). Core's feed stage stamps the time a feed's
published copy was last replaced by different bytes: Unix seconds, written in the same run commit that publishes
the new copy (`go/pfb_core/update/feedrun/files.go`, `stampCopy`), so a KILL never splits the stamp from its copy.
The stamp follows the stored copy (`<feed ID>.orig`, after decompression), not the wire digest
(`<feed ID>.orig.xxhash128`): a mirror that only recompresses the same file does not look fresh. A byte-identical
download keeps the stamp, whatever its `Last-Modified` or modification time; a change to a header timestamp alone is
new content. A feed published before the stamp existed, or whose stamp is no valid time, gets `<seconds> since` at the
next run that finds its copy the same: no change was seen, only that the copy stood then. A stamp that cannot be written is removed with the
publish; if that removal fails, the publish fails, so a stamp never describes another copy. The Update log's closing
report prints it as the IPv4/6 and DNSBL **Last Updated List Summary** on every Update that builds (de-duplication or
not, whatever its scope): every enabled feed, oldest change first, with the stored `.orig.lastmod` as a second column
(`go/pfb_core/update/lastupdated.go`). A family with no enabled feed has no summary. A feed that has a copy but no valid
stamp (such as a held feed published before the stamp existed: Hold does not run it again while its list stands) shows
the copy's modification time, marked `(file time)`; one with no copy shows `none yet`, whatever stamp was left behind.
The feed folders' prunes remove the stamp with the feed's other files. The second column reads
`-` for a source that gives no server date (a local file, rsync, whois or a custom list), and for an HTTP(S) feed after
its first download or a forced one, which stores no validators, until the next probe stores them.

**Normalize layer (issue #1797)** — a second, *processing-level* change-detection point sits
ABOVE the wire-byte sidecar: Core's `feedparse.NormalizeFile()` derives `{header}.norm` from
`{header}.orig` on demand (a BOM-marked UTF-16 file decoded to UTF-8, every other encoding used
as it is — no charset detection, #3906 — then a control-strip + per-line rtrim), keyed by
`{header}.norm.src.xxhash128` (the xxh128 of the source `.orig`). The parse reads `.norm` (raw `.orig` on failure).
Off-appliance pinned by Core's `feedfetch` and `feedparse` corpora (`normcache_corpus_test.go`) and
`tests/php/FeedChangeHashHelpersTest.php` (the known-answer vector); the live `304`/ETag legs are ADR-04 smoke
(`tests/smoke/test_smoke_feeds.py`).

## Scheduling, trigger API & the Update page (ADR-43)

ADR-43 sits **above** change detection (ADR-42) and apply (ADR-40 IP / ADR-10 DNSBL): it owns
*when the system looks* and *how an operator/cron asks it to*. It does not re-decide detection or
apply — it consumes them. Three reworks: a named trigger request, one cron tick driven by a
due-ledger, and apply-on-change.

### The Update request

Every Update is Core's (issue #3941, #3977): `StartUpdate` takes a `{trigger, scope, forceParse, forceDownload}` request (core-api-protocol.md).

- **`trigger`** ∈ `manual` | `apply` | `retry` | `scheduled` — who asked. Core maps it to the ADR-12 hook env
  `PFB_TRIGGER` (`hookTrigger()` in `go/pfb_core/update/stages.go`): a `manual` Update is `update` (`force-reload` with
  a forced parse alone, `cron` with a forced download), an `apply` Update is `update`, any other is `cron`.
- **`scope`** ∈ `ip` | `dnsbl` | `both` — which side reloads.
- **`forceParse`** (`true` | `false`) and **`forceDownload`** ∈ `none` | `scheduled` | `feeds` | `all` — what Core re-does whatever ADR-42's
  detector says (issue #5906).

**What waits for an Update (issue #6100, owner 2026-12-26).** A saved setting waits for an Update. Few take effect when saved:

- how a service runs, which no Update builds: pfB-DNS's DoT, DoH, DoQ and DDR listeners, its Resolver Addresses, DNS Name, certificate,
  limits, DNS servers, Transport, reply cache and decision cache size; DNSBL Control; the DNS Reply and other log settings; the SPOA switch
  with its alias filter;
- CrowdSec, which is independent of Updates: its save applies it, marks nothing pending, and with a manual XMLRPC sync of scope `policy`
  sends the policy to the peers, within the page request (each peer that does not answer delays the page by about four times the sync timeout: the send makes up to four attempts, as pfSense's client does, issues #6556 and #6625). It is
  the whole policy, as in pfSense's own HA sync: a peer empties the policy of most sections a payload lacks. So changes that still wait here go along;
- the end of the metrics export: turning it off stops Core's runs at once, and the Update removes what it exported; turning it on waits;
- temporary unlocks, locks and bypasses.

The switches of pfBlockerNG and of pfB-DNS start an Update when saved, which applies every other waiting change too. The message about
waiting changes names the pages they are from: `pfb_mark_pending_changes()` writes the page beside each mark, in `<marker>.pages`.

Core holds what only it reads: an Update writes the old bypass list, the DNSBL switch and pfB-ZTA's Mode, interfaces and exempt
alias to `dns.applied.json` in its state folder, and pfB-DNS serves them from there (`go/pfb_core/update/dns_applied.go`). Without
that file, at a first start or after an upgrade, the saved ones count, so a first start serves without an Update. pfSense holds pfB-DNS's Mode and
DNS Interfaces, which PHP reads too (the Resolver's move, the DNS redirect's IPv6 target): `<marker>.dns`, beside the pending
mark because a RAM disk loses `/var` at a reboot, exists only while a change of them waits and has the values served (`pfb_dns_hold()`,
`pfb_dns_served()`); the apply's DNS step removes it, or leaves the values of the Update's start in it when another change was saved meanwhile.

**The apply functions (#4037).** The parts of the Outpost that touch pfSense are functions of their own in
`pfblockerng_apply.inc`: `pfb_apply_enter()` (the HA receive-suppression flag and the DNSBL policy upgrade, which a removal skips so it creates nothing,
issue #5288; the DNS listener VIPs are
the save's, the HA receive's and the maintenance's, issue #4798), `pfb_apply_settings()` (the rule options, tracker ids, the auto rule suffix and the rule interfaces),
`pfb_apply_dns()` (the Resolver integration, the retired block-page objects, then `pfb_apply_dns_redirect()` and
`pfb_apply_dot_block()`), `pfb_apply_objects()` (alias and rule writes, the pfctl table updates,
the saved settings, the filter reload, kill states, the XMLRPC sync and the metrics export; it returns the changed
aliases, whether an IP unlock forced a re-block and whether the reload launch failed) and `pfb_apply_settle()` (the
pending mark, the due-ledger flag and the apply record). The v2 apply calls them all; the uninstall disable pass
(`pfb_outpost_disable_pass()`) calls all but the settle, and the boot branch (`pfb_outpost_boot()`: retirements and syslog
routing, nothing applied) only `pfb_apply_enter()`, each under the apply lock. The settings and DNS steps are pinned by behaviour
(owner decision on #4037, 2026-11-22: `RuntimeGatewayReadsStructureTest`, `SyncCopiedObjectsTest`).

**An Update uses the settings of its start (#5990).** Core reads the settings once per Update. That read also answers what the
apply uses of them (`pfb_update_settings_export()`: `PFB_UPDATE_SETTINGS_KEYS`, the GeoIP continents and the IP groups, with no
secret and no list text), and the apply's request hands it back (`settings`). It carries an HMAC made with root's revision key, so
Core, which is not root, cannot send settings of its own. The apply decides by it: groups, actions, directions,
rule options, the DNS redirect and the DoT/DoQ block. A read runs in `pfb_update_settings_with()`, which puts those values in place
of config.xml's in memory and takes them out again before anything is written, so a write starts from the latest config.xml and
keeps every setting the user saved. A change saved meanwhile stays stored and pending, for the next Update. A new
setting that the apply reads belongs in the export. These follow config.xml as it is now:

- what takes effect without an Update: whether pfB-DNS runs, its Resolver Addresses (the IPv6 target of the DNS redirect), the Resolver
  integration and the SPOA switch. The DNS redirect and DoT/DoQ rules need the pfBlockerNG, pfB-DNS and DNSBL switches on at the
  start and now, so an Update that writes them (any scope but `ip`) leaves none for a switch turned off meanwhile;
- the addresses Kill States spares (the Exempt groups and the Permit groups' Custom Lists: the export holds no list text), the
  placeholder address of an empty table, the names of the DNSBL statistics rows, and the XMLRPC sync.

This replaces decision 2 of #4037.

**The Outpost apply (#4037).** Core's Updater runs the update command (`pfb_core_update.sh`, the `core_update` verb) once
per Update with a version 2 request on stdin; `pfb_core_update_serve()` hands it to `pfb_outpost_apply()`
(`pfblockerng_extra.inc`) and refuses any other version (exit 2, nothing run, no result). The apply:

1. validates the request whole (exit 2, no result); a `scheduled` request while the cron-disable sentinel exists exits 75;
   takes the scheduler dispatcher lock and the feed-pass lock as the apply lock (held: exit 75);
   the `apply` trigger clears the due-ledger flag and restores it, with the pending mark, when the apply does
   not succeed, an apply that throws included, and after a deferral only when it cleared the flag;
2. runs `pfb_apply_enter()`, then `pfb_aliastables('conf')` (the RAM-disk registrations), then `pfb_apply_settings()` on the
   settings of the Update's start;
3. walks the settings of the Update's start for the aliases it expects (`pfb_outpost_expected_aliases()`:
   continents, IP groups with DNSBLIP, aggregates, with their alias objects and rule templates as the apply builds
   them); a `dnsbl` scope acts on its request's DNSBLIP resources and removals (`ip-set/DNSBLIP/*`) alone (issue #4564).
   `pfb_table_limit_apply()` then settles pf's table entries limit (issues #5240 and #5290) from one `pfctl -vvsTables`:
   every table of the main ruleset counts, pfSense's and CrowdSec's too, a configured alias of the request with the
   request's entries, and a table the request removes not at all. A filter reload holds its tables twice, so the limit
   becomes at least 2,000,000 and, when the need is more than half of that, three times the need
   (`pfb_table_limit_plan()`), up to the entries that fit in 40 % of the memory (at least 2,000,000). A raise while the need
   was more than half of the old limit files a notice, of which only the newest stands. Only an empty setting (pf's own
   limit counts then), `400000`, `2000000` and the number in `apply/pfb_table_limit`, which pfBlockerNG set itself, are
   changed, never downwards; that section travels in no scope of the HA sync. With pfBlockerNG off nothing is raised. pf
   gets the limit first and on its own, then `net.pf.request_maxcount`, then config.xml; when pf refuses, nothing else
   changes. The load carries the `set keepcounters`, `set skip` and `set syncookies` lines of pfSense's
   `rules.debug`: `pfctl` resets what a load of options does not name of these, also with `-m`. A second notice stands
   while the need is more than half of the limit or of that ceiling, and is critical for the ceiling. A listing that
   fails changes nothing.
   A resource whose alias is not expected, whose action or direction disagrees with those settings, or
   whose request entries exceed that limit fails with stage `apply` and is not fetched. The others
   are fetched one by one (`pfb_outpost_fetch()`), each new mirror staged beside the old one: a body whose entries
   exceed the limit fails and its staged file is removed, and an unreachable or unavailable Core API, or a body
   `GetResourceBody` answers `unavailable` once its item answered, removes every staged file and exits 75 before a mirror,
   a table or a cursor changed (a raised limit stays); an item `GetResources` answers `unavailable` fails its resource
   alone. An `unchanged` reply whose kernel table
   is empty while its cursor counts members (`pfb_pfctl_table_empty()`, which reads the first line of `pfctl -T show`
   only) is pushed as a replace from its mirror, which the cursor sent has verified. A `removed` id, or a `not_found` reply, for an alias those settings still
   hold fails with stage `apply` ("the Update's settings still hold ...") and keeps its table, mirror and
   cursor; one for an alias it no longer holds is a removal. Once every resource is fetched, the staged mirrors replace
   the old ones by rename;
4. files Core's issues (`pfb_outpost_issues()`: an ADR-61 entry per issue, facility `dnsbl` for a DNSBL feed or
   resource, item its resource, stage `core` for Core's stage `apply` so that the tick's reconciler does not act on
   it, and a notice the first time; `pfb_outpost_issues.json` in the database folder remembers what it opened, so a
   later request without the issue closes it); unless the scope is `ip`: writes the statistics rows of
   `request.dnsbl` (`dnsbl_save_stats()`), runs `pfb_apply_dns()`, `pfb_update_unbound()` when that changed the
   Resolver's configuration (no RAM-disk archive: only pfB-DNS's stop writes it, #3977). The reload decision is `pfb_dnsbl_reload_needed()`: it also runs for an `accounting` retry
   once this apply's statistics were written, and never after a failed statistics step. Temporary DNSBL unlocks are
   Core's (`unlock_api.go`; they ride the manifest's `unlock` rows), so the apply neither reads nor re-locks them. A
   reload failure of `pfb_reload_unbound()` is not observed. The `accounting` retry marker is cleared once DNSBL
   converged (`pfb_dnsbl_converged()`: pfB-DNS runs); a failed accounting or a marker that remains keeps the changes
   pending. A request with no `dnsbl` body cannot reconcile the marker, so the apply neither fails on it nor clears it;
5. removes what left the configuration (the mirror, then `pfctl -T kill`, then the cursor: a kill that fails keeps its
   ledger entry and fails the removal, and Core's retry kills a table that has no mirror; a cursor that cannot be dropped fails the id,
   and its retry, which finds the table gone, drops it); a `geo-catalog` body renders the GeoIP pages;
   registers every expected alias with a mirror and runs `pfb_apply_objects()` with a push that sends each changed
   table through `pfb_apply_alias_delta_files()`: a replace from the mirror for a `full` or `unchanged` reply, no
   cursor or an empty kernel table, else the mode and churn decision of ADR-40 (a temporary IP unlock is already left out
   of Core's set, issue #1508). A table whose push failed, whose replace or kill on the path with a rule change failed
   (the result `pfb_apply_objects()` returns, not the ledger), or whose `ip/<alias>/apply` ledger entry is open afterwards,
   failed; the others advance their cursor. An unchanged resource that the path with a rule change could not kill fails too
   (issue #4598). A request with `reload: true` takes the path with a rule
   change though the rules compare equal. The work folder of delta parts and batch files is renamed aside and removed
   when the apply ends, whatever ends it;
6. writes one result line: `applied` (the resources at the requested generation, the request's generation string,
   `unchanged` ones included; when a needed filter reload was not launched, each of them is in `failed` instead), `removed`, `changedAliases` (the
   tables pushed successfully, of the request's aliases), `ipChanged`, `dnsblChanged` (DNS steps run, or the Resolver
   reloaded), `reloadLaunched` (written when a reload was needed: whether it was launched) and `failed`; settles the request's `pendingToken` unless something
   failed (a reload not launched, a failed resource or a result line that was not written is the apply record's reason;
   issue #4598: a failure marks nothing pending and sets no due flag, Core owes the apply); exits 0, or 1 when a resource failed, the reload was not launched, the
   DNSBL statistics could not be written, the line was not written or the settlement could not clear the due flag (a due ledger that cannot be
   read is not clear). A deferral (exit 75: a lock is held or Core does not serve) adds no pending mark. Core retries a deferred
   `scheduled` or `retry` Update on its next tick (a deferred Update records only the times of its checks, so its occurrences stay pending), and
   does not retry a `manual` one or the `apply` trigger: a deferral after the locks are held sets the due flag for a
   `manual` Update, and for the `apply` trigger only when it cleared the flag. A non-zero exit other than 75 sets the pending mark and the due flag again.

An empty IP set's mirror (not an aggregate's) holds the placeholder address (issue #4196; pfSense's
filter reload asks an empty urltable file to be fetched again): `pfb_outpost_fetch()` writes it once the empty body is
verified, takes it as the empty body its cursor records, and merges a delta from the empty set into an empty base; a push
into or out of the empty set replaces the table.

Not yet: pruning DNSBL statistics rows of removed groups, and `--resource-dir` in the rc script. Behaviour:
`tests/php/OutpostApplyTest.php` and `tests/smoke/test_smoke_outpost_apply.py`.

**CLI verbs.** Since issue #4260 the CLI update verbs start a Core `manual` Update (`pfb_cli_update_request()`,
`pfb_cli_update_run()`) and follow it to its end; no pass runs in the CLI. A Core that is down or refuses fails the verb.

| Verb | Core Update | `PFB_TRIGGER` | Deprecation logged |
| --- | --- | --- | --- |
| `cron` | `manual`, `both`, nothing forced | `update` | yes |
| `update` (GUI Update) | `manual`, `both`, nothing forced | `update` | yes |
| `updateip` | `manual`, `ip`, `forceParse` | `force-reload` | yes |
| `updatednsbl` | `manual`, `dnsbl`, `forceParse` | `force-reload` | yes |
| `pfb_trigger` | `manual`, its scope, `forceParse` with `force=true` | `force-reload` / `update` | no |
| `forcecheck` | `manual`, its scope, `forceDownload` `scheduled` (`feeds` or `all` with `download=feeds` or `download=all`), `forceParse` with `hashes=true` | `cron` | no |

Deprecation line: `DEPRECATED: pfblockerng verb '<verb>' — use explicit request (<hint>); removal scheduled`, on the
CLI's stderr and in the main log. **Removal timeline:** the verbs keep working through the current major series;
removal is targeted for a future **major** release (announced in its release notes).

**Other entry points (#3977).** No entry point runs a PHP pass; each starts an Update through Core, runs Outpost apply code
alone, or stores a setting for the next Update:

- A General save that changes the master enable, and a DNS > General save that changes the pfB-DNS switch, call
  `pfb_apply_update_start()`: a `StartUpdate` of `apply`. When Core does not start it, the change stays pending and the page
  says why; while an Update runs, it says so and that a later one applies the change (issue #6100).
- A General save that changes another setting the apply reads (Keep Settings, the metrics export) or, while the apply sends them
  to the HA peers (manual mode, scope `policy` or `all`), a policy-synced one marks the change pending
  (`pfb_general_apply_settings()`, issue #4800).
- The DNS > General save applies how pfB-DNS runs itself (issue #4798) and marks the change pending when it changes a setting that
  waits (`pfb_dns_update_settings()`: Mode, the plain DNS interfaces, Protected Interfaces, and for the redirect's IPv6 target the
  Resolver Addresses switch, the IPv6 VIP and VIP-Only Mode) or one the apply sends to the HA peers: in manual
  mode, the Resolver VIP settings (`PFB_DNS_POLICY_FIELDS`) with scope `policy` or `all`, and the shared DoT, DoH, DoQ and DDR
  settings (`PFB_DNS_SHARED_FIELDS`) with scope `all`.
- The DNSBL page's save and the Alerts page's settings edits (entries of Exempt groups and Custom Lists, TLD Exclusion
  entries) start no Update: they mark the change pending and tell Core, and the next Update applies what
  the IP and DNSBL builds read (issue #4706, owner 2026-12-17). Settings the snapshot file leaves to Core's settings take
  effect when Core is told (see "Core hosts pfB-DNS").
- The Alerts page's temporary DNSBL unlocks are Core's (`GetTemporaryUnlocks`, `SetTemporaryUnlocks`); the page keeps no store
  of its own, and pfB-DNS takes a change on its next poll.
- The Alerts page's temporary IP unlocks are Core's too (`GetTemporaryIPUnlocks`, `SetTemporaryIPUnlocks`, issue #1508): the
  page runs no `pfctl` for them and keeps no store. Core records each in its ledger, has the Outpost's `iphole` job punch
  each Deny table that holds the address through a feed, and the alert's own table (issue #4716), live and alias file together,
  keeps it out of every Update's sets, and restores it once at its expiry. GeoIP and Custom List entries keep blocking.
  An upgrade
  from a release that kept `/tmp/ip_unlock` blocks each of those addresses again where its alias file still holds it
  (`pfb_ip_unlock_retire()`, run by the installer). After an Update, Core ends an unlock early when only
  GeoIP and Custom Lists still block its address (issue #5811).
- A revert in Config History can bring back the settings of an earlier version, and pfSense runs no install step for it. The
  install step ends by marking the settings with its version (`pfb_settings_version` in the package's entry in config.xml):
  Core's next read of the settings (at an Update, or within a quarter hour) finds no mark of the installed version and starts the
  install step in the background (`pfb_config_revert_check()`, issue #6180). pfSense's own `version` in that entry does not tell,
  as pfSense writes it before the step migrates anything, and Config History keeps that configuration. The step waits for a
  running feed pass and reads the settings again, then migrates them as an upgrade does, restarts Core (which ends an Update that
  still runs) and starts an Update of its own (`pfb_config_revert_upgrade()`). While `pkg` runs or the box boots it leaves that to
  a later read, as an upgrade leaves the same settings. A step that failed is tried again at the next read.
- The package resync after an install or upgrade starts one `manual` Update (`pfb_resync_update_start()`, above); the boot branch
  (`pfb_outpost_boot()`) and the uninstall disable pass (`pfb_outpost_disable_pass()`) start none. pfSense clears
  `platform_booting()` before its package start, so the resync takes the boot branch while `/etc/rc`, which waits for that start,
  still runs (`pfb_resync_at_boot()`, issue #5060).
  With `/var` on a RAM disk, pfSense saves the package's folder at a clean shutdown and restores it at the boot. Feed files lost
  without one (a power cut) come back as later Updates build their feeds; until then the tables hold what the boot restored and
  DNSBL serves from Core's state folder, which is not in `/var`. For the first reboot with RAM disks see the known gap under "One
  trigger-tick + the due-ledger". Any other resync, such as the one pfSense runs when a WAN address changes after the boot, starts
  an Update.
- The `runhooks` verb fires the hooks through `pfb-core --run-hooks`.
- The Extras verbs (`dc`, `dcc`, `bu`, `al`, `asn`, `asn_shell`, `bl`, `bls`, `uc`, `gc`, `ugc`) and the TOP1M trigger are
  removed: Core's Updater runs the Extras (`extra:dcc`, `extra:bl`) in each Update that needs them. A MaxMind locale change on
  the IP page only saves the setting; the next Update converts the GeoIP lists again in the new locale.

### One trigger-tick + the due-ledger

The four legacy cron families (`cron`/`dcc`/`bl`/`ss_refresh`) collapse to **one** fixed quarter-hour tick. Since issue #3996 pfBlockerNG
installs **no crontab entry at all**. PHP is the Outpost bridge to pfSense and decides nothing about when its work runs: Core (the whole Go
side, `pfb-core`: the API process and the Updater) reads the read-only `maintenance` projection the settings adapter answers
(`pfb_core_maintenance_settings()`: master enable, the sentinel's presence, the metrics option, the two counter cadences) and calls
three programs. It runs the maintenance (`--maintenance-cmd`, `pfb_core_maintenance.sh`, the `core_maintenance` verb,
`pfblockerng_maintenance()`) every quarter hour while the package is enabled and `/var/db/pfb_outpost/.pfb_cron_disable` (issue #1204 —
the smoke suite's scheduler off switch, installed before the package and never removed; the Update page reports the suppression) is
absent; the verb itself has no gate. Issue #4599 retired the PHP tick and its `tick`, `cron-tick` and `ss_refresh` verbs: the
maintenance carries **no** scheduling logic, keeps no due-ledger entry of its own and asks Core for no Update. It does the Outpost's
own work (the gateway certificate file, the notice to Core of a changed configuration, the DNSBL apply entry's reading, and log maintenance); Core's scheduler starts the apply of a pending change and the retry of a
failed feed, and Core wakes pfB-DNS to read the platform again after each run. Install, upgrade, every apply (`pfb_apply_objects()`) and the deinstall call
`pfblockerng_retire_cron_jobs()`, which removes every crontab entry an earlier version installed (the tick, the old fleet jobs, `metrics`,
`clearip`/`cleardnsbl`, quoted forms included) and installs none; non-pfB cron jobs are left untouched.

Since issue #4260 the `cron` verb (`pfblockerng.php cron`) starts a Core `manual` Update and follows it, deprecated
(owner, #3977): it stays for people who call it by hand.

**Metrics export lane (#3522, #3996):** Core runs `--metrics-cmd` (`pfb_core_metrics.sh`) every minute while `maintenance.enabled` and
`maintenance.metricsExport` are both on; the wrapper runs `/usr/bin/timeout -s TERM -k 5 50 /usr/local/bin/php
/usr/local/www/pfblockerng/pfblockerng.php metrics` and tests nothing. The `pfb_metrics_enabled` sentinel is only the publish guard
inside the Outpost (below), not a schedule: a sentinel removed by hand makes each run log once and publish nothing until the next sync pass
recreates it. `pfb_metrics_configure_export()` creates it from the update pass (`pfb_apply_objects()`), and removes it together with
`/var/tmp/node_exporter/pfblockerng.prom` otherwise and on package deinstall; it touches no crontab. Both directions take an exclusive
lock on `pfb_metrics.lock` around the sentinel and the published files only, and release it on return, before the cron retirement
that follows (`install_cron_job()` can start cron, which would inherit a held lock and block every publish);
`pfb_metrics_write()` renders outside the lock and `pfb_metrics_publish()` publishes under it only
while the sentinel exists and the settings this process loaded still turn the export on, so a run that
began before a disable cannot recreate the file after it. A sentinel that outlives a stored disable
(a sync pass that returned before reconciling the export) is removed by the next publish, which logs once
and publishes nothing. A publish and an enable wait at most 10 s for the lock (the enable then goes
ahead, as touching the sentinel races with nothing); a disable, and so deinstall, waits for it however
long, because a publisher that already passed its sentinel check would otherwise rename its file in
after the removal. The wait is bounded: the holder keeps the lock only around the temp-file sweep, the
sentinel check and the rename, and the wrapper's KILL at 55 s releases it.
The sentinel, the lock, the two outage markers (`pfb_metrics_dir_missing`,
`pfb_metrics_sentinel_missing`) and `pfb_pass_status.json` live in `/usr/local/etc` (`$pfb['metrics_*']`,
`$pfb['pass_status']`), like the pending-changes marker and for the same reason: `$pfb['dbdir']` is
RAM-disked on `use_mfs_tmpvar`, which would otherwise wipe the sentinel at every boot. A publish that
finds the sentinel missing with the option and master enable both on logs once and publishes nothing;
it never recreates the sentinel, which would undo a disable. The `metrics` verb deliberately runs
regardless of `.pfb_cron_disable`: it is read-only observability, not a scheduled download. It
publishes `pfblockerng.prom` (temp file, `chmod 0644`, `rename()`; stale `.pfbmetrics_*` temp files
older than 300 s are swept first) and refuses a textfile directory that is a symlink: a missing or
linked node_exporter textfile directory logs once per outage through `pfb_metrics_dir_missing`, and the
marker stays until a publish succeeds or the export is turned off. `timeout -k 5 50` stops a hung run
from piling up behind the next minute's, KILLing one that ignores TERM. A source that fails or throws is
reported through `pfblockerng_metrics_source_up` and never stops the file from being published. With
DNSBL off the DNSBL databases are not read. Aggregated aliases are never exported, whatever the
widget's "Show Aggregated Aliases" setting. Update-pass timing (`pfb_pass_status.json`) counts Update
passes only, never settings-save passes (`$pfb['save']`); a pass deferred by a MaxMind failure
records its end, so `last_start > last_end` means a hung or killed pass.

**Counter lane (#3996):** Core runs `--counters-cmd` (`pfb_core_counters.sh`) at the first minute of each local day, with the verbs due as
arguments: `clearip` when `maintenance.clearIpCounters` is `daily` (or `weekly` on a Sunday), then `cleardnsbl` likewise; none due starts
nothing. The `core_counters` verb (`pfb_core_counters()`) refuses, with exit status 2 and nothing cleared, no argument or any argument other
than exactly `clearip` or `cleardnsbl`; otherwise it clears each named counter once, `clearip` first, exactly what the
`pfblockerng.php clearip` and `cleardnsbl` verbs do (which still work by hand). It reads no setting: Core made the cadence decision from
the widget's stored `widget-clearip` / `widget-cleardnsbl`, which the widget's save tells Core of at once. Neither the master enable nor
`.pfb_cron_disable` gates it, and a Core that was down at the day change does not catch up. A platform without `--counters-cmd`
(Andaru) gets only Core's own half, the DNSBL statistics, and a log line for an IP clear that is due (#5091).

**Apply serialization (issue #1175):** the Outpost's apply paths are mutually exclusive through a cross-process
flock (`pfb_feed_pass.lock` under `$pfb['dbdir']`; helpers `pfb_feed_pass_*` in `pfblockerng.inc`). The v2 apply
(`pfb_outpost_apply()`), the boot branch and the uninstall disable pass take it **non-blocking**
(`pfb_feed_pass_begin()`) and defer when another holder has it: the v2 apply exits 75, which Core retries for a
`scheduled` or `retry` Update. The Alerts page's live IP unlock and lock take it non-blocking too. The CLI verbs
(issue #4260) run no apply: they exit `PFB_EXIT_LOCKED` (75) when Core reports their Update skipped or refuses it with
`conflict` (one runs, or Core is still finishing work of its own), 0 for success and 1 otherwise. The lock is kernel-released on process death, so a crashed holder
never wedges anything.

**The package install holds it too (issue #3062).** `pfblockerng_install.inc` restages the
Unbound chroot (`pfblockerng.sh dnsbl_cache stage`), drops cache databases, and stops/starts the pfB
services — the same files and daemon a pass publishes into — so it takes the same lock before it
touches any of them (`pfb_install_feed_pass_hold()`, right after `pfb_global()`) and keeps it until
the install process exits. The
package operations are the only holders that **wait** rather
than skipping (the removal in its own way, see below): `pfb_feed_pass_acquire()`'s optional `$timeout_s`
(default `0.0` — the single non-blocking attempt every dispatcher must keep) is set to
`PFB_INSTALL_FEED_PASS_WAIT` (300 s). The wait is bounded and failure is non-fatal, because a
half-installed package is worse than an overlap: on expiry the install proceeds and logs
`Package install proceeding WITHOUT the feed-pass lock` to `pfblockerng.log` and syslog
(`LOG_WARNING`) — so a pass longer than the budget (a large multi-feed download) still overlaps, it
is just no longer silent. While the hold stands, an apply defers exactly like any other contender. They also take this lock **without** the dispatcher lock first (as the GUI Alerts
live-punch paths do, but those stay non-blocking); that inverts the order every scheduled holder
uses, and cannot deadlock only because every other feed-pass acquire is non-blocking and every
dispatcher acquire is bounded.

**A removal ends the Update and takes both locks (issues #3090, #3107, #6747).** `pfblockerng_php_pre_deinstall_command()`
tears the same state down, and only its disable pass takes the `pfB_` aliases out of `config.xml` and their rules out
of pf. That pass is skipped while a lock of an Update is taken, so the teardown must never follow a skipped pass:
the aliases and rules would stay. On a real removal
(never on an upgrade or reinstall) the hook therefore:

1. ends the running Update. pfSense stops `pfb_core` before the hook, which ends Core's own part, but the PHP process of
   the apply (`core_update`) runs on with the locks. `pfb_removal_update_end()` sends TERM, then KILL after
   `PFB_REMOVAL_KILL_GRACE` (5 s), to the processes that hold a lock file open (`fstat`) **and** run the package's own
   PHP program, and to what they started and still runs under them (an update hook too). It spares Unbound, web server processes and the package operation itself, and
   holds pfSense's `config` lock meanwhile, so no write of `config.xml` is cut short
   (if that lock stays taken, the removal stops);
2. takes the feed-pass lock and the dispatcher lock, waiting `PFB_REMOVAL_LOCK_WAIT` (60 s) for each;
3. runs the disable pass (`pfb_outpost_disable_pass()` answers whether it ran).

If a lock stays taken or the pass is skipped, the removal stops through `pfb_package_removal_stopped()`, with the
reason and before any teardown. Both ways out start an enabled Resolver that does not run, because the Update can have
been ended in the middle of a restart of it, and say so when it does not run afterwards.

pfSense 26.10 runs the removal step twice in one `pkg delete`, and its `pkg` deletes the files whatever the steps answer.
The second step therefore runs like the first one, and completes the removal when nothing blocks it any more. Known
limit there: when something other than pfBlockerNG's own Update keeps a lock through both steps, the files go and the
`pfB_` aliases and rules stay. To clean up, install the package again, then remove it.

**The due-ledger** is a single JSON sidecar `pfb_due_ledger.json` under `$pfb['dbdir']` (helpers `pfb_due_ledger_*` in
`pfblockerng_extra.inc`). A corrupt or partial ledger reads as absent.

**Core owns the schedule (issue #3941).** The ledger no longer holds the schedule: the feeds' and Extras'
cadence, their pending occurrences and outcomes live in Core (`schedule_state.json`, `docs/misc/core-api-protocol.md`
"Update and schedule"), and Core starts every Update through the `core_update` verb (`pfb_core_update_serve()`).
`pfb_due_ledger.json` keeps only the Outpost's own: the `cron` entry's `pending_apply` flag (`ss_refresh` and `apply_reconcile`
entries an earlier version wrote stay and are ignored since issue #3996). Core's scheduler starts an `apply` (pending change,
which it reads as the adapter's `platform.pendingApply`, as a settings file's `pendingToken` that is not the
one Core applied last (issue #5713)) or a `retry` (a `*.fail` marker of an enabled feed, a feed
whose saved download is missing (issue #6116), or a missing DNSBL manifest) at a quarter hour with nothing else due (issue #4599; the PHP tick asked for these before). With something due, the
`scheduled` Update applies the pending change itself (issue #6095). A waiting
apply comes first, since it builds the DNSBL data too; the scheduled-work switch holds all of them back (issue #5029).
Every install and upgrade drops the PHP state file and the retired ledger entries once (`pfb_core_service()`).

The ledger rides issue #468's persist/restore set (added to `pfb_aliastables('update')`'s backup),
so a **clean** reboot keeps the schedule; only a true RAM-disk wipe falls back to due-now-jittered.
A missing aliastables archive (when any of its files exists) is also written by every pass's `'conf'` step and
by the `pfb_core` rc `stop` that pfSense runs before a GUI or console reboot or halt
(issue #3713), so static feeds that never reach a change still get one. DNSBL data is not archived (issue #4303).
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

Because ADR-40/ADR-10 make apply cheap, a due Update applies a detected change **immediately** — Core
starts it (nothing forced), the ADR-42 detector gates reparse, and ADR-40 (the v2 apply's mirror compare and
`pfb_apply_alias_delta_files()`) / ADR-10 (pfB-DNS's zero-downtime swap) gate apply. No change ⇒ no apply. The separate "when to apply" schedule is gone, and so is the
optional quiet-hours window that could hold a change back (`pfb_quiet_hours`, the Automatic Apply Window; removed with issue #5991):
a detected change is applied by the Update that finds it, and a saved one by **Run Now** or by the one
Update of the next quarter hour with scheduled work on, whatever else is due (an HA receive's notice starts it at once,
or when it ends, if an Update runs).

### Operator surface — the Update page & the knobs

The **Update page** (`www/pfblockerng/pfblockerng_update.php`) starts and views the one Update through Core (issue #3941): an explicit
**Run Scope** selector (`pfb_scope`: ip/dnsbl/both), a **Process Again** checkbox (`pfb_force_parse`) and a **Force Download** radio group
(`pfb_force_download`: none/scheduled/feeds/all) feeding one **Run Now**, which is `StartUpdate {trigger: manual, scope, forceParse,
forceDownload}` (`pfb_update_start()`, issue #5906). An Update already running is Core's `conflict`: the page says "An Update is running."
and views it. With nothing forced, the Update is a plain detector-respecting one. **Process Again** parses every list again, a cached one
without downloading it. **Force Download** downloads unconditionally, whether a feed is due or not: **Scheduled feeds** leaves out a feed
that has a saved download and is on **Download once** or has its Update Frequency on Never; **All feeds** takes those too (issue #5857), and **Process Again** parses them from their saved download; **All
downloadable data** also takes the MaxMind, ASN, TOP1M and Blacklist data of the scope. A
downloaded feed whose body is unchanged is not parsed again unless **Process Again** is on as well, it has a list script, or a setting that its parse reads changed. The log is polled, not streamed: the client calls
`?ajax=update[&after=<cursor>]` once a second, which relays `GetUpdate` (`pfb_update_view_response()`); the cursor is Core's opaque
`next` string, and `update.startedAt` changing starts a clean log. A read-only **Schedule** view is Core's `GetSchedule`
(last-run / next-due per job; "The pfBlockerNG service is not answering" in a row when no reply came, Core's own message when it answered with an
error); a tidied update-log pane. No raw verb
strings in the UI.

### Tests & DoD

Off-appliance (PHPUnit): `TriggerAdaptersTest` (deprecation + force-vs-detector), `DueLedgerTest` (round-trip/corrupt, the pending flag),
`TickCronTest` (single-tick generator + due computation), `CfgGatewayTest` (knob round-trips), `CoreMaintenanceTest` (issue #4599: the maintenance asks Core for no Update). Live-VM
(ADR-04 / ADR-14, dispatch-only): `tests/smoke/test_core_scheduled_maintenance.py` (Core's quarter hour applies a pending change and
retries a failed feed with no tick; opt-in), `test_smoke_apply_on_change.py` (apply without Force),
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

The PHP-owned ledger is `{$pfb['outpostdir']}/pfb_sync_status.json`, a nested
`{facility: {item: {stage: {message, first_seen, last_seen}}}}` object (`facility` ∈
`ip`/`dnsbl`; `stage` ∈ `download`/`apply`/`dedup`/`parse`). Pure, clock-injectable, atomic
(temp-write → `rename`, no `fsync` — same as `pfb_due_ledger_*`) read/write/open/close/
list-open helpers live in `pfblockerng_extra.inc` (`pfb_sync_status_*`), mirroring
`pfb_due_ledger_*`'s exact persistence idiom (ADR-43) — same sidecar-file convention, same
fail-safe-on-corrupt/absent-file contract, same "no config.xml involvement" shape.

The gateway's decider runs in Core, a separate process from PHP, and never writes the PHP file. It keeps
a **second**, structurally-identical ledger in memory, through its own `pfbPyStatusOpen()`/`pfbPyStatusClose()`
(`decider/pfb_unbound_status.go`), which Core reports as `dnsbl.ledger` of `GetDNSStatus` (issue #4459; it was the
file `pfb_py_status.json` before). A read-only PHP helper, `pfb_py_sync_status_list_open()` in `pfblockerng_extra.inc`,
takes that ledger and returns entries in the same shape as `pfb_sync_status_list_open()`'s, for the widget's merge — every
hostile input (absent or wrong-shape ledger, a Core that does not answer) degrades to "no open entries," never a crash.
The ledger lives as long as the Core that holds it: a restarted Core starts with none.

**Symmetric ownership (mandatory).** Every code path that can open an entry for a given
`(facility, item, stage)` is paired with the code path that clears that *same* key on its own
next success. Open is idempotent-by-key: opening an already-open key refreshes
`message`/`last_seen` in place, never duplicates.

### Writer sites (what's covered today, and what deliberately isn't)

| Facility | Stage | Writer/clearer site | Notes |
| --- | --- | --- | --- |
| `ip`, `dnsbl` | Core's stage (`download`, `script`, `parse`, `dedup`; `core` for Core's `apply`) | `pfb_outpost_issues()` (`pfblockerng_extra.inc`), from the v2 apply request's issues | item is the resource; an entry this apply opened that a later request no longer names is closed |
| `ip` | `apply` | `pfb_pfctl_table_op()` and `pfb_apply_alias_delta_members()` (`pfblockerng.inc`) | a failed call opens the key; a successful replace or kill closes it (the delta's replace branch, the rule-change pre-sync, aggregate build/teardown, Core's apply retry); the dashboard's Clear Failed leaves it open (issue #4599); a delta batch never closes it (issue #4189): a failed or skipped batch opens it naming that failure; a delta run that sent a batch and then stopped on a refused line or ended on a wrong count opens it naming the reason, unless a pfctl call of the run failed or a batch file could not be written, whose message it keeps; an exception after a batch went out opens it when no failure of the run had, and escapes; a run that finds the key open replaces the table from its mirror instead of applying its delta, and ends when that replace fails; putting a table's last generation back after a failure never closes it (issue #5132); issue #980 logging level remains unchanged |
| `dnsbl` | `apply` | `pfb_dnsbl_apply_ledger_update()` and `pfb_reload_unbound()` (`pfblockerng.inc`) | convergence paths update the key; disabled-mode teardown clears it; the quarter-hour maintenance reads the DNSBL apply while the key is open; the dashboard's Clear Failed leaves it open |
| `dnsbl` | `parse` | decider-owned `pfbPyStatusOpen()` / `pfbPyStatusClose()` sites (`decider/pfb_unbound_status.go`) | loader/build failures with stable item identities use the gateway ledger; capability and background-thread errors remain free text |

### Apply retries belong to Core

Issue #4598 (owner, 2026-12-11) retired the tick's apply reconciliation (`pfb_ip_apply_retry()` and its
`pfb_apply_reconcile.lock`). Nothing in PHP retries a table or a reload on its own: the Outpost apply reports each resource's
outcome, and Core's scheduler starts an apply Update while an apply is owed (`docs/misc/core-api-protocol.md`, "Update
command, version 2"). In that apply an unchanged table whose `ip/<alias>/apply` entry is open is replaced from its mirror,
as the retired tick did. The ledger stays the record the widget and the Sync Status page show. The quarter-hour maintenance
(issue #4599) calls `pfb_dnsbl_apply_ledger_update()` while the DNSBL apply entry is open, a status reading that closes it once pfB-DNS runs;
`pfb_reload_unbound()` calls it too.

### The widget — a pure reader

Both dashboard rows read the merged ledger exclusively for their **yellow** trigger; the
existing **red/green "is it live"** gates are completely untouched by this ADR. IP row: yellow
on any open `facility=ip` entry of any stage. DNSBL row: yellow on any open `facility=dnsbl`
entry, PHP ledger merged with the Python file. The reporting list
(`pfBlockerNG_get_failed()`) is rebuilt from the same merged read — each entry's `item` field
already *is* the clean alias name (no more log-line text-parsing), so a recognized
`pfB_*`/`DNSBL_*` item still deep-links to its editor page exactly as before; a Python-side
entry (whose `item` is a raw file path, e.g. `pfb_py_zone.txt`) renders as plain text, never
attempts a link. `error.log`/`py_error.log` are no longer read anywhere in the widget — they
stay pure, freetext operator logs, governed only by their existing rotation, never required to
be "cleared" for the icon to go green.

**Clear Failed Downloads:** the trash-can icon closes the open PHP-owned entries except stage
`apply` (`pfBlockerNG_dismissable()`; issue #999 for the close itself). An open `ip/<alias>/apply`
entry is what makes the next apply replace that table from its mirror (issue #4599), and an open
`dnsbl/dnsbl/apply` entry is what keeps the quarter-hour maintenance (`pfblockerng_maintenance()`)
reading the DNSBL apply, so a click before the apply converges must not close them; they close when
it does. The decider's entries are Core's to report and are never closed here. The icon renders
only while that dismissable set is non-empty, so a list of apply or decider entries shows no icon.
The click still flips `FAIL` in `error.log` and resets Core's feed retry counts (issue #4257).

### Tests & DoD

Off-appliance (PHPUnit): `PfbSyncStatusLedgerTest` (ledger library — open/refresh/close/list/
corrupt-file), `PfbSyncStatusIpWritersTest`, `PfbSyncStatusDnsblWritersTest`,
`PfbPySyncStatusReaderTest` (PHP-side gateway-file reader + hostile inputs), `TickApplyReconciliationTest`
(retry dispatch, the `$dispatched`-flag guard), `PfbWidgetOracleTest`
(icon/report logic, both rows, both ledger sources). Off-appliance (Go): the decider's
`TestPfbPyStatus*` in `pfb_unbound_status_test.go` (writer/clearer pairs + hostile-input reads).
Live-VM (ADR-04/ADR-14, authored this ADR run but not yet executed against a live box — no VM
was reachable in the implementing session): `tests/smoke/ui/test_render_widget_ledger.py`
(Tier A `ui_render`, both rows' empty/populated states, the reporting list's link/plain-text
cases). Per CLAUDE.md "ADR acceptance", ADR-61 moves to Accepted on the green CE+Plus live-VM
fan-out of those cases, plus the manual smoke checklist below for the scenarios PHPUnit/pytest
structurally cannot reach (a real `pfctl` failure, a real Unbound restart, a real reboot).

## The former lists as Custom Lists (issue #6162)

The DNSBL Whitelist, the TLD Blacklist and the Regex List of the DNSBL page, and the two Suppression lists of the IP page, are Custom Lists, each in a
group of its own. `PFB_USER_LISTS` (`pfblockerng_feeds.inc`) is the one table of them: the settings that held each, the switch that it needed, the content
of its Custom List and what the group does with it.

| Former list | Custom List and group | Type of the Custom List | Used as |
| --- | --- | --- | --- |
| DNSBL Whitelist | `User_DNSBL_Whitelist` | Domains | Permit |
| TLD Blacklist | `User_TLD_Blacklist` | TLDs | Deny, off while Wildcard Blocking was off |
| Regex List | `User_Regex_Blacklist` | Regular expressions | Deny, off while Regex Blocking was off |

`pfb_user_list_convert()` runs at an upgrade, for a restored backup and for a sync from an older node. It takes the list out of the settings, so a second run
finds nothing. A line that the former list did not use becomes a comment, since the page of a Custom List refuses it. An empty list makes nothing, and its settings
go too. A name that is taken stays with its owner. A list that replaces one of these groups turns the group on again. An old log row keeps the group `DNSBL_TLD` or `DNSBL_Regex`.

On the Alerts page, "+" for a domain adds to `User_DNSBL_Whitelist`, and a block from a DNS Reply row to `User_DNSBL_Blacklist`. `pfb_own_list_add()`
makes a new list when Baseline uses none, and never replaces one. The page asks which one when several fit (`pfb_own_lists()`). A list with an Adblock header
gets `||<domain>^` for a domain with its subdomains. It takes no exact name with an underscore, so "+" refuses one there, and leaves out such a CNAME target.
The page compares every form of an entry by `pfb_custom_source_domain()`.

On a row that a Group Policy blocked, "+" can also add the domain for that policy alone (issue #6111, `pfb_policy_permit_add()`): to a Custom List on Permit
that the policy uses, or to a new one in a DNSBL group that only this policy uses, which is made when there is none. The page asks, and names who else gets
what a Custom List allows, unless the policy has no such list yet, or one that nothing else uses. It takes the domain out of no block list, since a Permit beats
a Deny in the same policy. See [the Alerts pipeline](alerts-reports-pipeline.md).

## IP Exempt groups: set subtraction (ADR-53, issue #6162)

A group with the action **Exempt** takes its addresses out of the deny lists. Until issue #6162, the two Suppression lists of the IP
page did this; `pfb_user_list_convert()` makes a Custom List and an Exempt group of each, at an upgrade, for a restored backup and for a
sync from an older node. A line stays on only if Suppression used it: a network with a prefix length in its range. Which Exempt groups a
sync brings is in [the sync specification](../specs/xmlrpc-per-field-sync.md). What is left of Suppression is the switch **Private and Reserved Address Filter** and the **CIDR Limit**. The
groups do not depend on that switch. Core's side is in [Exempt groups](core-api-protocol.md#exempt-groups).

The addresses leave by genuine CIDR set subtraction, in both families. An Exempt group is **content-level** (it edits the deny member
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

**The engine is Core's** (`ipset.Suppress`, `go/pfb_core/ipset/suppress.go`, run by `ipset.Pipeline` in each Update;
issue #3977 retired the `pfblockerng.sh suppress` verb and `pfb_suppress_file_v6()`). v4 is exact CIDR subtraction that
emits the minimal covering CIDRs of the remainder; v6 rewrites every kept row as a CIDR (a bare host as `/128`). A fully
exempt set is an empty list. A malformed member or hole is dropped (`BadMembers`, `BadHoles`), never resolved as a hostname. The
parity corpus in `go/pfb_core/ipset/testdata/` pins the results. PHP keeps `pfb_cidr_subtract_v6()` for the Alerts live
punch (below).

**Consumer inheritance.** Every reader of the block lists — pf tables (via the ADR-40 mirror/reload
model), ADR-11 aggregate aliases, HAProxy `.lst` (ADR-12), the Alerts/Reports "is this IP blocked"
view — reads the member files that the Exempt groups opened, so the content-level fix reaches all of them with
zero consumer-side changes. Two read the groups themselves: Kill States spares what they hold (`pfb_exempt_ips()`, both
families), also their downloaded lists, and the widget counts the entries of their Custom Lists.

**Exempt and Permit entries of Alerts are settings (issue #4706, #4770; owner, 2026-12-17).** The
Alerts "+" (`addexempt`), the Permit add (`ip_white`) and their removals (`delete_ip`,
`delete_ipwhitelist`) store the Custom List, mark the change pending and tell Core
(`pfb_alerts_setting_saved()`), as a settings page does; the next Update applies them through the
update-time engines above. The page changes no pf table for them and takes no feed-pass lock. Only the
temporary IP Unlock and Lock act live, below.

**The live punch — a SEPARATE mechanism, not this engine.** `pfb_live_punch_run()`
(`pfblockerng_extra.inc`) mutates the LIVE pf table directly, independent of any reload — the
update-time engines above never run for it. Since issue #1508 a temporary IP Unlock reaches it only
through Core's `iphole` Outpost job (`pfb_ip_hole_run()`), which carves the alias file (the
mirror) of each table the unlock covers (issue #4716) the same way under the same lock. Since PR #1503 (ADR-53 Amendment 1; issues #1467, #1470
and #1471): the live plan's snapshot is live `pfctl -T show` ONLY (a second same-entry punch
planned from a stale mirror reverted the first), streamed as a lazy `\Generator` into `pfb_live_punch_plan()` so the web-UI process never
materializes the table; `pfb_live_punch_apply()` adds the covering-CIDR remainders FIRST and
deletes the containing entr(y/ies) LAST with every exec status checked via
`pfb_pfctl_op_failed()` (fail-closed; never via `pfb_pfctl_table_op()` — its ADR-61 ledger entry
would let the retry sweep mirror-replace the table and revert other valid punches); the whole
sequence is serialized under the issue-#1175 feed-pass lock so a concurrent ADR-40 replace cannot
interleave. Core refuses an Unlock of a host that neither the alert's built set nor a Deny set holds through a feed (`Covers`, `Kept`); an
unlock whose every punch fails is put back and dropped, unless the put-back fails too; that one, and one whose punch worked in
some tables only, Core keeps until its undo; one sent while an Update runs is queued by Core (issue #1508). Covered by `tests/smoke/ui/test_alerts.py`'s
`test_ip_unlock_{v4,v6}_carves_containing_range_relock_restores_and_spares_sibling`, the
`test_ip_unlock_double_punch_{v4,v6}_second_punch_keeps_first_carved` pair, and
`test_ip_unlock_not_currently_blocked_records_nothing`; the update-time proof lives
in `tests/smoke/test_smoke_suppression.py` and is a genuinely different code path, not duplicate
coverage. Remaining unchecked `pfctl` exec sites outside the punch path: issue #1505.

**Alerts Exempt icons (issues #422, #6162).** "+" adds to the Custom List `User_IPv4_Whitelist` or `User_IPv6_Whitelist`, which it
makes with its group when it is missing, and asks which source when several fit (`pfb_own_lists()`). The trash-can (`delete_ip`)
matches the covering entry prefix-aware via `pfb_ip_covering_entry()`
(`pfblockerng_extra.inc` — longest prefix wins, a range counts as the smallest network that has it; also drives the exempt-row icon detection) and
removes exactly that entry (either family, any mask) from every Exempt Custom List that has it; the next Update
rebuilds the canonical set, which blocks that coverage again unless another stored entry still exempts it. The legacy 255-sibling-host revert loop is gone
(nothing produces exploded state any more; pre-ADR-53 leftovers self-heal on the next reload).
The `entry_delete` gate validates `PFB_FILTER_IP` (both families), and the Alerts Exempt
icons render for any Block/non-GeoIP row — v6 and broader-than-`/24` v4 rows included; the
unlock-icon eligibility is deliberately unchanged. A row that names a Custom List offers neither "+" nor
Unlock/Block Again (issue #4718): no unlock covers its entries, and an Exempt group covers them only when the source has a
domain name, which the row does not tell; the trash-can stays.

**Tests.** Off-appliance: Core's ipset corpus (the `suppress` rows), `tests/php/V6CidrSubtractTest.php` (the live
punch's v6 subtraction, incl. the `/64 − /128 = 64` vector),
the sizes that an Exempt group takes in `go/pfb_core/settings/issue6162_exempt_test.go` (v4 `/8`–`/32`, v6 `/32`–`/128`),
`tests/php/ExemptConvertTest.php`, `tests/php/IpCoveringEntryTest.php`,
`tests/php/LivePunchPlanTest.php`, `tests/php/LiveTableSnapshotTest.php`,
`tests/php/AlertsLivePunchApplyTest.php`, `tests/php/LivePunchRunTest.php`. Live-VM (ADR-04, dispatch-only):
`tests/smoke/test_smoke_suppression.py` (this section's headline acceptance proof — both families,
before-state asserted first, plus the whole-token/mask-agnostic upgrade-parity scenarios) and the
IP Unlock Tier B e2e above. Per CLAUDE.md "ADR acceptance", ADR-53 moves to Accepted on the green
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
