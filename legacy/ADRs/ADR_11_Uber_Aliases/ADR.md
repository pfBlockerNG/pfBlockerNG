# ADR-11: Native aggregate ("Uber") IP aliases — per action type

- **Status:** **Accepted** (2026-06-02; re-scoped 2026-06-05 to per-type aggregates; accepted 2026-06-05 — live-VM aggregate smoke `tests/smoke/test_smoke_aggregate.py` 8/8 + WebUI Tier B green on a real pfSense CE VM)
- **Date:** 2026-06-02
- **Branch:** `adr/11-uber-aliases` (off **`devel`** — IP-side only, no Python/DNSBL coupling, so it does **not** depend on ADR-07/10) / **Component(s):** `src/usr/local/pkg/pfblockerng/pfblockerng.inc` (the IP update pass, alias registration, settings read), `pfblockerng.sh` (a new `aggregate` shell action reusing `cidr_aggregate`/`iprange`), `src/usr/local/www/pfblockerng/*` (the opt-in multi-select), `pfblockerng.xml`-side settings as needed.
- **Target runtime:** PHP 8.3 + POSIX `sh` (pfSense CE 2.8). **No Python** — this is entirely the IP/firewall side; the Unbound plugin is untouched.
- **Test suite:** **No `pytest` oracle** — this is PHP/shell with no unit-test harness in-repo. Validation = `php -l` + PHPStan + ShellCheck (the automated gate), a **cost benchmark** (union build time / peak RAM / entry count / pf-table load at scale), and a **manual smoke checklist** (live box) for the alias/table/HAProxy-referenceability CI cannot exercise.

---

## 1. Context

### Today

pfBlockerNG downloads IP feeds and, per list, builds a pf table exposed as a **`urltable` pfSense alias**:

1. **Alias type = `urltable`.** Each IP alias is registered with `'type' => 'urltable'`, `'url' => "{$pfb['weblocal']}?pfb={$alias}"`, `'address' => ''` (`pfblockerng.inc:9512-9520`; GeoIP continents the same, `:8702-8706`). The alias contents live in `{$pfb['aliasdir']}/{$alias}.txt`; pfSense caches the urltable under `/var/db/aliastables/` (`pfblockerng.sh:61`). UI counting keys on `type == 'urltable' && name ~ 'pfB_'` (`inc:4592`).
2. **Alias *action* decides the rule.** `pfb_firewall_rule($list['action'], …)` (`inc:4139`, called `:9526`) creates the filter rule; **"Alias Native"** is the action that registers the alias/table but **creates no rule** — the table is loaded (memory) but never evaluated per-packet (no CPU). This is exactly the user's manual workaround target.
3. **Per-type storage dirs — one per action class.** `denydir`/`permitdir`/`matchdir`/`nativedir` under `/var/db/pfblockerng/` (`inc:47-50`). The action selector (`pfb_determine_list_detail`, `inc:1957-1982`) routes each list to its dir by action: `Deny_*`/`Alias_Deny` → `denydir` (`adv=TRUE` — dedup/reputation applies); `Permit_*`/`Alias_Permit` → `permitdir`; `Match_*`/`Alias_Match` → `matchdir`; `Alias_Native` → `nativedir`. Member files are `${dir}/${alias}.txt`, already `sort -u`'d for deny (`sh:323,519,585`).
4. **Dedup + CIDR aggregation already exist.** `cidr_aggregate()` (`sh:268`, dispatched `sh:956`) shells out to **`/usr/local/bin/iprange`** (a single C binary: sort + collapse overlapping/adjacent CIDRs into the minimal *exactly-equal* covering set — it never adds an address, so aggregation cannot widen a set). Per-alias dedup/aggregation/suppression is solved machinery; there is no per-alias *union* across aliases.
5. **GeoIP routes by action like any list.** Each enabled continent is run through the *same* `pfb_determine_list_detail($continent_config['action'])` (`inc:9926`), so a continent set to Deny lands in `denydir`, Permit in `permitdir`, etc. — GeoIP members are **already distributed into the per-type dirs by their action.** This is why the per-type aggregates fold GeoIP in correctly and for free (see §2), and why a *separate* GeoIP-only aggregate is the harder path, not the easier one.
6. **Empty aliases are pruned.** If an alias resolves to no IPs, its file is unlinked and the alias isn't created (`inc:9495-9498`).
7. **The update pass** runs in `sync_package_pfblockerng()` (`inc:6556`); aliases are materialised and the tables reconciled (`pfb_aliastables()` `inc:4402`). There is **no step that unions the effective set of any action class into a single alias.**

### The user's current workaround (the pain this kills)

To get "all blocked IPs under one name" (for HAProxy ACLs that check the *real* client IP from a Cloudflare header — see ADR-12), the user runs an **external script** that periodically writes a text file of all IPs, **registers that file with pfBlockerNG as a fake "download" list** in Alias Native mode so pfBlockerNG builds the alias, then references it. Costs: a **self-feeding loop** (pfBlockerNG re-ingesting its own output), **two-cycle staleness** (script after pfBlockerNG; pfBlockerNG picks the change up the *next* hour), and a **dummy-IP placeholder** to dodge empty-file validation downstream.

### Load-bearing facts

1. **All the machinery already exists** — `urltable` alias registration, `cidr_aggregate`/`iprange`, suppression, the `weblocal?pfb=` server, `pfb_aliastables`. This ADR **composes** them into per-type union steps; it invents no new alias type and no new file format.
2. **A Native alias is CPU-free but not RAM-free.** An unused table loads into pf (kernel memory ≈ the union size, wired) but is never evaluated. The user accepts this; it argues for **opt-in (default off)**.
3. **The premise is empirically proven.** The user already runs this exact union (for the deny set) at real scale via the workaround — so "it fits" is true for ≥1 deployment. Phase 1 characterised the cost.
4. **No PHP/shell test harness.** The repo's `pytest` suite covers only the Python DNSBL build. This feature is validated by lint (PHPStan/ShellCheck/`php -l`) + a cost benchmark + a manual live-box smoke. There is **no golden oracle** to diff against (additive behaviour, not a refactor).
5. **Consumption is ADR-12, reframed as *generic update hooks*.** ADR-11 only *produces* the aggregate aliases + stable consumer files. **ADR-12 is "run anything before/after a pfBlockerNG update"** — generic pre/post update-command hooks — with HAProxy as the documented worked *recipe*, not hardcoded coupling. The never-empty consumer file makes HAProxy's `/var/etc/haproxy_test` validation + the dummy-IP hack fall away; **freshness is a hook-triggered *graceful HAProxy reload*, NOT a runtime-socket push.**
6. **The four action classes are mechanically identical to union.** Each has its own dir of `${alias}.txt` member files in the same CIDR format. So "aggregate type X" is one generic operation — `cat <dir>/*.txt | sort -u | iprange` — parameterised by the type→dir map. Doing all four costs no more design than doing one; it is a loop.

---

## 2. Decision

Add an **opt-in** step to the IP update pass that **unions each selected action class into a Native `urltable` alias**, one per family, in the **same pass** as the feeds — reusing the existing dedup/`iprange`/registration machinery. Default **off** (nothing selected).

| Area | Decision |
| --- | --- |
| **What it produces** | Per family (v4/v6), per **selected** action type ∈ {Deny, Permit, Match, Native}: **`pfB_<Type>_Aggregated_{v4,v6}`** — `pfB_Deny_Aggregated_v4`, `pfB_Permit_Aggregated_v6`, `pfB_Match_Aggregated_v4`, `pfB_Native_Aggregated_v6`, … = the deduped + CIDR-aggregated **union of that type's dir** for the family. Registered as standard pfB **`urltable`** aliases (mirror `inc:9512-9520`), **Native** (no `pfb_firewall_rule`) — *regardless of which action class they aggregate* ("Native" the registration mode ≠ "Native" the aggregated type). |
| **Per-type member set** | **Deny** = `denydir` union — the post-suppression/whitelist **effective block set**, **incl. `DNSBLIP_v4/_v6`** and **incl. any Deny-action GeoIP continents** (they already live in `denydir`, §1.5). **Permit** = `permitdir` union. **Match** = `matchdir` union. **Native** = `nativedir` union (the user's own `Alias_Native` members). GeoIP is **never** a separate aggregate — it folds into whichever type matches each continent's action. |
| **Dedup / aggregation** | `cat <dir>/*.txt` → existing **`sort -u` dedup** → existing **`iprange` collapse** → write the aggregate file. A new `pfblockerng.sh aggregate <family> <memberlist>` action composes these (no new algorithm). `iprange` is **set-exact** (minimal CIDR set equal to the union) — aggregation never adds an address, so even a Permit aggregate referenced in a real pass rule cannot widen the allow-set. |
| **Build hook (lockstep)** | Runs **inside `sync_package_pfblockerng()`** after all member aliases are materialised (Deny **after** the per-member suppress step — denydir is post-suppression) but before/with `pfb_aliastables()` — so every selected aggregate is current **in the same pass** (kills the two-cycle staleness). No second process, no self-download. Rebuild is **mtime-gated per type**: a type's aggregate is rebuilt only when a member file in its dir changed since the last build (full rebuild of that one union; per Phase 1 the cost is dominated by the deny union and is acceptable). |
| **Order vs. the ADR-12 hooks** | The aggregate build → register → **table load** must complete **before** the ADR-12 **post-update** hook (`pfb_run_hooks('post', …)`, currently `inc:11764`, the closing tail). Place the build in the alias-reconcile region so the aggregate `urltable` is loaded by the normal `pfb_aliastables`/`filter_configure` path (≤`inc:11520`), guaranteeing the aggregate alias/table is **live** before any post-hook fires — so a hook consumer (e.g. an HAProxy graceful reload, ADR-12) always sees the **fresh** aggregate, never a stale one. The post-hook firing point does not move; ADR-11 only inserts its build ahead of it. When an aggregate is rebuilt this pass, its alias name **should** also be merged into the post-hook's `CHANGED_IP_ALIASES` context (the merge already happens at the tail) so a recipe can gate its reload on the aggregate actually changing. |
| **Never-empty consumer file** | For every built aggregate, pfBlockerNG writes a **stable, never-empty** `-f`-format file (a `#`-comment placeholder line when the union is empty) at a known per-(type,family) path, so a downstream `-f` consumer (ADR-12) never hits empty-file validation — **killing the dummy-IP hack at the source.** (Distinct from the pf table, which simply isn't loaded when empty, per `inc:9495-9498`.) |
| **Opt-in (multi-select)** | A settings **multi-select** of which types to aggregate (Deny / Permit / Match / Native), **default none selected**. None selected ⇒ no alias, no file, no table, **byte-identical to today**. Each selected type ⇒ its `pfB_<Type>_Aggregated_{v4,v6}` appears; deselecting tears it down. |
| **Naming** | `pfB_<Type>_Aggregated_{v4,v6}` with `<Type>` ∈ {`Deny`,`Permit`,`Match`,`Native`} — the GUI's own action-group labels (the action dropdown shows "Deny …", the Logs page "Deny Files", etc.). Fixed; `pfB_` prefix; documented. Not user-renamable in v1 (avoids alias-name-collision UI/validation; ≤ pf's 31-char table-name limit — longest is `pfB_Native_Aggregated_v4` = 24). |
| **Permit caveat (semantic, not mechanical)** | A Permit/Match/Native aggregate is a **named IP-set only** — registered Native, it carries **no** direction (In/Out/Both), ports, gateway, or rule ordering from the source lists, and creates **no rule**. It is for *reference* (HAProxy ACL, a hand-authored rule), **not** an auto-permit/auto-match. Mechanically identical and set-exact; it simply does not reconstruct rule semantics. |
| **Out-of-pass safety** | Purely **additive**: member aliases, their tables, and all existing rules are untouched; each aggregate adds rows nowhere except its own table. |

### Semantics that MUST be preserved (the contract)

- **Additive-only.** With **nothing selected**, behaviour is byte-identical to today. With a type selected, no existing alias/table/rule changes — only that type's new Native aggregate alias(es) appear. This holds for **every combination** of the four toggles.
- **Native means no rule.** No aggregate (of any type) ever injects a filter rule; to use one in a rule the user adds it themselves.
- **Correct, set-exact union.** Each aggregate = `sort -u` + `iprange` of *its* dir for the family. Deny reflects the **effective** (post-suppression/whitelist) block set incl. DNSBLIP and Deny-action GeoIP; Permit/Match/Native are exact unions of their dirs. No address is added or dropped versus the true union.
- **In lockstep.** Each aggregate reflects the **current** update pass — never one cycle stale relative to its members.
- **Hooks fire after the aggregates are ready.** A selected aggregate's alias/table is built and **loaded** before the ADR-12 post-update hook fires in that pass — a post-hook consumer never observes a half-built or stale aggregate.
- **Never-empty consumer file.** Every built aggregate's `-f` consumer artifact always exists and is non-empty (placeholder when the set is empty).
- **Clean teardown.** Deselecting a type (or disabling pfBlockerNG) removes that aggregate's alias/table/file with no orphans; other selected aggregates are unaffected.

### Explicitly kept / out of scope

- **Generic pre/post update-command hooks + the HAProxy recipe** — **ADR-12**.
- **A *separate* GeoIP-only aggregate** — **dropped.** GeoIP folds into the per-type aggregates by each continent's action (§1.5). (A dedicated Geo aggregate would require carving continent members back out of the dirs and would double-list them — explicitly not done.)
- **A new alias type or file format** — out; standard pfB `urltable` aliases.
- **User-renamable aggregate names** — out for v1.
- **Reconstructing Permit/Match rule semantics** (direction/ports/gateway) into the aggregate — out; aggregates are IP-sets, registered Native.
- **Cloudflare-edge blocking** (pushing the list to CF via API) — a separate future idea.

---

## 3. Consequences

**Positive**

- Kills the self-feeding workaround + the two-cycle staleness: each union is produced **natively, in-pass**.
- Gives "all IPs of an action class under one name" as a first-class, deduped, CIDR-aggregated Native alias — directly consumable by HAProxy (ADR-12) and anything that takes an IP set by name. Per-type selection means the user materialises only what they need.
- GeoIP correctness is **free** — continents fold into the matching type by action, no extra code, no double-listing.
- Reuses proven machinery (`urltable` registration, `iprange`, suppression) via one generic loop — small, low-risk surface; all four types share a single code path.
- Opt-in + default-none ⇒ zero impact for users who don't want it.

**Negative / risks**

- **RAM at scale.** The deny union can be millions of CIDRs; each loaded (unused) Native table costs wired kernel memory. Mitigated by opt-in default-none + the Phase-1 measurement + the mtime-gated rebuild + the per-type selection (enable only what you consume).
- **Build-time cost in the update pass.** `cat`+`sort -u`+`iprange` over a union adds work; dominated by the deny set (Phase 1). Permit/Match/Native dirs are small. Mitigated by the per-type mtime gate (rebuild only the types whose members changed).
- **No automated correctness oracle.** PHP/shell, no unit harness → reliance on lint + manual smoke. Mitigated by keeping the logic a thin generic composition of already-trusted steps and a tight per-type manual checklist.
- **Empty-set + downstream validation.** An empty union must still yield a non-empty consumer file (placeholder) or ADR-12's HAProxy validation breaks — pinned in the contract.
- **Permit/Match misuse.** A user might expect a Permit aggregate to *permit*; it does not (Native = no rule). Mitigated by help text + docs stating it is a reference IP-set.

---

## 4. Requirements (acceptance)

1. **Opt-in, additive:** nothing selected ⇒ byte-identical to today; any subset selected ⇒ exactly those Native aggregate alias(es) appear and **nothing else changes**, for every combination of the four toggles.
2. **Correct content:** each aggregate = deduped + `iprange`d, set-exact union of its dir for the family. Deny = effective (post-suppression/whitelist) block set incl. DNSBLIP and Deny-action GeoIP; Permit/Match/Native = exact dir unions.
3. **Native:** no firewall rule is created for any aggregate.
4. **Lockstep:** each selected aggregate is rebuilt in the same update pass as its members (no extra cycle); mtime-gated so an unchanged type isn't rebuilt.
5. **Never-empty consumer file** per built aggregate at a stable path (placeholder when empty).
6. **Cost characterised:** Phase-1 benchmark records union build time + peak RAM + entry count + table-load at scale; the per-type extension is bounded by the deny union; mtime-gate documented.
7. **Lint-clean:** `php -l` + PHPStan + ShellCheck clean; no Python/`pytest` change.

---

## 5. Constraints (from `CLAUDE.md`)

- **PHP:** tabs, 8.3, no `die()`/`exit()` in library code, pfSense fns via stubs (add to `stubs/pfsense/` if a new one is used; PHPStan is the gate).
- **Shell:** POSIX `sh` only, quoted expansions, **absolute paths for add-on binaries** (`iprange` via its `path*` var), ShellCheck-clean; the new `aggregate` action mirrors the style of `cidr_aggregate`/`aliastables`.
- **Naming — follow the pattern:** aggregate alias names use the GUI action-group labels (`Deny`/`Permit`/`Match`/`Native`); config keys follow neighbouring `pfb_*` settings.
- **No shipped Python change**; the Unbound plugin and the `pytest` suite are untouched.
- Commit style `<scope>: <imperative summary>`; one commit per phase; PRs rebase-only; PR bodies via `--body-file`.
- **Docs:** README/CLAUDE.md + the settings help text updated when the feature/contract lands (final phase).

---

## 6. Action plan

Each phase = one commit, leaves the tree lint-clean (`php -l`/PHPStan/ShellCheck) and `python -m pytest` **untouched/green**. Cost is measured first (Phase 1); a behaviour-preserving building block lands (Phase 2) before it is wired (Phase 3); membership correctness + additive-invariance are pinned (Phase 4); UI/docs/DoD close it out (Phase 5). The four types share **one** generic code path — phases build the mechanism once and apply it to the type→dir map.

### Phase 1 — Measure the union cost (de-risk) — DONE

Prompt: `01_Measure_Union_Cost.txt`

- Built a standalone benchmark; measured `cat`+`sort -u`+`iprange` wall-time, peak RAM, dedup ratio at million-CIDR scale; documented the live pf-table-load procedure. **Outcome:** primitive = `/usr/local/bin/iprange`; strategy = **full rebuild each pass, mtime-gated per type**; RAM caveat recorded. The deny union is the dominant cost; the per-type extension (smaller permit/match/native dirs) is bounded by it. GO. See `RESULTS/01_Results.txt`.

### Phase 2 — PREP (behaviour-preserving): `aggregate` action + per-type member helper

Prompt: `02_Aggregate_Action_Prep.txt`

- Add a `pfblockerng.sh aggregate <family> <memberlist>` action: read a member-file list → `cat` → `sort -u` → `iprange` → write the aggregate file + the never-empty `-f` consumer file (`#` placeholder when empty). Add a PHP helper that, given an action type, returns its **effective member-file list** per family (the type→dir map; Deny = post-suppression/whitelist block set incl. DNSBLIP, GeoIP folding in by action; Permit/Match/Native = their dirs). **Not wired** into the update pass yet. ShellCheck/PHPStan clean. Standalone-valuable.

### Phase 3 — Wire the per-type aggregates into the pass + register the urltable aliases (opt-in multi-select)

Prompt: `03_Wire_Aggregates.txt`

- Add the opt-in **multi-select** setting (default none). In `sync_package_pfblockerng()`, after members materialise (Deny **after** the suppress step), for each **selected** type × family: compute the member list (Phase 2) → run `aggregate` → register `pfB_<Type>_Aggregated_{v4,v6}` as a `urltable` Native alias (mirror `inc:9512-9520`, **no** `pfb_firewall_rule`) → load via `pfb_aliastables`; mtime-gate the rebuild. **Place the whole block in the alias-reconcile region (≤`inc:11520`) so the aggregate table is loaded before the ADR-12 post-update hook (`inc:11764`)** — and merge a rebuilt aggregate's name into the post-hook `CHANGED_IP_ALIASES` context. Deselect/disable ⇒ remove that aggregate's alias/table/file cleanly. One generic loop over the type→dir map. Additive: existing aliases/rules unchanged.

### Phase 4 — Effective-set & additive correctness (membership + all-combinations)

Prompt: `04_Effective_Set_Correctness.txt`

- Pin membership correctness: the **Deny** aggregate = the *effective* (post-suppression/whitelist) block set, with **DNSBLIP** present and **Deny-action GeoIP continents** present (and absent from Permit/Match unless their action says so); **Permit/Match/Native** = exact dir unions. Verify the **additive invariant across every toggle combination** (none / each single / pairs / all four) — existing aliases/tables/rules byte-identical, only the selected aggregates added. Cover edge cases: empty dir → never-empty file, single member, v4-only / v6-only, a type with no members at all. Refine the Phase-2 helper if any case is wrong.

### Phase 5 — Settings UI + docs + benchmark + manual smoke + DoD

Prompt: `05_UI_Docs_Smoke_DoD.txt`

- Wire the multi-select into the settings page with help text (what each creates, that they are Native/no-rule, the Permit "reference-only" caveat, the RAM caveat); document the feature + naming + opt-in/RAM note in README/CLAUDE.md; re-run the Phase-1 benchmark on the branch; finalise §7 manual smoke + reject criteria. Note the ADR-12 hand-off (the never-empty consumer file + the Native aliases are what HAProxy will consume; freshness = a pfBlockerNG-triggered graceful reload, not a socket push).

---

## 7. Definition of done

- Nothing selected ⇒ byte-identical to today; each selected type ⇒ `pfB_<Type>_Aggregated_{v4,v6}` appears as a Native `urltable` alias with the correct deduped+aggregated set-exact content for that action class, **no firewall rule**, rebuilt in-pass (mtime-gated), with a never-empty consumer file — for every toggle combination.
- `php -l` + PHPStan + ShellCheck clean; `python -m pytest` untouched/green.
- The Phase-1 cost is characterised; the per-type mtime-gated full rebuild is the chosen strategy.
- Status → **Accepted** — reached 2026-06-05: the live-VM aggregate smoke (`tests/smoke/test_smoke_aggregate.py`, 8/8 on a real pfSense CE VM via `smoke.yml`) automates the §7 checklist below except **HAProxy referenceability** (no HAProxy package on the smoke image), and the WebUI Tier B suite is green. The HAProxy pre-check (the `ipalias_*.lst` emission) stays a maintainer-manual one-off; everything else is now CI-covered.

### Reject / pivot criteria (decide cheaply, Phase 1 — DONE)

- **Cost prohibitive at scale:** if a full per-pass union blows the update-pass time or box RAM at realistic million-CIDR scale → pivot to a finer incremental (set-hash) build, or keep strictly opt-in with the documented RAM warning. (Phase 1 chose full-rebuild + mtime-gate; the hook point is unchanged so a finer pivot stays contained.)
- **Cannot stay additive:** if the union step can't be added without perturbing existing aliases/tables/rules → STOP and reconsider the hook point before shipping.

### Manual smoke (owner: maintainer) — required before Accept

> CI cannot load pf tables or run HAProxy. Run on a live pfSense CE box after a full pfBlockerNG update.

**Now automated by the live-VM smoke (`tests/smoke/test_smoke_aggregate.py`, ADR-04 harness):**
the per-checkbox map is below — each is a failable assertion against a REAL pf table on a
booted pfSense CE VM (dispatched via `smoke.yml`, not the PR gate). Items still needing the
maintainer's live box (HAProxy, the real GeoIP/suppress content spot-check, the full power-set
walk) stay **manual** and are called out explicitly — no silent gap.

- [x] **None selected = no-op** — *automated* (`test_aggregate_none_selected_is_noop`): with nothing selected and a Deny member injected, `pfB_Deny_Aggregated_v4` is absent from `pfctl -sTables` and its `.lst` does not exist (the member table still builds, so "absent" is meaningful).
- [ ] **Deny aggregate on** — *partially automated*. The build + "the fed Deny IP is present" + "**no firewall rule** references it" + the DNSBLIP fold are automated (`test_aggregate_deny_builds_table_native_no_rule`, `test_aggregate_deny_includes_dnsblip`). **Still maintainer-manual:** the *effective post-suppression* CONTENT spot-check — a suppressed/whitelisted IP **absent**, a **Deny-action GeoIP** continent IP **present** (needs the real `suppress` pass + a MaxMind GeoIP download; commands in §7.A).
- [ ] **Permit / Match / Native aggregates on** — *partially automated*. Permit is built + isolated from Deny (`test_aggregate_permit_does_not_leak_into_deny`); the additive combination is automated (`test_aggregate_additive_across_combination`). Match's empty-union path is automated (never-empty item). A full per-type sweep of all four on the live box stays maintainer-manual.
- [ ] **All-combinations additive** — *partially automated* (`test_aggregate_additive_across_combination`): `{Deny}`→`{Deny,Permit}` adds only the Permit aggregate and leaves the member tables present/unchanged. **Still maintainer-manual:** the byte-identity power-set sweep over the *non-aggregate* world (§7.B — needs the full subset walk + md5 of every alias file).
- [ ] **Lockstep** — *automated* (the post-hook test below proves the same-pass freshness: a member-feed change is reflected in the aggregate the hook reads, same update). The mtime-gate "an unchanged type is NOT rebuilt" half stays maintainer-manual (§7.D — `ls -l` mtime check across a no-change pass).
- [x] **Never-empty file** — *automated* (`test_aggregate_empty_union_writes_never_empty_consumer`): a selected type with no members writes a non-empty `.lst` (`#` placeholder) and loads no content-bearing pf table.
- [ ] **HAProxy referenceable (ADR-12 pre-check)** — **maintainer-manual** (no HAProxy package on the smoke image). A `source_ip` ACL referencing `pfB_Deny_Aggregated_v4` causes HAProxy to emit `ipalias_pfB_Deny_Aggregated_v4.lst` (proves `is_alias()` + expansion). Commands in §7.E.
- [x] **Post-hook fires after the aggregate is ready** — *automated* (`test_aggregate_post_hook_sees_fresh_table_and_changed_alias`): a `post` hook records `pfctl -t pfB_Deny_Aggregated_v4 -T show` + its env; after a forced Deny member-feed change the recorded table contains the **new** IP (the build/load ran before the hook — never the stale pass) and `PFB_CHANGED_IP_ALIASES` contains `pfB_Deny_Aggregated_v4`. The before-state (new IP absent from the settled table) is asserted first.
- [x] **Teardown** — *automated* (`test_aggregate_teardown_on_deselect`): build the Deny aggregate (table + `.lst` present), then deselect everything ⇒ the pf table is gone and the `.lst` is removed. "Disabling pfBlockerNG removes them all" stays maintainer-manual (the module teardown clears the selection; the global-disable path is the §7.B/F live check).

The General-page **`pfb_agg_types` multi-select render** is covered by the ADR-14 Tier-A
`ui_render` gate (`tests/smoke/ui/test_render_smoke.py`): the page entry now carries the
**"Aggregated Aliases"** marker, and `test_general_page_renders_aggregate_select` asserts all
four option values (Deny/Permit/Match/Native) **and** the "no firewall rule" help caveat render.

### Phase 4 — what is auto-verified off-box vs. deferred here (no silent gap)

Phase 4 pins the **membership decision** — which member files each aggregate unions — as an
off-box PHPUnit suite against the real `.inc` (`tests/php/AggregateMemberListTest.php`,
`pfb_aggregate_member_list($type,$family)`). That suite proves, with failable assertions
(mutation-checked): DNSBLIP folds into Deny; a Deny-action GeoIP continent folds into Deny; a
Permit-action continent folds into Permit and is **absent** from Deny (no cross-type leakage);
each type unions exactly its own dir; the `*_<fam>.txt` glob excludes `.update`/`.ip`/foreign-
family/scratch; v4/v6 are disjoint; empty / missing / single-member / unknown-type / unknown-
family edges. **What it CANNOT prove off-box** (needs a live pf table / the real `suppress`
pass / HAProxy) is below as runnable maintainer commands; each maps to a checkbox above. Paths:
aggregate file = `/var/db/aliastables/<name>.txt` (urltable cache), consumer = `/var/db/pfblockerng/<name>.lst`.

**A. Effective (post-suppression) Deny CONTENT** (checkbox "Deny aggregate on"). The helper
proved the union reads exactly the denydir member files; suppression rewrites those files'
*bytes* in place before the union — verify the byte-level effect on the box:

```sh
# Pick a v4 IP that is in a Deny feed AND in your suppression/whitelist list.
SUP=<suppressed_ip>;  DENYIP=<unsuppressed_deny_feed_ip>;  DNSBLIP=<a_DNSBLIP_v4_ip>
# Suppressed IP must be ABSENT from the loaded aggregate table:
/sbin/pfctl -t pfB_Deny_Aggregated_v4 -T test "${SUP}"      # expect: "0/1 addresses match" (absent)
# A normal Deny feed IP and a DNSBLIP IP must be PRESENT:
/sbin/pfctl -t pfB_Deny_Aggregated_v4 -T test "${DENYIP}"   # expect: "1/1 addresses match"
/sbin/pfctl -t pfB_Deny_Aggregated_v4 -T test "${DNSBLIP}"  # expect: "1/1 addresses match"
# A Deny-action GeoIP continent IP must be PRESENT (enable one continent as Deny first):
/sbin/pfctl -t pfB_Deny_Aggregated_v4 -T test "${CONTIP}"   # expect: "1/1 addresses match"
# No firewall rule references it (Native = no rule):
/sbin/pfctl -sr | grep -c pfB_Deny_Aggregated_v4            # expect: 0
```

**B. Additive byte-identity across the power-set** (checkbox "All-combinations additive"). Prove
the all-off case is byte-identical to today and that selecting a type adds ONLY its aggregates:

```sh
# Baseline with NOTHING selected, then snapshot the non-aggregate world:
/sbin/pfctl -sr > /tmp/rules.none ; /sbin/pfctl -sT | grep -v _Aggregated_ | sort > /tmp/tables.none
md5 /var/db/aliastables/*.txt | grep -v _Aggregated_ | sort > /tmp/aliasmd5.none
# For each subset {Deny},{Permit},{Match},{Native},{pairs},{all four}: select it, run a full
# pfBlockerNG update (Update > Force > Reload), then re-snapshot and diff the NON-aggregate sets:
/sbin/pfctl -sr > /tmp/rules.sub ; /sbin/pfctl -sT | grep -v _Aggregated_ | sort > /tmp/tables.sub
md5 /var/db/aliastables/*.txt | grep -v _Aggregated_ | sort > /tmp/aliasmd5.sub
diff /tmp/rules.none /tmp/rules.sub        # expect: NO diff (existing rules byte-identical)
diff /tmp/tables.none /tmp/tables.sub      # expect: NO diff for non-aggregate tables
diff /tmp/aliasmd5.none /tmp/aliasmd5.sub  # expect: NO diff (existing alias files unchanged)
# Only the selected pfB_<Type>_Aggregated_{v4,v6} tables/files appear; deselect => they vanish:
/sbin/pfctl -sT | grep _Aggregated_        # expect: exactly the selected (type,family) tables
```

**C. Edge — empty union for a selected type** (checkbox "Never-empty file"). Select a type whose
dir has zero members for a family:

```sh
test -s /var/db/pfblockerng/pfB_<Type>_Aggregated_v6.lst && echo "consumer non-empty OK"  # expect OK (a '#' placeholder line)
/sbin/pfctl -t pfB_<Type>_Aggregated_v6 -T show 2>&1   # expect: empty / "table does not exist" (no empty table loaded)
```

**D. Lockstep + post-hook freshness** (checkboxes "Lockstep" / "Post-hook fires after the
aggregate is ready"). Configure a `post` hook (ADR-12) that records the table, then force a Deny
member change and one update:

```sh
# post hook command, e.g.:  /sbin/pfctl -t pfB_Deny_Aggregated_v4 -T show > /tmp/agg_seen_by_hook.txt
# Note a known IP added to a Deny feed this pass; after the update:
grep -F <newly_added_ip> /tmp/agg_seen_by_hook.txt   # expect: PRESENT (hook saw the FRESH table, same pass)
# The aggregate name is in the changed-alias context the hook received:
#   PFB_CHANGED_IP_ALIASES contains pfB_Deny_Aggregated_v4   (echo "$PFB_CHANGED_IP_ALIASES" in the hook)
# An UNCHANGED type on a no-member-change pass is mtime-gated: its aggout mtime does NOT advance
# and its name is NOT in PFB_CHANGED_IP_ALIASES:
ls -l --time-style=full-iso /var/db/aliastables/pfB_<UnchangedType>_Aggregated_v4.txt  # mtime unchanged across the pass
```

**E. HAProxy referenceability** (checkbox "HAProxy referenceable") — unchanged from the checklist:
add a `source_ip` ACL referencing `pfB_Deny_Aggregated_v4`, save HAProxy, and confirm:

```sh
ls /var/etc/haproxy*/ipalias_pfB_Deny_Aggregated_v4.lst   # expect: the file exists (is_alias() + expansion work)
```

**F. Teardown** (checkbox "Teardown") — after deselecting a type:

```sh
ls /var/db/aliastables/pfB_<Type>_Aggregated_v4.* /var/db/pfblockerng/pfB_<Type>_Aggregated_v4.lst 2>&1  # expect: No such file
/sbin/pfctl -t pfB_<Type>_Aggregated_v4 -T show 2>&1   # expect: table does not exist
# Other still-selected aggregates remain; disabling pfBlockerNG removes ALL pfB_*_Aggregated_* the same way.
```

## Amendment (2026-11-29 — issue #3977): the never-empty consumer file is retired

The owner retired the never-empty `-f` consumer file (`/var/db/pfblockerng/pfB_<Type>_Aggregated_<family>.lst`,
"Never-empty consumer file" in §5 and §6, and the §7 "Never-empty file" item). Nothing read it: HAProxy lists are
configured on pfSense's HAProxy page, which emits its own `ipalias_*.lst` from a `source_ip` ACL that references the
aggregate alias. The build writes no `.lst` any more and removes one an earlier version left; `pfblockerng.sh
aggregate` takes `<family> <memberlist> <aggout> <on|off>`, and Core's Uber union (`ipset.UnionOut`) has no consumer
list. An empty union is an empty aggregate, and its pf table is not loaded, as before. The smoke case
`test_aggregate_empty_union_writes_never_empty_consumer` is removed; the other aggregate cases stand, with the alias
mirror in place of the `.lst` where they named it.
