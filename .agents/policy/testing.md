# Testing — how to satisfy the mandate, and the test environment

Scope: writing/changing tests, running suites. Load when: any change ships tests (every change does) or suite runs locally.

**Runtime claims need a smoke seat** (owner, 2026-08-31): behaviour a checkout
cannot exercise — real boot, real filesystem, real pfSense — is live-tested by a
smoke seat and the result cited in the PR; a dev seat never reports runtime
behaviour it only reasoned about. Cross-box roles and VM leasing: lab
`docs/ROLES.md`.

**Live test images follow pfSense** (owner, 2026-12-31): the daily Version Tracker run moves the image of the newest
CE and Plus version, and of every version from 26.10 on that Netgate still offers, to each new build, betas and
release candidates included (#4491). The nightly live tests of `devel` run on these images; those of 4.0 for an
RC or stable release, by hand, and every Sunday and after each new build on the newest version, together with one small
test of a 3.3 package (`release-line-smoke.yml`).

## Test coverage (mandatory) — the five principles

Tests = how change proves itself. **Five non-negotiable principles govern every change — unit, integration, E2E, smoke, UI. Each a hard gate: change violating any one is NOT done, no matter what line-coverage number says.**

1. **Test is EVIDENCE change works — for behaviour change it MUST fail before and pass after, and proof is TEST-FIRST.** Write reproduction test(s) **before touching production code**, at full suite quality (every standard here applies — they ship in suite and double as defect's in-suite reproduction), and run on untouched code: they **FAIL for exact reason change addresses**. From that red run tests **frozen** — byte-identical until green (temporary skip/disable while developing fine, but committed file matches red-run content exactly; record `git hash-object` of each test file at red time). After change SAME tests, **zero edits**, **PASS** — one green run proving both that tests test condition and that fix works. Only then write further tests change needs. **Nothing enforces the record**: `check_coverage_pairing.py` demands the frozen-RED table only for release-plane diffs, so `src/**`+`tests/**` passes with no freeze check, and without the hash-object a broken freeze is invisible to its own author (#3093). Test written after fix, or edited between red and green, proves nothing — same for test already green before change. **Two exceptions:** behaviour-**PRESERVING** work (refactors, prep phases) pins *existing* behaviour as oracle and stays green across change — still mandatory; and **brand-new code with no pre-existing behaviour to be wrong** needs no red run against void — only possible red there is missing symbol/file, an *existence* test, itself coverage theater. Its tests still ship with it asserting real behaviour, and any change it makes to EXISTING observable behaviour still gets red-first proof.
2. **Every change ships WITH its tests.** "Existing suite still passes" is **not** coverage of new change.
3. **NEVER coverage theater.** Test must *validate* code, not merely *execute* it — carries assertion that would **fail on regression**. Green at 100% line coverage with no failable assertion is **rejected**.
4. **Front-end changes REQUIRE front-end tests.** Change touching `www/` must carry UI tests (ADR-14). webConfigurator-reachable surface requires **Tier A (`ui_render`)**. Surface recorded in `test_render_smoke.py`'s `EXCLUDED_FROM_TIER_A` because Tier A cannot reach it requires live tier named by that exclusion plus focused hermetic coverage; never relabel unreachable Tier-B flow as Tier A. **Tier B (`ui_e2e`/`ui_browser`) also REQUIRED IFF change observable *only* in Tier B** — explicitly includes **new page**, **multi-step flow** (anything spanning more than one request/interaction), and **visual/structural** changes (element positioning/addition/removal, layout). When in doubt, add Tier B.
5. **Tests express change's INTENT — documentation, not just coverage.** Name and comments state intended outcome being pinned, never mechanics of how it coded.

### Production proof and test maintenance

Red→green proves a change to existing production behaviour. It does not apply to the tests themselves: maintaining,
refactoring, trimming or deleting tests and refreshing fixtures or goldens need no tests of the tests and no historical
RED for each changed test file. Removing production code needs no separate proof either: the removal breaks that
code's tests (the red), and deleting or trimming them is the green. Write no test that asserts removed code is gone;
the PR body lists what called it and shows that nothing does now.
In the Frozen RED table, record these as **N/A — test maintenance** with the reason,
current file hash and relevant verification, rather than inventing a failing run.

Test honesty still requires assertions that catch real regressions. Realistic
production mutations in an isolated scratch tree, with the tests unchanged, are
permitted evidence: run green, apply the production mutant, observe the relevant
assertion fail, then restore production and confirm green. This does not replace
test-first proof for an actual production behaviour change or required live/UI
coverage; mark unexecuted live checks pending, never passed.

## Satisfying the principles

- **Branch coverage — test every condition, not one side.** Boolean gets off *and* on (plus any third state); every `if`/`switch`/match branch and documented input class gets own assertion (exemplar pair: `testOffToggleEmitsOffKey` / `testOnToggleEmitsOnKey`).
- **Assert before-state in transition tests.** Test that flips toggle asserts *original* result first, so green proves flip **caused** change — never just final state. Extends to any lifecycle (blocked-after-listing test first asserts domain *resolved*).
- **Self-encapsulated — never order-dependent.** Shared fixtures fine; no test may depend on sibling running first. Reset per-test state explicitly with autouse fixture that **fails loudly** if reset doesn't take (the `tick` smoke-module bug); module-scoped baseline is NOT per-test isolation.
- **No live DNS** (owner, 2026-12-25; #5901). No test depends on what public DNS answers. Smoke: `stub_dns` fixture plus `helpers.use_system_dns_upstream(vm)`, in each test (the UI tier restores the config after a test that changed it); assert `stub_dns.received(name)`. Go: injected resolver. Mind hidden lookups: saving an `auto`, `regex` or `rsync` feed in any state but `Disabled` makes Core resolve its host.
- **Specify complex behaviour BDD-style; keep trivial tests trivial.** Non-trivial behaviour (state transitions, precedence, multi-step flows) gets Scenario / Given–When–Then structure.
- **Synchronize — duration never an assertion** (#1517, #3157). For controlled synchronous work, call it and assert the returned outcome/state; no settling wait. For asynchronous/external work, consume completion/readiness and return as soon as satisfied; observe exceptions, failed exits and premature EOF promptly rather than waiting for an impossible success. Assert absence only after a completion/drain barrier. Test timeout semantics with controlled clocks/events, never elapsed-wall-clock floors or ceilings, fixed sleeps as coordination, or CI scaling. A generous outer watchdog may only salvage a stuck run: it must interrupt and reap owned work, including on failure, and report `STUCK/ENVIRONMENT` distinctly; an elapsed check after a blocking call cannot do this. Review changed tests and their wait helpers against this contract; inherited/ported violations and green CI are not exemptions.
- **On failure, print expected vs actual — no guessing.** Every assertion/poll that can fail puts comparison on terminal (AssertJ-style, redacted against usual secrets); bare "False" matcher not acceptable; diagnostic filtering by token must match value's **rendered** form (`pfctl` prints port 53 as `domain`). Exemplar: `_redir_match_report` in `tests/smoke/test_dns_redirect.py`.
- **CI-gate wiring proves its red path in-job (the red canary).** CI job whose verdict rides shell wiring unit tests cannot cover (pipes, `set` options, exit propagation) ships red canary: leading lines in **same** `run:` block as enforce command (same shell options, so option drift trips it) feed known-violating input through identical pipeline shape and require nonzero before real check runs. Canary is that wiring's red→green (PR #933: default `bash -e {0}` has no `pipefail`, so `| tee` masked script's exit 1; exemplar: `coverage-pairing` job in `test.yml`). Broader corollary: **any newly wired blocking gate** (pre-commit block, CI step) demonstrates its red path once, in-session — feed violating input, watch gate fail — even when wiring is bare `run:` line (PR #937's wiring shipped green-path-only, #943).

## Running tests

**Local tools run directly on the host — no container** (issue #2513 deleted `scripts/run-in-docker.sh`; CI's own images are #3852's). Python comes from `uv` against the committed `uv.lock`; PHP tools from `vendor/bin` after `composer install`.

```sh
uv sync --locked --group dev    # pyproject [dependency-groups]; .python-version pins 3.11
uv run pytest                   # testpaths/addopts live in pyproject.toml
uv run mypy tests/
uv run ruff check . && uv run ruff format --check .
uv sync --locked --group smoke  # ADR-04 live-VM harness (--group bench: the benchmarks)
composer install                # if it 403s in a managed cloud session, use
                                # scripts/composer-cloud-install.sh (issue #950)
vendor/bin/phpunit              # PHP suite: loads the REAL .inc off-appliance
vendor/bin/phpstan analyse --no-progress --memory-limit=2G
vendor/bin/phpcs
shellspec --shell dash          # POSIX gate; bash-as-sh masks ash divergence
```

`--locked` FAILS rather than re-resolving when `uv.lock` is stale — that is the gate keeping a transitive package from moving a verdict with no diff, so never downgrade it to a bare `uv sync` or `uv pip install`. `scripts/agent/run-gates.sh` and `.githooks/pre-commit` invoke these same tools directly; a gate whose tool is missing is a FAILURE for run-gates, never a skip.

**The host toolchain is NOT automatically CI's** — accepted regression of #2513 (parity was the container's whole job; ADR-47 rests on the same idea). CI grades in the `ci` image (pins: `.github/docker/Dockerfile`): ShellCheck **v0.11.0**, shellspec **0.28.1**, actionlint **1.7.12**, PHP **8.3**, **8.4** and **8.5**, `dash` as the shellspec shell, Python from `uv.lock`. Install those same versions locally; when a claim rides a local run, say which toolchain produced it. **Verdict authority:** where host and CI disagree, CI is the authoritative answer about the verdict on the same commit — green in CI and red here is not a product regression; fix the test guard or install the named package (`libarchive-tools`), never by replacing `/usr/bin/*` on a developer machine. **Mechanism:** CI is never authority over the mechanism — never copy the runner's `dpkg-divert` or `/usr/bin/*` replacement onto a developer host (#3203).

**Divergence shows up as a SKIP, not a red**, which is the harder thing to notice — read the skip list, never just the exit status. Locale data, `file(1)` classification, the PHP build (whether `php://memory` can fail `flock()`), and the invoking uid each decide whether a case runs at all. The `tar` flavour is no longer a PHPUnit skip axis (#3197): on Linux the bootstrap fail-fasts in `tests/php/bootstrap.php` when `bsdtar` is missing — install `libarchive-tools`, never reshape the host. Never read a skip as coverage.

**The skip SET is gated, not just readable** (issues #2359 and #2369): every blocking test row writes JUnit and runs `scripts/check_skip_allowlist.py` against `tests/skip-allowlist.txt`. One allowlist remains canonical because ids are suite-prefixed `<suite>:<classname>::<name>`; the Node invocations use distinct prefixes. `scripts/agent/run-gates.sh` adds the same report/check only to pytest, PHPUnit, and ShellSpec when its touched-path mapping already selects them. A skip not on the file fails; an allowlisted id absent from one run is informational only. Add a legitimate skip as its own `# <reason>`-carrying entry — a bare id is a parse error (exit 2).

Environment gotchas that read as fake "baseline failures" — fix env, never dismiss red: pytest suite needs **zstd encoder** (`zstd` binary or `zstandard` module); bare managed-cloud container lacks one and ~70 pkg/repo tests fail — `SessionStart` hook auto-installs it (manual: `pip3 install zstandard`). PHPUnit permission-denial tests (`chmod 0555` fixtures) **skip under root** via `posix_getuid() === 0` guard — root bypasses file permissions, so root run cannot simulate denial (red there means guard missing, not code broke). Any other local-only failure: diagnose before dismissing — if genuinely pre-existing on base branch, **file tracking issue** (exemplars #791, #894); never leave as folklore.

PHPUnit bootstrap satisfies `require_once` with empty shims (`tests/php/shims/`) + behavioural doubles (`tests/php/pfsense_doubles.php`); when tested path reaches new pfSense function, add `function_exists()`-guarded double there (stubs can't serve — empty-bodied). See `tests/php/README.md`.
