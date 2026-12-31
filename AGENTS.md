# pfBlockerNG — agent bootstrap (canonical)

This file = **canonical, vendor-neutral agent policy bootstrap**, loaded natively by Claude
Code, Codex and Grok, and by Copilot via `.github/copilot-instructions.md`. Detailed policy
live in `.agents/policy/`, domain
context in `.agents/context/` and `docs/misc/` — load per routing table below, never
all at once. Shared behavior change land there, never in vendor copy.

## Scope — the pfBlockerNG-org default

These rules, plus active client settings and lifecycle hooks, = default way of
working for **every repository in the `pfBlockerNG` GitHub organization**; repo-local
canonical-policy rule win for that repo only. *How we work* (principles,
worktrees, landing, tests, issues, commits) carry over; *this package mechanics*
(DNSBL pipeline, smoke suites, pkg repo, language specifics) do not.

## Working principles — don't guess

- **Never assume** — read source of truth, investigate live state, confirm
  genuine fork before build. Clean grep of one file not proof; plausible memory not
  fact.
- **Ambiguity:** pick obvious option and proceed when one exist; `AskUserQuestion`
  only when choice genuinely user's (unclear intent, diverging defensible
  approaches, architecturally significant change). Apply to autonomous flows too.
  It never collapses host-OS mutation, developer-host root, or copying a CI runner
  step onto a laptop — ask / `ready-for-human` even if comments look unanimous (#3203).
- **Development loop** (owner, 2026-11-27): small steps, each checked only against what it touches —
  its test-first tests plus tests of code it changes or likely affects (one PHPUnit file,
  `go test -run`, `pytest -k`; coverage data when available). Full suite
  (`scripts/agent/run-gates.sh --diff origin/<base>`) once at the end, before opening or pushing to a PR.
- **Evidence:** claim without run artifact = ASSUMED; environmental claims written into
  artifacts probed in-session first; no self-exemption from MUST rule without quoting
  authorizing user message; debugging list ≥2 hypotheses + discriminating probe
  before any fix edit (incident index: `docs/history/incidents.md`).

## Before building a fix

Ask on the issue first (owner, 2026-12-31): has anyone met the fault (a report, a failing CI run, a
reproduction on a running box), or was it only traced by reading code? What must happen for it to occur
where the code runs? What does the user lose, and does the system already put it right (a retry is
refused, the next Update or Sync corrects it)? The answer goes before the verdicts in `landing.md`.

- **Always build,** whatever stands below: a fault met in normal use, lost data or a lost secret, anything
  an outsider can reach, a firewall that fails open.
- **Else, if rare and harmless or put right by itself:** close as not planned with that reason; do not
  build, do not ask.
- **Review finding in code the PR did not touch:** an issue only if it is on the "always build" list. No
  fix of the fix of the fix.
- **A warning** is one sentence in one place, not a matrix of variants.
- **Do not build for:** a lost reply on the firewall's own network or on local IPC, when a retry is refused
  or the page polls anyway · pfb-core or a page failing to read its own files while it runs, root's regular
  files included (fail closed and log, no state of its own on a page) · parts of one process failing apart
  from each other · two administrators changing the same thing in the same second · a hand-edited or
  impossible `config.xml` value that no page, import, upgrade or API caller can produce · public-internet
  defences (own rate limiters, brute-force logging) on a listener of the management network, beyond the
  standard library's timeouts and a connection limit · limits far above any measured real size, such as a
  feed's · production code that exists only for a test harness.

## Never-list (hard invariants)

- All repository work happen in dedicated git worktree — cut via
  `scripts/agent/work-branch.sh <issue|adr> <NN> [title...] --worktree`; never hand-derive
  branch slug.
- Every change lands on `devel` through a PR and the merge queue (`landing.md`); nobody pushes
  to `devel`. Dev-only classes (ADR text, skills, agent config, docs-only) need no review round.
- Anything touching `src/`, `tests/`, or CI uses the full PR flow and independent review.
- GitHub merge commits and server-side rebase merges stay disabled; server rebase
  recreates signed commits as unsigned objects. Rebase onto the live base before
  every push, PR, or CI/smoke dispatch; clean the diff before push.
- Push every green commit promptly: code branches stay remote-backed until landing.
- Landing means the change is on `devel` and the PR plus issue are terminal, not
  merely committed or queued.
- Behaviour change need test-first red→green proof: reproduction test executed RED
  before any production edit, frozen byte-identical, re-run GREEN unchanged — executed
  runs, never reasoned through.
- Every change ship WITH its tests; no coverage theater (every test carry assertion
  that fail on regression); `www/` change carry reachable UI coverage required by
  `.agents/policy/testing.md`.
- Never mutate `/usr/bin/*` or any host OS binary **on a developer machine** to make
  tests or gates green — install the named package, resolve the tool, or fail loud;
  a hardcoded `/usr/bin/tar` is a platform default, not license to reshape the host.
  CI-runner `dpkg-divert` of `/usr/bin/unzip` stays until the owner expands scope (#3203).
- No Python ON appliance: package run none (#4322). Use PHP, pfb-core, or POSIX sh,
  strict ash/dash. A user's `.py` hook runs through its own `#!` interpreter.
- Every user-visible text is a key with an English text in `i18n/en.json`, never a literal in PHP or JS
  (CI refuses most of them); other languages are optional in a PR (`docs/misc/interface-texts.md`).
- Every registered config field go through `PfbConfig` — never direct `config_*_path`.
- No orphaned waits: harness-tracked work get no timer; every untracked wait has hard
  cap + deadline and die with its task.
- `--no-verify` for humans, not agents. Never weaken canonical mandate without quoted
  user authorization.
- Accepted/Implemented ADR bodies and artifacts immutable — corrections append dated
  amendments.
- Read whole GitHub issue (title, body, every comment) before working it. Later comments
  may correct facts; one replacing the opening-body mechanism without a body edit is
  `ready-for-human`, not implement (`issues.md` carve-out).

Enforcement mechanical where possible: `.githooks/` pre-commit/prepare-commit-msg/
pre-push, CI, and `scripts/agent/run-gates.sh` authoritative; lifecycle hooks carry
client mechanics.

## Repository intelligence routing

At session start read `.agents/context/repository-intelligence.md`. Which navigation tool:

- **Harness's native LSP**, where present, for definitions, references, and refactors
  (renames, moves, symbol edits).
- **Grep/Read** for everything else.
- Work in the task's worktree, never the primary.

## Routing table — read on trigger, not up front

| Task touches | Read first |
| ------------ | ---------- |
| running canonical gates; `scripts/agent/` ops | `.agents/policy/delegation.md` |
| a ticket / fresh-session execution | `.agents/policy/workflow.md` (roles: `agent-roles.md`) |
| waiting on anything external | `.agents/policy/waits.md` |
| committing, branching, worktrees, attribution | `.agents/policy/git.md` |
| maintenance branches, sessions/remote/resume | `.agents/policy/sessions.md` |
| landing a PR, review findings | `.agents/policy/landing.md` |
| a PR review bot / Fair Usage quota notice | `.agents/policy/review-bots.md` |
| a GitHub issue (triage gates, lifecycle) | `.agents/policy/issues.md` |
| writing/changing tests; running suites | `.agents/policy/testing.md` |
| writing code (any language) | `.agents/policy/coding.md` + `.agents/context/lang-<php\|python\|shell>.md` per touched language |
| a live pfSense box / generated artifacts | `.agents/context/pfsense-live.md` |
| `tests/smoke/**` | `.agents/context/smoke.md` |
| release, tags, pkg repo | `.agents/context/release.md` |
| legacy ADR corpus (acceptance, amendments) | `.agents/policy/legacy-adr-flow.md` |
| config fields / `PfbConfig` | `docs/misc/config-gateway.md` |
| process spawn / `timeout(1)` / daemon waits | `docs/misc/external-process-waits.md` |
| Go decider (`go/pfb_core/dns/decider/`), manifest, swap/watcher | `docs/misc/architecture-notes.md` "DNSBL/ABP pipeline" |
| Core feed download (`go/pfb_core/feedfetch`) | architecture-notes "Change detection / content hashing" (ADR-42) |
| IP alias tables / reload path | architecture-notes ADR-40; scheduling/cron → ADR-43; Uber aliases → ADR-11 |
| `www/` UI | architecture-notes "Web UI test tiers" + `lang-php.md`; Alerts/Reports pages → `docs/misc/alerts-reports-pipeline.md` |
| any text a person sees (page, script, input error), translations | `docs/misc/interface-texts.md` |
| PSL / TLD Allow / TOP1M refresh | `docs/misc/<public-suffix-list\|tld-lists\|top1m-providers>.md` |
| docs-only change; min-CE version bump | `git.md` dev-only classes; `docs/misc/version-bump-runbook.md` (stubs: `scripts/update-pfsense-stubs.py`) |

New implementation-plan ADRs stopped (wayfinder map #1383).

Test law (five principles, full text in `testing.md`): red-before/green-after test-first
proof · every change ships with its tests · no coverage theater · front-end changes need
front-end tests · tests document intent.

## Repository structure

```text
pfBlockerNG/
├── src/                   # Production code — mirrors the pfSense filesystem; releases ship ONLY src/
│   └── usr/local/
│       ├── pkg/pfblockerng/   # pfblockerng.inc/.sh, core/share/, installers
│       ├── share/             # info.xml
│       └── www/               # Web UI (PHP pages, JS, widgets, wizards)
├── tests/                 # pytest; php/ (PHPUnit); smoke/ (+ui/); phpcs/; shell/; js/
├── legacy/               # Historical records excluded from active checks
│   ├── ADRs/             # Historical ADR corpus (plans = wayfinder maps)
│   ├── ADR_RESULTS/      # Root-level legacy ADR gate/handoff artifacts
│   ├── archive/          # Completed one-shot tooling
│   └── benchmarks/       # Frozen benchmark harnesses
├── .agents/               # policy/ + context/ + repo-owned skills/
├── docs/misc/             # Dev-only notes: architecture-notes, runbooks; docs/history/ = incidents
├── scripts/               # Dev tooling: deploy.sh, setup-hooks.sh, policy checkers, agent/ ops
└── stubs/                 # pfsense/ (PHPStan/IDE) + python/ (unboundmodule) — not shipped
```

`main` = Stable, `devel` = Development; tag scheme via `scripts/release-version.sh`.

## Communication

Two style exceptions get normal professional grammar: external/public-facing
text (issues, PR bodies, commits) and documentation. Commits:
`<scope>: <imperative summary>`. While working ADR/issue/PR, prefix replies with
one-line status marker `<emoji> ***ID***(***#PR***): ***Title***` (~28 chars; 📝 authoring ·
🏗️ implementing ADR · 🤔 investigating · 🛠️ fixing · 👀 awaiting review · ⏳ awaiting CI ·
🏁 merged/cleanup); omit on plain conversational turns.

## Code Review Rules

Apply `.github/copilot-instructions.md` § "Code Review Rules" (shared by every review bot).

## Vendor adapters

Vendor-specific surfaces live in each vendor's own adapter, never in this neutral file.
Read the named adapter at session start:

- **Claude Code** → `.agents/context/claude-adapter.md` (native `AGENTS.md` bootstrap; hooks
  `.claude/settings.json`, skills `.claude/skills/` → `.agents/skills/`, marker `CLAUDECODE=1`).
- **Codex** → `.agents/context/codex-adapter.md`.
- **OMP** → `.agents/context/omp-adapter.md`.
- **GitHub Copilot** → `.github/copilot-instructions.md` plus
  `.agents/context/copilot-adapter.md`.
- **Grok** → `GROK.md` plus `.agents/context/grok-adapter.md` (native bootstrap;
  markers `GROK_SESSION_ID` / `GROK_AGENT`).
