# PR review bots (CodeRabbit, Codex, Leveret)

Scope: every GitHub PR that carries a product, CI, test, or script change.
Load when: a PR is ready to be judged, or a Fair Usage / "Review limit
reached" notice appears.

- **Owner:** repo owner. **Last-verified:** 2026-12-30.
- **Why:** CodeRabbit's review is beneficial, but Fair Usage is
  per-developer and adaptive: after a burst the next slot is delayed and
  the bot posts a quota notice instead of a review. **Automatic review
  is off** (`.coderabbit.yaml`, `auto_review.enabled: false`), so a PR is
  reviewed only when we ask. We spend the one slot deliberately, on a PR
  we already believe is mergeable. Predicting the free window was not
  worth the machinery it cost, and it is retired (owner, 2026-08-17).

Composes with [`landing.md`](landing.md) (triage, adversarial review, merge gate),
[`waits.md`](waits.md) (no orphaned waits), and `.coderabbit.yaml`.

## Fixed floors

- **CodeRabbit is not part of the standard PR wait.** Opening or pushing
  a PR triggers nothing. There is no acknowledgement window and no
  auto-review poll. Never wait on CodeRabbit before you have asked it.
- **Ask once, at the end.** Post exactly one top-level
  `@coderabbitai review` when **all** of these hold: development is
  finished; the adversarial review of [`landing.md`](landing.md) is
  complete and its findings are resolved; CI is green on the head SHA;
  and you judge the code ready to merge. Anything short of that is not
  worth a slot.
- CodeRabbit stays **advisory**: the `CodeRabbit` check never blocks
  `wait-checks.sh` and never blocks merge. A PR lands only once CodeRabbit **or**
  Leveret has reviewed it, though ([`landing.md`](landing.md) "Land on green").
- The adversarial review is still mandatory and still runs first, before the PR opens.
  CodeRabbit does not replace it, and it does not replace CodeRabbit.
- A quota notice is not a review. A SHA whose only CodeRabbit engagement
  is a quota notice is **unreviewed by CodeRabbit**; do not report it as
  "CR clean".
- **Never** `@coderabbitai review` while the latest CodeRabbit comment is
  a quota notice whose "Next review available in" has not elapsed. That
  spends nothing and can refresh the window.
- **Never** ask again after a finished review for a format-only,
  comment-only, lint, or mechanical APPLY-of-CodeRabbit's-own-diff round.
  Ask a second time only if product behaviour materially changed after
  the review, and only once.
- **Never write the handle live when you are writing ABOUT it.** GitHub sends the
  mention from inside inline code too — a ledger entry recording that we never
  asked for a review, with the handle in backticks in a table cell, tagged the bot
  and drew an auto-reply that also wrote the exchange into its learnings
  (PR #2520, 2026-08-18). In ledgers, audit comments, issue bodies, commit
  messages and policy text, break it (`@ coderabbitai`) or name it in prose. Write
  it live ONLY when the ask itself is the intent. An accidental tag is not an ask:
  it spends goodwill, muddies the audit trail about whether a review was requested,
  and can read as a second ask inside a live quota window.
- No `@coderabbitai pause` / `resume` dance. Auto-review is off, so
  pausing buys nothing; never broadcast pause comments.
- No mute labels. `cr-hold` / `cr-go` do not exist; do not invent them.
- Do not enable usage-based billing or paste billing org IDs into
  comments. Billing is an owner decision.

## Required path (every PR)

1. Land the work through [`landing.md`](landing.md) as usual: adversarial
   review, findings triaged and pushed, CI green on the head SHA.
2. When you judge the PR mergeable, post **exactly one** top-level
   `@coderabbitai review` comment.
3. Arm a bounded wait for the result — `scripts/agent/wait-reviewer.sh
   --repo OWNER/REPO --pr N --handle coderabbitai --until finished
   --since <now>` (self-exiting; the result file's LAST line is the
   verdict), per [`waits.md`](waits.md).
4. Act on the verdict:
   - **FINISHED** → triage every finding per landing.md. Done.
   - **QUOTA `<mins>`** → wait that window (the waits.md ladder bounds
     it). If it exceeds the two-hour ladder, record a miss and do **not**
     nudge — a nudge inside a live window refreshes the countdown.
     Otherwise post one more `@coderabbitai review` and re-arm. A second
     quota notice ends it: record the miss, do not loop.
   - **Exit 1 with a quota/Snyk classification diagnostic** is not a verdict:
     do not guess a wait, re-ask, or record a miss. Read the reported state;
     update the matcher when a real duration exists, otherwise report the
     unclassifiable notice/error and stop.
   - **NOACK / NOTPRESENT / TIMEOUT** → re-ask **once** with a fresh
     window. Still silent → CodeRabbit is unavailable, and
     Leveret's review is the one the PR needs. Never a second silent-nudge.
   - **DECLINE** (the PR base is not the default branch) — post one comment
     asking for a full review (`@coderabbitai trigger full review and tell me
     when you are finished`), then re-arm finished-only with `--since` now.
     Never re-trigger on a repeat decline.
   - **The bot's wording drifts.** If diagnostics show a finished review the
     matcher missed, read the comment body and adjust the pattern rather than
     waiting out the timeout. Real review content **for the requested/current
     head** beside a quota notice is FINISHED — content beats the quota phrase.
     Historical review sections retained in an edited quota comment are not;
     bind with `--head SHA` (default: the PR head).
   - **Multiple handles:** run the wait once per handle and continue when all
     **engaged** reviewers finish; tolerate absent ones. The DECLINE/re-ask
     machinery is CodeRabbit-specific — other handles use only FINISHED /
     QUOTA / NOTPRESENT / TIMEOUT. For a human handle, the first new review or
     comment since the wait started is FINISHED.
   - `wait-reviewer.sh` handle matching is case-insensitive and anchored —
     never append `[bot]` yourself.

5. Merge never waits on the CodeRabbit check, but it does follow this
   path before claiming CodeRabbit reviewed the head. If the path ends in
   a recorded miss, the PR may land with Leveret's review and the SHA stays on the
   unreviewed-by-CodeRabbit list. With neither, report to the owner.

Every quota notice still gets one line on the PR audit saying what spent
the slot. With automatic review off, the only spend this repo controls is
the explicit ask above, so the fix is almost always "ask later, once".

## Codex

Codex code review (ChatGPT Codex Connector, login `chatgpt-codex-connector`) is a
second on-request review bot. It reads the shared rules through the `AGENTS.md`
"Code Review Rules" pointer and tags each finding P0–P2 (docs claim P0/P1 only; #3429 drew a P2).

- **Available** only once this repository shows a Codex review or reaction, or the
  owner confirms it in conversation. Otherwise skip it and say so in the audit comment.
- **Same floors as CodeRabbit:** advisory, never blocks merge, never replaces the adversarial review.
  Codex settings keep **Automatic review** off; reviews spend the owner's ChatGPT quota.
  Settings: <https://chatgpt.com/codex/cloud/settings/code-review> (the
  `app.chatgpt.com` link in OpenAI's docs does not sign in).
- **Ask once, at the same point** as the CodeRabbit ask: one top-level comment holding
  the live handle plus `review`. Write the handle broken (`@ codex`) everywhere else:
  any other live mention starts a Codex cloud task.
- **Wait** with `wait-reviewer.sh --handle chatgpt-codex-connector --until finished
  --since <now>`. FINISHED means any new bot comment, so read it: a usage-limit notice
  is not a review. Record Codex unavailable for that head and do not re-ask. NOTPRESENT
  or TIMEOUT → unavailable; the adversarial review carries it.
- Triage its findings per [`landing.md`](landing.md). Never ask Codex to fix them:
  fixes go through the normal APPLY path.

## Leveret

Verify Leveret is available on the PR base repository. Request it once at the same
point as Codex, in a separate top-level comment containing only the mention and `review`.
Use `@leveret-dev review` for the shared app that serves this repository.
No quota check is needed. Check the reviewed commit against the current head during the
normal PR watch and triage findings per [`landing.md`](landing.md). Leveret is advisory,
like Codex, but a PR that CodeRabbit did not review lands only with Leveret's review
([`landing.md`](landing.md) "Land on green"). Record a missing current-head review in the audit trail.

## Owner override and substitute reviewer

Only the **repo owner**, in conversation, may spend a slot anyway or name
another reviewer. No labels. Agents never invent a substitute, and
the adversarial review still runs. The project uses CodeRabbit's free PR
reviews only: no CodeRabbit CLI and no paid substitute (owner, 2026-11-28).

## Missed-review backlog

When a merged SHA had only a quota notice (or no CodeRabbit engagement)
and no later finished review of that SHA:

- Comment on the log, issue [#6603](https://github.com/pfBlockerNG/pfBlockerNG/issues/6603):
  one line, ``- `SHA`  title  (#PR) — reason``, where the reason names who reviewed instead and
  at which commit. Write bot names without the at sign. The review story stays on the PR.
  The former file `coderabbit-misses.md` takes no new entry (owner, 2026-12-30).
- Later sessions review that list CodeRabbit-style (correctness, hostile
  inputs, test honesty), newest first.
- Do not start the older 481-commit tail unless a current cluster
  requires it.

## Out of scope

- Making the CodeRabbit check required in branch protection.
- Paying per-file overage without an owner decision.
- Re-reviewing a SHA CodeRabbit already finished, just because a later
  format commit landed.
- Predicting the Fair Usage window. There is no REST API for it, and the
  estimator that tried is retired.

Docs: [Fair Usage](https://docs.coderabbit.ai/management/plans#fair-usage-limits-policy),
[rate limits](https://docs.coderabbit.ai/management/plans#rate-limits).
A CodeRabbit MCP connection does **not** raise review quota.
