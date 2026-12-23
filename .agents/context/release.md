# Release channels and publication context

Scope: release channels, tags, publication, Ports/package context. Load when: authoring release, changing release workflows, updating publication path.

Authoring contract = issue #2140. Workflow at current repo revision supply operational job names and inputs.

## Channel contract

All channels publish exact package identity `pfSense-pkg-pfBlockerNG`. Channel = metadata + catalog placement, not package-name suffix. The tag trailer carries the channel via `pfBlockerNG-Release-Channel: <stable|testing|edge>`; tag and trailer must agree with deterministic version rule below. Exact configured release line validated separately. Every operation use pinned source SHA.

| Channel | Source | Tag and package version | Release and notes |
| --- | --- | --- | --- |
| Stable | configured `release/X.Y` | `vX.Y.Z` / `X.Y.Z` | final Release; authored notes |
| Testing | configured `release/X.Y` | `vX.Y.Z.aN`, `.bN`, or `.rN` with `Z != 0` / exact version | prerelease; authored notes |
| Edge | configured `release/X.Y` | `vX.Y.0.aN`, `.bN`, or `.rN` / exact version | prerelease; authored notes |
| Nightly | explicit pinned source SHA | `YYYYMMDDHHMMSS.<7-character source SHA>` | no GitHub Release; no release notes |

Stable, Testing, Edge may share release line. For prerelease tag: `Z == 0` selects Edge, `Z != 0` selects Testing.

## Nightly identity and ordering

Nightly independent of Stable, Testing, Edge. Every scheduled or manual invocation builds one snapshot. Use UTC `YYYYMMDDHHMMSS.<7-character source SHA>`. Failed runs stay failed; dispatch another when wanted. No counter, deduplication, or durable state exists. Identity include:

- source SHA; and
- matrix/dependency digest.

Nightly builds from `packaging/` and pins no FreeBSD-ports commit (#4322).

Nightly `packaging/nightly/` static: publication must not make routine version commit. Nightly have no target final, no PORTEPOCH. Timestamped Nightly versions intentionally outrank semantic releases; reverse movement = explicit repo-qualified downgrade, never inferred fallback.

## Publication boundaries

Stable, Testing, Edge may create one Release per exact immutable tag and attach artifacts verified from that source. Release workflow create tag only after build/check gates pass, leave draft; `release-with-changelog` author notes and publish it. Nightly create no tag, no Release, no notes — must not enter release-note path.

The tagged pkg ingest's live gate (`pkg-tagged-ingest.yml`) runs wholly from the tag's source SHA with the tag's channel; `release/3.3` tags skip it, as `release.yml`'s `run_suites` does, and only there may a skipped gate promote (#4315). Only installs on released pfSense versions (`active`/`GA`) can discard the stage; a failed install on a beta still publishes but turns the run red, and needs urgent attention (#5706).

Use `scripts/release-version.sh` as parser and validator. It receive tag and channel/source context, reject channel that disagree with patch-zero rule. Published Release immutable. Asset, checksum, source, provenance identity must stay paired; existing identity may be retried only without rebuilding it.

## Maintained lines and fixes

Stable, Testing, Edge can coexist on every maintained `release/X.Y`; tagged patch number select Testing or Edge. Branch-name ordering never select channel. Fixes start on oldest affected maintained line, then move forward with `git cherry-pick -x` through newer lines, finally configured development source — separate PRs and gates.

Self-hosted catalog keep exact package identity, record channel metadata outside package name. EOL route-only behavior and unsupported downgrade policy unchanged; retained artifacts give availability and provenance, not general downgrade guarantee.

### Cutting a new `release/X.Y` from `devel`

Each line's CI builds the channel set by defaults in the branch's own files (#3825): `devel` says `nightly`, built from `packaging/nightly/` with no ports recipe (#4322); a release line says `edge`, built from its ports recipe. A branch cut from `devel` inherits `nightly`, so its first commit switches every default to `edge`:

- `.github/workflows/build-pkg-linux.yml`: both `channel` input defaults.
- `channel:` passed by `smoke.yml`, `ui-tests.yml`, `build-image.yml`; in `smoke-single.yml`, its call-only `channel` input default and the `build-pkg` job's `|| 'nightly'` dispatch fallback, but not the nightly-`.pkg` step's `== 'nightly'` comparison, which must keep building the nightly package (`pkg-tagged-ingest.yml` passes the tag's channel, #4315).
- `PKG_CHANNEL` in `version-tracker.yml`.
- `_CHANNEL` default in `scripts/local-smoke.sh`; the `--channel` default in `scripts/smoke-on-box.sh`.
- `DEFAULT_CHANNEL` in `tests/smoke/pkg_identity.py`.

Enumerate with `git grep -n nightly -- .github/workflows scripts/local-smoke.sh scripts/smoke-on-box.sh tests/smoke/pkg_identity.py`; do not trust this list alone. The `-edge` port's `files/modules.txt` and tuples in `pfBlockerNG/FreeBSD-ports` must match the new line's Go module (`go/go.mod` since #4303; `go/pfb_dns_gateway/go.mod` on older lines) before its first build.

Same commit: version matrix line (#4840). Set `line` default in `.github/actions/read-version-matrix/action.yml`, `|| 'devel'` in `smoke.yml` and `ui-tests.yml`, and `--line devel` in `nightly.yml` to new `release/X.Y`, plus same values in `tests/test_issue4840_matrix_line.py`; else its CI skips versions only that line still supports.

## Scope

This context document authoring and publication contracts only. Not select branches, not mutate catalogs, not alter on-box update client, not add release workflow mechanisms. Builder, publisher, catalog, client migration work stay with issue owners named by #2140.
