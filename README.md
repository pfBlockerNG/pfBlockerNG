# ci-metadata

Orphan branch holding the pfBlockerNG CI/build metadata. This branch has its
own independent history — it is **not** in the `main → devel` chain.

## Contents

| File | Purpose |
| ---- | ------- |
| `supported-versions.json` | **Single source of truth** for which pfSense versions pfBlockerNG supports and their build environments |
| `supported-versions.schema.json` | JSON Schema for the matrix (validation) |

Any version in the matrix can change at any time, and all pfBlockerNG code must
assume that: see [`AGENTS.md`](AGENTS.md).

## Editing the matrix

Edit `supported-versions.json` via a PR targeting `ci-metadata`.
**Do not push directly** — the branch is protected (PR-only) so every
change has a git audit trail (diff/blame/rollback).

Keep the file in `jq .` format and valid against the schema.

Changes here drive all downstream automation:

- `.pkg` artifact builds (one per distinct FreeBSD, PHP and Python combination)
- `build-image.yml`'s `resolve-version` job (maps `pfsense_ce_version → (freebsd_version, php_version)`)
- CI smoke fan-out (all `ci: true` entries)

## Lifecycle policy

- **Add** a new entry when a pfSense beta or GA lands (curated — a human edits this file).
  Set `status: "beta"` until the release goes GA.
- **Drop** the oldest CE entry only when the newest CE goes GA and no maintained
  release line supports it any more.
- **End support on later lines only**: name the last release line that supports the
  version in the top-level `last_line` object and keep its entry. `devel` and every
  later release line then leave it out (issue #4840).
- **Plus** entries with `ci: true` are smoke-tested from a private, licensed image.
- **EOL (route-only)** — when a version is end-of-lifed but still has installs
  in the field, set `role: "route-only"` + `ci: false` + `last_tag: "<last
  Release tag>"` instead of dropping the entry. It is no longer built or smoked,
  but its last `.pkg` stays served from a frozen catalog so existing installs
  keep updating (ADR-27 Part 2). Absent `role` = `build` (normal); the reader
  keeps a `route-only` entry out of `--print-build`/`-ci`/`-test`, only in
  `--print-route`.

## How workflows read this

Through the composite action `.github/actions/read-version-matrix` or the shell reader
`scripts/read-version-matrix.sh`, both on the code branches. A raw read of
`supported-versions.json` ignores `last_line`.

## Future migration

If CI infrastructure grows, `supported-versions.json` can move to a dedicated
public `pfBlockerNG-ci-infra` repo (read via raw URL — no token, no checkout).
That is a mechanical URL swap in the reader; no schema or lifecycle changes needed.
