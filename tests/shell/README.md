# Shell test suite (shellspec)

Functional tests for the project's POSIX `sh` — the testable functions in
`pfblockerng.sh` and the development scripts. This complements the
existing static gating (ShellCheck + `sh -n`) with behavioural coverage, and locks
in the fixes for issues #27, #28, and #30.

Framework: [shellspec](https://shellspec.info/) (pure POSIX, BDD-style, native
kcov coverage). Tests run under `/bin/sh`.

## Running

```sh
shellspec                     # from the repo root; reads ./.shellspec
shellspec tests/shell/dep_reconcile_spec.sh   # a single spec
shellspec --kcov              # with coverage (writes ./coverage/, needs kcov)
```

Install per [`CONTRIBUTING.md`](../../CONTRIBUTING.md) ("Shell tests (shellspec)"),
which pins the version CI verifies; `kcov` is only needed for `--kcov`.
CI runs the suite automatically; local runs are explicit.

## Layout

```text
tests/shell/
├── spec_helper.sh                       # shared setup (loaded via --require)
├── fixtures/                            # spec inputs (PFB_FIXTURES)
└── pfblockerng_reputation_max_spec.sh   # issue #27
```

Config lives in the repo-root `.shellspec` (`--shell sh`, `--default-path`/
`--load-path tests/shell`, `--require spec_helper`, kcov include path).

## How it works

- **Sourcing `pfblockerng.sh` for unit tests.** The script is *library on source,
  run on exec*: it defines its functions, then `[ -n "${PFB_SOURCED:-}" ] && return`
  before running any top-level init or the argument dispatch. `pfb_source` (in
  `spec_helper.sh`) sets `PFB_SOURCED=1` and dot-sources it, so a spec can set the
  globals a function reads and call it directly — with **no** system side effects.
