#shellcheck shell=sh
# local_smoke_spec.sh — shellspec suite for scripts/local-smoke.sh --shards N
# (issue #797, work item 3): concurrent multi-box module sharding.
#
# TOPOLOGY UNDER TEST:
#   A fake select-box.sh (PFB_SELECT_BOX testability seam) records the full
#   "-- <bootstrap>" string of every invocation to its own file under a shared
#   CALLS_DIR, then exits 0 unless a per-shard fail marker file is present —
#   letting each example assert both WHICH invocations happened and HOW MANY,
#   with no real ssh/box/pytest involved (fully hermetic, per sibling specs).
#
# RED→GREEN evidence: before local-smoke.sh parses --shards, the flag falls
# through the `-*) unknown flag; exit 2` arm — EVERY example below that
# expects N invocations, per-shard --shard/--shard-total tagging, or a
# passing multi-shard exit 0 FAILS pre-change (0 calls recorded, exit 2
# instead of the expected exit code). The N=1-default and the flag-validation
# guards (--filter, non-smoke --marker, non-integer/zero --shards) also fail
# pre-change for the same reason (any --shards flag at all is "unknown").
# After implementation those flip to green. Since issue #4558 a full run with no
# --shards defaults to four shards; rows that pin the bootstrap pass --shards 1.

Describe 'local-smoke.sh --shards'
  SCRIPT="${PFB_ROOT}/scripts/local-smoke.sh"

  setup() {
    scrub_git_env
    unset PFB_REF
    unset PFB_GIT_REMOTE
    WORK="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/localsmokespec.XXXXXX")"
    CALLS_DIR="${WORK}/calls"
    mkdir -p "$CALLS_DIR"

    # Fake select-box.sh: records "-- <bootstrap>" to a unique file under
    # CALLS_DIR, then fails iff a fail-<shard-index> marker exists under WORK.
    # Never touches ssh/PFB_BOXES — local-smoke.sh still requires PFB_BOXES
    # set (a dummy value), but this fake never reads it.
    FAKE_SELECT_BOX="${WORK}/fake-select-box.sh"
    cat > "$FAKE_SELECT_BOX" <<'FAKEEOF'
#!/bin/sh
_call_file="$(mktemp "${CALLS_DIR}/call.XXXXXX")"
printf '%s\n' "$*" > "$_call_file"
printf 'exception=%s\n' "${SMOKE_SCHEDULED_EXCEPTION-<unset>}" >> "$_call_file"
_shard_idx="$(printf '%s' "$*" | sed -n "s/.*--shard '\([0-9]*\)'.*/\1/p")"
if [ -n "$_shard_idx" ] && [ -f "${WORK}/fail-${_shard_idx}" ]; then
    exit 1
fi
exit 0
FAKEEOF
    chmod +x "$FAKE_SELECT_BOX"

    # Keep the "kept" shard-logs mktemp dir INSIDE WORK (hermetic: teardown's
    # rm -rf "$WORK" cleans it up instead of leaving debris under real /tmp).
    TMPDIR="$WORK"

    PFB_SELECT_BOX="$FAKE_SELECT_BOX"
    PFB_BOXES="dummy@dummy"
    # issue #2780: existing --ref dummy rows are not on any remote; skip the
    # ls-remote preflight. SHA expansion still runs (dummy is not hex).
    PFB_REF_PREFLIGHT=0
    unset PFB_LS_REMOTE
    export PFB_SELECT_BOX PFB_BOXES WORK CALLS_DIR TMPDIR PFB_REF_PREFLIGHT
  }

  teardown() {
    rm -rf "$WORK"
  }

  BeforeEach 'setup'
  AfterEach  'teardown'

  # ── Helpers ────────────────────────────────────────────────────────────── #
  call_count() { find "$CALLS_DIR" -type f 2>/dev/null | wc -l | tr -d ' '; }

  # Run local-smoke.sh with the given args and print three diagnostic blocks:
  # line 1 = exit=<rc>, line 2 = calls=<N recorded select-box invocations>,
  # remaining lines = the combined stdout+stderr (for substring/"include"
  # checks) followed by every recorded call's bootstrap string (for
  # --shard/--shard-total tagging checks).
  run_and_diag() {
    _out="$(sh "$SCRIPT" "$@" 2>&1)"
    _rc=$?
    printf 'exit=%s\n' "$_rc"
    printf 'calls=%s\n' "$(call_count)"
    printf '%s\n' "$_out"
    cat "$CALLS_DIR"/* 2>/dev/null
    return 0   # diagnostics-only function; assertions read the printed lines, not $?
  }

  # ── --shards 3: three concurrent invocations, each correctly shard-tagged ── #
  Describe '--shards 3'
    It 'launches exactly 3 select-box invocations, each tagged with its shard index and total'
      When call run_and_diag --ref dummy --shards 3
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=3'
      The output should include "--shard '0'"
      The output should include "--shard '1'"
      The output should include "--shard '2'"
      The output should include "--shard-total '3'"
      # every shard still carries the usual ref/abi/marker flags
      The output should include "--ref 'dummy'"
      The output should include "--marker 'smoke'"
    End
  End

  # ── issue #6591: the default ABI belongs to the ref under test ────────────── #
  # smoke-on-box.sh of the checked-out ref knows which pfSense that ref supports and has the
  # default image, ABI and runtime tuple together. A default forwarded from here would give
  # an older ref (a 4.0 branch, on pfSense 2.8) the ABI of another image.
  It 'forwards no ABI when no --abi is given'
    When call run_and_diag --ref dummy --shards 1
    The line 1 of output should equal 'exit=0'
    The output should include "--ref 'dummy'"
    The output should not include '--abi'
  End

  It 'forwards an explicit --abi unchanged'
    When call run_and_diag --ref dummy --shards 1 --abi FreeBSD:15:amd64
    The line 1 of output should equal 'exit=0'
    The output should include "--abi 'FreeBSD:15:amd64'"
    The output should not include 'FreeBSD:16'
  End

  # ── issue #4558: a full run shards by default ─────────────────────────────── #
  # An unsharded full run outlived the 2-hour background-task limit (#4450). A run
  # with no --filter, no non-default --marker and no --shards now leases four boxes;
  # an explicit --shards, and any scoped run, keeps its single box.
  four_boxes() { PFB_BOXES='b1@x b2@x b3@x b4@x'; export PFB_BOXES; }

  Describe 'full run, no --shards flag (default 4, issue #4558)'
    It 'launches four shard-tagged select-box invocations'
      BeforeCall 'four_boxes'
      When call run_and_diag --ref dummy
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=4'
      The output should include "--shard '3'"
      The output should include "--shard-total '4'"
    End

    It 'refuses before leasing when PFB_BOXES lists fewer than four boxes, naming --shards 1'
      When call run_and_diag --ref dummy
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include '--shards 1'
    End
  End

  Describe '--shards 1 (explicit)'
    It 'wins over the full-run default: one untagged invocation from a four-box pool'
      BeforeCall 'four_boxes'
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should not include "--shard "
    End
  End

  Describe 'scoped runs stay on one box'
    It 'runs a --filter selection as one untagged invocation from a four-box pool'
      BeforeCall 'four_boxes'
      When call run_and_diag --ref dummy --filter x
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should not include "--shard "
    End

    It 'runs a non-default --marker as one untagged invocation from a four-box pool'
      BeforeCall 'four_boxes'
      When call run_and_diag --ref dummy --marker ui_render
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should not include "--shard "
    End
  End

  # ── --shards 2, all shards pass → exit 0 ──────────────────────────────────── #
  Describe '--shards 2, both shards pass'
    It 'aggregates to exit 0 with both shards launched'
      When call run_and_diag --ref dummy --shards 2
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=2'
    End
  End

  # ── --shards 2, one shard fails → non-zero exit, but BOTH shards ran ─────── #
  # Assert-the-before-state discipline: the all-pass example above already
  # proves exit=0 when nothing fails, so THIS example genuinely proves the
  # failure path flips the aggregate result rather than always reporting 0.
  run_shards2_one_fails() {
    true > "${WORK}/fail-1"   # shard index 1 fails; shard 0 must still run
    run_and_diag --ref dummy --shards 2
  }

  Describe '--shards 2, shard 1 fails'
    It 'exits non-zero AND still ran the passing shard (both invocations recorded)'
      When call run_shards2_one_fails
      The line 1 of output should not equal 'exit=0'
      The line 2 of output should equal 'calls=2'
    End
  End

  # ── --shards N>1 + --filter: refused before any invocation ────────────────── #
  Describe '--shards 2 --filter x'
    It 'exits 2 and never invokes select-box.sh (empty-slice hazard)'
      When call run_and_diag --ref dummy --shards 2 --filter x
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'filter'
    End
  End

  # ── --shards N>1 + non-smoke --marker: refused before any invocation ─────── #
  Describe '--shards 2 --marker repo'
    It 'exits 2 and never invokes select-box.sh (non-default markers select few tests)'
      When call run_and_diag --ref dummy --shards 2 --marker repo
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'marker'
    End
  End

  # ── --shards garbage: rejected by the case guard ──────────────────────────── #
  Describe '--shards abc'
    It 'exits 2 (non-integer) and never invokes select-box.sh'
      When call run_and_diag --ref dummy --shards abc
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'positive integer'
    End
  End

  # ── --shards 0: passes the digit check, fails the >=1 check ──────────────── #
  Describe '--shards 0'
    It 'exits 2 (zero is not a positive integer) and never invokes select-box.sh'
      When call run_and_diag --ref dummy --shards 0
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include '>= 1'
    End
  End

  # ── the bootstrap runs the suite with the box's own tools ─────────────────── #
  Describe 'on-box invocation'
    It 'lowers the unprivileged port floor before handing off to smoke-on-box.sh'
      # smoke-on-box.sh refuses to run while the floor is above 53 (the non-root mock DNS
      # binds :53), and it is the caller that holds the privilege to lower it -- so the
      # bootstrap must do it, and must do it BEFORE the handoff.
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should include 'sysctl -w net.ipv4.ip_unprivileged_port_start=53'
      The output should include 'sh scripts/smoke-on-box.sh'
      The output should not include 'docker run'
    End

    It 'checks out only the paths a smoke leg reads'
      # src/ builds the .pkg; scripts/ holds the harness and installer client input;
      # stubs/python supports root conftest; tests/smoke/ is the suite; go/ is the DNS
      # gateway's source, which test_smoke_dns_gateway.py builds on the box (issue #3513);
      # packaging/ defines the nightly package the box builds (issue #4322).
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The output should include 'git sparse-checkout set src scripts stubs/python tests/smoke go packaging'
      The output should not include 'pkg-site'
    End

    It 'keeps a space-bearing filter as ONE argument through the exec env handoff'
      # --channel cannot carry metacharacters: local-smoke.sh whitelists it to
      # stable|testing|edge|nightly and rejects anything else, which is stronger than
      # quoting. --filter is the free-form value (a pytest -k expression), so it is the one
      # that must survive the remote shell's word-splitting unsplit -- the bootstrap is
      # re-parsed by ssh, so the _sq single-quoting is what holds it together.
      When call run_and_diag --ref dummy --filter 'a and not b'
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should include "--filter 'a and not b'"
    End

    It 'passes caller smoke values across SSH into the exec env prefix'
      # These reach the leg ONLY through the bootstrap's `exec env VAR='...'` prefix: ssh
      # carries no environment of its own, so a dropped assignment does not fail, it makes
      # the leg silently grade against its own defaults.
      smoke_values() {
        SMOKE_REPO_LIVE_URL='https://example.test/pkg/docs/edge'
        SMOKE_NIGHTLY_LIVE_URL='https://example.test/pkg/docs/nightly'
        SMOKE_REPO_EXPECTED_SOURCE_SHA='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
        SMOKE_REPO_EXPECTED_VERSION='4.0.0.a21'
        SMOKE_REPO_EXPECTED_CHANNEL='edge'
        SMOKE_NIGHTLY_EXPECTED_SOURCE_SHA='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
        SMOKE_NIGHTLY_EXPECTED_VERSION='20260810_2'
        SMOKE_PFSENSE_REF='ghcr.io/example/pfsense-plus:26.03'
        SMOKE_PHP_VERSION='8.5'
        SMOKE_PY_FLAVOR='py312'
        CIVM_REF='ghcr.io/example/civm:v2'
        SMOKE_GEOIP_SEED_REF='registry.example.test/geoip-seed:t'
        export SMOKE_REPO_LIVE_URL SMOKE_NIGHTLY_LIVE_URL
        export SMOKE_REPO_EXPECTED_SOURCE_SHA SMOKE_REPO_EXPECTED_VERSION SMOKE_REPO_EXPECTED_CHANNEL
        export SMOKE_NIGHTLY_EXPECTED_SOURCE_SHA SMOKE_NIGHTLY_EXPECTED_VERSION
        export SMOKE_PFSENSE_REF CIVM_REF SMOKE_PHP_VERSION SMOKE_PY_FLAVOR SMOKE_GEOIP_SEED_REF
      }
      BeforeCall 'smoke_values'
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The output should include 'exec env'
      The output should include "SMOKE_PFSENSE_REF='ghcr.io/example/pfsense-plus:26.03'"
      The output should include "CIVM_REF='ghcr.io/example/civm:v2'"
      The output should include "SMOKE_GEOIP_SEED_REF='registry.example.test/geoip-seed:t'"
      The output should include "SMOKE_REPO_LIVE_URL='https://example.test/pkg/docs/edge'"
      The output should include "SMOKE_NIGHTLY_LIVE_URL='https://example.test/pkg/docs/nightly'"
      The output should include "SMOKE_REPO_EXPECTED_SOURCE_SHA='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'"
      The output should include "SMOKE_REPO_EXPECTED_VERSION='4.0.0.a21'"
      The output should include "SMOKE_REPO_EXPECTED_CHANNEL='edge'"
      The output should include "SMOKE_NIGHTLY_EXPECTED_SOURCE_SHA='bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'"
      The output should include "SMOKE_NIGHTLY_EXPECTED_VERSION='20260810_2'"
      The output should include "SMOKE_PHP_VERSION='8.5'"
      The output should include "SMOKE_PY_FLAVOR='py312'"
    End
  End

  # ── --git-remote (issue #2497): per-run git source, default origin ────────── #
  Describe '--git-remote'
    It 'substitutes the given remote into BOTH bootstrap fetches (ref + ci-metadata)'
      When call run_and_diag --ref dummy --shards 1 --git-remote 'git://10.20.41.1/pfBlockerNG.git'
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should include "git fetch --quiet 'git://10.20.41.1/pfBlockerNG.git' 'dummy'"
      The output should include "git fetch --quiet --no-tags 'git://10.20.41.1/pfBlockerNG.git' '+ci-metadata:refs/pfb/ci-metadata'"
      # the substituted bootstrap must not still fetch from origin
      The output should not include "git fetch --quiet origin"
    End

    It 'defaults to origin when neither flag nor env is given'
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should include "git fetch --quiet 'origin' 'dummy'"
      The output should include "git fetch --quiet --no-tags 'origin' 'ci-metadata:refs/remotes/origin/ci-metadata'"
    End

    It 'honours PFB_GIT_REMOTE from the environment, with the flag taking precedence'
      preserve_env() { PFB_GIT_REMOTE='env-remote'; export PFB_GIT_REMOTE; }
      BeforeCall 'preserve_env'
      When call run_and_diag --ref dummy --shards 1 --git-remote flag-remote
      The line 1 of output should equal 'exit=0'
      The output should include "git fetch --quiet 'flag-remote' 'dummy'"
      The output should not include "env-remote"
    End

    It 'rejects an empty value before leasing anything'
      When call run_and_diag --ref dummy --git-remote ''
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'non-empty'
    End

    It 'honours PFB_GIT_REMOTE alone (no flag) — review B2: env support must be failable'
      env_only() { PFB_GIT_REMOTE='env-remote'; export PFB_GIT_REMOTE; }
      BeforeCall 'env_only'
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should include "git fetch --quiet 'env-remote' 'dummy'"
    End

    It 'seeds a NEUTRAL ci-metadata ref for a non-origin remote and exports MATRIX_REF (review B3)'
      When call run_and_diag --ref dummy --shards 1 --git-remote mirror-remote
      The line 1 of output should equal 'exit=0'
      # the box-side read-version-matrix.sh must be pointed at the seeded ref, so its
      # own tolerated `git fetch origin ci-metadata` cannot clobber the seed
      The output should include "'+ci-metadata:refs/pfb/ci-metadata'"
      The output should include "MATRIX_REF='refs/pfb/ci-metadata'"
      The output should not include "ci-metadata:refs/remotes/origin/ci-metadata"
    End

    It 'hands the on-box run the remote it fetched the ref from (issue #3455: P is fetched from it)'
      When call run_and_diag --ref dummy --shards 1 --git-remote mirror-remote
      The line 1 of output should equal 'exit=0'
      The output should include "PFB_GIT_REMOTE='mirror-remote'"
    End

    It 'hands the on-box run origin when no remote is named'
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The output should include "PFB_GIT_REMOTE='origin'"
    End

    It 'prints the WHOLE --git-remote help block (usage truncated twice with fixed ranges)'
      When call run_and_diag --help
      The line 1 of output should equal 'exit=0'
      # the last line of the flag block — a fixed sed range silently drops it
      The output should include "only an explicit --git-remote '' is rejected."
      The output should not include 'Test-only (env):'
    End

    It 'keeps the default origin path on the classic refspec with MATRIX_REF empty'
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The output should include "'ci-metadata:refs/remotes/origin/ci-metadata'"
      The output should include "MATRIX_REF=''"
      The output should not include "refs/pfb/ci-metadata"
    End
  End

  Describe '--scheduled-exception maintenance opt-in'
    clear_scheduled_exception() { unset SMOKE_SCHEDULED_EXCEPTION; }
    BeforeEach 'clear_scheduled_exception'

    It 'forwards literal allow only for the exact maintenance case'
      When call run_and_diag --ref dummy --scheduled-exception allow --marker smoke --shards 1 \
          --filter test_core_scheduled_maintenance_applies_and_retries
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should include "--scheduled-exception 'allow'"
      The output should include "--filter 'test_core_scheduled_maintenance_applies_and_retries'"
      The output should not include "--shard "
    End

    It 'does not forward an inherited opt-in without the flag'
      inherited_exception() { SMOKE_SCHEDULED_EXCEPTION=allow; export SMOKE_SCHEDULED_EXCEPTION; }
      BeforeCall 'inherited_exception'
      When call run_and_diag --ref dummy --shards 1
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should not include '--scheduled-exception'
      The output should not include 'SMOKE_SCHEDULED_EXCEPTION='
      The output should include 'exception=<unset>'
    End

    Context 'nonliteral authorization parameter rows'
    Parameters
      deny
      ''
      ALLOW
      'allow; exit 0'
      '$(exit 0)'
    End
    It 'rejects nonliteral authorization before leasing'
      When call run_and_diag --ref dummy --scheduled-exception "$1" \
          --filter test_core_scheduled_maintenance_applies_and_retries
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'scheduled-exception'
    End
    End

    It 'rejects a missing authorization value before leasing'
      When call run_and_diag --ref dummy --scheduled-exception
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'scheduled-exception'
    End

    Context 'broader and unrelated selection rows'
    Parameters
      --marker repo --filter test_core_scheduled_maintenance_applies_and_retries
      --marker 'smoke or repo' --filter test_core_scheduled_maintenance_applies_and_retries
      --shards 2 --filter test_core_scheduled_maintenance_applies_and_retries
      --marker smoke
      --filter ''
      --filter test_core_scheduled_maintenance
      --filter 'test_core_scheduled_maintenance_applies_and_retries or test_other'
      --filter test_scheduled_update_runs_core_feedphase_for_every_feed_kind
    End
    It 'rejects every broader or unrelated selection before leasing'
      When call run_and_diag --ref dummy --scheduled-exception allow "$@"
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'scheduled-exception'
    End
    End
  End
End

# issue #2780: a missing or abbreviated ref used to lease a box, then git fetch
# died rc=128 in ~2s with zero tests run. Fail before select-box.sh instead.
Describe 'local-smoke.sh ref preflight (issue #2780)'
  SCRIPT="${PFB_ROOT}/scripts/local-smoke.sh"

  setup() {
    scrub_git_env
    unset PFB_REF
    unset PFB_GIT_REMOTE
    WORK="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/localsmokeref.XXXXXX")"
    CALLS_DIR="${WORK}/calls"
    mkdir -p "$CALLS_DIR"

    FAKE_SELECT_BOX="${WORK}/fake-select-box.sh"
    cat > "$FAKE_SELECT_BOX" <<'FAKEEOF'
#!/bin/sh
_call_file="$(mktemp "${CALLS_DIR}/call.XXXXXX")"
printf '%s\n' "$*" > "$_call_file"
exit 0
FAKEEOF
    chmod +x "$FAKE_SELECT_BOX"

    # Stub git ls-remote: records argv, exits 0 iff WORK/ls-remote-ok exists.
    # Default is miss (exit 2) so a forgotten marker cannot leak a lease.
    FAKE_LS_REMOTE="${WORK}/fake-ls-remote.sh"
    cat > "$FAKE_LS_REMOTE" <<'FAKEEOF'
#!/bin/sh
printf '%s\n' "$*" >> "${WORK}/ls-remote.args"
if [ -f "${WORK}/ls-remote-ok" ]; then
    exit 0
fi
exit 2
FAKEEOF
    chmod +x "$FAKE_LS_REMOTE"

    TMPDIR="$WORK"
    PFB_SELECT_BOX="$FAKE_SELECT_BOX"
    PFB_BOXES="dummy@dummy"
    PFB_LS_REMOTE="$FAKE_LS_REMOTE"
    PFB_REF_PREFLIGHT=1
    export PFB_SELECT_BOX PFB_BOXES WORK CALLS_DIR TMPDIR PFB_LS_REMOTE PFB_REF_PREFLIGHT
  }

  teardown() {
    rm -rf "$WORK"
  }

  BeforeEach 'setup'
  AfterEach  'teardown'

  call_count() { find "$CALLS_DIR" -type f 2>/dev/null | wc -l | tr -d ' '; }

  run_and_diag() {
    _out="$(sh "$SCRIPT" "$@" 2>&1)"
    _rc=$?
    printf 'exit=%s\n' "$_rc"
    printf 'calls=%s\n' "$(call_count)"
    if [ -f "${WORK}/ls-remote.args" ]; then
      printf 'LS_REMOTE_CALLED=1\n'
    else
      printf 'LS_REMOTE_CALLED=0\n'
    fi
    printf '%s\n' "$_out"
    cat "$CALLS_DIR"/* 2>/dev/null
    cat "${WORK}/ls-remote.args" 2>/dev/null
    return 0
  }

  Describe 'abbreviated SHA not in this clone'
    It 'exits 2 and never leases a box'
      When call run_and_diag --ref e1e1e1e1e1e1e1e1
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'abbreviated SHA'
      The output should include '40-character'
    End
  End

  Describe 'abbreviated SHA that resolves locally'
    run_short_head() {
      _full="$(git_fixture -C "${PFB_ROOT}" rev-parse HEAD)"
      _short="$(printf '%.7s' "$_full")"
      run_and_diag --ref "$_short" --shards 1
      _boot="$(cat "$CALLS_DIR"/* 2>/dev/null)"
      case "$_boot" in
        *"git fetch --quiet 'origin' '${_full}'"*) printf 'EXPANDED=1\n' ;;
        *) printf 'EXPANDED=0\n' ;;
      esac
    }
    It 'expands to the full 40-character SHA in the bootstrap fetch before leasing'
      When call run_short_head
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should include 'EXPANDED=1'
    End
  End

  Describe 'branch missing from the box remote'
    It 'exits 2, names the ref, and never leases a box'
      When call run_and_diag --ref issue/not-on-remote
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
      The output should include 'issue/not-on-remote'
      The output should include 'not leasing'
    End

    It 'does not lease N boxes when --shards is set'
      When call run_and_diag --ref issue/not-on-remote --shards 2
      The line 1 of output should equal 'exit=2'
      The line 2 of output should equal 'calls=0'
    End
  End

  Describe 'branch present on the box remote'
    present_branch() {
      true > "${WORK}/ls-remote-ok"
      run_and_diag --ref dummy --shards 1
    }
    It 'leases once after a successful ls-remote'
      When call present_branch
      The line 1 of output should equal 'exit=0'
      The line 2 of output should equal 'calls=1'
      The output should include 'LS_REMOTE_CALLED=1'
      The output should include "git fetch --quiet 'origin' 'dummy'"
    End
  End
End

Describe 'local-smoke.sh incomplete PID descriptor view (issue #2038)'
  SCRIPT="${PFB_ROOT}/scripts/local-smoke.sh"

  setup_pid_fd() {
    scrub_git_env
    PIDFD_WORK="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/localsmokepidfd.XXXXXX")"
    PIDFD_REPO="${PIDFD_WORK}/box repo"
    PIDFD_PROC="${PIDFD_WORK}/proc"
    PIDFD_BIN="${PIDFD_WORK}/bin"
    PIDFD_EVENTS="${PIDFD_WORK}/events"
    mkdir -p "${PIDFD_REPO}/.git" "${PIDFD_REPO}/scripts" \
      "${PIDFD_PROC}/1/fd" "${PIDFD_PROC}/4242" "$PIDFD_BIN" "$PIDFD_EVENTS"
    printf 'leftover\n' > "${PIDFD_REPO}/.git/HEAD.lock"

    cat > "${PIDFD_REPO}/scripts/smoke-on-box.sh" <<'SMOKE'
#!/bin/sh
printf 'reached\n' > "$PIDFD_EVENTS/handoff"
SMOKE
    cat > "${PIDFD_BIN}/git" <<'GIT'
#!/bin/sh
printf 'git\n' >> "$PIDFD_EVENTS/git"
exit 0
GIT
    cat > "${PIDFD_BIN}/stat" <<'STAT'
#!/bin/sh
printf 'unchanged\n'
STAT
    cat > "${PIDFD_BIN}/rm" <<'RM'
#!/bin/sh
printf 'rm\n' >> "$PIDFD_EVENTS/mutations"
exec "$REAL_RM" "$@"
RM
    cat > "${PIDFD_BIN}/sysctl" <<'SYSCTL'
#!/bin/sh
exit 0
SYSCTL
    chmod +x "${PIDFD_REPO}/scripts/smoke-on-box.sh" \
      "${PIDFD_BIN}/git" "${PIDFD_BIN}/stat" "${PIDFD_BIN}/rm" \
      "${PIDFD_BIN}/sysctl"

    PIDFD_SELECT_BOX="${PIDFD_WORK}/fake-select-box.sh"
    cat > "$PIDFD_SELECT_BOX" <<'SELECT'
#!/bin/sh
[ "${1:-}" = -- ] && shift
PATH="${PIDFD_BIN}:$PATH" sh -c "$*"
SELECT
    chmod +x "$PIDFD_SELECT_BOX"

    REAL_RM="$(command -v rm)"
    PFB_SELECT_BOX="$PIDFD_SELECT_BOX"
    PFB_BOXES="dummy@dummy"
    PFB_REF_PREFLIGHT=0
    PFB_ONBOX_REPO_ROOT="$PIDFD_REPO"
    PFB_ONBOX_PROC_ROOT="$PIDFD_PROC"
    export PIDFD_REPO PIDFD_PROC PIDFD_BIN PIDFD_EVENTS REAL_RM
    export PFB_SELECT_BOX PFB_BOXES PFB_REF_PREFLIGHT
    export PFB_ONBOX_REPO_ROOT PFB_ONBOX_PROC_ROOT
  }

  teardown_pid_fd() {
    rm -rf "$PIDFD_WORK"
  }

  BeforeEach 'setup_pid_fd'
  AfterEach 'teardown_pid_fd'

  run_pid_fd_diag() {
    _out="$(sh "$SCRIPT" --ref dummy --shards 1 2>&1)"
    _rc=$?
    _git_calls=0
    _mutations=0
    [ ! -f "$PIDFD_EVENTS/git" ] ||
      _git_calls="$(wc -l < "$PIDFD_EVENTS/git" | tr -d ' ')"
    [ ! -f "$PIDFD_EVENTS/mutations" ] ||
      _mutations="$(wc -l < "$PIDFD_EVENTS/mutations" | tr -d ' ')"
    printf 'status=%s\n' "$_rc"
    if [ -e "${PIDFD_REPO}/.git/HEAD.lock" ]; then
      printf 'lock=present\n'
    else
      printf 'lock=absent\n'
    fi
    printf 'git_calls=%s\n' "$_git_calls"
    printf 'mutations=%s\n' "$_mutations"
    if [ -f "$PIDFD_EVENTS/handoff" ]; then
      printf 'handoff=reached\n'
    else
      printf 'handoff=blocked\n'
    fi
    printf '%s\n' "$_out"
    return 0
  }

  It 'fails closed when a live PID descriptor tree cannot be inspected'
    When call run_pid_fd_diag
    The line 1 of output should equal 'status=75'
    The line 2 of output should equal 'lock=present'
    The line 3 of output should equal 'git_calls=0'
    The line 4 of output should equal 'mutations=0'
    The line 5 of output should equal 'handoff=blocked'
    The output should include 'ownership ambiguous'
    The output should include 'process descriptor view unavailable'
    The output should include 'box unhealthy'
  End
End
