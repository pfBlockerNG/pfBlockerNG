#shellcheck shell=sh
# Legacy ": >" truncate-create sites (issue #1172).
#
# ":" is a POSIX special built-in (XCU 2.8.1): a redirection error on it exits a
# non-interactive strict-POSIX shell (ash/dash) ENTIRELY, skipping every abort/cleanup
# path below it. "true" is a regular built-in -- the same redirection error just fails
# that one command; the script continues. pfb_recompute() already made this swap (see
# its rationale comment); this spec pins the class fix for every remaining site.
#
# Probed this session (dash -c 'CMD > <directory>; echo rc=$?'):
#   ': >' on a directory  -> shell exits before the echo runs at all (no "rc=" line)
#   'true >' on a directory -> "rc=2" prints; the shell survives
#
# Because the pre-fix failure is a real shell exit, the two behavioural examples below
# run their target function via `When run` (a forked subshell, per the exitnow spec in
# pfblockerng_tempfile_spec.sh) -- never `When call`, which would take the whole
# shellspec process down with it.

# Structural guard: the exact class of legacy site, scoped to exactly the top-level
# src, scripts, and tests trees. tests/ is deliberately in scope -- a #2877/#2880
# port spec shipped the retired idiom, its scoped runs passed, and only a
# full-suite run caught it. Scoped to the whole of src/ (not just pfblockerng/)
# so the guard also covers any future shell source elsewhere under src/.
_trunc_legacy_hits() {
	git_fixture -C "${1:-${PFB_ROOT}}" grep -nE '(^|[;&|({[:space:]]):[[:space:]]*>' -- \
		src scripts tests
}

# _colon_loop_hits — a `while`/`until` whose condition is the `:` special builtin
# spells an infinite loop where the plain `true` word reads better and carries
# none of `:`'s ash/dash baggage (owner rule, issue #1850). Written that way
# round because the literal idiom here would make this file its own hit.
#
# Both helpers take an optional repo root so the guards can be pointed at a
# planted-violation fixture: a clean-tree assertion alone passes just as well
# with a broken pattern as with a working one.
_colon_loop_hits() {
	git_fixture -C "${1:-${PFB_ROOT}}" grep -nE '(while|until)[[:space:]]+:' -- \
		src scripts tests
}

# pfb_aggregate(): union+swap into agg_tmp, then signal survival.
_truncagg_run() {
	silently pfb_aggregate agg v6 "${memberlist}" "${aggout}" "${consumer}"
	echo 'SURVIVED_AGG'
}

# issue #1172 review: the sites above only proved the process SURVIVES a redirection
# failure. Surviving is not enough -- the functions below must also ABORT loudly
# (log + return) instead of falling through into the #713 publish gate with a
# corrupted scratch file, which (via the FNR==NR-on-an-empty-first-file awk
# degeneracy) silently publishes an EMPTY or truncated artifact over a live one.
_truncC_run() {
	silently pfb_aggregate agg v6 "${memberlist}" "${aggout}" "${consumer}"
	echo 'SURVIVED_C'
}

Describe 'legacy special-builtin truncate sites survive redirection failure (issue #1172)'
  BeforeAll 'pfb_source'

  Describe 'pfb_aggregate(): directory debris at its agg_tmp truncate site'
    setup() {
      work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/truncagg.XXXXXX")"
      tempfile="${work}/t1"
      dedupfile="${work}/dedup"
      errorlog="${work}/err.log"
      memberlist="${work}/members"
      aggout="${work}/agg.txt"
      consumer="${work}/agg.lst"
      # No members -> the empty-union branch fires, which is the one guarded by
      # the agg_tmp truncate site under test.
      true > "${memberlist}"
      printf 'stale\n' > "${aggout}"
      # Crash-leftover DIRECTORY at agg_tmp ("${aggout}.tmp").
      mkdir "${aggout}.tmp"
    }
    cleanup() { rm -rf "$work"; }
    Before 'setup'
    After 'cleanup'

    It 'runs pfb_aggregate to completion (existing "keeping existing" abort path) instead of exiting the shell'
      When run _truncagg_run
      The status should be success
      The output should include 'SURVIVED_AGG'
      The contents of file "${errorlog}" should include 'failed; keeping existing'
      The contents of file "${aggout}" should equal 'stale'
    End
  End
End

Describe 'guarded truncate sites abort loudly on create failure, protecting the live artifact (issue #1172)'
  BeforeAll 'pfb_source'

  Describe 'pfb_aggregate(): tempfile debris wipes the union, publishing an EMPTY aggregate'
    setup() {
      work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/truncC.XXXXXX")"
      tempfile="${work}/t1"
      dedupfile="${work}/dedup"
      errorlog="${work}/err.log"
      memberlist="${work}/members"
      aggout="${work}/agg.txt"
      consumer="${work}/agg.lst"
      agg_setsnap="${aggout}.members"
      printf '192.0.2.0/24\n198.51.100.0/24\n' > "${work}/m1"
      printf '%s\n' "${work}/m1" > "${memberlist}"
      printf 'stale\n' > "${aggout}"
      # Crash-leftover DIRECTORY at the union scratch (tempfile) truncate target.
      mkdir "${tempfile}"
    }
    cleanup() { rm -rf "$work"; }
    Before 'setup'
    After 'cleanup'

    It 'aborts the union pass, keeping the existing aggregate and never marking the pass successful'
      When run _truncC_run
      The status should be success
      The output should include 'SURVIVED_C'
      The contents of file "${errorlog}" should include 'keeping existing'
      The contents of file "${aggout}" should equal 'stale'
      The path "${agg_setsnap}" should not be exist
    End
  End

End

Describe 'structural retirement guard: no ":" special-builtin idioms remain (issues #1172, #1850)'
  # ADR-47 P5: scrub inherited GIT_* before the real `git grep` below -- an
  # inherited GIT_DIR (e.g. from the pre-commit hook) can override `-C` and
  # silently target the wrong repo.
  BeforeAll 'scrub_git_env'

  # Both guards scan src + scripts + tests. Replacement in every case is the
  # regular builtin `true` (`true > file`, `while true`).
  It 'has zero hits for the legacy special-builtin truncate pattern (replace ": >" with "true >")'
    When call _trunc_legacy_hits
    The status should be failure
    The output should equal ""
  End

  It 'has zero hits for a ":" infinite-loop condition (replace with "while true" / "until true")'
    When call _colon_loop_hits
    The status should be failure
    The output should equal ""
  End

  # Positive path: a guard that only ever sees a clean tree cannot tell a working
  # pattern from a broken one. Plant both violations in a throwaway repo of the
  # same shape and demand the guards report them.
  plant_violations() {
    fixture="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/colonfix.XXXXXX")"
    mkdir -p "${fixture}/src" "${fixture}/scripts" "${fixture}/tests"
    # The retired idioms are assembled from a %s so this spec file does not
    # itself become a hit for the guards it exercises.
    printf '#!/bin/sh\n%s > "$1"\n' ':' > "${fixture}/src/truncate.sh"
    printf '#!/bin/sh\nwhile %s; do sleep 1; done\n' ':' > "${fixture}/scripts/loop.sh"
    git_fixture -C "${fixture}" init -q
    git_fixture -C "${fixture}" add -A
  }
  drop_violations() { rm -rf "$fixture"; }

  Context 'against a repo that does contain the retired idioms'
    Before 'plant_violations'
    After 'drop_violations'

    It 'reports the legacy truncate site'
      When call _trunc_legacy_hits "$fixture"
      The status should be success
      The output should include 'src/truncate.sh'
    End

    It 'reports the ":" loop condition'
      When call _colon_loop_hits "$fixture"
      The status should be success
      The output should include 'scripts/loop.sh'
    End
  End
End
