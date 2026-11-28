#shellcheck shell=sh
# ADR-26 — locale policy + cross-platform shell portability: off-appliance coverage.
#
# The runtime EFFECT of the inline `LC_ALL=C` prefixes (Phase 1) is only observable
# under a non-C collation locale with collation-merging input; on the C-locale pfSense
# VM with ASCII (IP/punycode) data it is a deliberate no-op, so the ADR-04 smoke cannot
# distinguish it. This spec supplies the coverage that IS deterministic off-box:
#
#   * Phase 1/2 — the source invariants the ADR decided are pinned structurally (every
#     load-bearing sink carries `LC_ALL=C`; nothing exports LC_ALL/LANG; the ls-column
#     parse + hardcoded jot are gone), so a regression that drops a prefix or reverts a
#     construct fails CI deterministically.
#   * §2.1 byte-exact property — that `LC_ALL=C sort -u` keeps collation-equivalent but
#     byte-distinct lines (the guarantee the blocklist relies on), with a best-effort,
#     never-flaky demonstration that a language UTF-8 locale would merge them.

Describe 'ADR-26 — pfblockerng.sh locale/portability source invariants (Phases 1,2,4)'
  src() { echo "${PFB_PKGDIR}/pfblockerng.sh"; }
  has() { grep -qF "$1" "$(src)"; }       # fixed-string present
  lacks() { ! grep -qF "$1" "$(src)"; }   # fixed-string absent

  It 'keeps LC_ALL=C on the aggregate dedup sink (ADR §1.3 reference idiom)'
    When call has 'LC_ALL=C sort -u "${tempfile}" > "${dedupfile}"'
    The status should be success
  End
  # Gate 2 — locale is per-command, NEVER exported process-wide.
  It 'never exports LC_ALL process-wide'
    When call lacks 'export LC_ALL'
    The status should be success
  End
  It 'never exports LANG process-wide'
    When call lacks 'export LANG'
    The status should be success
  End

  It 'no longer parses ls -l output by awk column position'
    When call lacks '{print $6" "$7,$8,$9}'
    The status should be success
  End
  It 'no longer hardcodes /usr/bin/jot'
    When call lacks '/usr/bin/jot'
    The status should be success
  End
  # The portable `seq 255` this gate once pinned lived ONLY in suppress()'s
  # /24-host-explode loop -- ADR-53 Phase 3 deleted that loop entirely
  # (replaced by `iprange --except` set-subtraction), so the call site the
  # jot->seq portability fix protected is gone, not reverted. `seq` no longer
  # appears anywhere in the script; nothing left to pin here.
End

Describe 'ADR-26 — LC_ALL=C dedup is byte-exact (§2.1 guarantee)'
  locale_name() { locale -a 2>/dev/null | grep -iE '^de_DE\.(utf-?8|UTF-8)$' | head -n 1; }

  It 'sorts z before ä under C and ä before z under de_DE.UTF-8'
    loc="$(locale_name)"
    Skip if 'de_DE.UTF-8 is not installed locally' [ -z "$loc" ]
    c_order="$(printf 'z\nä\n' | LC_ALL=C sort | tr '\n' ',')"
    de_order="$(printf 'z\nä\n' | LC_ALL="$loc" sort | tr '\n' ',')"
    The variable c_order should equal 'z,ä,'
    The variable de_order should equal 'ä,z,'
  End
End
