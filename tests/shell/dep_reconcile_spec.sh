#shellcheck shell=sh
# dep_reconcile_spec.sh — shellspec suite for scripts/lib/dep-reconcile.sh
# (issue #1806 final step: post-upgrade dependency reconcile).
#
# Pins the pure needed-set derivation and missing-package diff that
# scripts/image-upgrade.sh's post-upgrade phase drives: a missing package
# surfaces in the install list and a healthy set produces an empty one.
# Pure functions; no ssh, no pkg(8), no VM — fully hermetic.

Describe 'dep-reconcile.sh'
  setup() {
    scrub_git_env
    # shellcheck source=scripts/lib/dep-reconcile.sh
    . "${PFB_ROOT}/scripts/lib/dep-reconcile.sh"
  }
  BeforeEach 'setup'

  Describe 'pfb_dep_core_pkgs'
    It 'lists the 7 RUN_DEPENDS packages'
      # Scenario: docs/misc/pfSense_versions.md's runtime dependency table.
      When call pfb_dep_core_pkgs
      The lines of output should equal 7
      The output should include 'libmaxminddb'
      The output should include 'lighttpd'
      The output should include 'jq'
      The output should include 'rsync'
      The output should include 'grepcidr'
      The output should include 'iprange'
      The output should include 'gnugrep'
    End
  End

  Describe 'pfb_dep_missing'
    It 'a genuinely missing package surfaces in the install list'
      missing_one() {
        pfb_dep_missing "$(pfb_dep_core_pkgs | grep -vxF 'jq')"
      }
      When call missing_one
      The output should equal 'jq'
    End

    It 'a healthy set produces an empty list'
      When call pfb_dep_missing "$(pfb_dep_core_pkgs)"
      The output should equal ''
    End
  End
End
