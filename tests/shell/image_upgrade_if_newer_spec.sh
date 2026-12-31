#shellcheck shell=sh
# image_upgrade_if_newer_spec.sh -- the tracker rebuilds the unified pfSense image from the CE image
# every day with --if-newer (issue #4491). A rebuild must stop when the tag already holds the offered
# build, and must never report success when the box says that it is current on a branch of a newer version.
#
# Hermetic: runs the shipped block with a stub oras; no VM.

Describe 'image-upgrade.sh --if-newer'
  SCRIPT="${PFB_ROOT}/scripts/image-upgrade.sh"
  AVAILABLE='>>> Updating repositories metadata...done.
26.10.r.20261229.1131 version of pfSense is available'

  # run_check IF_NEWER PUBLISHED_BUILD CHECK_OUTPUT DECISION [TO]
  run_check() {
    PFB_PUBLISHED="$2" sh -c '
      set -e
      log() { printf "==> %s\n" "$*"; }
      die() { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      oras() {
        [ "$*" = "manifest fetch ghcr.io/example/pfsense-ce:26.10" ] || exit 9
        [ -n "$PFB_PUBLISHED" ] || return 1
        printf "%s\n" "$PFB_PUBLISHED"
      }
      . "$(dirname "$1")/image-lib.sh"
      IMAGE=ghcr.io/example/pfsense-ce OLD_VER=2.9.2-RELEASE BRANCH=26.10
      IF_NEWER=$2 UPGRADE_CHECK=$3 _decision=$4 TO=$5
      eval "$(sed -n "/^# pfb_nothing_new BEGIN/,/^# pfb_nothing_new END/p" "$1")"
      printf "CONTINUES offered=%s\n" "$OFFERED_BUILD"
    ' _ "$SCRIPT" "$1" "$3" "$4" "${5:-26.10}"
  }
  manifest() { printf '{"annotations":{"io.github.pfblockerng.pfsense-build":"%s"}}' "$1"; }

  It 'stops when the tag already holds the offered build'
    When call run_check 1 "$(manifest 26.10.r.20261229.1131)" "$AVAILABLE" run-os
    The status should be success
    The output should include 'nothing to publish'
    The output should not include 'CONTINUES'
  End

  It 'continues when the tag holds another build'
    When call run_check 1 "$(manifest 26.10.r.20261218.1846)" "$AVAILABLE" run-os
    The status should be success
    The output should equal 'CONTINUES offered=26.10.r.20261229.1131'
  End

  It 'continues when the tag does not say which build it holds'
    When call run_check 1 '{"annotations":{}}' "$AVAILABLE" run-os
    The status should be success
    The output should equal 'CONTINUES offered=26.10.r.20261229.1131'
  End

  It 'continues when the tag cannot be read'
    When call run_check 1 '' "$AVAILABLE" run-os
    The status should be success
    The output should equal 'CONTINUES offered=26.10.r.20261229.1131'
  End

  It 'rebuilds the same build without --if-newer'
    When call run_check 0 "$(manifest 26.10.r.20261229.1131)" "$AVAILABLE" run-os
    The status should be success
    The output should equal 'CONTINUES offered=26.10.r.20261229.1131'
  End

  It 'fails when the box is current although the target is another version'
    When call run_check 1 '' 'Your system is up to date' nothing-to-publish
    The status should be failure
    The stderr should include '26.10'
    The output should equal ''
  End

  It 'still reports nothing to publish for a refresh of the same version'
    When call run_check 0 '' 'Your system is up to date' nothing-to-publish 2.9
    The status should be success
    The output should include 'nothing to publish'
    The output should not include 'CONTINUES'
  End
End
