#shellcheck shell=sh
# image_upgrade_if_newer_spec.sh -- the tracker rebuilds the unified pfSense image from the CE image
# every day with --if-newer (issue #4491). The image must record the build that is installed on it: the
# update check runs with the old version's tool and can name an older build. On 2026-12-22 it offered
# 26.10.b.20261214.2139 and the finished image held 26.10.r.20261218.1846. A rebuild must publish only a
# newer build, and must never report success when the box denies the upgrade that was planned.
#
# Hermetic: runs the shipped blocks and the shipped push call with stubs; no VM.

Describe 'image-upgrade.sh --if-newer'
  SCRIPT="${PFB_ROOT}/scripts/image-upgrade.sh"
  OLD=26.10.b.20261214.2139 INSTALLED=26.10.r.20261218.1846 NEW=26.10.r.20261229.1131
  CURRENT='Your system is up to date'

  # refresh IF_NEWER MANIFEST OFFERED|CURRENT INSTALLED DECISION [TO]
  # MANIFEST: the JSON, '' = the tag does not exist, unreadable = the tag exists, down = no answer at all
  refresh() {
    PFB_MANIFEST="$2" PFB_INSTALLED="$4" sh -c '
      set -e
      log() { printf "==> %s\n" "$*"; }
      warn() { printf "WARNING: %s\n" "$*" >&2; }
      die() { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      oras() {
        case "$*:$PFB_MANIFEST" in
          "manifest fetch ghcr.io/example/pfsense-ce:26.10:{"*) printf "%s\n" "$PFB_MANIFEST" ;;
          "manifest fetch ghcr.io/example/pfsense-ce:26.10:"*) return 1 ;;
          "repo tags ghcr.io/example/pfsense-ce:unreadable") printf "2.9\n26.10\n" ;;
          "repo tags ghcr.io/example/pfsense-ce:down") return 1 ;;
          "repo tags ghcr.io/example/pfsense-ce:") printf "2.9\n26.100\n" ;;
          *) exit 9 ;;
        esac
      }
      ssh_guest() {
        eval "set -- $*"
        case "$1 $2 $3" in
          "pkg query %v") [ "$4" = pfSense ] && [ -n "$PFB_INSTALLED" ] && printf "%s\r\n" "$PFB_INSTALLED" ;;
          "pkg version -t")
            # b < r and dates sort as text, which is enough for the builds used here
            if [ "$5" = broken ]; then return 1
            elif [ "$4" = "$5" ]; then echo "="
            elif [ "$(printf "%s\n" "$4" "$5" | LC_ALL=C sort | head -1)" = "$4" ]; then echo "<"
            else echo ">"; fi ;;
          *) exit 9 ;;
        esac
      }
      . "$(dirname "$1")/image-lib.sh"
      image_oci_push() { printf "PUBLISHES build=%s\n" "$8"; }
      block() { eval "$(sed -n "/^# $2 BEGIN/,/^# $2 END/p" "$1")"; }
      IMAGE=ghcr.io/example/pfsense-ce OLD_VER=2.9.2-RELEASE BRANCH=26.10
      IF_NEWER=$2 _decision=$4 TO=$5 TAG=$5 SKIP_OS_UPGRADE=0
      [ "$_decision" != skip-os ] || SKIP_OS_UPGRADE=1
      UPGRADE_CHECK=$3
      case "$3" in 2*) UPGRADE_CHECK="$3 version of pfSense is available" ;; esac
      OUT= ARTIFACT_TYPE= DESCRIPTION= QCOW_NAME= NEW_VER=26.10-RC
      block "$1" pfb_nothing_new
      block "$1" pfb_installed_build
      eval "$(grep "^image_oci_push " "$1")"
    ' _ "$SCRIPT" "$1" "$3" "$5" "${6:-26.10}"
  }
  manifest() { printf '{"annotations":{"io.github.pfblockerng.pfsense-build":"%s"}}' "$1"; }

  It 'records the installed build, not the offered one'
    When call refresh 1 '{"annotations":{}}' "$OLD" "$INSTALLED" run-os
    The status should be success
    The output should equal "PUBLISHES build=$INSTALLED"
  End

  It 'publishes a newer build although the offer names the recorded one'
    When call refresh 1 "$(manifest "$OLD")" "$OLD" "$NEW" run-os
    The status should be success
    The output should equal "PUBLISHES build=$NEW"
  End

  It 'publishes nothing when the tag already holds the installed build, whatever the offer names'
    When call refresh 1 "$(manifest "$INSTALLED")" "$OLD" "$INSTALLED" run-os
    The status should be success
    The output should include "already holds build $INSTALLED"
    The output should not include 'PUBLISHES'
  End

  It 'never replaces a newer build with an older one'
    When call refresh 1 "$(manifest "$INSTALLED")" "$OLD" "$OLD" run-os
    The status should be success
    The output should include "already holds build $INSTALLED"
    The output should not include 'PUBLISHES'
  End

  It 'publishes when the tag does not exist yet'
    When call refresh 1 '' "$OLD" "$INSTALLED" run-os
    The status should be success
    The output should equal "PUBLISHES build=$INSTALLED"
  End

  Describe 'an unreadable record'
    Parameters:value unreadable down
    It "fails when the published build cannot be read ($1)"
      When call refresh 1 "$1" "$OLD" "$INSTALLED" run-os
      The status should be failure
      The stderr should include 'could not read the build of ghcr.io/example/pfsense-ce:26.10'
      The output should equal ''
    End
  End

  It 'publishes the same build again without --if-newer'
    When call refresh 0 "$(manifest "$INSTALLED")" "$OLD" "$INSTALLED" run-os
    The status should be success
    The output should equal "PUBLISHES build=$INSTALLED"
  End

  It 'publishes updated packages of the same build'
    When call refresh 1 "$(manifest "$INSTALLED")" "$CURRENT" "$INSTALLED" skip-os
    The status should be success
    The output should equal "PUBLISHES build=$INSTALLED"
  End

  It 'records nothing when the installed build cannot be read'
    When call refresh 0 '' "$OLD" '' run-os
    The status should be success
    The output should equal 'PUBLISHES build='
    The stderr should include 'could not read'
  End

  It 'fails with --if-newer when the installed build cannot be read'
    When call refresh 1 "$(manifest "$OLD")" "$OLD" '' run-os
    The status should be failure
    The stderr should include 'could not read'
    The output should equal ''
  End

  It 'takes no notice text for a build'
    When call refresh 1 "$(manifest "$OLD")" "$OLD" 'pkg: some notice' run-os
    The status should be failure
    The stderr should include 'could not read'
    The output should equal ''
  End

  It 'fails when the builds cannot be compared'
    When call refresh 1 "$(manifest broken)" "$OLD" "$INSTALLED" run-os
    The status should be failure
    The stderr should include 'could not compare'
    The output should equal ''
  End

  It 'fails when the box is current although the target is another version'
    When call refresh 0 '' "$CURRENT" "$INSTALLED" nothing-to-publish
    The status should be failure
    The stderr should include '26.10'
    The output should equal ''
  End

  # The tracker saw a newer build and the box denies it: Plus 26.07 stayed behind for two weeks this way
  It 'fails when a planned refresh of the same version finds nothing'
    When call refresh 1 '' "$CURRENT" "$INSTALLED" nothing-to-publish 2.9
    The status should be failure
    The stderr should include '2.9'
    The output should equal ''
  End

  It 'still reports nothing to publish for an operator refresh of the same version'
    When call refresh 0 '' "$CURRENT" "$INSTALLED" nothing-to-publish 2.9
    The status should be success
    The output should include 'nothing to publish'
    The output should not include 'PUBLISHES'
  End

  # Read any earlier, the box would still report the build of the old version
  It 'reads the build after the upgrade and the last reboot, before the box shuts down'
    order() {
      sed -n -e 's/^    pfb_wait_upgraded_box .*/upgraded/p' -e 's/^pfb_promote_be$/permanent/p' \
        -e 's/^# pfb_installed_build BEGIN$/read/p' -e 's/^log "shutting the box down"$/shutdown/p' "$SCRIPT" | tr '\n' ' '
    }
    When call order
    The output should equal 'upgraded permanent read shutdown '
  End

  It 'takes the option'
    When call grep -c '^        --if-newer)  *FORCE=1; IF_NEWER=1; shift ;;$' "$SCRIPT"
    The output should equal 1
  End
End
