#shellcheck shell=sh
# pfSense 26.10 runs the package's removal twice in one `pkg delete`. The removal runs `pfblockerng.sh dnsbl_cache
# teardown` and `remove`. The script created the package's folders on every start, so the second pass brought back the
# folders that the first one had removed (issues #5288 and #6778).

Describe 'The folders pfblockerng.sh creates when it starts (issue #6778)'
  setup() {
    box="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbremoval.XXXXXX")"
    mkdir -p "${box}/var/db"
    pfb_script_with "${PFB_PKGDIR}/pfblockerng.sh" "${box}/pfblockerng.sh" \
      '/var/' "${box}/var/" \
      '# Call appropriate processes using script argument $1.' 'echo STARTED; exit 0'
  }
  cleanup() { [ -n "${box:-}" ] && rm -rf "${box}"; }
  Before 'setup'
  After 'cleanup'

  # What a start with these arguments leaves in the folder that holds the package's own
  left_by() {
    PFB_REENTRY_TIMEOUT=600 PFB_IP_PLACEHOLDER=127.1.7.7 sh "${box}/pfblockerng.sh" "$@" || return
    ls "${box}/var/db"
  }

  It 'leaves nothing behind with dnsbl_cache teardown'
    When call left_by dnsbl_cache teardown
    The output should equal 'STARTED'
  End

  It 'leaves nothing behind with dnsbl_cache remove'
    When call left_by dnsbl_cache remove
    The output should equal 'STARTED'
  End

  It 'still creates the folders it works in with another dnsbl_cache command'
    When call left_by dnsbl_cache restore
    The output should equal 'STARTED
aliastables
pfblockerng'
    The path "${box}/var/db/pfblockerng/snapshot" should be directory
    The path "${box}/var/db/pfblockerng/masterfile" should be file
  End
End
