#shellcheck shell=sh disable=SC2016
#
# PFB_SOURCED is for a shell that sources pfblockerng.sh. Starting the program with that
# variable set must still run the command. Sourcing with it set must still return first
# (issue #6262).

Describe 'pfblockerng.sh runs when it is started with PFB_SOURCED set (issue #6262)'
  setup() {
    box="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbsourced.XXXXXX")"
    mkdir -p "${box}/var/db" "${box}/var/unbound" "${box}/var/log/pfblockerng" "${box}/etc" "${box}/pkg"
    pfb_script_with "${PFB_PKGDIR}/pfblockerng.sh" "${box}/pfblockerng.sh" \
      '/var/' "${box}/var/" \
      '# Call appropriate processes using script argument $1.' 'echo DISPATCH'
  }
  cleanup() { [ -n "${box:-}" ] && rm -rf "${box}"; }
  After 'cleanup'

  started() {
    setup
    PFB_SOURCED=1 PFB_REENTRY_TIMEOUT=600 PFB_IP_PLACEHOLDER=127.1.7.7 \
      sh "${box}/pfblockerng.sh" none 2>/dev/null
    echo "status:$?"
  }

  It 'reaches its command when it is started'
    When call started
    The output should equal 'DISPATCH
status:0'
  End

  sourced() {
    setup
    # shellcheck disable=SC1090
    PFB_SOURCED=1 . "${box}/pfblockerng.sh"
    echo SOURCED_OK
  }

  It 'returns before its command when it is sourced'
    When call sourced
    The output should equal 'SOURCED_OK'
  End
End
