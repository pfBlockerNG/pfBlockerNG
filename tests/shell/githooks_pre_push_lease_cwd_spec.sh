#shellcheck shell=sh
# Issue #5139: the OpenPGP lease example leaves the shell inside its fixture.
# cleanup() must remove that directory last. An rm that is a #!/bin/sh wrapper
# cannot start in a deleted directory, and ShellSpec then fails the example.

Describe 'pre-push lease OpenPGP cleanup under an sh rm (issue #5139)'
  work=''
  real_rm=''
  dash_bin=''
  shellspec_bin=''

  setup() {
    real_rm=$(command -v rm) || return 1
    dash_bin=$(command -v dash) || return 1
    shellspec_bin=$(command -v shellspec) || return 1
    work=$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/leasecwd.XXXXXX") || return 1
    mkdir -p "${work}/bin" || return 1
    # The wrapper is an rm placed first on PATH (#4773).
    printf '#!/bin/sh\nexec %s "$@"\n' "$real_rm" > "${work}/bin/rm" || return 1
    chmod 755 "${work}/bin/rm" || return 1
  }

  cleanup() {
    # This shell is not standing in $work. Remove that directory last.
    cd "${PFB_ROOT}" || return 1
    [ -n "${work}" ] || return 0
    "$real_rm" -rf "$work"
  }

  BeforeEach 'setup'
  AfterEach 'cleanup'

  It 'passes the OpenPGP example when rm is an sh wrapper'
    openpgp_under_wrapper() {
      log="${work}/log"
      status=0
      cd "${PFB_ROOT}" || return 1
      # A fresh environment: the outer suite's SHELLSPEC_* vars must not
      # make this inner run a nested example. The wrapper stays first on PATH.
      env -i \
        PATH="${work}/bin:${PATH}" \
        HOME="${HOME:-/tmp}" \
        TMPDIR="${TMPDIR:-/tmp}" \
        USER="${USER:-nobody}" \
        LOGNAME="${LOGNAME:-${USER:-nobody}}" \
        "${shellspec_bin}" --shell "$dash_bin" --format documentation \
          --no-color --no-quick --fail-no-examples \
          --example 'allows an OpenPGP-signed outgoing commit from the configured identity' \
          tests/shell/githooks_pre_push_lease_spec.sh >"$log" 2>&1 || status=$?
      cat "$log" || return 1
      return "$status"
    }
    When call openpgp_under_wrapper
    The status should equal 0
    The output should include '1 example, 0 failures'
    The output should not include 'getcwd() failed'
    The stderr should equal ''
  End
End
