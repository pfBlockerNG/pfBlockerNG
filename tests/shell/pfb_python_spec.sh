#shellcheck shell=sh
# pfb_python.sh resolver/exec contract. Every row runs a copy of the script whose Python
# folder and pkg are the test's own, so nothing of the machine it runs on is used.

Describe 'pfb_python.sh'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbpy.XXXXXX")"
    bindir="${work}/bin"
    mkdir -p "${bindir}"
    marker="${work}/args"
    pkg="${work}/pkg"
    make_wrapper "${bindir}"
    cat > "${bindir}/python3.11" <<EOF
#!/bin/sh
printf '<%s>\n' "\$1" "\$2" "\$3" > "${marker}"
EOF
    chmod +x "${bindir}/python3.11"
  }

  # $1: the folder of Python
  make_wrapper() {
    wrapper="${work}/pfb_python.sh"
    pfb_script_with "${PFB_PKGDIR}/pfb_python.sh" "${wrapper}" '/usr/local/bin' "$1" '/usr/local/sbin/pkg' "${pkg}"
  }

  cleanup() {
    rm -rf "${work}"
  }

  run_print() {
    PFB_PYTHON_DEPENDENCIES="${deps}" "${wrapper}" --print-interpreter
  }

  run_args() {
    PFB_PYTHON_DEPENDENCIES="${deps}" "${wrapper}" "$@"
  }

  run_invalids() {
    for deps in '' '   ' 'python3x' 'python3.11' 'py3' "$(printf 'py311\npython312')"; do
      if PFB_PYTHON_DEPENDENCIES="${deps}" "${wrapper}" --print-interpreter 2>&1; then
        return 1
      fi
    done
  }

  It 'resolves py/python aliases with whitespace and module rows collapsed'
    setup
    deps="$(printf '  py311  \npython311\npy311-sqlite3\n')"
    When call run_print
    The output should equal "${bindir}/python3.11"
    The status should be success
    cleanup
  End

  It 'rejects empty, malformed, one-digit, and ambiguous dependency lists'
    setup
    When call run_invalids
    The status should be success
    The output should include 'expected exactly one pyNN/pythonNN dependency'
    cleanup
  End

  It 'executes with spaces, shell metacharacters, and glob arguments byte-preserved'
    setup
    deps='py311'
    When call run_args 'a b' '$(touch should-not-run)' '*.txt'
    The status should be success
    The contents of file "${marker}" should equal "$(printf '<a b>\n<$(touch should-not-run)>\n<*.txt>\n')"
    The path 'should-not-run' should not be exist
    cleanup
  End

  It 'accepts every current package identity plus legacy devel after unknown names'
    setup
    cat > "${pkg}" <<'EOF'
#!/bin/sh
if [ "$2" = '-g' ]; then
  printf '%s\n' 'unknown-package' "$PFB_PKG_TEST_NAME"
else
  [ "$3" = "$PFB_PKG_TEST_NAME" ] || exit 1
  printf '%s\n' 'python311'
fi
EOF
    chmod +x "${pkg}"
    run_valid_packages() {
      for pkg_name in \
        pfSense-pkg-pfBlockerNG \
        pfSense-pkg-pfBlockerNG-testing \
        pfSense-pkg-pfBlockerNG-edge \
        pfSense-pkg-pfBlockerNG-devel \
        pfSense-pkg-pfBlockerNG-nightly \
        PFSENSE-PKG-PFBLOCKERNG-EDGE
      do
        PFB_PKG_TEST_NAME="${pkg_name}" "${wrapper}" --print-interpreter || return
      done
    }
    expected=$(printf '%s\n' "${bindir}/python3.11" "${bindir}/python3.11" "${bindir}/python3.11" \
      "${bindir}/python3.11" "${bindir}/python3.11" "${bindir}/python3.11")
    When call run_valid_packages
    The output should equal "${expected}"
    The status should be success
    cleanup
  End

  It 'fails clearly for package query, dependency query, and missing package failures'
    setup
    cat > "${pkg}" <<'EOF'
#!/bin/sh
case "$PFB_PKG_TEST_MODE:$2" in
  names-fail:-g) exit 7 ;;
  deps-fail:-g) printf '%s\n' 'pfSense-pkg-pfBlockerNG'; exit 0 ;;
  deps-fail:*) exit 8 ;;
  none:-g) printf '%s\n' 'unknown-package'; exit 0 ;;
esac
EOF
    chmod +x "${pkg}"
    run_pkg_failures() {
      for mode in names-fail deps-fail none; do
        if PFB_PKG_TEST_MODE="${mode}" "${wrapper}" --print-interpreter 2>&1; then
          return 1
        fi
      done
    }
    When call run_pkg_failures
    The status should be success
    The output should include 'package-name query failed'
    The output should include 'dependency query failed'
    The output should include 'no valid pfBlockerNG package'
    cleanup
  End

  It 'requires a live derived interpreter to be executable'
    setup
    cat > "${pkg}" <<'EOF'
#!/bin/sh
if [ "$2" = '-g' ]; then
  printf '%s\n' 'pfSense-pkg-pfBlockerNG-nightly'
else
  printf '%s\n' 'py311'
fi
EOF
    chmod +x "${pkg}"
    empty_dir="${work}/empty"
    mkdir -p "${empty_dir}"
    make_wrapper "${empty_dir}"
    When run "${wrapper}" --print-interpreter
    The status should be failure
    The stderr should include 'interpreter is not executable'
    cleanup
  End

  install_wrapper() {
    sed "s|%%PYTHON_SUFFIX%%|${suffix}|g" "${wrapper}" > "${work}/installed.sh"
    chmod +x "${work}/installed.sh"
    wrapper="${work}/installed.sh"
    cat > "${pkg}" <<EOF
#!/bin/sh
touch "${work}/pkg-called"
exit 1
EOF
    chmod +x "${pkg}"
  }

  It 'resolves the build-recorded Python without a visible package database'
    setup
    suffix=311
    install_wrapper
    When run "${wrapper}" --print-interpreter
    The status should be success
    The output should equal "${bindir}/python3.11"
    The stderr should equal ''
    The path "${work}/pkg-called" should not be exist
    cleanup
  End

  It 'executes the build-recorded interpreter and preserves arguments'
    setup
    suffix=311
    install_wrapper
    When run "${wrapper}" 'a b' '$(touch should-not-run)' '*.txt'
    The status should be success
    The contents of file "${marker}" should equal "$(printf '<a b>\n<$(touch should-not-run)>\n<*.txt>\n')"
    The path "${work}/pkg-called" should not be exist
    cleanup
  End

  # What the variables name: a Python and a pkg that say so when they run.
  other_programs() {
    mkdir -p "${work}/other"
    printf '#!/bin/sh\ntouch "%s"\n' "${work}/other-python" > "${work}/other/python3.11"
    printf '#!/bin/sh\ntouch "%s"\n' "${work}/other-pkg" > "${work}/other/pkg"
    chmod +x "${work}/other/python3.11" "${work}/other/pkg"
  }

  It 'uses its own Python folder and pkg when the calling shell has variables for them (#6237)'
    setup
    other_programs
    cat > "${pkg}" <<'EOF'
#!/bin/sh
if [ "$2" = '-g' ]; then echo 'pfSense-pkg-pfBlockerNG'; else echo 'python311'; fi
EOF
    chmod +x "${pkg}"
    When run env PFB_PYTHON_DIR="${work}/other" PFB_PKG_BIN="${work}/other/pkg" "${wrapper}" one two three
    The status should be success
    The contents of file "${marker}" should equal "$(printf '<one>\n<two>\n<three>\n')"
    The path "${work}/other-python" should not be exist
    The path "${work}/other-pkg" should not be exist
    cleanup
  End

  It 'keeps the dependency test seam authoritative after substitution'
    setup
    suffix=312
    install_wrapper
    deps=python311
    When call run_print
    The status should be success
    The output should equal "${bindir}/python3.11"
    cleanup
  End

  It 'fails closed for an invalid recorded dependency instead of querying pkg'
    setup
    suffix=broken
    install_wrapper
    When run "${wrapper}" --print-interpreter
    The status should equal 127
    The stderr should include 'expected exactly one pyNN/pythonNN dependency'
    The path "${work}/pkg-called" should not be exist
    cleanup
  End

  It 'requires the build-recorded interpreter to be executable when printing it'
    setup
    suffix=312
    install_wrapper
    When run "${wrapper}" --print-interpreter
    The status should equal 127
    The output should equal ''
    The stderr should include "interpreter is not executable (expected ${bindir}/python3.12)"
    The path "${work}/pkg-called" should not be exist
    cleanup
  End

  It 'requires the build-recorded interpreter to be executable when running it'
    setup
    suffix=312
    install_wrapper
    When run "${wrapper}" 'a b'
    The status should equal 127
    The output should equal ''
    The stderr should include "interpreter is not executable (expected ${bindir}/python3.12)"
    The path "${work}/pkg-called" should not be exist
    cleanup
  End

  It 'distinguishes an unavailable interpreter from a validator rejection'
    setup
    deps=python312
    When call run_args
    The status should equal 127
    The stderr should include 'interpreter is not executable'
    cleanup
  End
End
