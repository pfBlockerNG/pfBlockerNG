# shellcheck shell=sh
# scripts/staticcheck.sh runs the installed staticcheck when it is the pinned version, and else fetches that version.

Describe 'staticcheck.sh'
  setup() {
    workdir=$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/staticcheck.XXXXXX")
    printf '#!/bin/sh\necho "go $*"\nexit 4\n' > "$workdir/go"
    chmod +x "$workdir/go"
  }
  cleanup() { rm -rf "$workdir"; }
  Before 'setup'
  After 'cleanup'
  installed() {
    # shellcheck disable=SC2016
    printf '#!/bin/sh\n[ "$1" != -version ] || { echo "staticcheck 2026.2.2 (%s)"; exit 0; }\necho "installed $*"\nexit 3\n' "$1" > "$workdir/staticcheck"
    chmod +x "$workdir/staticcheck"
  }
  pinned=$(sed -n 's/^version=v//p' "$SHELLSPEC_PROJECT_ROOT/scripts/staticcheck.sh")
  check() { PATH="$workdir:/usr/bin:/bin" sh "$SHELLSPEC_PROJECT_ROOT/scripts/staticcheck.sh"; }

  It 'runs the installed one when it is the pinned version, with its status'
    installed "$pinned"
    When call check
    The status should equal 3
    The output should equal 'installed ./...'
  End

  It 'fetches the pinned version when another one is installed'
    installed 0.0.1
    When call check
    The status should equal 4
    The output should equal "go run honnef.co/go/tools/cmd/staticcheck@v$pinned ./..."
  End

  It 'fetches it when none is installed'
    When call check
    The status should equal 4
    The output should equal "go run honnef.co/go/tools/cmd/staticcheck@v$pinned ./..."
  End
End
