# shellcheck shell=sh
# scripts/govulncheck-scan.sh: the reachable-vulnerability scan of the Go module in the current directory, for the
# platforms the package ships (FreeBSD amd64 and arm64, CGO off), not the host's: a call that exists only in the FreeBSD
# build must fail it. A stub govulncheck records what it was asked and with which target.

Describe 'govulncheck-scan.sh'
  setup() {
    workdir=$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/vulnscan.XXXXXX")
    mkdir "$workdir/bin" "$workdir/module"
    calls=$workdir/calls
  }
  cleanup() { rm -rf "$workdir"; }
  Before 'setup'
  After 'cleanup'

  # stub_govulncheck [ARCH_THAT_FINDS STATUS]: govulncheck exits STATUS for that GOARCH, 0 otherwise.
  stub_govulncheck() {
    printf '#!/bin/sh\nprintf "%%s|%%s|%%s|%%s|%%s\\n" "$*" "${CGO_ENABLED-}" "${GOOS-}" "${GOARCH-}" "$(pwd)" >> "%s"\n[ "${GOARCH-}" != "%s" ] || exit %s\n' \
      "$calls" "${1-none}" "${2-0}" > "$workdir/bin/govulncheck"
    chmod +x "$workdir/bin/govulncheck"
  }
  scan() { (cd "$workdir/module" && PATH="$workdir/bin:$PATH" sh "$SHELLSPEC_PROJECT_ROOT/scripts/govulncheck-scan.sh"); }

  It 'scans the module once for each shipped FreeBSD architecture, against vuln.go.dev'
    stub_govulncheck
    unset VULNDB
    When call scan
    The status should be success
    The contents of file "$calls" should equal "-db https://vuln.go.dev ./...|0|freebsd|amd64|$workdir/module
-db https://vuln.go.dev ./...|0|freebsd|arm64|$workdir/module"
  End

  It 'fails with govulncheck'"'"'s 3 when only the arm64 build reaches a vulnerable call, after scanning both'
    stub_govulncheck arm64 3
    When call scan
    The status should equal 3
    The lines of contents of file "$calls" should equal 2
  End

  It 'keeps the first failure when both builds fail differently'
    printf '#!/bin/sh\nprintf "%%s\\n" "$GOARCH" >> "%s"\n[ "$GOARCH" = amd64 ] && exit 3\nexit 1\n' "$calls" > "$workdir/bin/govulncheck"
    chmod +x "$workdir/bin/govulncheck"
    When call scan
    The status should equal 3
    The contents of file "$calls" should equal 'amd64
arm64'
  End

  It 'scans the database VULNDB names'
    stub_govulncheck
    scan_fixture() { VULNDB=file:///fixture/db scan; }
    When call scan_fixture
    The status should be success
    The contents of file "$calls" should include '-db file:///fixture/db ./...|0|freebsd|amd64'
  End

  It 'fails when govulncheck is missing'
    no_scanner() { (cd "$workdir/module" && PATH="$workdir/bin:/usr/bin:/bin" sh "$SHELLSPEC_PROJECT_ROOT/scripts/govulncheck-scan.sh"); }
    When call no_scanner
    The status should be failure
    The stderr should include 'govulncheck'
  End
End
