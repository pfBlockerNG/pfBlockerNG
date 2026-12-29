#!/usr/bin/env shellspec
# shellcheck shell=sh
# issue #4779: go test runs the packages that open loopback ports through private-net.sh, each in a network of its own.
Describe 'scripts/agent/private-net.sh'
  setup() {
    workdir=$(mktemp -d "${SHELLSPEC_TMPBASE:?}/private-net.XXXXXX")
    calls=$workdir/calls
    mkdir "$workdir/bin"
    # shellcheck disable=SC2016 # the stub expands these
    printf '#!/bin/sh\nprintf "unshare %%s\\n" "$*" >> "%s"\nwhile [ "$1" != sh ]; do shift; done\nexec "$@"\n' "$calls" > "$workdir/bin/unshare"
    printf '#!/bin/sh\nprintf "ip %%s\\n" "$*" >> "%s"\n' "$calls" > "$workdir/bin/ip"
    # shellcheck disable=SC2016 # the stub expands these
    printf '#!/bin/sh\nprintf "setpriv\\n" >> "%s"\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n' "$calls" > "$workdir/bin/setpriv"
    for package in dns pfb_outpost dnslisten; do
      printf '#!/bin/sh\necho "ran $*"\nexit 3\n' > "$workdir/$package.test"
    done
    chmod +x "$workdir"/bin/* "$workdir"/*.test
  }
  cleanup() { rm -rf "$workdir"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  private_net() { PATH="$workdir/bin:$PATH" sh scripts/agent/private-net.sh "$workdir/$1.test" -test.run 'a b'; }

  Parameters
    dns
    pfb_outpost
    dnslisten
  End
  It "gives $1's tests a network of their own, with loopback up and no privileges left"
    When call private_net "$1"
    The status should equal 3
    The output should equal 'ran -test.run a b'
    The contents of file "$calls" should include '--net'
    The contents of file "$calls" should include 'ip link set lo up'
    The contents of file "$calls" should include 'setpriv'
  End
End

Describe 'scripts/agent/private-net.sh with pfb_core'
  setup() {
    workdir=$(mktemp -d "${SHELLSPEC_TMPBASE:?}/private-net.XXXXXX")
    mkdir "$workdir/bin"
    # shellcheck disable=SC2016 # the stub expands these
    printf '#!/bin/sh\nwhile [ "$1" != sh ]; do shift; done\nPRIVATE=yes exec "$@"\n' > "$workdir/bin/unshare"
    printf '#!/bin/sh\n' > "$workdir/bin/ip"
    # shellcheck disable=SC2016 # the stub expands these
    printf '#!/bin/sh\nwhile [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n' > "$workdir/bin/setpriv"
    # shellcheck disable=SC2016 # the stub expands these
    printf '#!/bin/sh\necho "private=${PRIVATE:-no} $1 $2"\n[ "$1" != "$FAILS" ]\n' > "$workdir/pfb_core.test"
    chmod +x "$workdir"/bin/* "$workdir"/*.test
  }
  cleanup() { rm -rf "$workdir"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  private_net() { FAILS=$1 PATH="$workdir/bin:$PATH" sh scripts/agent/private-net.sh "$workdir/pfb_core.test"; }

  It 'runs the tests that need another group outside, and all others in a network of their own'
    When call private_net ''
    The status should equal 0
    The line 1 of output should start with 'private=no -test.run ^(TestSocketGroup'
    The line 2 of output should start with 'private=yes -test.skip ^(TestSocketGroup'
    The lines of output should equal 2
  End

  Parameters
    outside -test.run
    inside -test.skip
  End
  It "fails when the tests $1 fail"
    When call private_net "$2"
    The status should equal 1
    The output should include "$2"
  End
End

Describe 'scripts/agent/private-net.sh in place'
  setup() {
    workdir=$(mktemp -d "${SHELLSPEC_TMPBASE:?}/private-net.XXXXXX")
    mkdir "$workdir/bin"
    printf '#!/bin/sh\nexit 1\n' > "$workdir/bin/unshare"
    for package in pfb_core unboundacl; do
      printf '#!/bin/sh\necho "ran $*"\nexit 3\n' > "$workdir/$package.test"
    done
    chmod +x "$workdir"/bin/* "$workdir"/*.test
  }
  cleanup() { rm -rf "$workdir"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  private_net() { PATH="$workdir/bin:$PATH" sh scripts/agent/private-net.sh "$workdir/$1.test" -test.run 'a b'; }

  Parameters
    pfb_core   # where no namespace can be made, as in a container
    unboundacl # its Unbound is on the host's network
  End
  It "runs $1's tests as they are"
    When call private_net "$1"
    The status should equal 3
    The output should equal 'ran -test.run a b'
  End
End
