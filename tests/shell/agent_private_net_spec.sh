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
    for package in pfb_core dns pfb_outpost dnslisten unboundacl; do
      printf '#!/bin/sh\necho "ran $*"\nexit 3\n' > "$workdir/$package.test"
    done
    chmod +x "$workdir"/bin/* "$workdir"/*.test
  }
  cleanup() { rm -rf "$workdir"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  private_net() { PATH="$workdir/bin:$PATH" sh scripts/agent/private-net.sh "$workdir/$1.test" -test.run 'a b'; }

  Parameters
    pfb_core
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
