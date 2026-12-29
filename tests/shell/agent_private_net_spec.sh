#!/usr/bin/env shellspec
# shellcheck shell=sh
# issue #4779: go test runs the packages that open loopback ports through private-net.sh, each in a network of its own. unshare, ip,
# setpriv and id are stubs: a CI container allows no namespace.
Describe 'scripts/agent/private-net.sh'
  groups='^(TestSocketGroupLetsItsMembersReachTheSocket|TestTheSPOASocketsGroupReachesItAndNotTheAPI)$'

  # shellcheck disable=SC2016 # the stubs expand these
  setup() {
    workdir=$(mktemp -d "${SHELLSPEC_TMPBASE:?}/private-net.XXXXXX") || return
    mkdir "$workdir/bin"
    printf '#!/bin/sh\necho "${USER_ID:-1000}"\n' > "$workdir/bin/id"
    printf '#!/bin/sh\n[ -z "$NO_NAMESPACE" ] || exit 1\n[ "$1 $2 $3 $4" = "--user --map-current-user --keep-caps --net" ] || exit 9\nshift 4\nPRIVATE=yes exec "$@"\n' > "$workdir/bin/unshare"
    printf '#!/bin/sh\n[ "$*" = "link set lo up" ]\n' > "$workdir/bin/ip"
    printf '#!/bin/sh\n[ "$1 $2 $3" = "--inh-caps=-all --ambient-caps=-all --" ] || exit 9\nshift 3\nCAPS=dropped exec "$@"\n' > "$workdir/bin/setpriv"
    for package in pfb_core dns pfb_outpost dnslisten unboundacl; do
      printf '#!/bin/sh\nprintf "%%s" "private=${PRIVATE:-no} caps=${CAPS:-kept}"\nprintf " <%%s>" "$@"\necho\ncase "$*" in *"$FAILS"*) exit 3 ;; esac\n' > "$workdir/$package.test"
    done
    chmod +x "$workdir"/bin/* "$workdir"/*.test
  }
  cleanup() { rm -rf "$workdir"; }
  BeforeEach 'setup'
  AfterEach 'cleanup'
  # private_net PACKAGE FAILS: the test binary exits 3 when FAILS is among its arguments.
  private_net() { FAILS=$2 PATH="$workdir/bin:$PATH" sh scripts/agent/private-net.sh "$workdir/$1.test" 'a  b'; }
  as_root() { USER_ID=0 private_net "$@"; }
  without_namespaces() { NO_NAMESPACE=yes private_net "$@"; }

  Describe 'a network of its own'
    Parameters
      dns
      pfb_outpost
      dnslisten
    End
    It "gives $1's tests one, with loopback up and no capabilities, and passes their status on"
      When call private_net "$1" 'a  b'
      The status should equal 3
      The output should equal 'private=yes caps=dropped <a  b>'
    End
  End

  It "runs pfb_core's tests that need another group outside, and all others in a network of their own"
    When call private_net pfb_core none
    The status should equal 0
    The line 1 of output should equal "private=no caps=kept <a  b> <-test.run> <$groups>"
    The line 2 of output should equal "private=yes caps=dropped <a  b> <-test.skip> <$groups>"
    The lines of output should equal 2
  End

  Describe 'a failure of pfb_core'
    Parameters
      outside -test.run
      inside -test.skip
    End
    It "passes on that of the tests $1"
      When call private_net pfb_core "$2"
      The status should equal 3
      The output should include "$2"
    End
  End

  Describe 'the tests as they are'
    Parameters
      private_net unboundacl # its Unbound is on the host's network
      as_root pfb_core
      without_namespaces pfb_core
    End
    It "runs them so: $1 $2"
      When call "$1" "$2" 'a  b'
      The status should equal 3
      The output should equal 'private=no caps=kept <a  b>'
    End
  End
End
