#!/bin/sh
# go test -exec: the tests of the packages below start servers on a loopback port that they picked before. Each package's test binary
# gets a network namespace of its own, so that no other program on this machine can take that port in between (#4779).
# unshare and setpriv exec in place: go test's signals reach the binary. A machine that allows no user namespace runs it as it is, as
# CI does in its containers. The other packages stay out: in the namespace, root's files seem to belong to nobody.
case "$1" in
*/pfb_core.test | */dns.test | */pfb_outpost.test | */dnslisten.test) ;;
*) exec "$@" ;;
esac
in_private_net() { exec unshare --user --map-current-user --keep-caps --net sh -c 'ip link set lo up && exec "$@"' sh "$@"; }
if (in_private_net true) 2>/dev/null; then
	in_private_net setpriv --inh-caps=-all --ambient-caps=-all -- "$@"
fi
exec "$@"
