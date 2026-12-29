#!/bin/sh
# go test -exec: the tests of the packages below start servers on a loopback port that they picked before. Each package's test binary
# gets a network namespace of its own, so that no other program on this machine can take that port in between (#4779).
# unshare and setpriv exec in place: go test's signals reach the binary. Root, whose tests give files to other users, and a machine
# that allows no user namespace run it as it is, as CI does in its containers. The other packages stay out: in the namespace, root's
# files seem to belong to nobody.
case "$1" in
*/pfb_core.test | */dns.test | */pfb_outpost.test | */dnslisten.test) ;;
*) exec "$@" ;;
esac
in_private_net() { exec unshare --user --map-current-user --keep-caps --net sh -c 'ip link set lo up && exec "$@"' sh "$@"; }
if [ "$(id -u)" -eq 0 ] || ! (in_private_net true) 2>/dev/null; then exec "$@"; fi
case "$1" in
*/pfb_core.test)
	# These give a socket to another group of the user's, and the namespace knows the main one only. They open no port, and take
	# a moment: a signal to this script alone does not reach them. Their -test.run and -test.skip replace a caller's.
	groups='^(TestSocketGroupLetsItsMembersReachTheSocket|TestTheSPOASocketsGroupReachesItAndNotTheAPI)$'
	"$@" -test.run "$groups" || exit
	set -- "$@" -test.skip "$groups"
	;;
esac
in_private_net setpriv --inh-caps=-all --ambient-caps=-all -- "$@"
