#!/bin/sh
# scenario.sh -- runs INSIDE the oracle container (see run.sh). One real removal with the FreeBSD pkg, the pinned pfSense core
# in front of the shipped hook, a real Unbound and the real DNS proxy:
#   1. pfB-DNS serves (module mode: blocked.example is answered with the DNSBL VIP, probe.example is forwarded);
#   2. `pkg delete` while another save holds the config lock until the Resolver restore gives up: the removal aborts (exit
#      3 inside pkg's DEINSTALL script; pkg exits 0 and leaves the package installed);
#   3. what is left: is the proxy answering, is the package still registered, does a retry remove it.
# ORACLE_EXPECT=recovered (the fixed code) or broken (the base: the defect reproduces); the exit status says whether it held.
# exit status: 0 PASS; 1 product FAIL (a check failed, or the broken defect did not reproduce); 8 STUCK/ENVIRONMENT (a watchdog
# expired); 9 harness fault (the pgrep stand-in's self-check, the package build). run.sh returns it unchanged.
# ORACLE_DELETE_CAP=S shortens each pkg delete's cap (1 to 180 s); it cannot lengthen the 180 s default.
holder=
unbound_pid=
# Every wait observes an event and gives up at a real deadline: AWAIT_CAP seconds of monotonic time, checked between probes (a
# probe can add its own timeout: 2 s for a silent port). Expiry is an environment stall: STUCK/ENVIRONMENT, never a product verdict.
AWAIT_CAP=60
stuck() { note "STUCK/ENVIRONMENT: $*"; exit 8; }
# Centiseconds of monotonic time from a /proc/uptime value ("SS.CC"), with no leading zeros: dash reads "008" in arithmetic as an
# invalid octal number, and await() does arithmetic on the result.
cs_of() {
	n=${1%.*}${1#*.}
	z=${n%%[!0]*}
	n=${n#"$z"}
	printf '%s' "${n:-0}"
}
now_cs() { cs_of "$(cut -d' ' -f1 /proc/uptime)"; }
await() { # description, command...: poll the command until it succeeds, within AWAIT_CAP seconds
	desc=$1; shift
	deadline=$(( $(now_cs) + AWAIT_CAP * 100 ))
	until "$@"; do
		[ "$(now_cs)" -lt "$deadline" ] || stuck "$desc was not observed within $AWAIT_CAP s"
		sleep 0.2
	done
}
# The proxy the scenario started (probe.php start) is stopped by its recorded pids, the supervisor first (pfblockerng.inc:3572-3573):
# a supervisor that outlives its child would be left to restart it. Each pid gets TERM, then KILL if it is still alive after 7 s of
# monotonic time. The EXIT trap runs this on every exit, so a STUCK before the removal leaves no proxy behind.
# A pid is signalled only while its command line is the proxy's: a stale pidfile may name a reused pid (pfblockerng.inc:4591-4592).
# The patterns are the product's $proxyArgs (pfblockerng.inc:4489) with PFB_DNS_PROXY_DIR (:3619) spelled out.
proxy_pid() { # pid: succeeds while ps shows the pid running the proxy's command line
	case "$(/bin/ps -ww -o args= -p "$1" 2>/dev/null)" in
		*pfb_dns_proxy*|/usr/local/pkg/pfblockerng/dns_proxy/bin/freebsd-*/pfb-dns*) return 0 ;;
	esac
	return 1
}
proxy_stop() {
	for f in /var/run/pfb_dns_proxy_daemon.pid /var/run/pfb_dns_proxy.pid; do
		p=$(cat "$f" 2>/dev/null) || continue
		case "$p" in ''|*[!0-9]*) continue ;; esac
		proxy_pid "$p" || continue
		kill -TERM "$p" 2>/dev/null
		deadline=$(( $(now_cs) + 700 ))
		while proxy_pid "$p" && [ "$(now_cs)" -lt "$deadline" ]; do sleep 0.2; done
		if proxy_pid "$p"; then kill -KILL "$p" 2>/dev/null; fi
	done
}
cleanup() {
	if [ -n "$holder" ]; then kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null; fi
	proxy_stop
	if [ -n "$unbound_pid" ]; then kill "$unbound_pid" 2>/dev/null; wait "$unbound_pid" 2>/dev/null; fi
}
trap cleanup EXIT
set -u
label=${1:-lock}
expect=${ORACLE_EXPECT:-recovered}
# The cap a pkg delete may run for. ORACLE_DELETE_CAP can only shorten it: a whole number of seconds from 1 to 180 is used, and
# anything else (unset, empty, 0, not a number, above 180) keeps 180.
delete_cap=180
case "${ORACLE_DELETE_CAP:-}" in
	''|*[!0-9]*) ;;
	*) if [ "${#ORACLE_DELETE_CAP}" -le 3 ] && [ "$ORACLE_DELETE_CAP" -ge 1 ] && [ "$ORACLE_DELETE_CAP" -lt "$delete_cap" ]; then delete_cap=$ORACLE_DELETE_CAP; fi ;;
esac
out=/results/$label
mkdir -p "$out"
export RACE_DIR=/sandbox/state ORACLE_REPO=/repo CORE_DIR=/core CORE_LABEL=${CORE_LABEL:-master}
export PFB_PYTHON_DEPENDENCIES=py313 PFB_PYTHON_DIR=/opt/pybin PYTHONDONTWRITEBYTECODE=1
fail=0
note() { printf '%s\n' "$*" | tee -a "$out/summary.txt"; }
check() { # description, command...
	desc=$1; shift
	if "$@"; then note "  ok    $desc"; else note "  FAIL  $desc"; fail=$((fail + 1)); fi
}
dns() { python3 /oracle/q.py 127.0.0.1 "$1"; }
state() { php -f /oracle/probe.php state 2>/dev/null | tail -1; }
has() { printf '%s' "$1" | grep -q -- "$2"; }
unbound_up() { grep -q "start of service" /tmp/unbound.log 2>/dev/null; }
answered() { case "$(dns "$1")" in ANSWERED*) ;; *) return 1 ;; esac; }
absent() { case "$(dns probe.example.)" in *ConnectionRefusedError*) ;; *) return 1 ;; esac; }
holder_settled() { [ -f "$RACE_DIR/holder.ready" ] || [ -f "$RACE_DIR/holder.failed" ]; }

rm -rf /usr/local/pkg && ln -s /repo/src/usr/local/pkg /usr/local/pkg
mkdir -p /var/log/pfblockerng /var/unbound && chown unbound /var/log/pfblockerng /var/unbound
rm -rf "$RACE_DIR" && mkdir -p "$RACE_DIR"
cat > /tmp/unbound.conf <<C
server:
    username: ""
    chroot: ""
    directory: "/tmp"
    pidfile: "/tmp/unbound.pid"
    do-ip6: no
    port: 5354
    interface: 127.0.0.1@5353
    proxy-protocol-port: 5353
    access-control: 127.0.0.0/8 allow
    use-syslog: no
    local-zone: "example." transparent
    local-data: "probe.example. 60 IN A 192.0.2.7"
C
unbound -d -c /tmp/unbound.conf >/tmp/unbound.log 2>&1 &
unbound_pid=$!
await "Unbound starts serving (its start-of-service line)" unbound_up

note "== $label: core $CORE_LABEL, pkg $(/work/prefix/sbin/pkg --version), repo ${ORACLE_REV:-unknown}, delete cap ${delete_cap} s"
php -f /oracle/probe.php seed 2>&1 | grep -v "Warning\|Deprecated" | tail -1 > "$out/seed.txt"
php -f /oracle/probe.php start 2>&1 | grep -v "Warning\|Deprecated" | tail -1 > "$out/start.txt"
await "pfB-DNS answers probe.example. before the removal" answered probe.example.
before_ok=$(dns probe.example.); before_blocked=$(dns blocked.example.)
note "before: probe.example. -> $before_ok | blocked.example. -> $before_blocked"
check "pfB-DNS answers before the removal" has "$before_ok" "ANSWERED rcode=0 answers=1 last4=192.0.2.7"
check "and blocks a listed name with the DNSBL VIP" has "$before_blocked" "last4=10.10.10.1"
# The stand-in for the r272 core's liveness test (shims/pgrep): a live pid answers 0, a reaped one 1. Checked here, so a broken
# stand-in fails the run instead of reading as a proxy that is not running.
sh -c 'exit 0' & reaped=$!; wait "$reaped"
echo $$ > "$RACE_DIR/live.pid"; echo "$reaped" > "$RACE_DIR/dead.pid"
pid_rc() { /bin/pgrep -qnF "$1" >/dev/null 2>&1; echo $?; }
harness_fail=$fail
check "pid-file liveness answers 0 for a live pid (r272 isvalidpid)" test "$(pid_rc "$RACE_DIR/live.pid")" = 0
check "and 1 for a reaped pid" test "$(pid_rc "$RACE_DIR/dead.pid")" = 1
# A failed stand-in is a fault in the harness, not a verdict on the product: report it as such and run no removal.
if [ "$fail" -gt "$harness_fail" ]; then
	note "== $label: FAIL ($((fail - harness_fail))): the pgrep stand-in failed its own self-check (a harness fault; no removal was run)"
	exit 9
fi

# The real package manager and a package whose scripts are what pfSense's package builder ships: rc.packages DEINSTALL / POST-DEINSTALL.
P=/sandbox/pkg
OPTS="-o ABI=FreeBSD:15:amd64 -o OSVERSION=1500000 -o IGNORE_OSVERSION=yes -o REPOS_DIR=/nonexistent -o PKG_DBDIR=$P/db -o PKG_CACHEDIR=$P/cache -o ASSUME_ALWAYS_YES=yes"
PKG=/work/prefix/sbin/pkg
rm -rf $P && mkdir -p $P/stage/usr/local/share/pfblockerng-oracle $P/meta $P/out $P/root
echo runtime > $P/stage/usr/local/share/pfblockerng-oracle/runtime.txt
echo share/pfblockerng-oracle/runtime.txt > $P/plist
cat > $P/meta/+MANIFEST <<M
name: "pfSense-pkg-pfBlockerNG-devel"
version: "1.0"
origin: "net/pfSense-pkg-pfBlockerNG-devel"
comment: "oracle"
maintainer: "oracle@example.org"
www: "http://example.org"
prefix: "/usr/local"
desc: "oracle"
M
for script in DEINSTALL POST-DEINSTALL; do
	# pfSense's package scripts name the package themselves (pkg does not pass its name in $1): rc.packages NAME PHASE
	printf '#!/bin/sh\ncase "${2}" in DEINSTALL|POST-DEINSTALL) php -f /oracle/probe.php rc_packages pfSense-pkg-pfBlockerNG-devel "${2}" ;; esac\n' > "$P/meta/+$script"
done
$PKG $OPTS create -m $P/meta -r $P/stage -p $P/plist -o $P/out > "$out/create.log" 2>&1 && $PKG $OPTS -r $P/root add $P/out/*.pkg > "$out/add.log" 2>&1 || { note "package build failed"; cat "$out/create.log" "$out/add.log"; exit 9; }
installed() { $PKG $OPTS -r $P/root info -q 2>/dev/null | tr '\n' ' '; }
# pkg delete is a bounded wait too: expiry kills the removal with its process group (the DEINSTALL scripts too) and is a STUCK stall.
# timeout exits 124 on expiry, or 137 when it had to KILL.
delete_pkg() { # output file
	timeout -k 10 "$delete_cap" $PKG $OPTS -r $P/root delete -y pfSense-pkg-pfBlockerNG-devel > "$1" 2>&1
	rc=$?
	case $rc in 124 | 137) stuck "pkg delete did not return within $delete_cap s" ;; esac
	return "$rc"
}
check "the package is installed" has "$(installed)" pfSense-pkg-pfBlockerNG-devel

note "-- removal 1: another save holds the config lock until the removal's Resolver restore gives up"
# The holder takes the package's config lock file ({$g['varrun_path']}/pfb_dns_config.lock; probe.php points varrun_path at
# $RACE_DIR) and lets go once the removal says it stopped (its recovery announces itself after the Resolver restore gave up on
# the lock, before it waits for the lock again), so the service registration that follows can take the lock, as it can on the
# appliance once the save ends.
DELETE_OUT="$out/delete1.out" php -r '$d = getenv("RACE_DIR"); $o = getenv("DELETE_OUT"); register_shutdown_function(function () use ($d) { if (!file_exists("$d/holder.ready")) { touch("$d/holder.failed"); } }); $k = fopen("$d/pfb_dns_config.lock", "c"); flock($k, LOCK_EX) or exit(1); touch("$d/holder.ready"); for ($i = 0; strpos((string) @file_get_contents($o), "pfBlockerNG removal stopped:") === FALSE && !file_exists("$d/holder.go") && $i < 1800; $i++) { usleep(100000); }' &
holder=$!
await "the lock holder took pfb_dns_config" holder_settled
[ -f "$RACE_DIR/holder.ready" ] || stuck "the lock holder could not take pfb_dns_config"
delete_pkg "$out/delete1.out"; rc1=$?
touch "$RACE_DIR/holder.go"
wait "$holder"; holder=
note "pkg delete exit status: $rc1; installed after: [$(installed)]"
if [ "$expect" = recovered ]; then
	s1=$(state); note "state: $s1"
	# What probe.php reports once pkg delete has returned and the holder has ended, read once; nothing waits before it. Services not
	# registered again, or a proxy not running, FAIL here; the readiness waits below run only once both hold.
	gate_before=$fail
	check "the three services are registered again" has "$s1" '"registered_services":\["pfb_dnsbl","pfb_dns_proxy","pfb_filter"\]'
	check "the proxy is running after the aborted removal" has "$s1" '"proxy_running":true'
	if [ "$fail" -gt "$gate_before" ]; then
		note "== $label: FAIL ($((fail - gate_before))): after the aborted removal probe.php does not report pfB-DNS registered and running; readiness waits not run"
		sed 's/^/  | /' "$out/delete1.out" | tail -12
		exit 1
	fi
	await "pfB-DNS answers probe.example. after the aborted removal" answered probe.example.
	await "pfB-DNS answers blocked.example. after the aborted removal" answered blocked.example.
else
	# In this scenario the proxy's stop has finished when pkg delete returns: stop_service() runs the proxy's rc stop with mwexec(),
	# which waits (master.service-utils.inc:136; master.util.inc mwexec), and that stop returns once no proxy pid is alive
	# (src/usr/local/pkg/pfblockerng/pfblockerng.inc:4611), or after KILL and a give-up at 7 s (:4619-4622). The hook runs after the
	# stop (master.pkg-utils.inc:1035; the hook at :1097). A proxy the removal starts again is not a stop: the recovery's restart waits
	# for READY before pkg delete returns (pfblockerng.inc:5022-5023). So one read decides: a live answer is a proxy the recovery
	# restarted, or a survivor of that give-up. The FAIL lists the live processes.
	first=$(dns probe.example.)
	case "$first" in
		ANSWERED*)
			fail=$((fail + 1))
			note "  FAIL  defect did not reproduce: proxy answers after the aborted removal ($first)"
			note "== $label: FAIL ($fail): defect did not reproduce: proxy answers after the aborted removal"
			sed 's/^/  | /' "$out/delete1.out" | tail -12
			note "  live pfBlockerNG processes after the removal (a restart, or a survivor of a stop that gave up):"
			ps -eo pid,args | grep "[p]fb" | sed 's/^/  | /' | tee -a "$out/summary.txt"
			exit 1 ;;
	esac
	await "the proxy's port refuses once it is stopped (the stop is undecided until then)" absent
	s1=$(state); note "state: $s1"
fi
after_ok=$(dns probe.example.); after_blocked=$(dns blocked.example.)
note "after the aborted removal: probe.example. -> $after_ok | blocked.example. -> $after_blocked"
sed 's/^/  | /' "$out/delete1.out" | tail -12

if [ "$expect" = recovered ]; then
	check "pkg leaves the package installed (the hook exited 3)" has "$(installed)" pfSense-pkg-pfBlockerNG-devel
	check "pfB-DNS still answers a forwarded name" has "$after_ok" "ANSWERED rcode=0 answers=1 last4=192.0.2.7"
	check "and still blocks the listed name with the DNSBL VIP" has "$after_blocked" "last4=10.10.10.1"
	check "and the menu entry" has "$s1" 'Firewall:pfBlockerNG'
	check "the proxy runs in module mode" has "$s1" '"rc_no_module":false'
	check "the module's manifest is kept" has "$s1" '"manifest":true'
	check "the Resolver is still moved, the snapshot kept" has "$s1" '"snapshot":true'
else
	check "the defect reproduces: the proxy does not answer" has "$after_ok" "NO ANSWER"
	check "and nothing is registered" has "$s1" '"registered_services":\[\]'
	check "and the DNSBL manifest the proxy loads from is gone" has "$s1" '"manifest":false'
fi

note "-- removal 2 (retry): the lock is free"
delete_pkg "$out/delete2.out"; rc2=$?
note "pkg delete exit status: $rc2; installed after: [$(installed)]"
s2=$(state); note "state: $s2"
sed 's/^/  | /' "$out/delete2.out" | tail -8
if [ "$expect" = recovered ]; then
	check "the retry removes the package" test -z "$(installed)"
	check "the Resolver is restored and the snapshot cleared" has "$s2" '"snapshot":false'
	check "the proxy is stopped" has "$s2" '"proxy_running":false'
else
	check "the base's retry removes the package only because nothing serves the Resolver any more (the outage is the defect)" test -z "$(installed)"
fi
note "== $label: $([ $fail -eq 0 ] && echo PASS || echo "FAIL ($fail)") (expect=$expect)"
if [ "$fail" -eq 0 ]; then exit 0; fi
exit 1
