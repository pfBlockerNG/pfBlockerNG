#shellcheck shell=sh
# The pMax follow-up over Updates run in the order of the IP update: for each list whose feed changed (or every list
# on a Force Reload), the download writes the new rows to the live deny file and the snapshot; then the recompute,
# the IPv6 recompute with De-Duplication on, the pMax follow-up, Suppression on every list and the placeholder of the
# closing step. The deny lists and the masterfile after each Update are compared with the same Update from an empty
# state. Addresses: RFC 5737.

# shellcheck disable=SC2034,SC2329  # variables the sourced pfblockerng.sh reads; stand-ins called by it
pa_setup() {
	unset -f mv cp comm rm 2>/dev/null
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pmaxapply.XXXXXX")"
	pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; pfbmatchgen="${work}/gen/"; tmpdir="${work}/tmp"
	mkdir -p "$pfbdeny" "$pfbsnap" "$pfbmatchgen" "$tmpdir" "${work}/feeds"
	masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"
	pfbcustomlists="${work}/customlists"; true > "$pfbcustomlists"
	pfbsuppression="${work}/suppression.txt"; true > "$pfbsuppression"
	tempfile="${tmpdir}/t1"; tempfile2="${tmpdir}/t2"; dupfile="${tmpdir}/t3"; dedupfile="${tmpdir}/t4"; addfile="${tmpdir}/t5"
	ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'; now='now'; dedup="${PA_DEDUP:-off}"
	pathaggregate="$(pa_real_iprange)"
	pathgrepcidr="${work}/grepcidr"; pa_grepcidr_stub "$pathgrepcidr"
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
	PA_FAIL=''; PA_STOP=''
}
pa_cleanup() { rm -rf "$work"; }

# The real iprange (Suppression needs its CIDR arithmetic): spec_helper puts a stand-in ahead of it on PATH.
pa_real_iprange() { ( PATH="$(printf '%s\n' "${PATH}" | sed "s#${PFB_SHIMS}:##")"; command -v iprange 2>/dev/null ); }
# Skipped only off CI; CI installs iprange, so a missing one fails there.
pa_no_iprange() { [ -z "$(pa_real_iprange)" ] && [ -z "${CI:-}" ]; }

# grepcidr -vf stand-in for IPv4 (as in pfblockerng_recompute_spec.sh): prints the rows of $3 inside no row of $2.
pa_grepcidr_stub() {
	cat > "$1" <<'EOF'
#!/bin/sh
LC_ALL=C awk -v patfile="$2" '
function ip2int(ip,   a) { split(ip, a, "."); return (a[1]*16777216) + (a[2]*65536) + (a[3]*256) + a[4] }
function net(ipint, bits) { return int(ipint / (2 ^ (32 - bits))) }
BEGIN {
	while ((getline line < patfile) > 0) {
		if (line ~ /^[ \t]*$/) continue
		split(line, parts, "/"); n++
		pbits[n] = (parts[2] == "" ? 32 : parts[2]); pnet[n] = net(ip2int(parts[1]), pbits[n])
	}
}
n == 0 { next }
{
	split($0, tp, "/"); matched = 0
	for (i = 1; i <= n; i++) if (net(ip2int(tp[1]), pbits[i]) == pnet[i]) { matched = 1; break }
	if (!matched) { print; out++ }
}
END { if (n == 0 || !out) exit 1 }
' "$3"
EOF
	chmod +x "$1"
}

# pa_feed <list> <rows, space-separated>: the list's feed now gives these rows (the next Update downloads them).
pa_feed() { _n="$1"; shift; printf '%s\n' "$@" > "${work}/feeds/${_n}"; }
# pa_drop <list>: the list is removed, as the IP update removes one: its deny file and every state file of it.
pa_drop() {
	rm -f "${work}/feeds/$1" "${pfbdeny}$1.txt" "${pfbsnap}$1.snap" "${pfbsnap}$1.res" "${pfbsnap}$1.rec" "${pfbsnap}$1.counted"
}

# pa_update <pmax> [force]: one Update. A list whose feed differs from its snapshot (every list with 'force') gets
# the feed's rows in its live deny file and its snapshot, as the download does; lists are in name order. The
# recompute runs in dMax mode with the country excluded (dMax takes nothing) and gets the pMax follow-up value.
# PA_FAIL names a list whose result copy fails in this Update. PA_STOP stops the Update after the download
# ('php'), after the recompute ('rec'), or at the first move onto a deny list inside the pMax pass ('pmax').
pa_update() {
	_max="$1"; _force="${2:-}"
	true > "${work}/members"
	for _f in "${work}/feeds/"*; do
		[ -f "$_f" ] || continue
		_n="${_f##*/}"
		if [ -n "$_force" ] || ! cmp -s "$_f" "${pfbsnap}${_n}.snap"; then
			cp "$_f" "${pfbdeny}${_n}.txt"; cp "$_f" "${pfbsnap}${_n}.snap"
		fi
		printf '%s\n' "${pfbsnap}${_n}.snap" >> "${work}/members"
	done
	[ "${PA_STOP:-}" != 'php' ] || { PA_STOP=''; PA_FAIL=''; return 0; }
	if [ -n "${PA_FAIL}" ]; then
		cp() {
			for _d do :; done
			[ "${_d##*/}" = "${PA_FAIL}.res.new" ] && { echo "${PA_FAIL}" >> "${work}/copyfail"; return 1; }
			command cp "$@"
		}
	fi
	pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$dedup" dmax 5 US off block "$_max" > /dev/null 2>&1
	echo "$?" > "${work}/rc"
	unset -f cp; PA_FAIL=''
	if [ "$dedup" = 'on' ]; then
		printf '2001:db8::1\n' > "${pfbsnap}V_v6.snap"
		[ -f "${pfbdeny}V_v6.txt" ] || command cp "${pfbsnap}V_v6.snap" "${pfbdeny}V_v6.txt"
		printf '%s\n' "${pfbsnap}V_v6.snap" > "${work}/members6"
		pfb_recompute recompute v6 "${work}/members6" "${work}/counts6" on off 0 US off block 0 > /dev/null 2>&1
	fi
	[ "${PA_STOP:-}" != 'rec' ] || { PA_STOP=''; return 0; }
	if [ "$_max" != 0 ]; then
		(
			if [ "${PA_STOP:-}" = 'pmax' ]; then
				mv() { for _d do :; done; case "${_d}" in "${pfbdeny}"*.txt) echo x >> "${work}/stopped"; return 1 ;; esac; command mv "$@"; }
			fi
			rm -f "$dedupfile" "$addfile"; max="$_max"; count=0; countb=0; reputation_pmax
		) > /dev/null 2>&1
	fi
	[ "${PA_STOP:-}" != 'pmax' ] || { PA_STOP=''; return 0; }
	for _f in "${work}/feeds/"*; do
		[ -f "$_f" ] || continue
		( alias="${_f##*/}"; max="${pfbdeny%/}"; suppress ) > /dev/null 2>&1
	done
	# The closing step that follows a recompute gives an empty list the placeholder.
	emptyfiles
	return 0
}

# Every deny list, one line each with its rows sorted; with De-Duplication on, also the masterfile, sorted.
pa_dump() {
	for _f in "${pfbdeny}"*.txt; do
		[ -f "$_f" ] || continue
		printf '%s: %s\n' "${_f##*/}" "$(LC_ALL=C sort "$_f" | tr '\n' ' ' | sed 's/ *$//')"
	done
	[ "$dedup" = 'on' ] || return 0
	printf 'masterfile: %s\n' "$(LC_ALL=C sort "$masterfile" | tr '\n' ',' | sed 's/,*$//')"
}

# The same feeds and Suppression list from an empty state, one Update, dumped.
pa_fresh() {
	(
		_src="${work}"; _dd="$dedup"
		pa_setup; dedup="$_dd"
		command cp "${_src}/suppression.txt" "$pfbsuppression"; command cp "${_src}/customlists" "$pfbcustomlists"
		for _f in "${_src}/feeds/"*; do [ ! -f "$_f" ] || command cp "$_f" "${work}/feeds/"; done
		pa_update "$1" && pa_dump
		pa_cleanup
	)
}

# pa_pass <pmax> [force]: one Update, compared with a fresh run's; a difference is kept in ${work}/diffs.
pa_pass() {
	_fail="${PA_FAIL}"
	pa_update "$@"
	pa_dump > "${work}/got"
	pa_fresh "$1" > "${work}/want"
	cmp -s "${work}/got" "${work}/want" || {
		echo "after: pmax $* ${_fail:+(copy of ${_fail} fails)}"; diff "${work}/want" "${work}/got"
	} >> "${work}/diffs"
	return 0
}
pa_verdict() {
	if [ -s "${work}/diffs" ]; then head -20 "${work}/diffs"; else echo 'every pass matches a fresh run'; fi
}

# The rows of deny list $1 on one line, sorted.
pa_rows() { printf '%s\n' "$(LC_ALL=C sort "${pfbdeny}$1.txt" | tr '\n' ' ' | sed 's/ *$//')"; }

# pa_out <addr...>: those of $@ that no deny file holds. a.b.c.0/24 covers a.b.c.*. 'none' when every one is held.
pa_out() {
	_miss=''
	for _a do
		_p="${_a%.*}"; _ok=''
		for _f in "${pfbdeny}"*.txt; do
			[ -f "$_f" ] || continue
			if grep -qxF "${_a}" "$_f" || grep -qxF "${_p}.0/24" "$_f"; then _ok=1; break; fi
		done
		[ -n "${_ok}" ] || _miss="${_miss} ${_a}"
	done
	if [ -n "${_miss}" ]; then printf '%s\n' "${_miss# }"; else echo none; fi
}

# The delete of pmax.applied reports success and leaves the file (the last argument decides, as a stubbed rm).
pa_stub_record_rm() { rm() { for _d do :; done; [ "${_d##*/}" = 'pmax.applied' ] && return 0; command rm "$@"; }; }
# A move whose destination is pmax.applied fails and leaves the source.
pa_stub_record_mv() { mv() { for _d do :; done; [ "${_d##*/}" = 'pmax.applied' ] && return 1; command mv "$@"; }; }

# Six rows of 198.51.100.0/24 in two lists: over pMax 5, so A_v4 (first by name) gets the /24 and B_v4 loses its two.
pa_a6() { pa_feed A_v4 198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 "${1:-203.0.113.1}"; }
pa_b() { pa_feed B_v4 198.51.100.5 198.51.100.6 "${1:-203.0.113.2}"; }

Describe 'the pMax follow-up when the download rewrites the live file'
	BeforeAll 'pfb_source'
	Before 'pa_setup'
	After 'pa_cleanup'

	# A_v4 holds the /24 and its feed changes outside it: the group stays the same.
	pa_owner_changes() {
		pa_a6; pa_b; pa_pass 5
		pa_a6 203.0.113.7; pa_pass 5
		pa_rows A_v4; pa_rows B_v4
		pa_verdict
	}

	It 'keeps the /24 when the feed of the list holding it changes outside it'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_owner_changes
		The status should be success
		The line 1 of output should equal '198.51.100.0/24 203.0.113.7'
		The line 2 of output should equal '203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	# B_v4 lost its rows of the /24 and its feed changes outside it.
	pa_loser_changes() {
		pa_a6; pa_b; pa_pass 5
		pa_b 203.0.113.9; pa_pass 5
		pa_rows B_v4
		pa_verdict
	}

	It 'keeps the rows of the /24 out of a list that lost them when its feed changes outside it'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_loser_changes
		The status should be success
		The line 1 of output should equal '203.0.113.9'
		The line 2 of output should equal 'every pass matches a fresh run'
	End

	# A Force Reload writes every live file again.
	pa_force() {
		pa_a6; pa_b; pa_pass 5
		pa_pass 5 force
		pa_pass 5
		pa_rows A_v4; pa_rows B_v4
		pa_verdict
	}

	It 'collapses the /24 again after a Force Reload'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_force
		The status should be success
		The line 1 of output should equal '198.51.100.0/24 203.0.113.1'
		The line 2 of output should equal '203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	# The copy of B_v4's result fails on the Update that first takes the /24 over the limit; later it drops under.
	pa_copy_fails_first() {
		pa_feed A_v4 198.51.100.1 203.0.113.1; pa_b; pa_pass 5
		pa_a6; PA_FAIL=B_v4; pa_pass 5
		[ -s "${work}/copyfail" ] && echo 'the copy failed'
		pa_feed A_v4 198.51.100.1 203.0.113.1; pa_pass 5
		pa_rows B_v4
		pa_verdict
	}

	It 'gives the rows back when the result copy failed on the Update that took the /24 over the limit'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_copy_fails_first
		The status should be success
		The line 1 of output should equal 'the copy failed'
		The line 2 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	# With De-Duplication on, B_v4 and D_v4 lose every row to the /24 and hold the placeholder; then only C_v4,
	# in no group, changes.
	pa_emptied() {
		dedup=on
		pa_a6; pa_feed B_v4 198.51.100.5 198.51.100.6; pa_feed C_v4 192.0.2.1; pa_feed D_v4 198.51.100.7
		pa_pass 5
		pa_rows B_v4
		pa_feed C_v4 192.0.2.2; pa_pass 5
		pa_rows B_v4
		pa_verdict
	}

	It 'keeps the placeholder of an emptied list out of the masterfile on later Updates'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_emptied
		The status should be success
		The line 1 of output should equal '240.0.0.0'
		The line 2 of output should equal '240.0.0.0'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	# A failing comm stops the pass: the lists stay as they were and the next Update does it.
	pa_comm_fails() {
		pa_a6; pa_b; pa_pass 5
		pa_feed A_v4 198.51.100.1 203.0.113.1
		comm() { return 2; }
		pa_update 5
		unset -f comm
		grep -q 'group scan failed' "$errorlog" && echo 'the pass stopped'
		pa_pass 5
		pa_rows B_v4
		pa_verdict
	}

	It 'stops the pass when comm fails and does it on the next Update'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_comm_fails
		The status should be success
		The line 1 of output should equal 'the pass stopped'
		The line 2 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	# A's feed changes outside the /24, so the group line stays the same, and the download serves A raw. The delete
	# of the finished record fails; the copy without its end line can still be moved into place. This Update
	# rebuilds every list. The next Update, with the delete working, keeps them.
	pa_delete_fails() {
		pa_a6; pa_b; pa_pass 5
		pa_a6 203.0.113.7
		pa_stub_record_rm
		pa_update 5
		unset -f rm
		pa_rows A_v4; pa_rows B_v4
		pa_out 198.51.100.5 198.51.100.6
		pa_dump > "${work}/got"; pa_fresh 5 > "${work}/want"
		cmp -s "${work}/got" "${work}/want" || { echo 'after the failed delete'; diff "${work}/want" "${work}/got"; } >> "${work}/diffs"
		pa_pass 5
		pa_verdict
	}

	It 'rebuilds every list on the Update whose delete of the record fails'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_delete_fails
		The status should be success
		The line 1 of output should equal '198.51.100.0/24 203.0.113.7'
		The line 2 of output should equal '203.0.113.2'
		The line 3 of output should equal 'none'
		The line 4 of output should equal 'every pass matches a fresh run'
	End

	# The same edit, and both the delete and the move of the replacement fail. A direct write can still drop the
	# end line, so this Update rebuilds every list and says the delete and the move failed. The next Update,
	# with both working, keeps every address in a list.
	pa_delete_and_move_fail() {
		pa_a6; pa_b; pa_pass 5
		pa_feed A_v4 198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.7 203.0.113.1
		pa_stub_record_rm; pa_stub_record_mv
		pa_update 5
		unset -f rm mv
		grep -q 'cannot remove \[.*pmax\.applied \] or replace it\.' "$errorlog" && echo 'the failure is logged'
		pa_rows A_v4; pa_rows B_v4
		pa_out 198.51.100.5 198.51.100.6
		pa_dump > "${work}/got"; pa_fresh 5 > "${work}/want"
		cmp -s "${work}/got" "${work}/want" || { echo 'after the failed delete and move'; diff "${work}/want" "${work}/got"; } >> "${work}/diffs"
		pa_pass 5
		pa_verdict
	}

	It 'rebuilds every list when the delete and the move of the record both fail'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_delete_and_move_fail
		The status should be success
		The line 1 of output should equal 'the failure is logged'
		The line 2 of output should equal '198.51.100.0/24 203.0.113.1'
		The line 3 of output should equal '203.0.113.2'
		The line 4 of output should equal 'none'
		The line 5 of output should equal 'every pass matches a fresh run'
	End

	# Neither the delete, the move, nor a direct write works (the record is not writable). The Update says so
	# and the record stays finished. The next Update, once a write works, leaves no address in no list.
	pa_record_unwritable() {
		pa_a6; pa_b; pa_pass 5
		pa_feed A_v4 198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.7 203.0.113.1
		chmod a-w "${pfbsnap}pmax.applied"
		pa_stub_record_rm; pa_stub_record_mv
		pa_update 5
		unset -f rm mv
		chmod u+w "${pfbsnap}pmax.applied"
		grep -q 'cannot remove \[.*pmax\.applied \] or replace it; aborting' "$errorlog" && echo 'the Update says it could not'
		[ "$(tail -n 1 "${pfbsnap}pmax.applied")" = 'end' ] && echo 'record finished'
		pa_pass 5
		pa_out 198.51.100.1 198.51.100.5 198.51.100.6 198.51.100.7 203.0.113.1 203.0.113.2
		pa_verdict
	}

	It 'says so when the record cannot be rewritten, and the next Update restores every address'
		Skip if 'root bypasses file permissions' [ "$(id -u)" -eq 0 ]
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_record_unwritable
		The status should be success
		The line 1 of output should equal 'the Update says it could not'
		The line 2 of output should equal 'record finished'
		The line 3 of output should equal 'none'
		The line 4 of output should equal 'every pass matches a fresh run'
	End
End

Describe 'the result copies of the pMax follow-up'
	BeforeAll 'pfb_source'
	Before 'pa_setup'
	After 'pa_cleanup'

	# A pfB_ list (GeoIP) is never part of a group, so it gets no copy; without the follow-up no list keeps one.
	pa_copies() {
		pa_a6; pa_feed pfB_Geo_v4 192.0.2.9; pa_pass 5
		[ -f "${pfbsnap}A_v4.res" ] && echo 'A_v4 has a copy'
		[ -f "${pfbsnap}pfB_Geo_v4.res" ] || echo 'pfB_Geo_v4 has none'
		pa_pass 0
		_c=0; for _f in "${pfbsnap}"*.res "${pfbsnap}"pmax.*; do [ ! -e "$_f" ] || _c=$((_c + 1)); done; echo "$_c"
	}

	It 'writes no copy for a pfB_ list, and none without the follow-up'
		Skip if 'iprange is not installed' pa_no_iprange
		When call pa_copies
		The status should be success
		The line 1 of output should equal 'A_v4 has a copy'
		The line 2 of output should equal 'pfB_Geo_v4 has none'
		The line 3 of output should equal '0'
	End
End

# A random run: PA_STEPS Updates with seeds PA_SEED_FIRST..PA_SEED_LAST. Each Update changes the feed of one or two
# lists, removes or adds a list, makes a Force Reload, lets a result copy fail, or stops part way (after the
# download, after the recompute, or inside the pMax pass; that Update is not compared), picked from a fixed sequence of
# numbers (its own generator, so every awk gives the same runs). Four lists draw rows from one /24 (pMax 3), one
# other /24 and a wider row; Suppression holds one host.
pa_plan() {
	awk -v seed="$1" -v steps="$2" '
	function rnd(n) { x = (x * 16807) % 2147483647; return x % n }
	function rows(   s, i) {
		s = ""
		for (i = 1; i <= 6; i++) if (rnd(3) == 0) s = s " 198.51.100." i
		for (i = 1; i <= 3; i++) if (rnd(4) == 0) s = s " 192.0.2." i
		if (rnd(5) == 0) s = s " 203.0.113.0/26"
		if (s == "") s = " 203.0.113.200"
		return s
	}
	BEGIN {
		x = seed * 7919 + 1
		split("A_v4 B_v4 C_v4 D_v4", L, " ")
		for (i = 1; i <= 3; i++) { print "feed " L[i] rows(); on[i] = 1 }
		print "update"
		for (s = 2; s <= steps; s++) {
			a = rnd(12); i = rnd(4) + 1
			if (a < 5) { print "feed " L[i] rows(); if (rnd(2)) { j = rnd(4) + 1; if (on[j]) print "feed " L[j] rows() } ; on[i] = 1 }
			else if (a < 6) { if (on[i]) { print "drop " L[i]; on[i] = 0 } else { print "feed " L[i] rows(); on[i] = 1 } }
			else if (a < 7) print "force"
			else if (a < 8) { if (on[i]) print "fail " L[i] }
			else if (a < 9) { if (on[i]) print "feed " L[i] rows(); j = rnd(4) + 1; if (on[j]) print "fail " L[j] }
			else { if (on[i]) print "feed " L[i] rows(); split("php rec pmax", T, " "); print "stop " T[rnd(3) + 1] }
			print "update"
		}
	}'
}

# pa_feed_words <list> <rows in one word list>: pa_feed with the rows split at spaces.
# shellcheck disable=SC2086  # the split is the point
pa_feed_words() { _w="$1"; set -f; set -- $2; set +f; pa_feed "$_w" "$@"; }

# pa_random <seed>: runs one plan; prints nothing when every Update matches a fresh run.
pa_random() {
	pa_setup; dedup="${PA_DEDUP:-off}"
	printf '198.51.100.4/32\n' > "$pfbsuppression"
	_force=''
	pa_plan "$1" "${PA_STEPS:-8}" > "${work}/plan"
	while read -r _op _n _rows; do
		case "$_op" in
			feed) pa_feed_words "$_n" "$_rows" ;;
			drop) pa_drop "$_n" ;;
			force) _force=force ;;
			fail) PA_FAIL="$_n" ;;
			stop) PA_STOP="$_n" ;;
			update) if [ -n "${PA_STOP:-}" ]; then pa_update 3 $_force; else pa_pass 3 $_force; fi; _force='' ;;
		esac
	done < "${work}/plan"
	[ ! -s "${work}/diffs" ] || { echo "seed $1 (dedup ${dedup}):"; head -8 "${work}/diffs"; }
	pa_cleanup
}
pa_random_run() {
	_s="${PA_SEED_FIRST:-1}"
	while [ "$_s" -le "${PA_SEED_LAST:-4}" ]; do pa_random "$_s"; _s=$((_s + 1)); done
	echo 'random runs done'
}

Describe 'the pMax follow-up over random Updates'
	BeforeAll 'pfb_source'

	Context 'with De-Duplication off'
		It 'matches a fresh run after every Update'
			Skip if 'iprange is not installed' pa_no_iprange
			BeforeCall 'PA_DEDUP=off'
			When call pa_random_run
			The status should be success
			The output should equal 'random runs done'
		End
	End

	Context 'with De-Duplication on'
		It 'matches a fresh run after every Update'
			Skip if 'iprange is not installed' pa_no_iprange
			BeforeCall 'PA_DEDUP=on'
			When call pa_random_run
			The status should be success
			The output should equal 'random runs done'
		End
	End
End
