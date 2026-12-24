#shellcheck shell=sh
# The pMax follow-up after a failure, and with lists that are Custom Lists, removed, renamed or reordered. As in
# pfblockerng_pmax_passes_spec.sh, each Update runs the recompute, the pMax follow-up and Suppression on real files,
# and the deny lists after it are compared with the same Update from an empty state. Addresses: RFC 5737.

# shellcheck disable=SC2034  # consumed by the sourced pfblockerng.sh functions
pr_setup() {
	unset -f mv cp 2>/dev/null
	PR_FAULT=; PR_FAULT_FILE=; PR_FAULT_NTH=; PR_KILL_FINISH=
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pmaxrecover.XXXXXX")"
	pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; pfbmatchgen="${work}/gen/"; tmpdir="${work}/tmp"
	mkdir -p "$pfbdeny" "$pfbsnap" "$pfbmatchgen" "$tmpdir"
	masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"
	pfbcustomlists="${work}/customlists"; true > "$pfbcustomlists"
	pfbsuppression="${work}/suppression.txt"; true > "$pfbsuppression"
	tempfile="${tmpdir}/t1"; tempfile2="${tmpdir}/t2"; dupfile="${tmpdir}/t3"; dedupfile="${tmpdir}/t4"; addfile="${tmpdir}/t5"
	ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'; now='now'; dedup="${PR_DEDUP:-off}"
	pathaggregate="$(pr_real_iprange)"
	pathgrepcidr="${work}/grepcidr"; pr_grepcidr_stub "$pathgrepcidr"
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
}
pr_cleanup() { rm -rf "$work"; }

# The real iprange (Suppression needs its CIDR arithmetic): spec_helper puts a stand-in ahead of it on PATH.
pr_real_iprange() { ( PATH="$(printf '%s\n' "${PATH}" | sed "s#${PFB_SHIMS}:##")"; command -v iprange 2>/dev/null ); }
# Skipped only off CI; CI installs iprange, so a missing one fails there.
pr_no_iprange() { [ -z "$(pr_real_iprange)" ] && [ -z "${CI:-}" ]; }

# grepcidr -vf stand-in for IPv4 (as in pfblockerng_recompute_spec.sh): prints the rows of $3 inside no row of $2.
pr_grepcidr_stub() {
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

# pr_update <pmax> <list>=<rows, space-separated> ...: one Update. The lists are written as their snapshots in
# priority order (a new list also gets its live file, as the download does); the recompute runs in dMax mode with
# the country excluded, so dMax itself takes nothing, and gets the pMax follow-up value (0: pMax off); then the
# IPv6 recompute when De-Duplication is on, the pMax follow-up when pMax is on, and Suppression on every list.
pr_update() {
	_max="$1"; shift
	true > "${work}/members"
	for _l in "$@"; do
		_n="${_l%%=*}"
		printf '%s\n' ${_l#*=} > "${pfbsnap}${_n}.snap"
		[ -f "${pfbdeny}${_n}.txt" ] || cp "${pfbsnap}${_n}.snap" "${pfbdeny}${_n}.txt"
		printf '%s\n' "${pfbsnap}${_n}.snap" >> "${work}/members"
	done
	pr_recompute_v4
	# With De-Duplication on, the IPv6 recompute runs next, with no reputation and no follow-up.
	if [ "$dedup" = 'on' ]; then
		printf '2001:db8::1\n' > "${pfbsnap}V_v6.snap"
		[ -f "${pfbdeny}V_v6.txt" ] || cp "${pfbsnap}V_v6.snap" "${pfbdeny}V_v6.txt"
		printf '%s\n' "${pfbsnap}V_v6.snap" > "${work}/members6"
		pfb_recompute recompute v6 "${work}/members6" "${work}/counts6" on off 0 US off block 0 > /dev/null 2>&1
	fi
	if [ "$_max" != 0 ] && [ -z "${PR_NO_PMAX:-}" ]; then
		( rm -f "$dedupfile" "$addfile"; max="$_max"; count=0; countb=0; reputation_pmax ) > /dev/null 2>&1
	fi
	for _l in "$@"; do
		( alias="${_l%%=*}"; max="${pfbdeny%/}"; suppress ) > /dev/null 2>&1
	done
	return 0
}

# Every deny list, one line each with its rows sorted; with De-Duplication on, also whether the masterfile holds
# exactly the rows of the deny lists.
pr_dump() {
	for _f in "${pfbdeny}"*.txt; do
		printf '%s: %s\n' "${_f##*/}" "$(LC_ALL=C sort "$_f" | tr '\n' ' ' | sed 's/ *$//')"
	done
	[ "$dedup" = 'on' ] || return 0
	for _f in "${pfbdeny}"*.txt; do _a="${_f##*/}"; sed "s/^/${_a%.txt} /" "$_f"; done | LC_ALL=C sort > "${work}/master.want"
	if LC_ALL=C sort "$masterfile" | cmp -s - "${work}/master.want"; then echo 'masterfile: the deny lists'; else echo 'masterfile: differs'; fi
}

# The same Update from an empty state (same Suppression list), dumped.
pr_fresh() {
	(
		_sup="$(cat "$pfbsuppression")"; _cus="$(cat "$pfbcustomlists")"; _dd="$dedup"
		pr_setup; dedup="$_dd"; PR_NO_PMAX=
		[ -z "$_sup" ] || printf '%s\n' "$_sup" > "$pfbsuppression"
		[ -z "$_cus" ] || printf '%s\n' "$_cus" > "$pfbcustomlists"
		pr_update "$@" && pr_dump
		pr_cleanup
	)
}

# pr_pass <pmax> <lists...>: one Update, then its dump is compared with a fresh run's; a difference is kept in
# ${work}/diffs.
pr_pass() {
	pr_update "$@" || { echo "update failed: $*" >> "${work}/diffs"; return 0; }
	pr_dump > "${work}/got"
	pr_fresh "$@" > "${work}/want"
	cmp -s "${work}/got" "${work}/want" || {
		echo "after: $*"; diff "${work}/want" "${work}/got"
	} >> "${work}/diffs"
	return 0
}
pr_verdict() {
	if [ -s "${work}/diffs" ]; then cat "${work}/diffs"; else echo 'every pass matches a fresh run'; fi
}

# The rows of deny list $1 on one line, sorted.
pr_rows() { printf '%s\n' "$(LC_ALL=C sort "${pfbdeny}$1.txt" | tr '\n' ' ' | sed 's/ *$//')"; }

# 'record finished' when pmax.applied still ends with its end line.
pr_record() {
	if [ "$(tail -n 1 "${pfbsnap}pmax.applied" 2>/dev/null)" = end ]; then echo 'record finished'; else echo 'record unfinished'; fi
}

# The v4 recompute of this Update. Unset fault variables: the ordinary recompute. PR_KILL_FINISH replaces the
# recompute shell before pfb_recompute_finish, so the swap never starts. PR_FAULT=kill replaces it at the move
# onto PR_FAULT_FILE, so that move and everything after it in that shell do not run. A set PR_FAULT_FILE
# otherwise makes that one move fail and return, and the override is gone before pMax runs.
pr_recompute_v4() {
	if [ "${PR_KILL_FINISH:-}" = 1 ]; then
		(
			pfb_recompute_finish() {
				echo x >> "${work}/died"
				exec true
			}
			pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$dedup" dmax 5 US off block "$_max"
		) > /dev/null 2>&1 || true
	elif [ "${PR_FAULT:-}" = kill ]; then
		(
			mv() {
				for _d do :; done
				if [ "${_d##*/}" = "${PR_FAULT_FILE}" ]; then
					echo x >> "${work}/fault"
					exec true
				fi
				command mv "$@"
			}
			pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$dedup" dmax 5 US off block "$_max"
		) > /dev/null 2>&1 || true
	elif [ -n "${PR_FAULT_FILE:-}" ]; then
		pr_fail_mv "${PR_FAULT_FILE}" "${PR_FAULT_NTH:-1}"
		pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$dedup" dmax 5 US off block "$_max" > /dev/null 2>&1 || true
		unset -f mv
	else
		pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$dedup" dmax 5 US off block "$_max" > /dev/null 2>&1
	fi
}

# Six rows of 198.51.100.0/24 in two lists: over pMax 5, so A_v4 (first by name) gets the /24 and B_v4 loses its two.
PR_A6='A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.1'
PR_A3='A_v4=198.51.100.1 203.0.113.1'
PR_B='B_v4=198.51.100.5 198.51.100.6 203.0.113.2'

# A list removed as the IP update removes one: its deny file and every state file of it.
pr_remove() { rm -f "${pfbdeny}$1.txt" "${pfbsnap}$1.snap" "${pfbsnap}$1.res" "${pfbsnap}$1.rec" "${pfbsnap}$1.counted"; }

# Moves onto file $1 fail from the Nth on ($2), once; every failure is counted in ${work}/fails.
pr_fail_mv() {
	PR_FAIL_FILE="$1"; PR_FAIL_NTH="$2"; PR_FAIL_SEEN=0
	mv() {
		for _d do :; done
		if [ "${_d##*/}" = "${PR_FAIL_FILE:-}" ]; then
			PR_FAIL_SEEN=$((PR_FAIL_SEEN + 1))
			if [ "$PR_FAIL_SEEN" -eq "$PR_FAIL_NTH" ]; then echo x >> "${work}/fails"; return 1; fi
		fi
		command mv "$@"
	}
}

Describe 'the pMax follow-up after a failure'
	BeforeAll 'pfb_source'
	Before 'pr_setup'
	After 'pr_cleanup'

	# The copy of B_v4's result fails while the /24 is over the limit: that Update takes the old path.
	pr_copy_fails_over() {
		pr_pass 5 "$PR_A6" "$PR_B"
		cp() {
			for _d do :; done
			[ "${_d##*/}" = 'B_v4.res.new' ] && { echo x >> "${work}/copyfail"; return 1; }
			command cp "$@"
		}
		pr_pass 5 "$PR_A6" "$PR_B"
		unset -f cp
		[ -s "${work}/copyfail" ] && echo 'the copy failed'
		pr_pass 5 "$PR_A3" "$PR_B"
		pr_rows B_v4
		pr_verdict
	}

	It 'gives the rows back after an Update whose result copy failed with a /24 over the limit'
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_copy_fails_over
		The status should be success
		The line 1 of output should equal 'the copy failed'
		The line 2 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	# The record of the collapsed /24s, or one result copy, is lost between two Updates.
	pr_state_lost() {
		pr_pass 5 "$PR_A6" "$PR_B"
		case "$1" in
			deleted) rm -f "${pfbsnap}pmax.applied" ;;
			emptied) true > "${pfbsnap}pmax.applied" ;;
			truncated) sed '$d' "${pfbsnap}pmax.applied" > "${work}/applied" && cat "${work}/applied" > "${pfbsnap}pmax.applied" ;;
			copy) rm -f "${pfbsnap}B_v4.res" ;;
		esac
		pr_pass 5 "$PR_A3" "$PR_B"
		pr_rows B_v4
		pr_verdict
	}

	Context 'when state is lost'
	Parameters
		'the record is deleted' deleted
		'the record is emptied' emptied
		'the record loses its last line' truncated
		'a result copy is deleted' copy
	End

	It "gives the rows back when $1"
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_state_lost "$2"
		The status should be success
		The line 1 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 2 of output should equal 'every pass matches a fresh run'
	End
	End

	# A_v4, which holds the /24, changes outside it, so the group stays the same; the pMax pass of that Update
	# stops, and Suppression then rewrites A_v4. The next Updates must still give the lists of a fresh run.
	pr_stopped() {
		printf '192.0.2.200/32\n' > "$pfbsuppression"
		pr_pass 5 "$PR_A6" "$PR_B"
		case "$1" in
			move) pr_fail_mv A_v4.txt 2 ;;
			start) PR_NO_PMAX=1 ;;
		esac
		pr_update 5 'A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.7' "$PR_B"
		unset -f mv; PR_NO_PMAX=''
		{ [ "$1" = start ] || [ -s "${work}/fails" ]; } && echo 'the pass stopped'
		pr_pass 5 'A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.7' "$PR_B"
		pr_pass 5 'A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.7' "$PR_B"
		pr_rows A_v4
		pr_verdict
	}

	Context 'when the pMax pass stops'
	Parameters
		'at its move onto the list' move
		'before it starts' start
	End

	It "redoes the pass on the next Update when it stops $1"
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_stopped "$2"
		The status should be success
		The line 1 of output should equal 'the pass stopped'
		The line 2 of output should equal '198.51.100.0/24 203.0.113.7'
		The line 3 of output should equal 'every pass matches a fresh run'
	End
	End
End

Describe 'the pMax follow-up with Custom Lists and changed lists'
	BeforeAll 'pfb_source'
	Before 'pr_setup'
	After 'pr_cleanup'

	# A feed and a resolved Custom List share one /24, a resolved and a typed Custom List another: the first /24
	# goes to the feed, the second to the resolved list, and the list of the later kind keeps its rows each time.
	pr_custom() {
		printf 'R_v4 resolved\nT_v4 typed\n' > "$pfbcustomlists"
		_f='F_v4=198.51.100.1 198.51.100.2 198.51.100.3 203.0.113.1'
		_r='R_v4=198.51.100.4 198.51.100.5 198.51.100.6 192.0.2.1 192.0.2.2 192.0.2.3'
		_t='T_v4=192.0.2.4 192.0.2.5 192.0.2.6'
		pr_pass 5 "$_f" "$_r" "$_t"
		pr_rows F_v4; pr_rows R_v4; pr_rows T_v4
		pr_pass 5 'F_v4=198.51.100.1 203.0.113.1' "$_r" 'T_v4=192.0.2.4 192.0.2.5 192.0.2.6 192.0.2.7'
		pr_rows R_v4; pr_rows T_v4
		pr_verdict
	}

	It 'gives the /24 to the list of the lowest kind and leaves the later kinds alone'
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_custom
		The status should be success
		The line 1 of output should equal '198.51.100.0/24 203.0.113.1'
		The line 2 of output should equal '192.0.2.0/24 198.51.100.4 198.51.100.5 198.51.100.6'
		The line 3 of output should equal '192.0.2.4 192.0.2.5 192.0.2.6'
		The line 4 of output should equal '192.0.2.0/24 198.51.100.4 198.51.100.5 198.51.100.6'
		The line 5 of output should equal '192.0.2.4 192.0.2.5 192.0.2.6 192.0.2.7'
		The line 6 of output should equal 'every pass matches a fresh run'
	End

	# A list of the group is removed, renamed, or the lists are reordered (De-Duplication on: the order decides
	# which list keeps a row two lists share).
	pr_changed() {
		pr_pass 5 "$PR_A6" "$PR_B" 'C_v4=198.51.100.7 198.51.100.1'
		case "$1" in
			removed) pr_remove C_v4; pr_pass 5 "$PR_A6" "$PR_B" ;;
			renamed) pr_remove C_v4; pr_pass 5 "$PR_A6" "$PR_B" 'D_v4=198.51.100.7 198.51.100.1' ;;
			reordered) pr_pass 5 'C_v4=198.51.100.7 198.51.100.1' "$PR_B" "$PR_A6" ;;
		esac
		pr_verdict
	}

	Context 'when a list changes'
	Parameters
		'removed' removed
		'renamed' renamed
		'reordered' reordered
	End

	It "matches a fresh run when a list is $1"
		Skip if 'iprange is not installed' pr_no_iprange
		BeforeCall 'dedup=on'
		When call pr_changed "$2"
		The status should be success
		The output should equal 'every pass matches a fresh run'
	End
	End

	# An Update started only by a list removal, with a list pMax rebuilds that Suppression had carved: the
	# suppressed address stays out, as Suppression runs on every list after the recompute.
	pr_removal_carved() {
		printf '203.0.113.77/32\n' > "$pfbsuppression"
		pr_pass 5 'A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.64/28' "$PR_B" 'C_v4=198.51.100.9'
		pr_remove B_v4
		pr_pass 5 'A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.64/28' 'C_v4=198.51.100.9'
		pr_rows A_v4
		pr_verdict
	}

	It 'keeps a suppressed address out of a carved list it rebuilds after a list removal'
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_removal_carved
		The status should be success
		The line 1 of output should not include '203.0.113.77'
		The line 1 of output should include '203.0.113.78/31'
		The line 2 of output should equal 'every pass matches a fresh run'
	End
End

# De-Duplication on, priority Cc, Aa, Bb, Dd. Cc and Dd share 198.51.100.0/24. Bb holds 10.1.1.9.
PR_CC='Cc_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.1'
PR_CC2='Cc_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.7'
PR_AA='Aa_v4=192.0.2.1'
PR_AA2='Aa_v4=192.0.2.1 10.1.1.9'
PR_BB='Bb_v4=10.1.1.9'
PR_DD='Dd_v4=198.51.100.5 198.51.100.6'

# U2: Aa gains 10.1.1.9 and Cc changes, and the move of Bb_v4.txt fails or the recompute shell is killed there.
# U3 is an ordinary Update in which Aa drops 10.1.1.9: the address is back in Bb and the record is finished.
pr_bb_move() {
	dedup=on
	pr_pass 5 "$PR_CC" "$PR_AA" "$PR_BB" "$PR_DD"
	PR_FAULT="$1"; PR_FAULT_FILE=Bb_v4.txt; PR_FAULT_NTH=1
	pr_update 5 "$PR_CC2" "$PR_AA2" "$PR_BB" "$PR_DD"
	PR_FAULT=; PR_FAULT_FILE=
	if [ "$1" = kill ]; then
		[ -s "${work}/fault" ] && echo 'the shell was killed'
	else
		[ -s "${work}/fails" ] && echo 'the move failed'
	fi
	pr_pass 5 "$PR_CC2" "$PR_AA" "$PR_BB" "$PR_DD"
	pr_rows Bb_v4
	pr_record
	pr_verdict
}

Describe 'a result copy published before its list'
	BeforeAll 'pfb_source'
	Before 'pr_setup'
	After 'pr_cleanup'

	It 'puts 10.1.1.9 back in Bb after the move of Bb_v4.txt fails'
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_bb_move fail
		The status should be success
		The line 1 of output should equal 'the move failed'
		The line 2 of output should equal '10.1.1.9'
		The line 3 of output should equal 'record finished'
		The line 4 of output should equal 'every pass matches a fresh run'
	End

	It 'puts 10.1.1.9 back in Bb after the shell is killed at that move'
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_bb_move kill
		The status should be success
		The line 1 of output should equal 'the shell was killed'
		The line 2 of output should equal '10.1.1.9'
		The line 3 of output should equal 'record finished'
		The line 4 of output should equal 'every pass matches a fresh run'
	End
End

# PHP rewrote the list that owns the /24, and the recompute died before pfb_recompute_finish. The follow-up still
# applies the /24; the lists match a fresh run of that Update, and the Update after it does too.
pr_died_before_finish() {
	pr_pass 5 "$PR_A6" "$PR_B"
	printf '%s\n' 198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.7 > "${pfbdeny}A_v4.txt"
	_next='A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.7'
	PR_KILL_FINISH=1
	pr_update 5 "$_next" "$PR_B"
	PR_KILL_FINISH=
	[ -s "${work}/died" ] && echo 'recompute died'
	pr_dump > "${work}/got"
	pr_fresh 5 "$_next" "$PR_B" > "${work}/want"
	cmp -s "${work}/got" "${work}/want" || { echo 'after the recompute died'; diff "${work}/want" "${work}/got"; } >> "${work}/diffs"
	pr_rows A_v4
	pr_pass 5 "$_next" "$PR_B"
	pr_verdict
}

Describe 'a recompute that dies before it finishes'
	BeforeAll 'pfb_source'
	Before 'pr_setup'
	After 'pr_cleanup'

	It 'applies the /24 the rewritten owner still holds'
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_died_before_finish
		The status should be success
		The line 1 of output should equal 'recompute died'
		The line 2 of output should equal '198.51.100.0/24 203.0.113.7'
		The line 3 of output should equal 'every pass matches a fresh run'
	End
End

# The rebuild stops after it has rewritten A and before it records the new groups, then the feeds return to the
# old groups. A holds the /24 again.
pr_rebuild_returns() {
	pr_pass 5 "$PR_A6" "$PR_B" 'A0_v4=192.0.2.1'
	pr_fail_mv B_v4.txt 1
	pr_update 5 "$PR_A6" "$PR_B" 'A0_v4=198.51.100.10 198.51.100.11 198.51.100.12 198.51.100.13 192.0.2.1'
	unset -f mv
	[ -s "${work}/fails" ] && echo 'the rebuild stopped'
	pr_pass 5 "$PR_A6" "$PR_B" 'A0_v4=192.0.2.1'
	pr_rows A_v4
	pr_verdict
}

Describe 'a rebuild that stops, then the old groups'
	BeforeAll 'pfb_source'
	Before 'pr_setup'
	After 'pr_cleanup'

	It 'gives the /24 back to the list that held it'
		Skip if 'iprange is not installed' pr_no_iprange
		When call pr_rebuild_returns
		The status should be success
		The line 1 of output should equal 'the rebuild stopped'
		The line 2 of output should equal '198.51.100.0/24 203.0.113.1'
		The line 3 of output should equal 'every pass matches a fresh run'
	End
End
