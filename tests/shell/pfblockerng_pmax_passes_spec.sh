#shellcheck shell=sh
# With dMax and pMax both on, an Update runs the recompute, then the pMax follow-up (reputation_pmax), then
# Suppression. These examples run that order over several Updates on real files and compare the deny lists after
# each one with a run of the same Update from an empty state: the lists must not depend on the earlier Updates.
# Addresses: RFC 5737.

# shellcheck disable=SC2034  # consumed by the sourced pfblockerng.sh functions
pp_setup() {
	unset -f mv cp 2>/dev/null
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pmaxpasses.XXXXXX")"
	pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; pfbmatchgen="${work}/gen/"; tmpdir="${work}/tmp"
	mkdir -p "$pfbdeny" "$pfbsnap" "$pfbmatchgen" "$tmpdir"
	masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"
	pfbcustomlists="${work}/customlists"; true > "$pfbcustomlists"
	pfbsuppression="${work}/suppression.txt"; true > "$pfbsuppression"
	tempfile="${tmpdir}/t1"; tempfile2="${tmpdir}/t2"; dupfile="${tmpdir}/t3"; dedupfile="${tmpdir}/t4"; addfile="${tmpdir}/t5"
	ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'; now='now'; dedup="${PP_DEDUP:-off}"
	pathaggregate="$(pp_real_iprange)"
	pathgrepcidr="${work}/grepcidr"; pp_grepcidr_stub "$pathgrepcidr"
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
}
pp_cleanup() { rm -rf "$work"; }

# The real iprange (Suppression needs its CIDR arithmetic): spec_helper puts a stand-in ahead of it on PATH.
pp_real_iprange() { ( PATH="$(printf '%s\n' "${PATH}" | sed "s#${PFB_SHIMS}:##")"; command -v iprange 2>/dev/null ); }
# Skipped only off CI; CI installs iprange, so a missing one fails there.
pp_no_iprange() { [ -z "$(pp_real_iprange)" ] && [ -z "${CI:-}" ]; }

# grepcidr -vf stand-in for IPv4 (as in pfblockerng_recompute_spec.sh): prints the rows of $3 inside no row of $2.
pp_grepcidr_stub() {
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

# pp_update <pmax> <list>=<rows, space-separated> ...: one Update. The lists are written as their snapshots in
# priority order (a new list also gets its live file, as the download does); the recompute runs in dMax mode with
# the country excluded, so dMax itself takes nothing, and gets the pMax follow-up value (0: pMax off); then the
# IPv6 recompute when De-Duplication is on, the pMax follow-up when pMax is on, and Suppression on every list.
pp_update() {
	_max="$1"; shift
	true > "${work}/members"
	for _l in "$@"; do
		_n="${_l%%=*}"
		printf '%s\n' ${_l#*=} > "${pfbsnap}${_n}.snap"
		[ -f "${pfbdeny}${_n}.txt" ] || cp "${pfbsnap}${_n}.snap" "${pfbdeny}${_n}.txt"
		printf '%s\n' "${pfbsnap}${_n}.snap" >> "${work}/members"
	done
	pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$dedup" dmax 5 US off block "$_max" > /dev/null 2>&1
	# With De-Duplication on, the IPv6 recompute runs next, with no reputation and no follow-up.
	if [ "$dedup" = 'on' ]; then
		printf '2001:db8::1\n' > "${pfbsnap}V_v6.snap"
		[ -f "${pfbdeny}V_v6.txt" ] || cp "${pfbsnap}V_v6.snap" "${pfbdeny}V_v6.txt"
		printf '%s\n' "${pfbsnap}V_v6.snap" > "${work}/members6"
		pfb_recompute recompute v6 "${work}/members6" "${work}/counts6" on off 0 US off block 0 > /dev/null 2>&1
	fi
	if [ "$_max" != 0 ]; then
		( rm -f "$dedupfile" "$addfile"; max="$_max"; count=0; countb=0; reputation_pmax ) > /dev/null 2>&1
	fi
	for _l in "$@"; do
		( alias="${_l%%=*}"; max="${pfbdeny%/}"; suppress ) > /dev/null 2>&1
	done
	return 0
}

# Every deny list, one line each with its rows sorted; with De-Duplication on, also whether the masterfile holds
# exactly the rows of the deny lists.
pp_dump() {
	for _f in "${pfbdeny}"*.txt; do
		printf '%s: %s\n' "${_f##*/}" "$(LC_ALL=C sort "$_f" | tr '\n' ' ' | sed 's/ *$//')"
	done
	[ "$dedup" = 'on' ] || return 0
	for _f in "${pfbdeny}"*.txt; do _a="${_f##*/}"; sed "s/^/${_a%.txt} /" "$_f"; done | LC_ALL=C sort > "${work}/master.want"
	if LC_ALL=C sort "$masterfile" | cmp -s - "${work}/master.want"; then echo 'masterfile: the deny lists'; else echo 'masterfile: differs'; fi
}

# The same Update from an empty state (same Suppression list), dumped.
pp_fresh() {
	(
		_sup="$(cat "$pfbsuppression")"; _cus="$(cat "$pfbcustomlists")"; _dd="$dedup"
		pp_setup; dedup="$_dd"
		[ -z "$_sup" ] || printf '%s\n' "$_sup" > "$pfbsuppression"
		[ -z "$_cus" ] || printf '%s\n' "$_cus" > "$pfbcustomlists"
		pp_update "$@" && pp_dump
		pp_cleanup
	)
}

# pp_pass <pmax> <lists...>: one Update, then its dump is compared with a fresh run's; a difference is kept in
# ${work}/diffs.
pp_pass() {
	pp_update "$@" || { echo "update failed: $*" >> "${work}/diffs"; return 0; }
	pp_dump > "${work}/got"
	pp_fresh "$@" > "${work}/want"
	cmp -s "${work}/got" "${work}/want" || {
		echo "after: $*"; diff "${work}/want" "${work}/got"
	} >> "${work}/diffs"
	return 0
}
pp_verdict() {
	if [ -s "${work}/diffs" ]; then cat "${work}/diffs"; else echo 'every pass matches a fresh run'; fi
}

# The rows of deny list $1 on one line, sorted.
pp_rows() { printf '%s\n' "$(LC_ALL=C sort "${pfbdeny}$1.txt" | tr '\n' ' ' | sed 's/ *$//')"; }

# Six rows of 198.51.100.0/24 in two lists: over pMax 5, so A_v4 (first by name) gets the /24 and B_v4 loses its two.
PP_A6='A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.1'
PP_A3='A_v4=198.51.100.1 203.0.113.1'
PP_B='B_v4=198.51.100.5 198.51.100.6 203.0.113.2'

Describe 'the pMax follow-up over several Updates'
	BeforeAll 'pfb_source'
	Before 'pp_setup'
	After 'pp_cleanup'

	# A /25 with one suppressed host: Suppression leaves 7 rows in the /24, which pMax 5 must not count.
	pp_three_updates() {
		printf '198.51.100.77/32\n' > "$pfbsuppression"
		for _p in 1 2 3; do
			pp_pass 5 'Feed_v4=198.51.100.0/25 203.0.113.9'
			printf '%s\n' "$(pp_rows Feed_v4)" > "${work}/pass${_p}"
		done
		cat "${work}/pass1"
		if cmp -s "${work}/pass1" "${work}/pass2" && cmp -s "${work}/pass1" "${work}/pass3"; then echo 'same on every pass'; fi
		pp_verdict
	}

	It 'counts the recompute result, so a list Suppression carved gives the same list on every pass'
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_three_updates
		The status should be success
		The line 1 of output should include '198.51.100.96/27'
		The line 1 of output should not include '198.51.100.128'
		The line 2 of output should equal 'same on every pass'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	# The issue's case: once A_v4 changes and the /24 is no longer over the limit, B_v4 gets its rows back.
	pp_group_goes() {
		pp_pass 5 "$PP_A6" "$PP_B"
		pp_rows B_v4
		pp_pass 5 "$PP_A3" "$PP_B"
		pp_rows B_v4
		pp_verdict
	}

	It 'gives a list back the rows pMax took once the /24 is no longer over the limit'
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_group_goes
		The status should be success
		The line 1 of output should equal '203.0.113.2'
		The line 2 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	It 'gives the rows back with De-Duplication on, and the masterfile follows the deny lists'
		Skip if 'iprange is not installed' pp_no_iprange
		BeforeCall 'dedup=on'
		When call pp_group_goes
		The status should be success
		The line 2 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	# A list that no /24 group involves changes: the lists of the group are not rewritten.
	pp_unrelated() {
		pp_pass 5 "$PP_A6" "$PP_B" 'C_v4=192.0.2.1'
		ls -i "${pfbdeny}A_v4.txt" "${pfbdeny}B_v4.txt" > "${work}/inodes1"
		pp_pass 5 "$PP_A6" "$PP_B" 'C_v4=192.0.2.2'
		ls -i "${pfbdeny}A_v4.txt" "${pfbdeny}B_v4.txt" > "${work}/inodes2"
		if cmp -s "${work}/inodes1" "${work}/inodes2"; then echo 'group lists kept'; else echo 'group lists rewritten'; fi
		pp_verdict
	}

	It 'leaves the lists of an unchanged /24 group alone when an unrelated list changes'
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_unrelated
		The status should be success
		The line 1 of output should equal 'group lists kept'
		The line 2 of output should equal 'every pass matches a fresh run'
	End

	It 'leaves them alone with De-Duplication on too'
		Skip if 'iprange is not installed' pp_no_iprange
		BeforeCall 'dedup=on'
		When call pp_unrelated
		The status should be success
		The line 1 of output should equal 'group lists kept'
		The line 2 of output should equal 'every pass matches a fresh run'
	End

	# A row wider than the /24 is no member: it stays once, in its list, through the collapse and the way back.
	pp_wide_row() {
		pp_pass 5 'A_v4=198.51.100.0/22 203.0.113.1' 'B_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 198.51.100.5 198.51.100.6'
		pp_rows A_v4
		pp_rows B_v4
		pp_pass 5 'A_v4=198.51.100.0/22 203.0.113.1' 'B_v4=198.51.100.1 198.51.100.2'
		pp_rows A_v4
		pp_rows B_v4
		pp_verdict
	}

	It 'keeps a row wider than the /24 once, in its own list'
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_wide_row
		The status should be success
		The line 1 of output should equal '198.51.100.0/22 203.0.113.1'
		The line 2 of output should equal '198.51.100.0/24'
		The line 3 of output should equal '198.51.100.0/22 203.0.113.1'
		The line 4 of output should equal '198.51.100.1 198.51.100.2'
		The line 5 of output should equal 'every pass matches a fresh run'
	End

	# The list that holds the /24 changes outside it: the recompute republishes it with its rows of the /24, and the
	# group stays the same. Its row wider than the /24 is no member either.
	pp_owner_republished() {
		pp_pass 5 'A_v4=198.51.100.0/22 198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.1' "$PP_B"
		pp_rows A_v4
		pp_pass 5 'A_v4=198.51.100.0/22 198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.7' "$PP_B"
		pp_rows A_v4
		pp_rows B_v4
		pp_verdict
	}

	It 'collapses the /24 again in a list the recompute republished, and keeps its wider row'
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_owner_republished
		The status should be success
		The line 1 of output should equal '198.51.100.0/22 198.51.100.0/24 203.0.113.1'
		The line 2 of output should equal '198.51.100.0/22 198.51.100.0/24 203.0.113.7'
		The line 3 of output should equal '203.0.113.2'
		The line 4 of output should equal 'every pass matches a fresh run'
	End

	# Stamps from before this change (the bare checksum) and no other pMax state, as an upgrade leaves them.
	pp_old_stamps() {
		pp_pass 5 "$PP_A6" "$PP_B"
		for _s in "${pfbsnap}"*.rec; do awk '{ print $NF }' "$_s" > "${_s}.tmp" && mv "${_s}.tmp" "$_s"; done
		rm -f "${pfbsnap}"*.res "${pfbsnap}pmax.applied"
		pp_pass 5 "$PP_A3" "$PP_B"
		pp_rows B_v4
		pp_verdict
	}

	It 'does not trust a stamp written before the upgrade'
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_old_stamps
		The status should be success
		The line 1 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 2 of output should equal 'every pass matches a fresh run'
	End

	# pMax turned off, or its limit raised: no /24 stays collapsed.
	pp_setting() {
		pp_pass 5 "$PP_A6" "$PP_B"
		pp_pass "$1" "$PP_A6" "$PP_B"
		pp_rows A_v4
		pp_rows B_v4
		pp_verdict
	}

	Context 'when the setting changes'
	Parameters
		'turned off' 0
		'raised to 10' 10
	End

	It "gives every row back when pMax is $1"
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_setting "$2"
		The status should be success
		The line 1 of output should equal '198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.1'
		The line 2 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End
	End

	# An Update that stops part way: one move fails once (the Nth move onto file $1). The next Update with the same
	# lists must still give the lists of a fresh run.
	pp_stop() {
		pp_pass 5 "$PP_A6" "$PP_B"
		PP_FAIL_FILE="$1"; PP_FAIL_NTH="$2"; PP_FAIL_SEEN=0
		mv() {
			for _d do :; done
			if [ "${_d##*/}" = "${PP_FAIL_FILE:-}" ]; then
				PP_FAIL_SEEN=$((PP_FAIL_SEEN + 1))
				echo "$PP_FAIL_SEEN" >> "${work}/fails"
				[ "$(grep -c ^ "${work}/fails")" -eq "$PP_FAIL_NTH" ] && return 1
			fi
			command mv "$@"
		}
		pp_update 5 "$PP_A3" "$PP_B"
		unset -f mv
		[ -s "${work}/fails" ] && [ "$(grep -c ^ "${work}/fails")" -ge "$PP_FAIL_NTH" ] && echo 'the move failed'
		pp_pass 5 "$PP_A3" "$PP_B"
		pp_rows B_v4
		pp_verdict
	}

	Context 'when an Update stops part way'
	Parameters
		'at the first list it rebuilds' A_v4.txt 2
		'at the second list it rebuilds' B_v4.txt 1
		'before it records the new groups' pmax.applied 1
	End

	It "recovers on the next Update when pMax stops $1"
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_stop "$2" "$3"
		The status should be success
		The line 1 of output should equal 'the move failed'
		The line 2 of output should equal '198.51.100.5 198.51.100.6 203.0.113.2'
		The line 3 of output should equal 'every pass matches a fresh run'
	End
	End

	# The copy of a list's recompute result cannot be written (a full disk): that Update and the next are still right.
	pp_no_copy() {
		pp_pass 5 "$PP_A6" "$PP_B"
		cp() {
			for _d do :; done
			[ "${_d##*/}" = 'B_v4.res.new' ] && { echo 'the copy failed' >> "${work}/copyfail"; return 1; }
			command cp "$@"
		}
		pp_update 5 "$PP_A3" "$PP_B"
		unset -f cp
		pp_dump > "${work}/got"; pp_fresh 5 "$PP_A3" "$PP_B" > "${work}/want"
		cmp -s "${work}/got" "${work}/want" && echo 'that Update matches a fresh run'
		cat "${work}/copyfail" 2>/dev/null
		pp_pass 5 "$PP_A3" "$PP_B"
		pp_verdict
	}

	It 'stays right when the copy of a recompute result cannot be written'
		Skip if 'iprange is not installed' pp_no_iprange
		When call pp_no_copy
		The status should be success
		The line 1 of output should equal 'that Update matches a fresh run'
		The line 2 of output should equal 'the copy failed'
		The line 3 of output should equal 'every pass matches a fresh run'
	End
End
