#shellcheck shell=sh
# Turning pRep off must give each list the rows a rebuild from an empty state would give it. The follow-up's
# pmax.applied record (and pmax.held, when pMax ran inside the recompute) is what makes that one pass run.
# pmax.held is written before any list can be published with a pMax /24. A pass that stops still has it.
# .res is the list before pMax and is already de-duplicated when De-Duplication was on; the snapshot is the
# source a rebuild uses. A pass that stops keeps the record so the next Update repeats it. Addresses: RFC 5737.

# shellcheck disable=SC2034  # consumed by the sourced pfblockerng.sh functions
ro_setup() {
	unset -f mv
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pmaxoff.XXXXXX")"
	pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; pfbmatchgen="${work}/gen/"; tmpdir="${work}/tmp"
	mkdir -p "$pfbdeny" "$pfbsnap" "$pfbmatchgen" "$tmpdir" "${work}/orig"
	masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"; pfborig="${work}/orig/"
	true > "$masterfile"; true > "$mastercat"; true > "$errorlog"
	pfbcustomlists="${work}/customlists"
	printf 'T_v4 typed\n' > "$pfbcustomlists"
	pfbsuppression="${work}/suppression.txt"
	printf '198.51.100.9/32\n' > "$pfbsuppression"
	tempfile="${tmpdir}/t1"; tempfile2="${tmpdir}/t2"; dupfile="${tmpdir}/t3"; dedupfile="${tmpdir}/t4"; addfile="${tmpdir}/t5"
	ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'; now='now'; dedup='off'
	pathaggregate="$(ro_real_iprange)"
	pathgrepcidr="${work}/grepcidr"
	printf '%s\n' '#!/bin/sh' 'exit 0' > "$pathgrepcidr"
	chmod +x "$pathgrepcidr"
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
}
ro_cleanup() { rm -rf "$work"; }
ro_real_iprange() { ( PATH="$(printf '%s\n' "${PATH}" | sed "s#${PFB_SHIMS}:##")"; command -v iprange 2>/dev/null ); }
ro_no_iprange() { [ -z "$(ro_real_iprange)" ] && [ -z "${CI:-}" ]; }

# Snapshots are the rebuild source. Deny files are created only when missing, as a download does.
ro_seed() {
	printf '%s\n' 192.0.2.21 198.51.100.9 > "${pfbsnap}A_v4.snap"
	printf '%s\n' 192.0.2.22 192.0.2.23 203.0.113.5 > "${pfbsnap}B_v4.snap"
	printf '%s\n' 192.0.2.24 198.51.100.9 > "${pfbsnap}T_v4.snap"
	cp "${pfbsnap}T_v4.snap" "${pfbsnap}T_v4.typed"
	for _n in A_v4 B_v4 T_v4; do
		[ -f "${pfbdeny}${_n}.txt" ] || cp "${pfbsnap}${_n}.snap" "${pfbdeny}${_n}.txt"
	done
	printf '%s\n' "${pfbsnap}A_v4.snap" "${pfbsnap}B_v4.snap" "${pfbsnap}T_v4.snap" > "${work}/members"
}

ro_followup() {
	ro_seed
	pfb_recompute recompute v4 "${work}/members" "${work}/counts" off dmax 5 US off block 2 > /dev/null 2>&1
	( rm -f "$dedupfile" "$addfile"; max=2; count=0; countb=0; reputation_pmax ) > /dev/null 2>&1
}

ro_prep_only() {
	ro_seed
	pfb_recompute recompute v4 "${work}/members" "${work}/counts" off pmax 2 US off block 0 > /dev/null 2>&1
}

# Settings off: no De-Duplication, no dMax, no pMax follow-up. Reads the snapshots.
ro_off() {
	pfb_recompute recompute v4 "${work}/members" "${work}/counts" off off 0 US off block 0 > /dev/null 2>&1
}

ro_suppress() {
	for _n in A_v4 B_v4; do
		( alias="$_n"; max="${pfbdeny%/}"; suppress ) > /dev/null 2>&1
	done
	( alias='T_v4'; max="${pfbdeny%/}"; suppress typed ) > /dev/null 2>&1
	emptyfiles
}

ro_dump() {
	for _f in "${pfbdeny}"*.txt; do
		[ -f "$_f" ] || continue
		printf '%s: %s\n' "${_f##*/}" "$(LC_ALL=C sort "$_f" | tr '\n' ' ' | sed 's/ *$//')"
	done
}

# $1 suppress|bare — the same lists from an empty state, settings off.
ro_fresh() {
	(
		_sup="$(cat "$pfbsuppression")"
		_cus="$(cat "$pfbcustomlists")"
		ro_setup
		printf '%s\n' "$_sup" > "$pfbsuppression"
		printf '%s\n' "$_cus" > "$pfbcustomlists"
		ro_seed
		ro_off
		if [ "$1" = suppress ]; then ro_suppress; fi
		ro_dump
		ro_cleanup
	)
}

# The first publish of A_v4 fails once. The record must still be there; the next pass finishes.
ro_fail_publish() {
	ro_fail_n=0
	mv() {
		for _d do :; done
		if [ "${_d##*/}" = 'A_v4.txt' ]; then
			ro_fail_n=$((ro_fail_n + 1))
			[ "$ro_fail_n" -eq 1 ] && return 1
		fi
		command mv "$@"
	}
	ro_off
	unset -f mv
}

Describe 'the Update after pMax is turned off'
	BeforeAll 'pfb_source'
	Before 'ro_setup'
	After 'ro_cleanup'

	# Follow-up collapse, then both Reputation settings and De-Duplication off. B's .res holds rows of an earlier pass, so a
	# restore that read the result copy (de-duplicated when De-Duplication was on) cannot match a fresh run.
	ro_followup_stops() {
		ro_followup
		ro_fail_publish
		if [ -f "${pfbsnap}pmax.applied" ] && [ "$(tail -n 1 "${pfbsnap}pmax.applied")" = 'end' ]; then
			echo 'record kept'
		else
			echo 'record gone'
		fi
		printf '198.51.100.50\n' > "${pfbsnap}B_v4.res"
		ro_off
		ro_suppress
		if [ -f "${pfbsnap}pmax.applied" ]; then echo 'record remains'; else echo 'record removed'; fi
		ro_dump > "${work}/got"
		ro_fresh suppress > "${work}/want"
		if cmp -s "${work}/got" "${work}/want"; then echo 'matches a fresh run'; else echo 'differs from a fresh run'; fi
		if grep -q '198.51.100.50' "${work}/got"; then echo 'used the result copy'; else echo 'ignored the result copy'; fi
	}

	It 'gives the rows back, with Suppression, after a pass that stopped'
		Skip if 'iprange is not installed' ro_no_iprange
		When call ro_followup_stops
		The status should be success
		The line 1 of output should equal 'record kept'
		The line 2 of output should equal 'record removed'
		The line 3 of output should equal 'matches a fresh run'
		The line 4 of output should equal 'ignored the result copy'
	End

	# pRep alone collapses inside the recompute and leaves pmax.held, not group lines.
	ro_prep_stops() {
		ro_prep_only
		if [ -f "${pfbsnap}pmax.held" ]; then echo 'marker kept'; else echo 'marker absent'; fi
		ro_fail_publish
		if [ -f "${pfbsnap}pmax.held" ]; then echo 'marker kept'; else echo 'marker absent'; fi
		ro_off
		if [ -f "${pfbsnap}pmax.held" ] || [ -f "${pfbsnap}pmax.applied" ]; then
			echo 'marker remains'
		else
			echo 'marker removed'
		fi
		ro_dump > "${work}/got"
		ro_fresh bare > "${work}/want"
		if cmp -s "${work}/got" "${work}/want"; then echo 'matches a fresh run'; else echo 'differs from a fresh run'; fi
	}

	It 'gives the rows back when pMax ran inside the recompute and the pass then stopped'
		When call ro_prep_stops
		The status should be success
		The line 1 of output should equal 'marker kept'
		The line 2 of output should equal 'marker kept'
		The line 3 of output should equal 'marker removed'
		The line 4 of output should equal 'matches a fresh run'
	End

	# pMax inside the recompute. B's publish fails after A already holds 192.0.2.0/24, and this pass writes no
	# group record. The marker has to be there already.
	ro_prep_b_fails() {
		mv() {
			for _d do :; done
			if [ "${_d##*/}" = 'B_v4.txt' ]; then return 1; fi
			command mv "$@"
		}
		ro_seed
		_rc=0
		pfb_recompute recompute v4 "${work}/members" "${work}/counts" off pmax 2 US off block 0 > /dev/null 2>&1 || _rc=$?
		unset -f mv
		if grep -qx '192.0.2.0/24' "${pfbdeny}A_v4.txt"; then echo 'A holds the /24'; else echo 'A has no /24'; fi
		if [ -f "${pfbsnap}pmax.held" ]; then echo 'marker kept'; else echo 'marker absent'; fi
		if [ -f "${pfbsnap}pmax.applied" ]; then echo 'group record present'; else echo 'no group record'; fi
		if [ "$_rc" -ne 0 ]; then echo 'pass stopped'; else echo 'pass finished'; fi
	}

	It 'keeps the marker when pMax inside the recompute publishes A and then B fails'
		When call ro_prep_b_fails
		The status should be success
		The line 1 of output should equal 'A holds the /24'
		The line 2 of output should equal 'marker kept'
		The line 3 of output should equal 'no group record'
		The line 4 of output should equal 'pass stopped'
	End

	# dRep and pRep, and one list has no result copy, so reputation_pmax takes the old path. Both records are on
	# disk. The path drops the group record, collapses, and the marker stays.
	ro_old_path_collapses() {
		ro_seed
		pfb_recompute recompute v4 "${work}/members" "${work}/counts" off dmax 5 US off block 2 > /dev/null 2>&1
		rm -f "${pfbsnap}B_v4.res"
		printf 'end\n' > "${pfbsnap}pmax.held"
		printf '192.0.2 A_v4\nend\n' > "${pfbsnap}pmax.applied"
		rm -f "$dedupfile" "$addfile"
		max=2; count=0; countb=0
		reputation_pmax > /dev/null 2>&1
		if grep -qx '192.0.2.0/24' "${pfbdeny}A_v4.txt"; then echo 'A holds the /24'; else echo 'A has no /24'; fi
		if [ -f "${pfbsnap}pmax.held" ]; then echo 'marker kept'; else echo 'marker absent'; fi
		if [ -f "${pfbsnap}pmax.applied" ]; then echo 'group record present'; else echo 'group record dropped'; fi
	}

	It 'keeps the marker when the old pMax path collapses a list that has no result copy'
		When call ro_old_path_collapses
		The status should be success
		The line 1 of output should equal 'A holds the /24'
		The line 2 of output should equal 'marker kept'
		The line 3 of output should equal 'group record dropped'
	End

	# First group pass: nothing is recorded yet. The lists are rebuilt, then pmax.applied is written. Stopping
	# between the two leaves the /24, and the marker has to be there already.
	ro_groups_record_fails() {
		ro_seed
		pfb_recompute recompute v4 "${work}/members" "${work}/counts" off dmax 5 US off block 2 > /dev/null 2>&1
		rm -f "${pfbsnap}pmax.held" "${pfbsnap}pmax.applied"
		mv() {
			for _d do :; done
			if [ "${_d##*/}" = 'pmax.applied' ]; then return 1; fi
			command mv "$@"
		}
		rm -f "$dedupfile" "$addfile"
		max=2; count=0; countb=0
		reputation_pmax > /dev/null 2>&1
		unset -f mv
		if grep -qx '192.0.2.0/24' "${pfbdeny}A_v4.txt"; then echo 'A holds the /24'; else echo 'A has no /24'; fi
		if [ -f "${pfbsnap}pmax.held" ]; then echo 'marker kept'; else echo 'marker absent'; fi
		if [ -f "${pfbsnap}pmax.applied" ]; then echo 'group record present'; else echo 'no group record'; fi
	}

	It 'keeps the marker when the first group pass publishes the lists and then cannot record them'
		When call ro_groups_record_fails
		The status should be success
		The line 1 of output should equal 'A holds the /24'
		The line 2 of output should equal 'marker kept'
		The line 3 of output should equal 'no group record'
	End
End
