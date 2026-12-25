#shellcheck shell=sh
# The recompute records, per family, what it may have taken out of the lists: snapshot/recompute_<family>.state holds
# 'dedup' and 'dmax' for the settings of the pass, closed by 'end'. An Update compares it with the settings that are on
# now, and builds the lists again when they differ. The record names a setting before the first list is published with
# it, and drops one only when every list was built without it: a pass that stops is repeated. Addresses: RFC 5737.

# shellcheck disable=SC2034  # consumed by the sourced pfblockerng.sh functions
rs_setup() {
	unset -f mv
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/recstate.XXXXXX")"
	pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; pfbmatchgen="${work}/gen/"; tmpdir="${work}/tmp"; pfborig="${work}/orig/"
	mkdir -p "$pfbdeny" "$pfbsnap" "$pfbmatchgen" "$tmpdir" "$pfborig"
	masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"
	pfbcustomlists="${work}/customlists"
	ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'
	# Every row here is a host, so an equal line is all De-Duplication can find.
	# shellcheck disable=SC2016  # expanded by the stub
	printf '%s\n' '#!/bin/sh' 'exec grep -vxF -f "$2" "$3"' > "${work}/grepcidr"
	pathgrepcidr="${work}/grepcidr"; chmod +x "$pathgrepcidr"
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
	printf '192.0.2.1\n192.0.2.2\n' > "${pfbsnap}A_v4.snap"
	printf '192.0.2.1\n192.0.2.3\n' > "${pfbsnap}B_v4.snap"
	printf '%s\n' "${pfbsnap}A_v4.snap" "${pfbsnap}B_v4.snap" > "${work}/members"
	printf '2001:db8::1\n' > "${pfbsnap}A_v6.snap"
	printf '2001:db8::1\n2001:db8::2\n' > "${pfbsnap}B_v6.snap"
	printf '%s\n' "${pfbsnap}A_v6.snap" "${pfbsnap}B_v6.snap" > "${work}/members6"
}
rs_cleanup() { rm -rf "$work"; }

# rs_pass <dedup> <repmode> [family]: one recompute; the /24 of every list pair is over dMax 2.
rs_pass() {
	if [ "${3:-v4}" = v6 ]; then
		pfb_recompute recompute v6 "${work}/members6" "${work}/counts6" "$1" "$2" 2 CA off block 0 > /dev/null 2>&1
	else
		pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$1" "$2" 2 CA off block 0 > /dev/null 2>&1
	fi
}
rs_state() { cat "${pfbsnap}recompute_${1:-v4}.state" 2>/dev/null || echo none; }
rs_rows() { LC_ALL=C sort "${pfbdeny}$1.txt" | tr '\n' ' ' | sed 's/ *$//'; echo; }

# The publish of list $1 fails.
rs_break() {
	rs_broken="$1.txt"
	# shellcheck disable=SC2329  # called by the recompute
	mv() {
		for _d do :; done
		[ "${_d##*/}" != "$rs_broken" ] || return 1
		command mv "$@"
	}
}

Describe 'the record of what the recompute took out of the lists'
	BeforeAll 'pfb_source'
	Before 'rs_setup'
	After 'rs_cleanup'

	Parameters
		on  off  'dedup end'
		on  dmax 'dedup dmax end'
		off dmax 'dmax end'
		off pmax 'end'
		off off  'end'
	End

	It "De-Duplication $1, $2: '$3'"
		rs_one() { rs_pass "$1" "$2"; rs_state; }
		When call rs_one "$1" "$2"
		The output should equal "$3"
	End
End

Describe 'the record after the settings change'
	BeforeAll 'pfb_source'
	Before 'rs_setup'
	After 'rs_cleanup'

	It 'each family has its own'
		rs_families() { rs_pass on off; rs_pass on off v6; rs_pass off off; rs_state v4; rs_state v6; rs_pass off off v6; rs_state v6; }
		When call rs_families
		The output should equal "$(printf 'end\ndedup end\nend')"
	End

	It 'the lists have their rows back when it no longer names De-Duplication'
		rs_back() { rs_pass on off; rs_rows B_v4; rs_pass off off; rs_state; rs_rows B_v4; }
		When call rs_back
		The output should equal "$(printf '192.0.2.3\nend\n192.0.2.1 192.0.2.3')"
	End

	It 'a pass that stops before every list is built keeps what the earlier pass did, and adds its own'
		rs_stop() {
			rs_pass on off
			rs_break B_v4; rs_pass off dmax; echo "$?"; unset -f mv
			rs_state
			rs_pass off dmax; echo "$?"; rs_state
		}
		When call rs_stop
		The output should equal "$(printf '1\ndedup dmax end\n0\ndmax end')"
	End

	It 'a first pass that stops names its settings, and what an earlier version may have used'
		rs_first() { rs_break B_v4; rs_pass on off; unset -f mv; rs_state; }
		When call rs_first
		The output should equal 'dedup dmax end'
	End

	It 'a pass without De-Duplication that stops counts lists of an earlier version, with no record, as built with both'
		rs_upgrade() { rs_pass on off; rm -f "${pfbsnap}"*.state; rs_break B_v4; rs_pass off off; unset -f mv; rs_state; }
		When call rs_upgrade
		The output should equal 'dedup dmax end'
	End

	It 'a record with no end, as a full disk leaves it, counts as both too'
		rs_short() { rs_pass on off; true > "${pfbsnap}recompute_v4.state"; rs_break B_v4; rs_pass off off; unset -f mv; rs_state; }
		When call rs_short
		The output should equal 'dedup dmax end'
	End

	It 'a pass that cannot write it changes no list, and says so'
		rs_unwritable() {
			rs_pass off off
			rm -f "${pfbsnap}recompute_v4.state"; mkdir "${pfbsnap}recompute_v4.state"
			rs_pass on off; echo "$?"
			rs_rows B_v4
			grep -c 'cannot record' "$errorlog"
			find "$pfbdeny" -name '*.new' | wc -l | tr -d ' '
		}
		When call rs_unwritable
		The output should equal "$(printf '1\n192.0.2.1 192.0.2.3\n1\n0')"
	End
End
