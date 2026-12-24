#shellcheck shell=sh
# A typed Custom List shares a /24 with a feed, Suppression is on, and dMax and pMax are both on. Each finished
# Update (recompute, the pMax follow-up, Suppression) is compared with the same Update from an empty state: the
# lists must not depend on the earlier Updates. The typed address on the Suppression list stays in the Custom
# List; the feed's /24 is published without it. Addresses: RFC 5737.

# shellcheck disable=SC2034  # consumed by the sourced pfblockerng.sh functions
pj_setup() {
	unset -f mv cp 2>/dev/null
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pmaxtyped.XXXXXX")"
	pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; pfbmatchgen="${work}/gen/"; tmpdir="${work}/tmp"
	mkdir -p "$pfbdeny" "$pfbsnap" "$pfbmatchgen" "$tmpdir" "${work}/feeds"
	masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"
	pfbcustomlists="${work}/customlists"; printf 'T_v4\n' > "$pfbcustomlists"
	pfbsuppression="${work}/suppression.txt"; printf '198.51.100.100/32\n' > "$pfbsuppression"
	tempfile="${tmpdir}/t1"; tempfile2="${tmpdir}/t2"; dupfile="${tmpdir}/t3"; dedupfile="${tmpdir}/t4"; addfile="${tmpdir}/t5"
	ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'; now='now'; dedup="${PJ_DEDUP:-off}"
	pathaggregate="$(pj_real_iprange)"
	pathgrepcidr="${work}/grepcidr"; pj_grepcidr_stub "$pathgrepcidr"
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
	PJ_FAIL=''; PJ_STOP=''
}
pj_cleanup() { rm -rf "$work"; }

# The real iprange (Suppression needs its CIDR arithmetic): spec_helper puts a stand-in ahead of it on PATH.
pj_real_iprange() { ( PATH="$(printf '%s\n' "${PATH}" | sed "s#${PFB_SHIMS}:##")"; command -v iprange 2>/dev/null ); }
# Skipped only off CI; CI installs iprange, so a missing one fails there.
pj_no_iprange() { [ -z "$(pj_real_iprange)" ] && [ -z "${CI:-}" ]; }

# grepcidr -vf stand-in for IPv4 (as in pfblockerng_recompute_spec.sh): prints the rows of $3 inside no row of $2.
pj_grepcidr_stub() {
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

# True when $1 is a typed Deny Custom List (named in pfbcustomlists, not "resolved").
pj_is_typed() {
	[ -f "$pfbcustomlists" ] && LC_ALL=C awk -v a="$1" '$1 "" == a "" && $2 != "resolved" { f = 1 } END { exit !f }' "$pfbcustomlists"
}

# pj_feed <list> <rows...>: the list's rows for the next Update that downloads it.
pj_feed() { _n="$1"; shift; printf '%s\n' "$@" > "${work}/feeds/${_n}"; }

# The over-the-limit pair: four feed hosts and three typed hosts in 198.51.100.0/24 (pMax 5), plus one host outside that /24.
# 198.51.100.100 is typed and on the Suppression list.
pj_over_feeds() {
	pj_feed F_v4 198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.1
	pj_feed T_v4 198.51.100.5 198.51.100.6 198.51.100.100
}

# pj_update <pmax> [force]: one Update. A list whose rows differ from its snapshot (every list with 'force') is
# written to the live deny file and the snapshot, as the download does, and a typed list's rows are kept for
# Suppression. The recompute runs in dMax mode with the country excluded (dMax takes nothing) and gets the pMax
# follow-up value. PJ_FAIL names a list whose result copy fails. PJ_STOP=between returns after the pMax pass,
# before Suppression.
pj_update() {
	_max="$1"; _force="${2:-}"
	true > "${work}/members"
	for _f in "${work}/feeds/"*; do
		[ -f "$_f" ] || continue
		_n="${_f##*/}"
		if [ -n "$_force" ] || ! cmp -s "$_f" "${pfbsnap}${_n}.snap"; then
			cp "$_f" "${pfbdeny}${_n}.txt"
			cp "$_f" "${pfbsnap}${_n}.snap"
			if pj_is_typed "$_n"; then cp "$_f" "${pfbsnap}${_n}.typed"; fi
		fi
		printf '%s\n' "${pfbsnap}${_n}.snap" >> "${work}/members"
	done
	if [ -n "${PJ_FAIL}" ]; then
		cp() {
			for _d do :; done
			if [ "${_d##*/}" = "${PJ_FAIL}.res.new" ]; then echo x >> "${work}/copyfail"; return 1; fi
			command cp "$@"
		}
	fi
	pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$dedup" dmax 5 US off block "$_max" > /dev/null 2>&1
	unset -f cp; PJ_FAIL=''
	if [ "$dedup" = 'on' ]; then
		printf '2001:db8::1\n' > "${pfbsnap}V_v6.snap"
		[ -f "${pfbdeny}V_v6.txt" ] || command cp "${pfbsnap}V_v6.snap" "${pfbdeny}V_v6.txt"
		printf '%s\n' "${pfbsnap}V_v6.snap" > "${work}/members6"
		pfb_recompute recompute v6 "${work}/members6" "${work}/counts6" on off 0 US off block 0 > /dev/null 2>&1
	fi
	if [ "$_max" != 0 ]; then
		( rm -f "$dedupfile" "$addfile"; max="$_max"; count=0; countb=0; reputation_pmax ) > /dev/null 2>&1
	fi
	if [ "${PJ_STOP:-}" = between ]; then
		echo x >> "${work}/stopped"
		PJ_STOP=''
		return 0
	fi
	for _f in "${work}/feeds/"*; do
		[ -f "$_f" ] || continue
		_n="${_f##*/}"
		if pj_is_typed "$_n"; then
			( alias="$_n"; max="${pfbdeny%/}"; suppress typed ) > /dev/null 2>&1
		else
			( alias="$_n"; max="${pfbdeny%/}"; suppress ) > /dev/null 2>&1
		fi
	done
	emptyfiles
	return 0
}

# Every deny list, one line each with its rows sorted; with De-Duplication on, also whether the masterfile holds
# exactly the rows of the deny lists.
pj_dump() {
	for _f in "${pfbdeny}"*.txt; do
		[ -f "$_f" ] || continue
		printf '%s: %s\n' "${_f##*/}" "$(LC_ALL=C sort "$_f" | tr '\n' ' ' | sed 's/ *$//')"
	done
	[ "$dedup" = 'on' ] || return 0
	for _f in "${pfbdeny}"*.txt; do _a="${_f##*/}"; sed "s/^/${_a%.txt} /" "$_f"; done | LC_ALL=C sort > "${work}/master.want"
	if LC_ALL=C sort "$masterfile" | cmp -s - "${work}/master.want"; then echo 'masterfile: the deny lists'; else echo 'masterfile: differs'; fi
}

# The same feeds, Suppression list and Custom List register from an empty state, one Update, dumped.
pj_fresh() {
	(
		_src="${work}"; _dd="$dedup"
		pj_setup; dedup="$_dd"; PJ_FAIL=''; PJ_STOP=''
		command cp "${_src}/suppression.txt" "$pfbsuppression"
		command cp "${_src}/customlists" "$pfbcustomlists"
		for _f in "${_src}/feeds/"*; do [ ! -f "$_f" ] || command cp "$_f" "${work}/feeds/"; done
		pj_update "$@" && pj_dump
		pj_cleanup
	)
}

# pj_pass <pmax> [force]: one Update, compared with a fresh run; a difference is kept in ${work}/diffs.
pj_pass() {
	pj_update "$@"
	pj_dump > "${work}/got"
	pj_fresh "$@" > "${work}/want"
	cmp -s "${work}/got" "${work}/want" || {
		echo "after: pmax $*"; diff "${work}/want" "${work}/got"
	} >> "${work}/diffs"
	return 0
}
pj_verdict() {
	if [ -s "${work}/diffs" ]; then cat "${work}/diffs"; else echo 'every pass matches a fresh run'; fi
}

# The rows of deny list $1 on one line, sorted.
pj_rows() { printf '%s\n' "$(LC_ALL=C sort "${pfbdeny}$1.txt" | tr '\n' ' ' | sed 's/ *$//')"; }

# Over the limit, an unchanged Update, a Force Reload, back under the limit, then a stop after pMax and before
# Suppression while the /24 is over the limit again. The next Update finishes it.
pj_story() {
	pj_over_feeds
	pj_pass 5
	echo "over-typed: $(pj_rows T_v4)"
	echo "over-feed: $(pj_rows F_v4)"
	pj_pass 5
	echo "unchanged-typed: $(pj_rows T_v4)"
	pj_pass 5 force
	echo "force-typed: $(pj_rows T_v4)"
	echo "force-feed: $(pj_rows F_v4)"
	pj_feed F_v4 198.51.100.1 203.0.113.1
	pj_pass 5
	echo "under-feed: $(pj_rows F_v4)"
	echo "under-typed: $(pj_rows T_v4)"
	pj_feed F_v4 198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.9
	PJ_STOP=between
	pj_update 5
	[ -s "${work}/stopped" ] && echo stopped
	echo "mid-typed: $(pj_rows T_v4)"
	echo "mid-feed: $(pj_rows F_v4)"
	pj_pass 5
	echo "resumed-typed: $(pj_rows T_v4)"
	echo "resumed-feed: $(pj_rows F_v4)"
	pj_verdict
}

# The record of the /24 groups loses its end line. The next Update, with the same rows, rebuilds every list.
pj_unfinished() {
	pj_over_feeds
	pj_pass 5
	sed '$d' "${pfbsnap}pmax.applied" > "${work}/applied" && cat "${work}/applied" > "${pfbsnap}pmax.applied"
	pj_pass 5
	echo "unfinished-typed: $(pj_rows T_v4)"
	echo "unfinished-feed: $(pj_rows F_v4)"
	pj_verdict
}

# The copy of the typed list's recompute result fails, so this Update takes the old pMax path. The next Update
# is back under the limit.
pj_old_path() {
	pj_over_feeds
	PJ_FAIL=T_v4
	pj_pass 5
	echo "old-typed: $(pj_rows T_v4)"
	echo "old-feed: $(pj_rows F_v4)"
	[ -s "${work}/copyfail" ] && echo 'the copy failed'
	pj_feed F_v4 198.51.100.1 203.0.113.1
	pj_pass 5
	echo "old-under-feed: $(pj_rows F_v4)"
	echo "old-under-typed: $(pj_rows T_v4)"
	pj_verdict
}

Describe 'pMax and Suppression on a typed Custom List that shares a /24 with a feed'
	BeforeAll 'pfb_source'
	Before 'pj_setup'
	After 'pj_cleanup'

	It 'keeps the typed address and matches a fresh run over, unchanged, on a Force Reload, under, and after a stop'
		Skip if 'iprange is not installed' pj_no_iprange
		When call pj_story
		The status should be success
		The line 1 of output should equal 'over-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 2 of output should equal 'over-feed: 198.51.100.0/26 198.51.100.101 198.51.100.102/31 198.51.100.104/29 198.51.100.112/28 198.51.100.128/25 198.51.100.64/27 198.51.100.96/30 203.0.113.1'
		The line 3 of output should equal 'unchanged-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 4 of output should equal 'force-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 5 of output should equal 'force-feed: 198.51.100.0/26 198.51.100.101 198.51.100.102/31 198.51.100.104/29 198.51.100.112/28 198.51.100.128/25 198.51.100.64/27 198.51.100.96/30 203.0.113.1'
		The line 6 of output should equal 'under-feed: 198.51.100.1 203.0.113.1'
		The line 7 of output should equal 'under-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 8 of output should equal 'stopped'
		The line 9 of output should equal 'mid-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 10 of output should equal 'mid-feed: 198.51.100.0/24 203.0.113.9'
		The line 11 of output should equal 'resumed-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 12 of output should equal 'resumed-feed: 198.51.100.0/26 198.51.100.101 198.51.100.102/31 198.51.100.104/29 198.51.100.112/28 198.51.100.128/25 198.51.100.64/27 198.51.100.96/30 203.0.113.9'
		The line 13 of output should equal 'every pass matches a fresh run'
	End

	It 'matches a fresh run with De-Duplication on, and the masterfile follows the deny lists'
		Skip if 'iprange is not installed' pj_no_iprange
		BeforeCall 'dedup=on'
		When call pj_story
		The status should be success
		The output should include 'over-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The output should include 'stopped'
		The output should include 'every pass matches a fresh run'
		The output should not include 'masterfile: differs'
	End

	It 'rebuilds every list when the record of the groups is unfinished, and the typed address stays'
		Skip if 'iprange is not installed' pj_no_iprange
		When call pj_unfinished
		The status should be success
		The line 1 of output should equal 'unfinished-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 2 of output should equal 'unfinished-feed: 198.51.100.0/26 198.51.100.101 198.51.100.102/31 198.51.100.104/29 198.51.100.112/28 198.51.100.128/25 198.51.100.64/27 198.51.100.96/30 203.0.113.1'
		The line 3 of output should equal 'every pass matches a fresh run'
	End

	It 'keeps the typed address on the old pMax path and gives the feed its rows back once under the limit'
		Skip if 'iprange is not installed' pj_no_iprange
		When call pj_old_path
		The status should be success
		The line 1 of output should equal 'old-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 2 of output should equal 'old-feed: 198.51.100.0/26 198.51.100.101 198.51.100.102/31 198.51.100.104/29 198.51.100.112/28 198.51.100.128/25 198.51.100.64/27 198.51.100.96/30 203.0.113.1'
		The line 3 of output should equal 'the copy failed'
		The line 4 of output should equal 'old-under-feed: 198.51.100.1 203.0.113.1'
		The line 5 of output should equal 'old-under-typed: 198.51.100.100 198.51.100.5 198.51.100.6'
		The line 6 of output should equal 'every pass matches a fresh run'
	End
End
