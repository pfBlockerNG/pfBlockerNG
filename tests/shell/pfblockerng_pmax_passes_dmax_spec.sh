#shellcheck shell=sh
# dMax acts inside the recompute, pMax after it (with dRep and pRep both on). These examples change the dMax
# settings between Updates (on, off, its value, the excluded countries) and compare the deny lists after each
# Update with a run of the same Update from an empty state. Addresses: RFC 5737; the GeoIP stand-in says US.

# shellcheck disable=SC2034  # consumed by the sourced pfblockerng.sh functions
pq_setup() {
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pmaxdmax.XXXXXX")"
	pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; pfbmatchgen="${work}/gen/"; tmpdir="${work}/tmp"
	mkdir -p "$pfbdeny" "$pfbsnap" "$pfbmatchgen" "$tmpdir"
	masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"
	pfbcustomlists="${work}/customlists"; true > "$pfbcustomlists"
	pfbsuppression="${work}/suppression.txt"; true > "$pfbsuppression"
	tempfile="${tmpdir}/t1"; tempfile2="${tmpdir}/t2"; dupfile="${tmpdir}/t3"; dedupfile="${tmpdir}/t4"; addfile="${tmpdir}/t5"
	ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'; now='now'; dedup='off'
	pathaggregate="$(pq_real_iprange)"
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
}
pq_cleanup() { rm -rf "$work"; }
pq_real_iprange() { ( PATH="$(printf '%s\n' "${PATH}" | sed "s#${PFB_SHIMS}:##")"; command -v iprange 2>/dev/null ); }
pq_no_iprange() { [ -z "$(pq_real_iprange)" ] && [ -z "${CI:-}" ]; }

# pq_update '<dmax> <excluded country> <pmax>' <list>=<rows> ...: one Update as the IP settings choose it.
# dmax 0: dRep off; pmax 0: pRep off. Both on: the recompute applies dMax, then the pMax follow-up runs. One on:
# the recompute applies it alone.
pq_update() {
	set -f; set -- $1 "$@"; set +f
	_dmax="$1"; _cc="$2"; _pmax="$3"; shift 4
	true > "${work}/members"
	for _l in "$@"; do
		_n="${_l%%=*}"
		printf '%s\n' ${_l#*=} > "${pfbsnap}${_n}.snap"
		[ -f "${pfbdeny}${_n}.txt" ] || cp "${pfbsnap}${_n}.snap" "${pfbdeny}${_n}.txt"
		printf '%s\n' "${pfbsnap}${_n}.snap" >> "${work}/members"
	done
	_mode=off; _max=0; _fup=0
	if [ "$_dmax" != 0 ]; then _mode=dmax; _max="$_dmax"; _fup="$_pmax"; elif [ "$_pmax" != 0 ]; then _mode=pmax; _max="$_pmax"; fi
	pfb_recompute recompute v4 "${work}/members" "${work}/counts" off "$_mode" "$_max" "$_cc" off block "$_fup" > /dev/null 2>&1
	if [ "$_fup" != 0 ]; then
		( rm -f "$dedupfile" "$addfile"; max="$_fup"; count=0; countb=0; reputation_pmax ) > /dev/null 2>&1
	fi
	for _l in "$@"; do
		( alias="${_l%%=*}"; max="${pfbdeny%/}"; suppress ) > /dev/null 2>&1
	done
	return 0
}
pq_dump() {
	for _f in "${pfbdeny}"*.txt; do
		printf '%s: %s\n' "${_f##*/}" "$(LC_ALL=C sort "$_f" | tr '\n' ' ' | sed 's/ *$//')"
	done
}
# pq_pass '<settings>' <lists...>: one Update, compared with the same Update from an empty state.
pq_pass() {
	pq_update "$@"
	pq_dump > "${work}/got"
	( pq_setup; pq_update "$@"; pq_dump; pq_cleanup ) > "${work}/want"
	cmp -s "${work}/got" "${work}/want" || { echo "after: $1"; diff "${work}/want" "${work}/got"; } >> "${work}/diffs"
	return 0
}
pq_verdict() { if [ -s "${work}/diffs" ]; then cat "${work}/diffs"; else echo 'every pass matches a fresh run'; fi; }

# 198.51.100.0/24: six rows over two lists. 203.0.113.0/24: four rows in A_v4 (dMax 3 takes it, dMax 5 does not).
PQ_A='A_v4=198.51.100.1 198.51.100.2 198.51.100.3 198.51.100.4 203.0.113.1 203.0.113.2 203.0.113.3 203.0.113.4'
PQ_B='B_v4=198.51.100.5 198.51.100.6 192.0.2.9'

Describe 'the pMax follow-up when the dMax settings change'
	BeforeAll 'pfb_source'
	Before 'pq_setup'
	After 'pq_cleanup'

	pq_steps() {
		for _s do pq_pass "$_s" "$PQ_A" "$PQ_B"; done
		pq_verdict
	}

	Parameters
		'dRep turned off'                    '5 US 5'  '0 US 5'
		'dRep turned on'                     '0 US 5'  '5 US 5'
		'dMax applied, then its country excluded' '3 DE 5' '3 US 5'
		'its country no longer excluded'     '3 US 5'  '3 DE 5'
		'dMax raised past the /24'           '3 DE 10' '5 DE 10'
		'dMax lowered onto the /24'          '5 DE 10' '3 DE 10'
		'dMax takes the /24 pMax held'       '5 US 5'  '5 DE 5'
		'pMax takes the /24 dMax held'       '5 DE 5'  '5 US 5'
		'pRep turned off'                    '5 US 5'  '5 US 0'
		'pRep turned on'                     '5 US 0'  '5 US 5'
	End

	It "matches a fresh run on every Update: $1"
		Skip if 'iprange is not installed' pq_no_iprange
		When call pq_steps "$2" "$3" "$2"
		The status should be success
		The output should equal 'every pass matches a fresh run'
	End
End
