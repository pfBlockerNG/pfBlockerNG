#shellcheck shell=sh
# A row leaves a Deny list only when an earlier list that keeps it blocks at least the same directions. The member
# list names what each list blocks, after its snapshot path: 'both' (Deny Both), 'in' (Deny Inbound), 'out' (Deny
# Outbound) or 'alias:<alias>' (Alias Deny, one group). 'both' stands in for 'both', 'in' and 'out'; every other
# list only for lists that block the same. The /24 of dMax and pMax, and the closing report, follow the same rule.
# Addresses: RFC 5737 and RFC 3849.

# shellcheck disable=SC2034  # consumed by the sourced pfblockerng.sh functions
ds_setup() {
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/dedupscope.XXXXXX")"
	pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"; pfbmatchgen="${work}/gen/"; tmpdir="${work}/tmp"
	pfborig="${work}/orig/"; pfbpermit="${work}/permit/"; pfbmatch="${work}/match/"; pfbnative="${work}/native/"
	pfsensealias="${work}/alias/"
	mkdir -p "$pfbdeny" "$pfbsnap" "$pfbmatchgen" "$tmpdir" "$pfborig" "$pfbpermit" "$pfbmatch" "$pfbnative" "$pfsensealias"
	masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"
	true > "$masterfile"; true > "$mastercat"
	pfbcustomlists="${work}/customlists"; true > "$pfbcustomlists"
	pfbmemberlists="${work}/members ${work}/members6"
	tempfile="${tmpdir}/t1"; tempfile2="${tmpdir}/t2"; dedupfile="${tmpdir}/t4"; addfile="${tmpdir}/t5"
	ip_placeholder='240.0.0.0'; ip_placeholder2='240\.0\.0\.0'; ip_placeholder3='240.0.0'; now='now'; dedup='on'
	pathgrepcidr="${work}/grepcidr"; ds_grepcidr_stub "$pathgrepcidr"
	pathpfctl="${work}/pfctl"; printf '#!/bin/sh\n' > "$pathpfctl"; chmod +x "$pathpfctl"
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
}
ds_cleanup() { rm -rf "$work"; }

# grepcidr -vf stand-in: prints the rows of $3 inside no row of $2. A host or prefix is spelled out in bits, so one
# comparison serves both families. A pattern file with no pattern prints nothing, as the real one does.
ds_grepcidr_stub() {
	cat > "$1" <<'STUB'
#!/bin/sh
LC_ALL=C awk -v patfile="$2" '
function bin(n, w,   s) { s = ""; while (w-- > 0) { s = (n % 2) s; n = int(n / 2) } return s }
function hex(h,   i, n) { n = 0; h = tolower(h); for (i = 1; i <= length(h); i++) n = n * 16 + index("0123456789abcdef", substr(h, i, 1)) - 1; return n }
function groups(s, a) { return s == "" ? 0 : split(s, a, ":") }
function key(row,   p, o, i, s, h, t, nh, nt, bits) {
	split(row, p, "/")
	if (p[1] !~ /:/) {
		split(p[1], o, "."); s = "4"
		for (i = 1; i <= 4; i++) s = s bin(o[i], 8)
		bits = (p[2] == "" ? 32 : p[2])
	} else {
		i = index(p[1], "::"); s = "6"
		nh = groups(i ? substr(p[1], 1, i - 1) : p[1], h); nt = i ? groups(substr(p[1], i + 2), t) : 0
		for (i = 1; i <= nh; i++) s = s bin(hex(h[i]), 16)
		for (i = nh + nt; i < 8; i++) s = s bin(0, 16)
		for (i = 1; i <= nt; i++) s = s bin(hex(t[i]), 16)
		bits = (p[2] == "" ? 128 : p[2])
	}
	return substr(s, 1, bits + 1)
}
function addr(row,   p) { split(row, p, "/"); return key(p[1]) }
BEGIN { while ((getline line < patfile) > 0) if (line !~ /^[ \t]*$/) pat[++n] = key(line) }
n == 0 { next }
{ a = addr($0); for (i = 1; i <= n; i++) if (index(a, pat[i]) == 1) next; print; out++ }
END { if (n == 0 || !out) exit 1 }
' "$3"
STUB
	chmod +x "$1"
}

# ds_lists <file> <list>:<scope>=<rows> ...: the snapshots, and the member list in priority order. The scope 'none' writes the
# line an earlier version wrote, with no scope.
ds_lists() {
	_file="$1"; shift; true > "$_file"
	for _l in "$@"; do
		_n="${_l%%:*}"; _s="${_l#*:}"; _s="${_s%%=*}"
		# shellcheck disable=SC2086  # one row per word
		printf '%s\n' ${_l#*=} > "${pfbsnap}${_n}.snap"
		if [ "$_s" = none ]; then echo "${pfbsnap}${_n}.snap"; else echo "${pfbsnap}${_n}.snap ${_s}"; fi >> "$_file"
	done
}

# One recompute of the IPv4 lists: ds_run <dedup> <repmode> <max> <pMax follow-up> <lists...>
ds_run() {
	_dd="$1"; _rm="$2"; _mx="$3"; _fu="$4"; shift 4
	ds_lists "${work}/members" "$@"
	pfb_recompute recompute v4 "${work}/members" "${work}/counts" "$_dd" "$_rm" "$_mx" CA off block "$_fu" > "${work}/out" 2>&1
}

# With dMax and pMax both on: the recompute (dMax takes nothing at 200), then the pMax pass.
ds_both() {
	dedup="$1"; max="$2"; shift 2
	ds_run "$dedup" dmax 200 "$max" "$@" || return 1
	( reputation_pmax ) > "${work}/pmax.out" 2>&1
}

# Every deny list on one line: "<list>: <rows>".
ds_show() {
	for _f in "${pfbdeny}"*.txt; do
		_n="${_f##*/}"; printf '%s: %s\n' "${_n%.txt}" "$(LC_ALL=C sort "$_f" | tr '\n' ' ' | sed 's/ *$//')"
	done
}
ds_run_show() { ds_run "$@"; _rc=$?; ds_show; return "$_rc"; }
ds_both_show() { ds_both "$@"; _rc=$?; ds_show; return "$_rc"; }

Describe 'De-Duplication and what each Deny list blocks'
	BeforeAll 'pfb_source'
	Before 'ds_setup'
	After 'ds_cleanup'

	Describe 'an earlier list that blocks at least the same takes the address'
		Parameters
			'both' both
			'both' in
			'both' out
			'in'   in
			'out'  out
			'alias:pfB_X_v4' alias:pfB_X_v4
			'none' in
			'none' both
		End

		It "$1 before $2"
			When call ds_run_show on off 0 0 "A_v4:$1=192.0.2.1 198.51.100.0/24" "B_v4:$2=192.0.2.1 198.51.100.7 203.0.113.9"
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.1 198.51.100.0/24'
			The line 2 of output should equal 'B_v4: 203.0.113.9'
		End
	End

	Describe 'any other earlier list leaves the address where it is'
		Parameters
			'in'   out
			'out'  in
			'in'   both
			'out'  both
			'in'   none
			'both' alias:pfB_X_v4
			'alias:pfB_X_v4' both
			'in'   alias:pfB_X_v4
			'alias:pfB_X_v4' in
			'alias:pfB_X_v4' alias:pfB_Y_v4
		End

		It "$1 before $2"
			When call ds_run_show on off 0 0 "A_v4:$1=192.0.2.1 198.51.100.0/24" "B_v4:$2=192.0.2.1 198.51.100.7 203.0.113.9"
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.1 198.51.100.0/24'
			The line 2 of output should equal 'B_v4: 192.0.2.1 198.51.100.7 203.0.113.9'
		End
	End

	It 'two lists that block both directions only together do not stand in for a Deny Both list'
		When call ds_run_show on off 0 0 'A_v4:in=192.0.2.1' 'B_v4:out=192.0.2.1' 'C_v4:both=192.0.2.1' 'D_v4:in=192.0.2.1 192.0.2.2' 'E_v4:out=192.0.2.1 192.0.2.2'
		The status should be success
		The line 1 of output should equal 'A_v4: 192.0.2.1'
		The line 2 of output should equal 'B_v4: 192.0.2.1'
		The line 3 of output should equal 'C_v4: 192.0.2.1'
		The line 4 of output should equal 'D_v4: 192.0.2.2'
		The line 5 of output should equal 'E_v4: 192.0.2.2'
	End

	It 'IPv6 lists follow the same rule'
		ds_v6() {
			ds_lists "${work}/members6" 'A_v6:in=2001:db8:1::/48' 'B_v6:out=2001:db8:1::5 2001:db8:2::5' 'C_v6:in=2001:db8:1::5 2001:db8:3::5'
			pfb_recompute recompute v6 "${work}/members6" "${work}/counts6" on off 0 > "${work}/out" 2>&1; _rc=$?
			ds_show; return "$_rc"
		}
		When call ds_v6
		The status should be success
		The line 1 of output should equal 'A_v6: 2001:db8:1::/48'
		The line 2 of output should equal 'B_v6: 2001:db8:1::5 2001:db8:2::5'
		The line 3 of output should equal 'C_v6: 2001:db8:3::5'
	End

	It 'the masterfile holds the row of each list that keeps it'
		ds_master() { ds_run on off 0 0 'A_v4:in=192.0.2.1' 'B_v4:out=192.0.2.1' 'C_v4:in=192.0.2.1 192.0.2.3' && LC_ALL=C sort "$masterfile"; }
		When call ds_master
		The status should be success
		The output should equal "$(printf 'A_v4 192.0.2.1\nB_v4 192.0.2.1\nC_v4 192.0.2.3')"
	End

	It 'a total-range row of a Deny Both list takes nothing from the lists after it'
		When call ds_run_show on off 0 0 'A_v4:both=0.0.0.0/0 192.0.2.1' 'B_v4:in=192.0.2.1 192.0.2.2' 'C_v4:out=192.0.2.1 192.0.2.3'
		The status should be success
		The line 1 of output should equal 'A_v4: 0.0.0.0/0 192.0.2.1'
		The line 2 of output should equal 'B_v4: 192.0.2.2'
		The line 3 of output should equal 'C_v4: 192.0.2.3'
	End

	It 'a Custom List counts a row that no list of its direction has, and not one that such a list has'
		ds_counted() {
			printf 'C_v4\nD_v4\n' > "$pfbcustomlists"
			ds_run on off 0 0 'A_v4:in=192.0.2.1' 'B_v4:out=192.0.2.2' 'C_v4:out=192.0.2.1 192.0.2.2' 'D_v4:in=192.0.2.1 192.0.2.4' || return 1
			for _n in C_v4 D_v4; do echo "$_n: $(tr '\n' ' ' < "${pfbsnap}${_n}.counted" | sed 's/ *$//')"; done
			ds_show
		}
		When call ds_counted
		The status should be success
		The line 1 of output should equal 'C_v4: 192.0.2.1'
		The line 2 of output should equal 'D_v4: 192.0.2.4'
		The line 5 of output should equal 'C_v4: 192.0.2.1 192.0.2.2'
		The line 6 of output should equal 'D_v4: 192.0.2.1 192.0.2.4'
	End
End

Describe 'the /24 of dMax and pMax and what each Deny list blocks'
	BeforeAll 'pfb_source'
	Before 'ds_setup'
	After 'ds_cleanup'

	# Three ways to the same /24: pMax or dMax in the recompute, and the pMax pass after a dMax recompute, which works from
	# the result copies (.res) or, without them, from the deny lists.
	ds_way() {
		_way="$1"; shift
		case "$_way" in
			pmax|dmax) ds_run_show off "$_way" 3 0 "$@" ;;
			followup) ds_both_show off 3 "$@" ;;
			lists) dedup=off; max=3; ds_run off dmax 200 0 "$@" && { ( reputation_pmax ) > "${work}/pmax.out" 2>&1; ds_show; } ;;
		esac
	}

	Describe 'by way of'
		Parameters:value pmax dmax followup lists

		It "$1: the first list of each direction gets the /24"
			When call ds_way "$1" 'A_v4:in=192.0.2.1 192.0.2.2' 'B_v4:out=192.0.2.3 198.51.100.1' 'C_v4:in=192.0.2.4 198.51.100.2' 'D_v4:out=192.0.2.5 198.51.100.3'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.0/24'
			The line 2 of output should equal 'B_v4: 192.0.2.0/24 198.51.100.1'
			The line 3 of output should equal 'C_v4: 198.51.100.2'
			The line 4 of output should equal 'D_v4: 198.51.100.3'
		End

		It "$1: a Deny Both list stands in for the lists after it"
			When call ds_way "$1" 'A_v4:both=192.0.2.1 192.0.2.2' 'B_v4:out=192.0.2.3 198.51.100.1' 'C_v4:in=192.0.2.4 198.51.100.2'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.0/24'
			The line 2 of output should equal 'B_v4: 198.51.100.1'
			The line 3 of output should equal 'C_v4: 198.51.100.2'
		End

		It "$1: a Deny Both list after one of each direction gets the /24 too"
			When call ds_way "$1" 'A_v4:in=192.0.2.1 192.0.2.2' 'B_v4:out=192.0.2.3' 'C_v4:both=192.0.2.4 198.51.100.2'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.0/24'
			The line 2 of output should equal 'B_v4: 192.0.2.0/24'
			The line 3 of output should equal 'C_v4: 192.0.2.0/24 198.51.100.2'
		End

		It "$1: an Alias Deny group shares the /24 with its own lists only"
			When call ds_way "$1" 'A_v4:both=192.0.2.1' 'B_v4:alias:pfB_X_v4=192.0.2.2' 'C_v4:alias:pfB_X_v4=192.0.2.3 198.51.100.1' 'D_v4:alias:pfB_Y_v4=192.0.2.4'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.0/24'
			The line 2 of output should equal 'B_v4: 192.0.2.0/24'
			The line 3 of output should equal 'C_v4: 198.51.100.1'
			The line 4 of output should equal 'D_v4: 192.0.2.0/24'
		End

		It "$1: a list with only a wider row of the /24 gets no /24"
			When call ds_way "$1" 'A_v4:in=192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4' 'B_v4:out=192.0.2.0/23'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.0/24'
			The line 2 of output should equal 'B_v4: 192.0.2.0/23'
		End

		It "$1: a Custom List keeps its rows beside a feed that blocks the same"
			printf 'B_v4\nC_v4 resolved\n' > "$pfbcustomlists"
			When call ds_way "$1" 'A_v4:both=192.0.2.1 192.0.2.2' 'B_v4:in=192.0.2.3' 'C_v4:out=192.0.2.4'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.0/24'
			The line 2 of output should equal 'B_v4: 192.0.2.3'
			The line 3 of output should equal 'C_v4: 192.0.2.4'
		End

		It "$1: a Custom List gets the /24 beside a feed that blocks the other direction only"
			printf 'A_v4\nC_v4\n' > "$pfbcustomlists"
			When call ds_way "$1" 'A_v4:in=192.0.2.1' 'B_v4:out=192.0.2.2 192.0.2.3' 'C_v4:out=192.0.2.4'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.0/24'
			The line 2 of output should equal 'B_v4: 192.0.2.0/24'
			The line 3 of output should equal 'C_v4: 192.0.2.4'
		End

		It "$1: a typed Custom List keeps its rows beside a resolved one that gets the /24 for its direction"
			printf 'A_v4\nB_v4 resolved\n' > "$pfbcustomlists"
			When call ds_way "$1" 'A_v4:in=192.0.2.1' 'B_v4:in=192.0.2.2' 'C_v4:out=192.0.2.3 192.0.2.4'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.1'
			The line 2 of output should equal 'B_v4: 192.0.2.0/24'
			The line 3 of output should equal 'C_v4: 192.0.2.0/24'
		End
	End

	# Two addresses, each in a list of each direction: two rows of the /24, not four.
	Describe 'with De-Duplication on, an address kept for two directions counts once'
		Parameters
			pmax ds_run_show on pmax
			dmax ds_run_show on dmax
		End

		It "in the recompute ($1)"
			When call "$2" "$3" "$4" 3 0 'A_v4:in=192.0.2.1 192.0.2.2' 'B_v4:out=192.0.2.1 192.0.2.2'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.1 192.0.2.2'
			The line 2 of output should equal 'B_v4: 192.0.2.1 192.0.2.2'
		End

		It "in the recompute, and four addresses are over the limit ($1)"
			When call "$2" "$3" "$4" 3 0 'A_v4:in=192.0.2.1 192.0.2.2 192.0.2.3' 'B_v4:out=192.0.2.1 192.0.2.4'
			The status should be success
			The line 1 of output should equal 'A_v4: 192.0.2.0/24'
			The line 2 of output should equal 'B_v4: 192.0.2.0/24'
		End
	End

	It 'the pMax pass counts it once too'
		When call ds_both_show on 3 'A_v4:in=192.0.2.1 192.0.2.2' 'B_v4:out=192.0.2.1 192.0.2.2'
		The status should be success
		The line 1 of output should equal 'A_v4: 192.0.2.1 192.0.2.2'
		The line 2 of output should equal 'B_v4: 192.0.2.1 192.0.2.2'
	End

	It 'the pMax pass finds four addresses of two directions over the limit'
		When call ds_both_show on 3 'A_v4:in=192.0.2.1 192.0.2.2 192.0.2.3' 'B_v4:out=192.0.2.1 192.0.2.4'
		The status should be success
		The line 1 of output should equal 'A_v4: 192.0.2.0/24'
		The line 2 of output should equal 'B_v4: 192.0.2.0/24'
	End

	It 'with De-Duplication off every row counts'
		When call ds_run_show off pmax 3 0 'A_v4:in=192.0.2.1 192.0.2.2' 'B_v4:out=192.0.2.1 192.0.2.2'
		The status should be success
		The line 1 of output should equal 'A_v4: 192.0.2.0/24'
		The line 2 of output should equal 'B_v4: 192.0.2.0/24'
	End

	It 'with De-Duplication on, the masterfile has the /24 of each list after the pMax pass'
		ds_pmax_master() { ds_both on 3 'A_v4:in=192.0.2.1 192.0.2.2' 'B_v4:out=192.0.2.3 192.0.2.4' && LC_ALL=C sort "$masterfile"; }
		When call ds_pmax_master
		The status should be success
		The output should equal "$(printf 'A_v4 192.0.2.0/24\nB_v4 192.0.2.0/24')"
	End

	It 'the pMax log counts a /24 that two lists get as one range'
		ds_ranges() {
			for _p in 1 2; do ds_both off 3 'A_v4:in=192.0.2.1 192.0.2.2' 'B_v4:out=192.0.2.3 192.0.2.4'; sed -n 's/.*\(Ranges \[ [0-9]* \]\).*/\1/p' "${work}/pmax.out"; done
		}
		When call ds_ranges
		The output should equal "$(printf 'Ranges [ 1 ]\nRanges [ 1 ]')"
	End

	# The feeds stay as they are; only the action of the second group changes, and later changes back.
	It 'the pMax pass follows a changed action, and rebuilds nothing when nothing changed'
		ds_change() {
			_a='192.0.2.1 192.0.2.2'; _b='192.0.2.3 192.0.2.4 198.51.100.1'
			ds_both off 3 "A_v4:in=${_a}" "B_v4:in=${_b}"; ds_show
			ds_both off 3 "A_v4:in=${_a}" "B_v4:out=${_b}"; ds_show
			ds_both off 3 "A_v4:in=${_a}" "B_v4:out=${_b}"; ds_show; grep -c 'unchanged' "${work}/pmax.out"
			ds_both off 3 "A_v4:in=${_a}" "B_v4:in=${_b}"; ds_show
		}
		When call ds_change
		The line 1 of output should equal 'A_v4: 192.0.2.0/24'
		The line 2 of output should equal 'B_v4: 198.51.100.1'
		The line 3 of output should equal 'A_v4: 192.0.2.0/24'
		The line 4 of output should equal 'B_v4: 192.0.2.0/24 198.51.100.1'
		The line 5 of output should equal 'A_v4: 192.0.2.0/24'
		The line 6 of output should equal 'B_v4: 192.0.2.0/24 198.51.100.1'
		The line 7 of output should equal '1'
		The line 8 of output should equal 'A_v4: 192.0.2.0/24'
		The line 9 of output should equal 'B_v4: 198.51.100.1'
	End
End

# With one action for every list, nothing may differ from a member list that names none, as earlier versions wrote it.
Describe 'lists that all have the same action'
	BeforeAll 'pfb_source'
	Before 'ds_setup'
	After 'ds_cleanup'

	ds_tree() {
		( cd "$work" && for _f in deny/* snap/*.rec snap/*.res snap/*.counted snap/pmax.applied master mastercat counts closing.out; do
			[ -f "$_f" ] && { echo "== $_f"; cat "$_f"; }
		done )
	}
	ds_same() {
		_scope="$1"; _dd="$2"; _rm="$3"; _fu="$4"
		for _s in none "$_scope"; do
			ds_cleanup; ds_setup; printf 'A_v4\nC_v4\nD_v4 resolved\n' > "$pfbcustomlists"
			for _pass in 1 2; do
				ds_run "$_dd" "$_rm" 3 "$_fu" "A_v4:${_s}=192.0.2.1 192.0.2.2 198.51.100.0/24" "B_v4:${_s}=192.0.2.1 192.0.2.3 198.51.100.7 203.0.113.${_pass}" \
					"C_v4:${_s}=192.0.2.4 198.51.100.8" "D_v4:${_s}=192.0.2.5 203.0.113.1" "pfB_Europe_v4:${_s}=192.0.2.9 203.0.113.0/25" || return 1
				[ "$_fu" = 0 ] || { dedup="$_dd"; max="$_fu"; ( reputation_pmax ) > /dev/null 2>&1; }
			done
			alias=on; ( closingprocess ) 2>&1 | sed "s#${work}##g" > "${work}/closing.out"
			ds_tree > "${SHELLSPEC_TMPBASE:-/tmp}/ds_tree.$$.${_s}"
		done
		cmp "${SHELLSPEC_TMPBASE:-/tmp}/ds_tree.$$.none" "${SHELLSPEC_TMPBASE:-/tmp}/ds_tree.$$.${_scope}"; _rc=$?
		grep -c '^== ' "${SHELLSPEC_TMPBASE:-/tmp}/ds_tree.$$.none"
		rm -f "${SHELLSPEC_TMPBASE:-/tmp}/ds_tree.$$.none" "${SHELLSPEC_TMPBASE:-/tmp}/ds_tree.$$.${_scope}"
		return "$_rc"
	}

	Parameters
		'in'  on  off  0
		'out' on  pmax 0
		'both' on dmax 0
		'in'  off pmax 0
		'out' on  dmax 3
		'alias:pfB_X_v4' on dmax 3
		'in'  off dmax 3
	End

	It "$1, De-Duplication $2, $3, pMax pass $4: every file and the closing report are as before"
		When call ds_same "$1" "$2" "$3" "$4"
		The status should be success
		The output should not equal '0'
	End
End

Describe 'the closing report and what each Deny list blocks'
	BeforeAll 'pfb_source'
	Before 'ds_setup'
	After 'ds_cleanup'

	# ds_report <lists...>: the deny lists and the masterfile hold the rows as given; prints the check's verdict and
	# the repeated rows of each side.
	ds_report() {
		ds_lists "${work}/members" "$@"
		for _l in "$@"; do
			_n="${_l%%:*}"; cp "${pfbsnap}${_n}.snap" "${pfbdeny}${_n}.txt"; sed "s/^/${_n} /" "${pfbsnap}${_n}.snap" >> "$masterfile"
		done
		cut -d ' ' -f2 "$masterfile" > "$mastercat"
		alias=on; closingprocess > "${work}/closing.out" 2>&1
		sed -n -e 's/^Database Sanity check //p' -e '/uniq check$/,/^$/p' "${work}/closing.out" | sed '/^$/,$d' | tr '\n' '|'
	}

	It 'a row kept for two directions is no repeat'
		When call ds_report 'A_v4:in=192.0.2.1 192.0.2.5' 'B_v4:out=192.0.2.1' 'C_v4:both=192.0.2.1' 'D_v4:alias:pfB_X_v4=192.0.2.1' 'E_v4:alias:pfB_Y_v4=192.0.2.1'
		The output should equal '[  PASSED  ]|Masterfile/Deny folder uniq check|Deny folder/Masterfile uniq check|'
	End

	It 'a row that two lists of the same action hold is one, also beside lists of the other direction'
		When call ds_report 'A_v4:in=192.0.2.1 192.0.2.5' 'B_v4:out=192.0.2.1 192.0.2.6' 'C_v4:out=192.0.2.6 192.0.2.7'
		The output should equal '[  PASSED  ]|Masterfile/Deny folder uniq check|192.0.2.6|Deny folder/Masterfile uniq check|192.0.2.6|'
	End

	It 'the row of a Custom List is still no repeat of its own direction'
		printf 'C_v4\n' > "$pfbcustomlists"
		When call ds_report 'A_v4:in=192.0.2.1' 'B_v4:out=192.0.2.6' 'C_v4:out=192.0.2.6 192.0.2.7'
		The output should equal '[  PASSED  ]|Masterfile/Deny folder uniq check|Deny folder/Masterfile uniq check|'
	End

	It 'a row that one list holds twice is a repeat, as before'
		printf 'C_v4\n' > "$pfbcustomlists"
		When call ds_report 'A_v4:in=192.0.2.1 192.0.2.1' 'B_v4:in=192.0.2.5' 'C_v4:in=192.0.2.6'
		The output should equal '[  PASSED  ]|Masterfile/Deny folder uniq check|192.0.2.1|Deny folder/Masterfile uniq check|192.0.2.1|'
	End

	It 'without a member list every list counts as before'
		ds_no_members() { ds_report 'A_v4:in=192.0.2.1' 'B_v4:out=192.0.2.1' > /dev/null; rm -f "${work}/members"; alias=on; closingprocess 2>&1 | grep -c '^192\.0\.2\.1$'; }
		When call ds_no_members
		The output should equal '2'
	End
End
