#shellcheck shell=sh
# The /24 steps (process255, reputation_max, reputation_pmax, the dMax/pMax pass of pfb_recompute) replace the rows
# inside a /24 over the limit with one x.y.z.0/24 row. A row wider than the /24 it starts in (198.51.100.0/22) counts
# as one row toward the limit, but it stays in its list; pMax gives the /24 only to a list that lost a row to it.
# Lists with no wider row give what release/4.0 gave before (fixtures/slash24_legacy.sh, byte for byte).
# Addresses: RFC 5737 and RFC 1918.

# shellcheck disable=SC2034  # consumed by the sourced pfblockerng.sh functions
s24_setup() {
	work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/slash24.XXXXXX")"
	pfbdeny="${work}/run/deny/"; pfbmatchgen="${work}/run/gen/"; pfbsnap="${work}/run/snap/"
	mkdir -p "$pfbdeny" "$pfbmatchgen" "$pfbsnap"
	masterfile="${work}/run/master"; mastercat="${work}/run/mastercat"
	pfbcustomlists="${work}/run/customlists"; true > "$pfbcustomlists"
	tmpdir="${work}/tmp"; mkdir -p "$tmpdir"
	tempfile="${tmpdir}/t1"; tempfile2="${tmpdir}/t2"; dupfile="${tmpdir}/t3"; dedupfile="${tmpdir}/t4"
	addfile="${tmpdir}/t5"; matchfile="${tmpdir}/t7"; tempmatchfile="${tmpdir}/t8"
	errorlog="${work}/err.log"
	ip_placeholder='240.0.0.0'; ip_placeholder3='240.0.0'; now='now'
	count=0; countb=0; counts=0; countr=0
	dedup='off'; ccwhite='off'; ccblack='block'; cc='US'
	pathgeoip="${work}/mmdblookup"; pathgeoipdat="${work}/geo.mmdb"; touch "$pathgeoipdat"
	make_geoip_stub "$pathgeoip" 'xx iso_code: "DE" xx'
}
s24_cleanup() { rm -rf "$work"; }

# The rows of $1, sorted, on one line.
s24_rows() { LC_ALL=C sort "$1" | tr '\n' ' ' | sed 's/ *$//'; }

# Rows a.b.c.$2 .. a.b.c.$3 of the /24 $1, one per line.
s24_hosts() {
	_h="$2"
	while [ "$_h" -le "$3" ]; do printf '%s.%s\n' "$1" "$_h"; _h=$((_h + 1)); done
}

Describe 'process255() keeps a row wider than the full /24 it starts in'
	BeforeAll 'pfb_source'
	Before 's24_setup'
	After 's24_cleanup'

	It 'keeps a /22, counts it toward the 253 rows, and replaces the hosts with the /24'
		alias='WIDE_v4'
		{ s24_hosts 198.51.100 1 253; printf '198.51.100.0/22\n203.0.113.9\n'; } > "${pfbdeny}${alias}.txt"

		When call process255
		The status should be success
		The value "$(s24_rows ${pfbdeny}${alias}.txt)" should equal '198.51.100.0/22 198.51.100.0/24 203.0.113.9'
	End

	It 'replaces /25 and /32 rows of a full /24 with the /24, like its hosts'
		alias='NARROW_v4'
		{ s24_hosts 198.51.100 1 252; printf '198.51.100.128/25\n198.51.100.7/32\n'; } > "${pfbdeny}${alias}.txt"

		When call process255
		The status should be success
		The value "$(s24_rows ${pfbdeny}${alias}.txt)" should equal '198.51.100.0/24'
	End

	It 'keeps every row of the list when only wider rows fill the /24'
		alias='ONLYWIDE_v4'
		{ _h=1; while [ "$_h" -le 254 ]; do printf '10.0.0.%s/16\n' "$_h"; _h=$((_h + 1)); done
		  printf '203.0.113.9\n'; } > "${pfbdeny}${alias}.txt"

		When call process255
		The status should be success
		The value "$(wc -l < ${pfbdeny}${alias}.txt | tr -d ' ')" should equal 256
		The value "$(grep -c '^10\.0\.0\.[0-9]*/16$' ${pfbdeny}${alias}.txt)" should equal 254
		The value "$(grep -c -x -e '10.0.0.0/24' -e '203.0.113.9' ${pfbdeny}${alias}.txt)" should equal 2
	End

	It 'replaces an exact /24 row of a full /24 like its hosts, leaving one /24 row'
		alias='EXACT_v4'
		{ s24_hosts 198.51.100 1 253; printf '198.51.100.0/24\n'; } > "${pfbdeny}${alias}.txt"

		When call process255
		The status should be success
		The value "$(s24_rows ${pfbdeny}${alias}.txt)" should equal '198.51.100.0/24'
	End
End

Describe 'reputation_max() keeps a row wider than the /24 it starts in'
	BeforeAll 'pfb_source'
	Before 's24_setup'
	After 's24_cleanup'

	It 'blocks the hosts as one /24, counting the /23 toward the limit, and keeps the /23'
		alias='WIDE_v4'; max=2
		printf '192.0.2.1\n192.0.2.2\n192.0.2.0/23\n198.51.100.5\n' > "${pfbdeny}${alias}.txt"

		When call reputation_max
		The status should be success
		The stdout should include 'Reputation -Max Stats'
		The value "$(s24_rows ${pfbdeny}${alias}.txt)" should equal '192.0.2.0/23 192.0.2.0/24 198.51.100.5'
	End

	It 'keeps every row of the list when only wider rows put a /24 over the limit'
		alias='WIDE_v4'; max=1
		printf '192.0.2.0/23\n192.0.2.0/22\n198.51.100.5\n' > "${pfbdeny}${alias}.txt"

		When call reputation_max
		The status should be success
		The stdout should include 'Reputation -Max Stats'
		The value "$(s24_rows ${pfbdeny}${alias}.txt)" should equal '192.0.2.0/22 192.0.2.0/23 192.0.2.0/24 198.51.100.5'
	End

	It 'leaves the /23 out of the exceptions of the Match list of its /24'
		alias='WIDE_v4'; max=2; ccwhite='match'; ccblack='off'
		make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
		printf '192.0.2.1\n192.0.2.2\n192.0.2.0/23\n' > "${pfbdeny}${alias}.txt"

		When call reputation_max
		The status should be success
		The stdout should include 'Reputation -Max Stats'
		The contents of file "${pfbmatchgen}pfB_Match_Rep_WIDE_v4.txt" should equal "$(printf '192.0.2.0/24\n!192.0.2.1\n!192.0.2.2')"
		The value "$(s24_rows ${pfbdeny}${alias}.txt)" should equal '192.0.2.0/23 192.0.2.1 192.0.2.2'
	End
End

Describe 'reputation_pmax() keeps a row wider than the /24 it starts in'
	BeforeAll 'pfb_source'
	Before 's24_setup'
	After 's24_cleanup'

	It "gives the /24 to the list that lost its hosts, and leaves another list's /22 and its masterfile row"
		max=2
		printf '198.51.100.0/22\n' > "${pfbdeny}A_v4.txt"
		printf '198.51.100.1\n198.51.100.2\n' > "${pfbdeny}B_v4.txt"
		printf 'A_v4 198.51.100.0/22\nB_v4 198.51.100.1\nB_v4 198.51.100.2\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The value "$(s24_rows ${pfbdeny}A_v4.txt)" should equal '198.51.100.0/22'
		The value "$(s24_rows ${pfbdeny}B_v4.txt)" should equal '198.51.100.0/24'
		The value "$(s24_rows ${masterfile})" should equal 'A_v4 198.51.100.0/22 B_v4 198.51.100.0/24'
	End

	It "gives the /24 to a Custom List that lost its hosts when a feed holds only a /22 of it"
		max=1
		printf '198.51.100.0/22\n' > "${pfbdeny}A_v4.txt"
		printf '198.51.100.1\n198.51.100.2\n' > "${pfbdeny}Cust_v4.txt"
		printf 'Cust_v4\n' > "$pfbcustomlists"
		printf 'A_v4 198.51.100.0/22\nCust_v4 198.51.100.1\nCust_v4 198.51.100.2\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The value "$(s24_rows ${pfbdeny}A_v4.txt)" should equal '198.51.100.0/22'
		The value "$(s24_rows ${pfbdeny}Cust_v4.txt)" should equal '198.51.100.0/24'
		The value "$(s24_rows ${masterfile})" should equal 'A_v4 198.51.100.0/22 Cust_v4 198.51.100.0/24'
	End

	It 'keeps a /16 of the list that gets the /24, in its deny file and in the masterfile'
		max=2
		printf '198.51.100.0/16\n198.51.100.1\n198.51.100.2\n' > "${pfbdeny}B_v4.txt"
		printf 'B_v4 198.51.100.0/16\nB_v4 198.51.100.1\nB_v4 198.51.100.2\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The value "$(s24_rows ${pfbdeny}B_v4.txt)" should equal '198.51.100.0/16 198.51.100.0/24'
		The value "$(s24_rows ${masterfile})" should equal 'B_v4 198.51.100.0/16 B_v4 198.51.100.0/24'
	End

	It 'changes no list and no masterfile row when only wider rows put a /24 over the limit'
		max=1
		printf '198.51.100.0/22\n198.51.100.0/23\n' > "${pfbdeny}A_v4.txt"
		printf '203.0.113.5\n' > "${pfbdeny}B_v4.txt"
		printf 'A_v4 198.51.100.0/22\nA_v4 198.51.100.0/23\nB_v4 203.0.113.5\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The value "$(s24_rows ${pfbdeny}A_v4.txt)" should equal '198.51.100.0/22 198.51.100.0/23'
		The value "$(s24_rows ${pfbdeny}B_v4.txt)" should equal '203.0.113.5'
		The value "$(s24_rows ${masterfile})" should equal 'A_v4 198.51.100.0/22 A_v4 198.51.100.0/23 B_v4 203.0.113.5'
	End
End

Describe "pfb_recompute() dMax and pMax keep one feed's row wider than the /24 another feed puts over the limit"
	BeforeAll 'pfb_source'
	Before 's24_setup'
	After 's24_cleanup'

	s24_two_feeds() {
		printf '198.51.100.0/22\n203.0.113.7\n' > "${work}/Threat_v4.orig"
		printf '198.51.100.1\n198.51.100.2\n' > "${work}/Second_v4.orig"
		printf '%s\n%s\n' "${work}/Threat_v4.orig" "${work}/Second_v4.orig" > "${work}/members"
	}

	It 'pMax: the /22 stays with its feed and the /24 goes to the feed that lost its hosts'
		s24_two_feeds
		When call silently pfb_recompute recompute v4 "${work}/members" "${work}/counts" off pmax 2
		The status should be success
		The value "$(s24_rows ${pfbdeny}Threat_v4.txt)" should equal '198.51.100.0/22 203.0.113.7'
		The value "$(s24_rows ${pfbdeny}Second_v4.txt)" should equal '198.51.100.0/24'
	End

	It 'pMax: an exact /24 row of a later feed is replaced like a host, so only the first feed holds the /24'
		printf '198.51.100.1\n198.51.100.2\n' > "${work}/Threat_v4.orig"
		printf '198.51.100.0/24\n203.0.113.7\n' > "${work}/Second_v4.orig"
		printf '%s\n%s\n' "${work}/Threat_v4.orig" "${work}/Second_v4.orig" > "${work}/members"
		When call silently pfb_recompute recompute v4 "${work}/members" "${work}/counts" off pmax 2
		The status should be success
		The value "$(s24_rows ${pfbdeny}Threat_v4.txt)" should equal '198.51.100.0/24'
		The value "$(s24_rows ${pfbdeny}Second_v4.txt)" should equal '203.0.113.7'
	End

	It 'pMax: a /23 of the first feed stays with it, and the /24 goes to the feed that lost its hosts'
		printf '198.51.100.0/23\n203.0.113.7\n' > "${work}/Threat_v4.orig"
		printf '198.51.100.1\n198.51.100.2\n' > "${work}/Second_v4.orig"
		printf '%s\n%s\n' "${work}/Threat_v4.orig" "${work}/Second_v4.orig" > "${work}/members"
		When call silently pfb_recompute recompute v4 "${work}/members" "${work}/counts" off pmax 2
		The status should be success
		The value "$(s24_rows ${pfbdeny}Threat_v4.txt)" should equal '198.51.100.0/23 203.0.113.7'
		The value "$(s24_rows ${pfbdeny}Second_v4.txt)" should equal '198.51.100.0/24'
	End

	It 'dMax (block): the /22 stays with its feed and the /24 goes to the feed that lost its hosts'
		s24_two_feeds
		make_geoip_stub "$pathgeoip" 'Could not find an entry for this IP address'
		When call silently pfb_recompute recompute v4 "${work}/members" "${work}/counts" off dmax 2 US off block
		The status should be success
		The value "$(s24_rows ${pfbdeny}Threat_v4.txt)" should equal '198.51.100.0/22 203.0.113.7'
		The value "$(s24_rows ${pfbdeny}Second_v4.txt)" should equal '198.51.100.0/24'
	End
End

Describe 'on lists with no row wider than a /24, the /24 steps give what release/4.0 gave, byte for byte'
	BeforeAll 'pfb_source; . "${SHELLSPEC_PROJECT_ROOT}/tests/shell/fixtures/slash24_legacy.sh"'
	Before 's24_setup'
	After 's24_cleanup'

	# Four lists of hosts and /25../32 rows in shared and private /24s (seeded), their masterfile, one typed and one
	# resolved Custom List, and a .counted file for the typed one.
	s24_corpus() { # $1 seed  $2 rows a dense /24 gets at least
		rm -rf "${work}/run"; mkdir -p "$pfbdeny" "$pfbmatchgen" "$pfbsnap"
		awk -v seed="$1" -v dir="$pfbdeny" -v dense="$2" '
			function rnd(n) { seed = (seed * 1103515245 + 12345) % 2147483648; return int(seed / 2147483648 * n) }
			BEGIN {
				for (l = 1; l <= 4; l++) {
					f = dir "L" l "_v4.txt"
					for (b = 1; b <= 8; b++) {
						net = "10." rnd(3) "." rnd(5)
						n = (rnd(3) == 0) ? dense + rnd(4) : 1 + rnd(dense)
						for (i = 0; i < n; i++) {
							r = rnd(12)
							if (r == 0) print net "." (rnd(2) * 128) "/25" > f
							else if (r == 1) print net "." (1 + rnd(254)) "/32" > f
							else print net "." (1 + rnd(254)) > f
						}
					}
					for (i = 0; i < 5; i++) print "172.16." rnd(200) "." (1 + rnd(250)) > f
					close(f)
				}
			}'
		for _l in "${pfbdeny}"*.txt; do
			_a="${_l##*/}"; awk -v a="${_a%.txt}" '{ print a " " $0 }' "$_l"
		done > "$masterfile"
		cut -d ' ' -f2 "$masterfile" > "$mastercat"
		printf 'L2_v4\nL3_v4 resolved\n' > "$pfbcustomlists"
		awk 'NR % 3' "${pfbdeny}L2_v4.txt" > "${pfbsnap}L2_v4.counted"
	}
	# Runs legacy_$1 and $1 on the same corpus at the same paths; prints "identical, <n> /24 rows" or the difference.
	s24_differential() { # $1 step  $2 seed  $3 dense
		alias='L1_v4'
		s24_corpus "$2" "$3"
		( rm -rf "$tmpdir"; mkdir -p "$tmpdir"; "legacy_$1" ) > "${work}/run/stdout" 2>&1
		rm -rf "${work}/old"; mv "${work}/run" "${work}/old"
		s24_corpus "$2" "$3"
		( rm -rf "$tmpdir"; mkdir -p "$tmpdir"; "$1" ) > "${work}/run/stdout" 2>&1
		# issue #5775: reputation_pmax writes pmax.held before a /24 is published. The legacy step has no such file.
		if [ "$1" = 'reputation_pmax' ]; then
			if [ ! -f "${work}/run/snap/pmax.held" ]; then echo 'marker absent'; return; fi
			rm -f "${work}/run/snap/pmax.held"
		fi
		if diff -r "${work}/old" "${work}/run" > "${work}/diff"; then
			echo "identical, $(cat "${pfbdeny}"*.txt "${pfbmatchgen}"* 2>/dev/null | grep -c '\.0/24$') /24 rows"
		else
			head -n 20 "${work}/diff"
		fi
	}

	Parameters
		1 1
		2 7
		3 42
		4 20261222
	End

	It "process255, corpus $1"
		When call s24_differential process255 "$2" 254
		The output should start with 'identical, '
		The output should not equal 'identical, 0 /24 rows'
	End

	It "reputation_max (block), corpus $1"
		max=20
		When call s24_differential reputation_max "$2" 20
		The output should start with 'identical, '
		The output should not equal 'identical, 0 /24 rows'
	End

	It "reputation_max (match), corpus $1"
		max=20; ccwhite='match'; ccblack='match'
		make_geoip_stub "$pathgeoip" 'xx iso_code: "US" xx'
		When call s24_differential reputation_max "$2" 20
		The output should start with 'identical, '
		The output should not equal 'identical, 0 /24 rows'
	End

	It "reputation_pmax, corpus $1"
		max=50
		When call s24_differential reputation_pmax "$2" 40
		The output should start with 'identical, '
		The output should not equal 'identical, 0 /24 rows'
	End
End
