#shellcheck shell=sh
# suppress() on a typed Custom List (issue #5746): only what Reputation added to it is suppressed, and what is typed
# into the list (${pfbsnap}<alias>.typed) stays in it whole. The scenarios over the four Reputation steps are in
# tests/php/ReputationTypedCustomListSuppressionTest.php. Addresses: RFC 5737.

Describe 'suppress() on a typed Custom List'
	# The real iprange (the CIDR arithmetic is the point): spec_helper puts a stand-in ahead of it on PATH.
	real_iprange() { ( PATH="$(printf '%s\n' "${PATH}" | sed "s#${PFB_SHIMS}:##")"; command -v iprange 2>/dev/null ); }
	# Skipped only off CI; CI installs iprange, so a missing one fails there.
	no_iprange() { [ -z "$(real_iprange)" ] && [ -z "${CI:-}" ]; }

	# shellcheck disable=SC2034  # consumed by the sourced suppress()
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/supptyped.XXXXXX")"
		mkdir -p "${work}/deny" "${work}/snap"
		pfbsnap="${work}/snap/"; max="${work}/deny"; alias='Own_custom_v4'
		list="${work}/deny/Own_custom_v4.txt"; typed="${work}/snap/Own_custom_v4.typed"
		pfbsuppression="${work}/suppression.txt"; printf '192.0.2.100/32\n' > "$pfbsuppression"
		tempfile="${work}/t1"; tempfile2="${work}/t2"; dupfile="${work}/t3"; dedupfile="${work}/t4"
		masterfile="${work}/master"; mastercat="${work}/mastercat"; errorlog="${work}/err.log"
		true > "$masterfile"; true > "$errorlog"
		dedup='off'; ip_placeholder='240.0.0.0'
		pathaggregate="$(real_iprange)"
	}
	cleanup() { rm -rf "$work"; }
	BeforeAll 'pfb_source'
	Before 'setup'
	After 'cleanup'

	It 'leaves the file of a list that holds only what is typed as it is, a suppressed address included'
		Skip if 'iprange is not installed' no_iprange
		printf '192.0.2.101\n192.0.2.100\n198.51.100.7\n' > "$list"
		cp "$list" "$typed"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$list" should equal "$(printf '192.0.2.101\n192.0.2.100\n198.51.100.7')"
	End

	It 'takes a suppressed address out of the /24 of a list, and reports it'
		Skip if 'iprange is not installed' no_iprange
		printf '192.0.2.0/24\n' > "$list"
		printf '192.0.2.1\n' > "$typed"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$list" should include '192.0.2.0/26'
		The contents of file "$list" should include '192.0.2.101'
		The contents of file "$list" should not include '192.0.2.100'
	End

	It 'keeps the /24 as one row when the suppressed address in it is typed'
		Skip if 'iprange is not installed' no_iprange
		printf '192.0.2.0/24\n' > "$list"
		printf '192.0.2.1\n192.0.2.100\n' > "$typed"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$list" should equal '192.0.2.0/24'
	End

	It 'with no copy of the typed rows (a list parsed by an earlier version), takes the snapshot for them'
		Skip if 'iprange is not installed' no_iprange
		printf '192.0.2.0/24\n198.51.100.0/24\n' > "$list"
		printf '192.0.2.0/24\n198.51.100.1\n' > "${work}/snap/Own_custom_v4.snap"
		printf '192.0.2.100/32\n198.51.100.0/25\n' > "$pfbsuppression"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$list" should equal "$(printf '192.0.2.0/24\n198.51.100.1\n198.51.100.128/25')"
	End

	It 'with an empty copy (the list was resolved at its last parse), does not take the snapshot for typed rows'
		Skip if 'iprange is not installed' no_iprange
		printf '192.0.2.100\n198.51.100.1\n' > "$list"
		cp "$list" "${work}/snap/Own_custom_v4.snap"
		true > "$typed"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$list" should equal '198.51.100.1'
	End

	It 'with neither, keeps the list whole'
		Skip if 'iprange is not installed' no_iprange
		printf '192.0.2.0/24\n' > "$list"

		When call suppress typed
		The status should be success
		The stdout should equal ''
		The contents of file "$list" should equal '192.0.2.0/24'
	End

	# iprange looks a name up in DNS and would take its addresses for typed ones.
	Describe 'with a row that is not an address'
		Parameters
			typed
			snap
		End
		It "hands iprange no row of the .$1 file that is not an address"
			Skip if 'iprange is not installed' no_iprange
			printf '192.0.2.0/24\n' > "$list"
			printf 'localhost\n192.0.2.100\n' > "${work}/snap/Own_custom_v4.$1"
			printf '192.0.2.100/32\n127.0.0.0/8\n' > "$pfbsuppression"

			When call suppress typed
			The status should be success
			The stdout should start with 'Own_custom_v4'
			The contents of file "$list" should equal '192.0.2.0/24'
		End
	End

	It 'keeps the list whole when iprange fails on the typed rows'
		printf '192.0.2.0/24\n' > "$list"
		printf '192.0.2.1\n' > "$typed"
		# shellcheck disable=SC2016  # expanded by the stand-in
		printf '#!/bin/sh\ncase "$*" in *--common*) exit 1 ;; esac\necho 192.0.2.0/26\n' > "${work}/iprange"
		chmod +x "${work}/iprange"
		pathaggregate="${work}/iprange"

		When call suppress typed
		# The same iprange failure is the function's status, or the applied record advances with the list uncarved.
		The status should be failure
		The stdout should include 'keeping previous list'
		The contents of file "$list" should equal '192.0.2.0/24'
		The contents of file "$errorlog" should include 'iprange error'
	End

	Describe 'when the typed rows cannot be copied'
		Parameters
			'the read'
			'the write'
		End
		# grep ends with 2 when it cannot read a file, and with 1 when no row matches.
		grep() { case "$*" in *' /'*.typed) [ "$fail" = 'the read' ] && return 2 ;; esac; command grep "$@"; }

		It "keeps the list whole when $1 fails"
			Skip if 'iprange is not installed' no_iprange
			fail="$1"
			[ "$fail" = 'the read' ] || tempfile="${work}/none/t1"
			printf '192.0.2.0/24\n' > "$list"
			printf '192.0.2.100\n' > "$typed"

			When call suppress typed
			# A failed copy of the typed rows is the same non-zero status as an iprange error.
			The status should be failure
			The stdout should include 'keeping previous list'
			The stderr should be defined
			The contents of file "$list" should equal '192.0.2.0/24'
		End
	End

	It 'suppresses the list when no typed row is an address'
		Skip if 'iprange is not installed' no_iprange
		printf '192.0.2.100\n198.51.100.1\n' > "$list"
		printf 'localhost\n' > "$typed"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$list" should equal '198.51.100.1'
	End

	# The recompute writes the masterfile rows of a list it leaves as Suppression left it: they follow the list, as a feed's do.
	It 'with De-Duplication on, gives a list it does not change the masterfile rows of its file'
		Skip if 'iprange is not installed' no_iprange
		dedup='on'
		printf '192.0.2.0/25\n' > "$list"
		printf '192.0.2.1\n' > "$typed"
		printf '192.0.2.128/25\n' > "$pfbsuppression"
		printf 'Feed_v4 203.0.113.1\nOwn_custom_v4 192.0.2.0/24\n' > "$masterfile"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$list" should equal '192.0.2.0/25'
		The contents of file "$masterfile" should equal "$(printf 'Feed_v4 203.0.113.1\nOwn_custom_v4 192.0.2.0/25')"
	End

	# Its /24 went to another typed list, so the list and the masterfile hold no row of it. BOwn_custom_v4 ends in its name.
	It 'with De-Duplication on, gives a list without rows its typed address back and keeps the masterfile rows of the others'
		Skip if 'iprange is not installed' no_iprange
		dedup='on'
		true > "$list"
		printf '192.0.2.100\n' > "$typed"
		printf 'BOwn_custom_v4 192.0.2.0/24\n' > "$masterfile"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$list" should equal '192.0.2.100'
		The contents of file "$masterfile" should equal "$(printf 'BOwn_custom_v4 192.0.2.0/24\nOwn_custom_v4 192.0.2.100')"
		The contents of file "$mastercat" should equal "$(printf '192.0.2.0/24\n192.0.2.100')"
	End

	It 'with De-Duplication on, adds the masterfile rows of such a list when no name there holds its name'
		Skip if 'iprange is not installed' no_iprange
		dedup='on'
		true > "$list"
		printf '192.0.2.100\n' > "$typed"
		printf 'Aone_custom_v4 192.0.2.0/24\n' > "$masterfile"

		When call suppress typed
		The status should be success
		The stdout should start with 'Own_custom_v4'
		The contents of file "$masterfile" should equal "$(printf 'Aone_custom_v4 192.0.2.0/24\nOwn_custom_v4 192.0.2.100')"
	End

	# awk compares two values that look like numbers as numbers, and 1e1 is 10. The names of an Update end in _v4.
	It 'with De-Duplication on, keeps the masterfile rows of a list whose name is the same number'
		Skip if 'iprange is not installed' no_iprange
		dedup='on'
		alias='1e1'; list="${work}/deny/1e1.txt"
		printf '192.0.2.1\n' > "$list"
		cp "$list" "${work}/snap/1e1.typed"
		printf '10 203.0.113.1\n1e1 192.0.2.1\n' > "$masterfile"

		When call suppress typed
		The status should be success
		The stdout should start with '1e1'
		The contents of file "$masterfile" should equal "$(printf '10 203.0.113.1\n1e1 192.0.2.1')"
	End
End
