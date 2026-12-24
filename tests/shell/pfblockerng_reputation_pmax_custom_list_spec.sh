#shellcheck shell=sh
# reputation_pmax() (the pMAX pass run after dMAX when both are on) collapses a /24
# over the limit into the first deny file, in name order, that holds it. Suppression
# never takes what is typed into a group's Custom List out of that list (the update names the Custom Lists' deny
# files in ${pfbcustomlists}; the examples of a resolved one are last), so the /24 must go to a feed list and the Custom List
# keeps its own rows: folded into the feed's /24, a suppressed one would be carved away with the rest. A /24 held only by Custom Lists collapses as before. Addresses
# are RFC 5737 documentation ranges.

Describe 'reputation_pmax() keeps Custom List rows in their own list'
	# shellcheck disable=SC2034  # consumed by the sourced reputation_pmax()
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/reppmaxcustom.XXXXXX")"
		pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"
		mkdir -p "$pfbdeny" "$pfbsnap"
		tmpdir="${work}"
		tempfile="${work}/t1"; tempfile2="${work}/t2"
		dedupfile="${work}/d4"; addfile="${work}/d5"; true > "$dedupfile"; true > "$addfile"
		masterfile="${work}/master"; mastercat="${work}/mastercat"
		ip_placeholder='240.0.0.0'
		ip_placeholder3='240.0.0'
		now='now'
		count=0; countb=0
		max=2
		pfbcustomlists="${work}/customlists"
		printf 'Aown_custom_v4\nOwn_custom_v4\n' > "$pfbcustomlists"
	}
	cleanup() { rm -rf "$work"; }
	BeforeAll 'pfb_source'
	Before 'setup'
	After 'cleanup'

	It 'gives the /24 to the feed when the Custom List file comes first by name'
		printf '192.0.2.9\n' > "${pfbdeny}Aown_custom_v4.txt"
		printf '192.0.2.10\n192.0.2.11\n192.0.2.12\n' > "${pfbdeny}Feed_v4.txt"
		printf 'Aown_custom_v4 192.0.2.9\nFeed_v4 192.0.2.10\nFeed_v4 192.0.2.11\nFeed_v4 192.0.2.12\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The contents of file "${pfbdeny}Aown_custom_v4.txt" should equal '192.0.2.9'
		The contents of file "${pfbdeny}Feed_v4.txt" should equal '192.0.2.0/24'
		The contents of file "$masterfile" should include 'Aown_custom_v4 192.0.2.9'
		The contents of file "$masterfile" should include 'Feed_v4 192.0.2.0/24'
		The contents of file "$masterfile" should not include 'Feed_v4 192.0.2.10'
	End

	It 'keeps the Custom List row when the feed file comes first by name'
		printf '192.0.2.10\n192.0.2.11\n192.0.2.12\n' > "${pfbdeny}Feed_v4.txt"
		printf '192.0.2.9\n' > "${pfbdeny}Own_custom_v4.txt"
		printf 'Feed_v4 192.0.2.10\nFeed_v4 192.0.2.11\nFeed_v4 192.0.2.12\nOwn_custom_v4 192.0.2.9\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The contents of file "${pfbdeny}Feed_v4.txt" should equal '192.0.2.0/24'
		The contents of file "${pfbdeny}Own_custom_v4.txt" should equal '192.0.2.9'
		The contents of file "$masterfile" should include 'Own_custom_v4 192.0.2.9'
	End

	It 'treats a feed whose Header ends in _custom as a feed: it holds the /24, and the Custom List keeps its row'
		printf '192.0.2.10\n192.0.2.11\n192.0.2.12\n' > "${pfbdeny}Alist_custom_v4.txt"
		printf '192.0.2.9\n' > "${pfbdeny}Own_custom_v4.txt"
		printf 'Alist_custom_v4 192.0.2.10\nAlist_custom_v4 192.0.2.11\nAlist_custom_v4 192.0.2.12\nOwn_custom_v4 192.0.2.9\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The contents of file "${pfbdeny}Alist_custom_v4.txt" should equal '192.0.2.0/24'
		The contents of file "${pfbdeny}Own_custom_v4.txt" should equal '192.0.2.9'
		The contents of file "$masterfile" should include 'Own_custom_v4 192.0.2.9'
	End

	It 'with De-Duplication on, the feed keeps its /24 when a Custom List later by name holds the /24 too'
		dedup='on'
		printf '192.0.2.10\n192.0.2.11\n192.0.2.12\n' > "${pfbdeny}Feed_v4.txt"
		printf '192.0.2.0/24\n' > "${pfbdeny}Own_custom_v4.txt"
		printf 'Feed_v4 192.0.2.10\nFeed_v4 192.0.2.11\nFeed_v4 192.0.2.12\nOwn_custom_v4 192.0.2.0/24\n' > "$masterfile"
		# A fresh update has no list of added ranges yet, and this pass adds none.
		rm -f "$addfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The stderr should equal ''
		The contents of file "${pfbdeny}Own_custom_v4.txt" should equal '192.0.2.0/24'
		The contents of file "${pfbdeny}Feed_v4.txt" should equal '192.0.2.0/24'
		The contents of file "$masterfile" should include 'Feed_v4 192.0.2.0/24'
		The contents of file "$masterfile" should include 'Own_custom_v4 192.0.2.0/24'
	End

	It 'with De-Duplication on, the feed gets the /24 when a Custom List first by name holds the /24'
		dedup='on'
		printf '192.0.2.0/24\n' > "${pfbdeny}Aown_custom_v4.txt"
		printf '192.0.2.10\n192.0.2.11\n192.0.2.12\n' > "${pfbdeny}Feed_v4.txt"
		printf 'Aown_custom_v4 192.0.2.0/24\nFeed_v4 192.0.2.10\nFeed_v4 192.0.2.11\nFeed_v4 192.0.2.12\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The contents of file "${pfbdeny}Aown_custom_v4.txt" should equal '192.0.2.0/24'
		The contents of file "${pfbdeny}Feed_v4.txt" should equal '192.0.2.0/24'
		The contents of file "$masterfile" should include 'Feed_v4 192.0.2.0/24'
		The contents of file "$masterfile" should not include 'Feed_v4 192.0.2.10'
	End

	It 'with De-Duplication off, a Custom List that holds the /24 and the feed each keep their copy'
		dedup='off'
		printf '192.0.2.10\n192.0.2.11\n192.0.2.12\n' > "${pfbdeny}Feed_v4.txt"
		printf '192.0.2.0/24\n' > "${pfbdeny}Own_custom_v4.txt"
		true > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The contents of file "${pfbdeny}Own_custom_v4.txt" should equal '192.0.2.0/24'
		The contents of file "${pfbdeny}Feed_v4.txt" should equal '192.0.2.0/24'
	End

	It 'collapses a /24 that only Custom Lists hold into the first of them, as before'
		printf '192.0.2.1\n192.0.2.2\n' > "${pfbdeny}Aown_custom_v4.txt"
		printf '192.0.2.9\n' > "${pfbdeny}Own_custom_v4.txt"
		printf 'Aown_custom_v4 192.0.2.1\nAown_custom_v4 192.0.2.2\nOwn_custom_v4 192.0.2.9\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The contents of file "${pfbdeny}Aown_custom_v4.txt" should equal '192.0.2.0/24'
		The contents of file "${pfbdeny}Own_custom_v4.txt" should equal '240.0.0.0'
	End

	# "<file> resolved" names a Custom List with Enable Domain/AS, which Suppression does carve (issue #5431).
	It 'gives the /24 to the feed when a resolved Custom List file comes first by name'
		printf 'Aown_custom_v4 resolved\n' > "$pfbcustomlists"
		printf '192.0.2.9\n' > "${pfbdeny}Aown_custom_v4.txt"
		printf '192.0.2.10\n192.0.2.11\n192.0.2.12\n' > "${pfbdeny}Feed_v4.txt"
		printf 'Aown_custom_v4 192.0.2.9\nFeed_v4 192.0.2.10\nFeed_v4 192.0.2.11\nFeed_v4 192.0.2.12\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The contents of file "${pfbdeny}Aown_custom_v4.txt" should equal '192.0.2.9'
		The contents of file "${pfbdeny}Feed_v4.txt" should equal '192.0.2.0/24'
	End

	It 'with no feed, gives the /24 to the resolved Custom List and keeps the rows of a typed one first by name'
		printf 'Aown_custom_v4\nOwn_custom_v4 resolved\n' > "$pfbcustomlists"
		printf '192.0.2.1\n192.0.2.2\n' > "${pfbdeny}Aown_custom_v4.txt"
		printf '192.0.2.9\n' > "${pfbdeny}Own_custom_v4.txt"
		printf 'Aown_custom_v4 192.0.2.1\nAown_custom_v4 192.0.2.2\nOwn_custom_v4 192.0.2.9\n' > "$masterfile"

		When call reputation_pmax
		The status should be success
		The stdout should include 'Reputation - pMax Stats'
		The contents of file "${pfbdeny}Aown_custom_v4.txt" should equal "$(printf '192.0.2.1\n192.0.2.2')"
		The contents of file "${pfbdeny}Own_custom_v4.txt" should equal '192.0.2.0/24'
	End
End
