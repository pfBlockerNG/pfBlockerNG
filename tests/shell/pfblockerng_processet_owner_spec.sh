#shellcheck shell=sh
# issue #5403: the ET category files and the generated Match list exist once. processet() run for
# a feed that does not own them publishes that feed's Block categories and nothing else.

Describe 'processet() for a feed that does not own the shared ET files (issue #5403)'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/etowner.XXXXXX")"
		pfborig="${work}/orig/"
		etdir="${work}/ET"
		pfbmatchgen="${work}/match/"
		errorlog="${work}/error.log"
		mkdir -p "${pfborig}" "${etdir}" "${pfbmatchgen}"
		tempfile="${work}/t1"; tempfile2="${work}/t2"
		alias='Partner_v4'
		now='2026-01-01 00:00:00'
		ip_placeholder2='127\.1\.7\.7'
		etblock='ET_Cnc'
		etmatch='ET_Spam'
		printf '198.51.100.1\n' > "${etdir}/ET_Cnc.txt"
		printf '198.51.100.3\n' > "${pfbmatchgen}pfB_Match_ET_v4.txt"
		printf '192.0.2.1,1,90\n192.0.2.3,3,90\n' > "${pfborig}${alias}.orig"
	}
	cleanup() { rm -rf "${work}"; }
	BeforeAll 'pfb_source'
	Before 'setup'
	After 'cleanup'

	# Run in a subshell: processet() may change the script's globals.
	run_scope() { ( etscope="$1"; processet ); }

	It 'loads its own Block categories and leaves the category files and the Match list alone'
		When call run_scope feed
		The status should be success
		The output should include 'Final count [ 1 ]'
		The output should not include 'Match:'
		The contents of file "${pfborig}${alias}.orig" should equal '192.0.2.1'
		The contents of file "${etdir}/ET_Cnc.txt" should equal '198.51.100.1'
		The path "${etdir}/ET_Spam.txt" should not be exist
		The path "${etdir}/.split" should not be exist
		The contents of file "${pfbmatchgen}pfB_Match_ET_v4.txt" should equal '198.51.100.3'
	End

	It 'replaces them for the owner'
		When call run_scope shared
		The status should be success
		The output should include 'All ET Folder count [ 2 ]  Final count [ 1 ]'
		The contents of file "${etdir}/ET_Cnc.txt" should equal '192.0.2.1'
		The contents of file "${pfbmatchgen}pfB_Match_ET_v4.txt" should equal '192.0.2.3'
	End

	It 'replaces them when the caller says nothing, as a run by hand does'
		When call run_scope ''
		The status should be success
		The output should be present
		The contents of file "${etdir}/ET_Cnc.txt" should equal '192.0.2.1'
		The contents of file "${pfbmatchgen}pfB_Match_ET_v4.txt" should equal '192.0.2.3'
	End

	It 'reads the scope from the argument after the categories'
		scope_of() { eval "$(grep '^	etscope=' "${PFB_PKGDIR}/pfblockerng.sh")"; echo "${etscope}"; }
		When call scope_of et Partner_v4 x x x x x ET_Cnc ET_Spam feed
		The output should equal 'feed'
	End

	It 'takes the shared files when that argument is left out'
		scope_of() { eval "$(grep '^	etscope=' "${PFB_PKGDIR}/pfblockerng.sh")"; echo "${etscope}"; }
		When call scope_of et Partner_v4 x x x x x ET_Cnc ET_Spam
		The output should equal 'shared'
	End
End
