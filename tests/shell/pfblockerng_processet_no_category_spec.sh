#shellcheck shell=sh
# issue #5384: a pass over an ET IQRisk download in which no row names a known
# category is refused. The feed's list, every category file and the ET Match
# list stay as they were, and the error log gains one line naming the feed.

Describe 'processet() refuses a download that names no category'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/etnocat.XXXXXX")"
		pfborig="${work}/orig/"
		etdir="${work}/ET"
		pfbmatchgen="${work}/match/"
		errorlog="${work}/error.log"
		runner="${work}/run.sh"
		mkdir -p "${pfborig}" "${etdir}" "${pfbmatchgen}" "${work}/scratch"

		# A real child process, so the example sees the function's own exit status.
		# In the C locale, where every tool passes a byte through unchanged.
		cat > "${runner}" <<RUNNER
#!/bin/sh
export LC_ALL=C
PFB_SOURCED=1
. "${PFB_PKGDIR}/pfblockerng.sh"
pfborig="${pfborig}"
alias=EtFeed
etdir="${etdir}"
pfbmatchgen="${pfbmatchgen}"
errorlog="${errorlog}"
tempfile="${work}/scratch/t1"
tempfile2="${work}/scratch/t2"
etblock="\${1:-ET_Cnc, ET_Bot}"
etmatch="\${2:-ET_Spam}"
etscope="\${3:-shared}"
now='2026-01-01 00:00:00'
ip_placeholder2='127\.1\.7\.7'
processet >"${work}/stdout"
RUNNER

		# What the last good pass left behind.
		printf '198.51.100.1\n198.51.100.2\n' > "${etdir}/ET_Cnc.txt"
		printf '198.51.100.3\n' > "${etdir}/ET_Oldname.txt"
		printf '198.51.100.9\n' > "${pfbmatchgen}pfB_Match_ET_v4.txt"
		printf 'kept-line\n' > "${errorlog}"
	}
	cleanup() { rm -rf "${work}"; }
	Before 'setup'
	After 'cleanup'

	previous_files='./ET_Cnc.txt:198.51.100.1
./ET_Cnc.txt:198.51.100.2
./ET_Oldname.txt:198.51.100.3'

	category_files() {
		(cd "${etdir}" && find . -type f -exec grep -H . {} + | sort)
	}
	orig_same() {
		cmp -s "${pfborig}EtFeed.orig" "${work}/orig-before" && printf '%s' same || printf '%s' changed
	}
	added_error_lines() {
		grep -cv '^kept-line$' "${errorlog}" || true
	}
	first_error_line() {
		sed -n '1p' "${errorlog}"
	}
	error_names_feed() {
		sed -n '2p' "${errorlog}" | grep -q 'EtFeed' && printf '%s' named || printf '%s' missing
	}

	Context 'when no row names a known category'
		Parameters
			'no category field' '192.0.2.1|192.0.2.2' shared
			'a single line of plain text' 'not an emerging threats row' shared
			'only an unknown or unused category' '192.0.2.8,8,10|192.0.2.99,99,10' shared
			'no category field when this feed does not own the lists' '192.0.2.1|192.0.2.2' feed
		End

		It "refuses the pass and leaves the lists as they were ($1)"
			printf '%s\n' "$2" | tr '|' '\n' > "${pfborig}EtFeed.orig"
			cp "${pfborig}EtFeed.orig" "${work}/orig-before"
			When run sh "${runner}" 'ET_Cnc, ET_Bot' 'ET_Spam' "$3"
			The status should be failure
			The result of function orig_same should equal same
			The result of function category_files should equal "${previous_files}"
			The contents of file "${pfbmatchgen}pfB_Match_ET_v4.txt" should equal '198.51.100.9'
			The result of function first_error_line should equal 'kept-line'
			The result of function added_error_lines should equal 1
			The result of function error_names_feed should equal named
		End
	End

	Context 'when rows name categories and none of them is selected'
		It 'still completes'
			printf '%s\n' '192.0.2.10,1,90' '192.0.2.30,3,50' > "${pfborig}EtFeed.orig"
			When run sh "${runner}" x x
			The status should be success
			The contents of file "${etdir}/ET_Cnc.txt" should equal '192.0.2.10'
			The contents of file "${etdir}/ET_Spam.txt" should equal '192.0.2.30'
		End
	End
End
