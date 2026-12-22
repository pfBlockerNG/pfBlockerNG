#shellcheck shell=sh
# issue #5365: the ET IQRisk category files are the source of other feeds and of the alerts'
# category names. processet() must replace them as a whole, only when the pass succeeded, and
# must write each row once. issue #5366: a row whose address field holds a byte UTF-8 never
# uses is in no category, as FF FE at the head of a published list reads as a UTF-16 mark.

Describe 'processet() ET IQRisk category files'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/etsplit.XXXXXX")"
		pfborig="${work}/orig/"
		etdir="${work}/ET"
		pfbmatchgen="${work}/match/"
		errorlog="${work}/error.log"
		runner="${work}/run.sh"
		mkdir -p "${pfborig}" "${etdir}" "${pfbmatchgen}" "${work}/scratch"

		# A real child process, so an example can limit the size of what the pass writes. In the
		# C locale, where every tool passes a high byte through.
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
etblock='ET_Cnc, ET_Bot'
etmatch='ET_Spam'
now='2026-01-01 00:00:00'
ip_placeholder2='127\.1\.7\.7'
processet
RUNNER

		# What the last good pass left: a category with rows, and one an older version wrote.
		printf '198.51.100.1\n198.51.100.2\n' > "${etdir}/ET_Cnc.txt"
		printf '198.51.100.3\n' > "${etdir}/ET_Oldname.txt"
	}
	cleanup() { rm -rf "${work}"; }
	Before 'setup'
	After 'cleanup'

	# Every category file that holds rows, with its content.
	category_files() {
		(cd "${etdir}" && find . -type f -exec grep -H . {} + | sort)
	}

	Context 'on a completed pass'
		Before "plant_rows"
		plant_rows() {
			printf '%s\n' '192.0.2.10,1,127' '192.0.2.20,2,88' '192.0.2.30,3,50' '192.0.2.11,1,90' \
				'192.0.2.80,8,50' '192.0.2.99,99,50' '192.0.2.77,1' '# ET list' \
				> "${pfborig}EtFeed.orig"
		}

		It 'replaces the previous category files with the ones of this download'
			When run sh "${runner}"
			The status should be success
			The output should include 'All ET Folder count [ 4 ]'
			The result of function category_files should equal './ET_Bot.txt:192.0.2.20
./ET_Cnc.txt:192.0.2.10
./ET_Cnc.txt:192.0.2.11
./ET_Spam.txt:192.0.2.30'
		End

		It 'leaves an empty file for a category the download has no row of'
			When run sh "${runner}"
			The status should be success
			The output should be present
			The path "${etdir}/ET_Tornode.txt" should be empty file
			The path "${etdir}/ET_Bitcoin.txt" should be empty file
			The path "${etdir}/ET_Cat8.txt" should not be exist
		End
	End

	Context 'after a pass that was killed'
		It 'drops the unfinished category files that pass left behind'
			mkdir "${etdir}/.split"
			printf '203.0.113.9\n' > "${etdir}/.split/ET_Cnc.txt"
			printf '192.0.2.10,1,127\n' > "${pfborig}EtFeed.orig"
			When run sh "${runner}"
			The status should be success
			The output should be present
			The result of function category_files should equal './ET_Cnc.txt:192.0.2.10'
		End
	End

	Context 'when a row holds more numbers than its category'
		It 'writes the row to the category its second field names, and to no other'
			printf '%s\n' '192.0.2.10,1,2,3,4,5,6,7,9,10,13,15,127' '192.0.2.30,3,1,2,50' > "${pfborig}EtFeed.orig"
			When run sh "${runner}"
			The status should be success
			The output should be present
			The result of function category_files should equal './ET_Cnc.txt:192.0.2.10
./ET_Spam.txt:192.0.2.30'
		End
	End

	Context 'when the pass fails'
		previous_files='./ET_Cnc.txt:198.51.100.1
./ET_Cnc.txt:198.51.100.2
./ET_Oldname.txt:198.51.100.3'
		Before 'plant_large_orig'
		plant_large_orig() {
			awk 'BEGIN { for (i = 1; i < 4000; i++) printf "192.0.2.%d,1,90\n203.0.113.%d,3,40\n", i % 254 + 1, i % 254 + 1 }' \
				> "${pfborig}EtFeed.orig"
		}

		It 'keeps the previous files and leaves no partial ones when the split is cut short'
			When run sh -c "ulimit -f 1 || exit 1; sh '${runner}' >/dev/null 2>&1"
			The status should be failure
			The result of function category_files should equal "${previous_files}"
			The path "${etdir}/ET_Spam.txt" should not be exist
			The path "${etdir}/.split" should not be exist
		End

		It 'keeps the previous files when the selected categories cannot be collected'
			mkdir "${work}/shim"
			printf '#!/bin/sh\n[ "$1" = 1 ] && exit 2\nexec "%s" "$@"\n' "$(command -v awk)" > "${work}/shim/awk"
			chmod +x "${work}/shim/awk"
			When run env PATH="${work}/shim:${PATH}" sh "${runner}"
			The status should equal 2
			The output should include 'ET processing failed'
			The result of function category_files should equal "${previous_files}"
			The path "${etdir}/ET_Spam.txt" should not be exist
			The path "${etdir}/.split" should not be exist
		End

		It 'keeps the previous files when the match list cannot be published'
			rmdir "${pfbmatchgen}"
			When run sh "${runner}"
			The status should be failure
			The output should include 'ET processing failed'
			The stderr should be present
			The result of function category_files should equal "${previous_files}"
			The path "${etdir}/ET_Spam.txt" should not be exist
			The path "${etdir}/.split" should not be exist
		End

		It 'keeps the previous files when the new ones cannot be moved over them'
			mkdir "${work}/shim"
			cat > "${work}/shim/mv" <<SHIM
#!/bin/sh
case "\$*" in *"${etdir}/") exit 1 ;; esac
exec "$(command -v mv)" "\$@"
SHIM
			chmod +x "${work}/shim/mv"
			When run env PATH="${work}/shim:${PATH}" sh "${runner}"
			The status should equal 1
			The output should include 'ET processing failed'
			The result of function category_files should equal "${previous_files}"
			The path "${etdir}/.split" should not be exist
		End
	End

	Context 'when a row has bytes in front of its address'
		Parameters
			'FF FE alone'          '\377\376'
			'FE FF alone'          '\376\377'
			'FF FE and an address' '\377\376192.0.2.66'
			'a single FE'          '\376'
			'a single FF'          '\377'
		End

		It "leaves the row out of every list: $1"
			{ printf "$2,1,90\n$2,3,90\n"; printf '%s\n' '192.0.2.10,1,90' '192.0.2.30,3,90'; } > "${pfborig}EtFeed.orig"
			When run sh "${runner}"
			The status should be success
			The output should be present
			The contents of file "${pfborig}EtFeed.orig" should equal '192.0.2.10'
			The contents of file "${pfbmatchgen}pfB_Match_ET_v4.txt" should equal '192.0.2.30'
			The contents of file "${etdir}/ET_Cnc.txt" should equal '192.0.2.10'
		End
	End

	Context 'when an address is written in a form the list parser reads'
		list_bytes() { od -An -tx1 "${pfborig}EtFeed.orig" | tr -d ' \n'; }

		It 'keeps a UTF-8 mark, quotes and blanks as they are'
			printf '\357\273\2771.1.1.1,1,90\n"1.1.1.2",1,90\n\t1.1.1.3 ,1,90\n' > "${pfborig}EtFeed.orig"
			When run sh "${runner}"
			The status should be success
			The output should be present
			The result of function list_bytes should equal 'efbbbf312e312e312e310a22312e312e312e32220a09312e312e312e33200a'
		End
	End
End
