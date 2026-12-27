#shellcheck shell=sh
# issue #6025: iprange ends with status 0 also when its output could not be written, so a full disk left the rest of the
# list out. An output that is not whole leaves the list as it is, and the error log names it.
#
# A limit on the size of a file stands in for the full disk: a write past it fails in the same way, for every command.

_full_disk() {
	# 8 blocks of 512 bytes; without the trap the signal would end the writer instead of failing its write.
	( trap '' XFSZ; ulimit -f 8; "$@" )
}

# $1 rows 10.x.y.0/24
_full_rows() {
	awk -v n="$1" 'BEGIN { for (i = 0; i < n; i++) printf "10.%d.%d.0/24\n", int(i / 256), i % 256 }'
}

Describe 'a list the full disk cannot hold (issue #6025)'
	BeforeAll 'pfb_source'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/fulldisk.XXXXXX")"
		max="${work}/deny"; pfbdeny="${work}/deny/"; pfbsnap="${work}/snap/"
		mkdir "${max}" "${pfbsnap}"
		alias='Feed_v4'
		list="${max}/${alias}.txt"
		pfbsuppression="${work}/suppression.txt"
		tmpdir="${work}"
		tempfile="${work}/t1"; tempfile2="${work}/t2"; dupfile="${work}/t3"; dedupfile="${work}/t4"
		masterfile="${work}/master"; mastercat="${work}/mastercat"
		true > "${masterfile}"
		dedup='off'
		agg_folder=true
		errorlog="${work}/err.log"; true > "${errorlog}"
		# As iprange: status 0, whether the output was written or not. ROWS rows of it, or its first file.
		pathaggregate="${work}/iprange"
		printf '#!/bin/sh\nif [ -s "%s" ]; then cat "%s"; else cat "$1"; fi 2>/dev/null\nexit 0\n' "${work}/rows" "${work}/rows" > "${pathaggregate}"
		chmod +x "${pathaggregate}"
	}
	cleanup() { rm -rf "${work}"; }
	Before 'setup'
	After 'cleanup'

	same_list() { cmp "${work}/before" "${list}" && [ ! -e "${list}.tmp" ]; }

	It 'CIDR Aggregation keeps the list and says why'
		_full_rows 2000 > "${list}"; cp "${list}" "${work}/before"

		When call silently _full_disk cidr_aggregate
		The status should be defined
		The stderr should be defined
		Assert same_list
		The contents of file "${errorlog}" should include 'could not be written in full'
		The contents of file "${errorlog}" should include 'CIDR Aggregation [ Feed_v4 ]'
		The contents of file "${errorlog}" should include 'keeping previous list'
	End

	It 'CIDR Aggregation replaces the list by one that fits, and logs nothing'
		_full_rows 100 > "${list}"
		printf '10.0.0.0/18\n' > "${work}/rows"

		When call silently _full_disk cidr_aggregate
		The status should be success
		The contents of file "${list}" should equal '10.0.0.0/18'
		The contents of file "${errorlog}" should equal ''
		The path "${list}.tmp" should not be exist
	End

	It 'Suppression keeps the list when what is left of it does not fit'
		printf '10.0.0.0/8\n' > "${list}"; cp "${list}" "${work}/before"
		printf '10.1.1.1/32\n' > "${pfbsuppression}"
		_full_rows 2000 > "${work}/rows"

		When call silently _full_disk suppress
		The status should be failure
		The stderr should be defined
		Assert same_list
		The contents of file "${errorlog}" should include 'could not be written in full'
		The contents of file "${errorlog}" should include 'keeping previous list'
	End

	It 'Suppression keeps the list when its own copy of it does not fit'
		_full_rows 2000 > "${list}"; cp "${list}" "${work}/before"
		printf '10.1.1.1/32\n' > "${pfbsuppression}"
		printf '10.0.0.0/24\n' > "${work}/rows"

		When call silently _full_disk suppress
		The status should be failure
		The stderr should be defined
		Assert same_list
		The contents of file "${errorlog}" should include 'keeping previous list'
		The contents of file "${errorlog}" should not include 'malformed'
	End

	It 'Suppression keeps the list when its own copy of the suppressed addresses does not fit'
		printf '10.0.0.0/8\n' > "${list}"; cp "${list}" "${work}/before"
		_full_rows 2000 > "${pfbsuppression}"
		printf '10.0.0.0/24\n' > "${work}/rows"

		When call silently _full_disk suppress
		The status should be failure
		The stderr should be defined
		Assert same_list
		The contents of file "${errorlog}" should include 'keeping previous list'
	End

	It 'Suppression keeps a typed Custom List when the copy of its typed rows does not fit'
		printf '10.0.0.0/8\n' > "${list}"; cp "${list}" "${work}/before"
		printf '10.1.1.1/32\n' > "${pfbsuppression}"
		_full_rows 2000 > "${pfbsnap}${alias}.typed"
		printf '10.0.0.0/24\n' > "${work}/rows"

		When call silently _full_disk suppress typed
		The status should be failure
		The stderr should be defined
		Assert same_list
		The contents of file "${errorlog}" should include 'keeping previous list'
	End

	# The temp folder may be on another disk than the lists: a move from there is a copy, and the old list is gone before it.
	It 'Suppression keeps the list when the new one cannot be copied next to it'
		ln -s /dev/full "${list}.tmp"
		printf '10.0.0.0/8\n' > "${list}"; cp "${list}" "${work}/before"
		printf '10.1.1.1/32\n' > "${pfbsuppression}"
		printf '10.0.0.0/24\n' > "${work}/rows"

		When call silently suppress
		The status should be failure
		Assert same_list
		The contents of file "${errorlog}" should include 'could not be written in full'
		The contents of file "${errorlog}" should include 'keeping previous list'
	End

	Describe 'the aggregate alias'
		aggregate_setup() {
			agg_list="${work}/agg.txt"; consumer="${work}/agg.lst"
			printf 'old\n' > "${agg_list}"; printf 'old\n' > "${consumer}"
			_full_rows 2000 > "${list}"
			printf '%s\n' "${list}" > "${work}/members"
		}
		Before 'aggregate_setup'
		keeps_old() { [ "$(cat "${agg_list}")" = 'old' ] && [ "$(cat "${consumer}")" = 'old' ] && [ ! -e "${agg_list}.tmp" ]; }

		It 'is kept when the lists together do not fit'
			printf '10.0.0.0/24\n' > "${work}/rows"

			When call silently _full_disk pfb_aggregate aggregate v4 "${work}/members" "${agg_list}" "${consumer}" off
			The status should be defined
			The stderr should be defined
			Assert keeps_old
			The contents of file "${errorlog}" should include 'keeping existing'
		End

		It 'is kept when what iprange makes of them does not fit'
			printf '10.0.0.0/8\n' > "${list}"
			_full_rows 2000 > "${work}/rows"

			When call silently _full_disk pfb_aggregate aggregate v4 "${work}/members" "${agg_list}" "${consumer}" off
			The status should be defined
			The stderr should be defined
			Assert keeps_old
			The contents of file "${errorlog}" should include 'could not be written in full'
			The contents of file "${errorlog}" should include 'keeping existing'
		End

		It 'is built again by the next Update when its copy for other programs could not be written'
			printf '10.0.0.0/8\n' > "${list}"
			printf 'old\n' > "${consumer}"
			silently pfb_aggregate aggregate v4 "${work}/members" "${agg_list}" "${work}/none/agg.lst" off || true

			When call silently pfb_aggregate aggregate v4 "${work}/members" "${agg_list}" "${consumer}" off
			The status should be success
			The contents of file "${consumer}" should equal '10.0.0.0/8'
			The contents of file "${errorlog}" should include 'agg.lst'
		End
	End
End
