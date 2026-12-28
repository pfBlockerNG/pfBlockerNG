#!/bin/sh
# shellcheck shell=sh
# issue #3140: every pfblockerng.sh invocation paid two read_xml_tag.sh execs (~157 ms
# each) for values PHP already holds when it drives the pass. PHP exports
# PFB_REENTRY_TIMEOUT once per sync; the init block now prefers
# the environment and keeps the reader as the fallback (boot-time and hand-run
# invocations). These rows drive the SHIPPED init lines — extracted from
# pfblockerng.sh with the reader path substituted for a recording fake — so the
# environment preference, the normalization, and the empty-value fallback are pinned
# as shipped, not re-implemented in the spec.

# The shipped init line that seeds the ONE global budget (same extraction key as
# pfblockerng_reentry_bounds_spec.sh's init_budget_line source pin), with the reader
# swapped for the per-example fake.
init_budget_line() {
	grep -E '^[[:space:]]*pfbreentrytimeout=' "${PFB_PKGDIR}/pfblockerng.sh" |
		sed "s#/usr/local/sbin/read_xml_tag.sh#${fake}#"
}

# Write the recording fake reader: appends one line per invocation to reader_log and
# prints the current contents of reader_out (the configured config.xml answer).
make_reader_fake() {
	fake="${work}/read_xml_tag.sh"
	{
		printf '#!/bin/sh\n'
		printf 'printf "%%s\\n" "$0 $*" >> "%s"\n' "${reader_log}"
		printf '[ -f "%s" ] && cat "%s"\n' "${reader_out}" "${reader_out}"
	} > "${fake}"
	chmod +x "${fake}"
}

# Reset the per-example reader recording and configured output.
reset_reader() {
	true > "${reader_log}"
	[ -f "${reader_out}" ] || true > "${reader_out}"
}

# Eval the SHIPPED budget init line against $1 (or unset it for '__UNSET__') with the
# fake reader configured to print $2, and report the normalized value plus how many
# times the reader ran: 'timeout=<n>|reads=<n>'.
run_budget_line() {
	if [ "${1:-}" = '__UNSET__' ]; then
		unset PFB_REENTRY_TIMEOUT
	else
		PFB_REENTRY_TIMEOUT="$1"
	fi
	printf '%s\n' "${2:-}" > "${reader_out}"
	reset_reader
	eval "$(init_budget_line)"
	printf 'timeout=%s|reads=%s\n' \
		"${pfbreentrytimeout}" "$(wc -l < "${reader_log}")"
}

# The shipped USE_MFS_TMPVAR assignment, with its config.xml reader replaced by a
# recording fake so the exported environment can be tested without appliance paths.
mfs_assignment() {
	sed -n '/^[[:space:]]*case "${PFB_USE_MFS_TMPVAR:-}" in/,/^[[:space:]]*esac$/p' "${PFB_PKGDIR}/pfblockerng.sh" |
		sed "s|/usr/bin/grep -c use_mfs_tmpvar /cf/conf/config.xml|${fake_mfs_reader}|"
}

make_mfs_reader() {
	fake_mfs_reader="${work}/grep"
	{
		printf '#!/bin/sh\n'
		printf 'printf "%%s\\n" "$0 $*" >> "%s"\n' "${mfs_reader_log}"
		printf 'printf "1\\n"\n'
	} > "${fake_mfs_reader}"
	chmod +x "${fake_mfs_reader}"
}

run_mfs_assignment() {
	if [ "${1:-}" = '__UNSET__' ]; then
		unset PFB_USE_MFS_TMPVAR
	else
		PFB_USE_MFS_TMPVAR="$1"
	fi
	true > "${mfs_reader_log}"
	eval "$(mfs_assignment)"
	printf 'mfs=%s|reads=%s\n' "${USE_MFS_TMPVAR}" "$(wc -l < "${mfs_reader_log}")"
}

Describe 'pfblockerng.sh init: re-entry timeout prefers the exported environment (issue #3140)'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbinitenv.XXXXXX")"
		reader_log="${work}/reader.log"
		reader_out="${work}/reader.out"
		make_reader_fake
	}
	cleanup() {
		unset PFB_REENTRY_TIMEOUT pfbreentrytimeout
		rm -rf "${work}"
	}
	BeforeAll 'pfb_source'
	Before 'setup'
	After 'cleanup'

	It 'honours the exported PFB_REENTRY_TIMEOUT without invoking the reader (S1)'
		When call run_budget_line 900 1800
		The output should equal 'timeout=900|reads=0'
	End

	It 'falls back to the reader when PFB_REENTRY_TIMEOUT is unset (S2)'
		When call run_budget_line '__UNSET__' 900
		The output should equal 'timeout=900|reads=1'
	End

	It 'normalizes a hostile PFB_REENTRY_TIMEOUT to the default without the reader (S3)'
		When call run_budget_line abc 1800
		The output should equal 'timeout=1800|reads=0'
	End

	It 'falls back to the reader when PFB_REENTRY_TIMEOUT is empty (S4)'
		When call run_budget_line '' 900
		The output should equal 'timeout=900|reads=1'
	End

	It 'normalizes a trailing-space env value to the default (S3b)'
		When call run_budget_line '300 ' 1800
		The output should equal 'timeout=1800|reads=0'
	End

	It 'normalizes a newline-carrying env value to the default (S3b)'
		nl="$(printf '\nx')"; nl="${nl%x}"
		When call run_budget_line "300${nl}" 1800
		The output should equal 'timeout=1800|reads=0'
	End

	It 'keeps the shipped init line on the reader path (S8)'
		# Source pin: keeps pfblockerng_reentry_bounds_spec.sh's init_budget_line
		# expectations (reader, config path, from_reader resolver) green.
		When call init_budget_line
		The stdout should include 'read_xml_tag.sh'
		The stdout should include 'installedpackages/pfblockerng/config/pfb_reentry_timeout'
		The stdout should include 'pfb_reentry_timeout_from_reader'
	End
End

Describe 'pfblockerng.sh aliastables: mfs state prefers the exported environment (issue #3144)'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbinitmfs.XXXXXX")"
		mfs_reader_log="${work}/reader.log"
		make_mfs_reader
	}
	cleanup() {
		unset PFB_USE_MFS_TMPVAR USE_MFS_TMPVAR
		rm -rf "${work}"
	}
	BeforeAll 'pfb_source'
	Before 'setup'
	After 'cleanup'

	It 'honours an enabled exported flag without invoking the config reader'
		When call run_mfs_assignment 1
		The output should equal 'mfs=1|reads=0'
	End

	It 'honours a disabled exported flag without invoking the config reader'
		When call run_mfs_assignment 0
		The output should equal 'mfs=0|reads=0'
	End

	It 'falls back to the config reader when the export is unset'
		When call run_mfs_assignment '__UNSET__'
		The output should equal 'mfs=1|reads=1'
	End

	It 'normalizes a nonnumeric exported flag to disabled without invoking the reader'
		When call run_mfs_assignment 'not-a-number'
		The output should equal 'mfs=0|reads=0'
	End
End

Describe 'pfblockerng.sh aliastables: the folder of Unbound on a RAM disk'
	BeforeAll 'pfb_source'

	made() {
		pfbchroot="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbram.XXXXXX")/unbound"
		# shellcheck disable=SC2034  # read by aliastables
		USE_MFS_TMPVAR=1
		pfb_ensure_mfs() { :; }
		pfb_archive_extract() { :; }
		aliastables 2>/dev/null
		find "${pfbchroot}" -prune -type d -perm 1775 | wc -l | tr -d ' '
		for _n in pfb leases _include.inc; do [ -e "${pfbchroot}/${_n}" ] && echo "${_n}"; done
		rm -rf "${pfbchroot%/unbound}"
	}

	# Taken over whole from the start: the folder alone would leave the names root trusts free, and look taken over to pfB-DNS's start.
	It "is made root's, with the names root trusts"
		When call made
		The output should equal '1
pfb
leases
_include.inc'
	End
End
