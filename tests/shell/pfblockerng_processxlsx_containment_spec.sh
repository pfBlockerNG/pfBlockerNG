#shellcheck shell=sh
# What the xlsx helper leaves on disk.
#
# - Its extraction kept every member matching the workbook glob, nested ones included,
#   although it only ever reads a top-level workbook: each nested match was written,
#   up to the per-file ceiling, for nothing.
# - Its own `pfb.*` temp directory was removed by exitnow() only. The archive time
#   limit ends a stalled helper with SIGTERM, and nothing caught it, so every timed-out
#   run left its directory and what it had extracted behind.
#
# The container is read with the appliance's tar (bsdtar), as processxlsx() does there.

Describe 'processxlsx() keeps to its own top-level workbook and temp directory'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/xlsxcontain.XXXXXX")"
		orig="${work}/orig/"
		alias='XlsxFeed'
		errorlog="${work}/error.log"
		bsdtar_bin="$(command -v bsdtar)"
		mkdir -p "${orig}" "${work}/build/sub" "${work}/inner/xl" "${work}/shim" "${work}/tmp"
		expected="$(printf '%s\n' '192.0.2.10' '198.51.100.20')"
		printf '%s\n' '203.0.113.7' > "${orig}${alias}.orig"
		printf '%s' '<sst><si><t>192.0.2.10</t></si><si><t>198.51.100.20</t></si></sst>' \
			> "${work}/inner/xl/sharedStrings.xml"
		( cd "${work}/inner" && "${bsdtar_bin}" -czf "${work}/build/${alias}.xlsx" xl )

		# Runs the helper as the xlsx verb does: its own temp directory, then processxlsx().
		cat > "${work}/run.sh" <<RUNNER
#!/bin/sh
PFB_SOURCED=1
. "${PFB_PKGDIR}/pfblockerng.sh"
TMPDIR="${work}/tmp"
pathtar="\${PFB_TEST_TAR:-${bsdtar_bin}}"
pfborig="${orig}"
alias="${alias}"
errorlog="${errorlog}"
now='2026-01-01 00:00:00'
ip_placeholder2='127\.1\.7\.7'
pfb_ensure_tmpdir
processxlsx
exitnow "\$?"
RUNNER
		chmod +x "${work}/run.sh"
	}
	cleanup() { rm -rf "$work"; }
	Before 'setup'
	After 'cleanup'

	Context 'on a container with a large workbook nested below the top level'
		plant_nested() {
			dd if=/dev/zero of="${work}/build/sub/archive.xlsx" bs=1024 count=1024 2>/dev/null
			( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}${alias}.raw" "${alias}.xlsx" sub )
		}
		Before 'plant_nested'

		It 'never writes the nested workbook, so a ceiling it would break does not refuse the feed'
			# 64 KiB of RLIMIT_FSIZE clears the top-level workbook and the published feed
			# but not the 1 MiB nested match: only an extraction that skips it passes.
			When run sh -c "ulimit -f 128 || exit 1; sh '${work}/run.sh' >/dev/null 2>&1"
			The status should be success
			The contents of file "${orig}${alias}.orig" should equal "${expected}"
		End
	End

	Context 'when the archive time limit stops a stalled extraction'
		plant_stall() {
			( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}${alias}.raw" "${alias}.xlsx" )
			# A tar that stalls part-way, as an unexpected container makes the real one do.
			cat > "${work}/shim/tar" <<'SHIM'
#!/bin/sh
exec sleep 30
SHIM
			chmod +x "${work}/shim/tar"
		}
		Before 'plant_stall'

		leftovers() {
			find "${work}/tmp" -mindepth 1 -maxdepth 1 -name 'pfb.*' | wc -l | tr -d ' '
		}

		It 'removes its temp directory when the limit terminates it'
			# The wrapper's shape: TERM first, KILL only after a grace the run never needs.
			When run sh -c "PFB_TEST_TAR='${work}/shim/tar' timeout -s TERM -k 10 2 sh '${work}/run.sh' >/dev/null 2>&1; echo \"status=\$?\"; echo \"leftover=\$(find '${work}/tmp' -mindepth 1 -maxdepth 1 -name 'pfb.*' | wc -l | tr -d ' ')\""
			The output should include 'status=124'
			The output should include 'leftover=0'
		End
	End
End
