#shellcheck shell=sh
# processxlsx() reads an UNTRUSTED container.
#
# - It extracted every member with a bare `tar -xf`, then read the first top-level
#   "*.xlsx" whatever it was. A FIFO of that name held the read open forever,
#   a member of any other name still reached the disk, and the bare
#   extraction restored the archive's file flags as root.
# - It handed `grep -o` the shared-strings part as it stands: XML that is mostly one
#   line, so grep held the whole decompressed part in memory.
#
# The container is read with the appliance's tar (bsdtar), which is what processxlsx()
# runs on pfSense; GNU tar has no --no-fflags.

Describe 'processxlsx() reads an untrusted container safely'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/xlsxharden.XXXXXX")"
		orig="${work}/orig/"
		alias='XlsxFeed'
		errorlog="${work}/error.log"
		runner="${work}/run.sh"
		scratch="${work}/scratch"
		bsdtar_bin="$(command -v bsdtar)"
		mkdir -p "${orig}" "${scratch}" "${work}/build" "${work}/inner/xl" "${work}/shim"
		expected="$(printf '%s\n' '192.0.2.10' '198.51.100.20')"
		prior="$(printf '%s\n' '203.0.113.7' 'PRIOR-MARKER')"
		printf '%s\n' "${prior}" > "${orig}${alias}.orig"

		# Records every tar invocation, then runs the real one.
		cat > "${work}/shim/tar" <<SHIM
#!/bin/sh
printf '%s\n' "\$*" >> "${work}/tar_calls"
exec "${bsdtar_bin}" "\$@"
SHIM
		chmod +x "${work}/shim/tar"

		# Records every line grep is handed (-a: appended across calls), then runs the
		# real grep on the same stream; tee keeps the pipeline's last status grep's.
		cat > "${work}/shim/grep" <<SHIM
#!/bin/sh
tee -a "${work}/grep_input" | "$(command -v grep)" "\$@"
SHIM
		chmod +x "${work}/shim/grep"

		cat > "${runner}" <<RUNNER
#!/bin/sh
PFB_SOURCED=1
. "${PFB_PKGDIR}/pfblockerng.sh"
pathtar="${work}/shim/tar"
pfborig="${orig}"
alias="${alias}"
tmpxlsx="${scratch}/"
errorlog="${errorlog}"
now='2026-01-01 00:00:00'
ip_placeholder2='127\.1\.7\.7'
processxlsx
RUNNER
		chmod +x "${runner}"

		# Runs processxlsx() with the shims first on PATH and reports the longest line
		# grep was handed against a bound far above any cell and far below the part,
		# then exits with the run's own status so the ingest stays under test.
		cat > "${work}/probe.sh" <<PROBE
#!/bin/sh
PATH="${work}/shim:\${PATH}" sh "${runner}" >/dev/null 2>&1
rc=\$?
longest="\$(awk '{ if (length(\$0) > m) m = length(\$0) } END { print m + 0 }' "${work}/grep_input" 2>/dev/null)"
if [ "\${longest:-0}" -gt 0 ] && [ "\${longest}" -le 4096 ]; then verdict=bounded; else verdict=unbounded; fi
echo "grep_lines=\${verdict} longest_grep_line=\${longest:-none} bound=4096"
exit "\${rc}"
PROBE
		chmod +x "${work}/probe.sh"
	}
	cleanup() { rm -rf "$work"; }
	Before 'setup'
	After 'cleanup'

	# A real workbook: a compressed archive holding xl/sharedStrings.xml as ONE line of
	# about 1 MB, the shape spreadsheet writers emit, with two addresses among cells.
	build_workbook() {
		awk 'BEGIN {
			printf "<sst><si><t>192.0.2.10</t></si>"
			for (r = 0; r < 20000; r++) { printf "<si><t>row-%d-category-not-an-address</t></si>", r % 16 }
			print "<si><t>198.51.100.20</t></si></sst>"
		}' > "${work}/inner/xl/sharedStrings.xml"
		( cd "${work}/inner" && "${bsdtar_bin}" -czf "${work}/build/${alias}.xlsx" xl )
	}

	Context 'on a container whose workbook member is a FIFO'
		plant_fifo_workbook() {
			mkfifo "${work}/build/${alias}.xlsx"
			( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}${alias}.raw" "${alias}.xlsx" )
		}
		Before 'plant_fifo_workbook'

		It 'refuses the feed instead of waiting on the FIFO, and keeps the live publication'
			# timeout(1) is only salvage: 137 (KILL) means processxlsx() blocked on the FIFO.
			When run timeout -s KILL 30 sh "${runner}"
			The status should equal 1
			The output should include 'XLSX processing failed'
			The contents of file "${orig}${alias}.orig" should equal "${prior}"
			The contents of file "${errorlog}" should include 'keeping existing'
		End
	End

	Context 'on a production-shape workbook'
		plant_workbook() {
			build_workbook
			( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}${alias}.raw" "${alias}.xlsx" )
		}
		Before 'plant_workbook'

		It 'hands grep the shared strings one cell at a time, and still publishes every address'
			When run sh "${work}/probe.sh"
			The status should be success
			The output should include 'grep_lines=bounded'
			The contents of file "${orig}${alias}.orig" should equal "${expected}"
		End

		It 'extracts the container without restoring its owners, permissions, attributes or file flags'
			When run sh "${work}/probe.sh"
			The status should be success
			The output should include 'grep_lines='
			The contents of file "${work}/tar_calls" should include '-xf'
			The contents of file "${work}/tar_calls" should include '--no-same-owner --no-same-permissions --numeric-owner --no-xattrs --no-acls --no-fflags'
		End
	End

	Context 'on a workbook with one cell holding a long run of word characters'
		# Cutting at tags bounds grep per cell only, and a cell
		# is whatever the publisher writes. The part reaches grep through a pipe, which
		# the per-file ceiling never bounds, so an oversized cell set the line length.
		# The cells beside it pin that the match itself is unchanged: an address glued to
		# letters, ASCII or not (a UTF-8 "é"), is still not a word match.
		plant_long_cell() {
			awk 'BEGIN {
				printf "<sst><si><t>192.0.2.10</t></si><si><t>host192.0.2.99x</t></si>"
				printf "<si><t>\303\251192.0.2.98</t></si><si><t>"
				for (r = 0; r < 20000; r++) { printf "aaaaaaaaaa" }
				print "</t></si><si><t>198.51.100.20</t></si></sst>"
			}' > "${work}/inner/xl/sharedStrings.xml"
			( cd "${work}/inner" && "${bsdtar_bin}" -czf "${work}/build/${alias}.xlsx" xl )
			( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}${alias}.raw" "${alias}.xlsx" )
		}
		Before 'plant_long_cell'

		It 'hands grep no line longer than the bound, and publishes exactly the word-matched addresses'
			When run sh "${work}/probe.sh"
			The status should be success
			The output should include 'grep_lines=bounded'
			The contents of file "${orig}${alias}.orig" should equal "${expected}"
		End
	End

	# A workbook whose second cell is a run of N letters then a suffix, with an optional
	# third cell; the first cell, 198.51.100.20, is the control every example publishes.
	plant_run() {
		awk -v n="$1" -v tail="$2" -v cell="$3" 'BEGIN {
			printf "<sst><si><t>198.51.100.20</t></si><si><t>"
			for (r = 0; r < n; r++) { printf "a" }
			printf "%s</t></si>", tail
			if (cell != "") { printf "<si><t>%s</t></si>", cell }
			print "</sst>"
		}' > "${work}/inner/xl/sharedStrings.xml"
		( cd "${work}/inner" && "${bsdtar_bin}" -czf "${work}/build/${alias}.xlsx" xl )
		( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}${alias}.raw" "${alias}.xlsx" )
	}

	Context 'on a cell whose run of word characters is cut by the line bound'
		# `fold` split a run longer than the bound, and `grep -w`
		# read the split as a word boundary the cell never had. 4094, 4095 or 4096 letters
		# glued to 192.0.2.10 published 2.0.2.10, 92.0.2.10 or 192.0.2.10, and the same
		# again one bound later. The pipeline before the bound published none of them.
		Parameters
			4094
			4095
			4096
			8191
			8192
		End

		It "publishes no part of 192.0.2.10 glued to $1 letters, and still the control cell"
			plant_run "$1" '192.0.2.10' ''
			When run sh "${work}/probe.sh"
			The status should be success
			The output should include 'grep_lines=bounded'
			The contents of file "${orig}${alias}.orig" should equal '198.51.100.20'
		End
	End

	Context 'on a cell whose run is exactly the line bound'
		# A run of exactly the bound (or a multiple) cannot be told from the first piece of
		# a longer one, so the line after it is dropped too: fail-closed, an address lost,
		# never one the cell did not hold. In a workbook that line is the cell's end tag,
		# so the next cell is still read.
		It 'drops an address after it in the same cell'
			plant_run 4096 ' 192.0.2.11' ''
			When run sh "${work}/probe.sh"
			The status should be success
			The output should include 'grep_lines=bounded'
			The contents of file "${orig}${alias}.orig" should equal '198.51.100.20'
		End

		It 'still publishes an address in the next cell'
			plant_run 4096 '' '192.0.2.12'
			When run sh "${work}/probe.sh"
			The status should be success
			The output should include 'grep_lines=bounded'
			The contents of file "${orig}${alias}.orig" should equal "$(printf '%s\n' '192.0.2.12' '198.51.100.20')"
		End
	End

	Context 'on a cell whose run is longer than the line bound'
		It 'drops the whole run, an address a dot separates inside it included'
			plant_run 5000 '.192.0.2.13' ''
			When run sh "${work}/probe.sh"
			The status should be success
			The output should include 'grep_lines=bounded'
			The contents of file "${orig}${alias}.orig" should equal '198.51.100.20'
		End
	End

	Context 'on a container that carries a large member beside the workbook'
		plant_padded_container() {
			build_workbook
			dd if=/dev/zero of="${work}/build/padding.bin" bs=1024 count=1024 2>/dev/null
			( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}${alias}.raw" "${alias}.xlsx" padding.bin )
		}
		Before 'plant_padded_container'

		It 'never writes the other member, so a ceiling it would break does not refuse the workbook'
			# 64 KiB of RLIMIT_FSIZE clears the workbook and the published feed but not
			# the 1 MiB member: only an extraction of the workbook alone passes.
			When run sh -c "ulimit -f 128 || exit 1; sh '${runner}' >/dev/null 2>&1"
			The status should be success
			The contents of file "${orig}${alias}.orig" should equal "${expected}"
		End
	End
End
