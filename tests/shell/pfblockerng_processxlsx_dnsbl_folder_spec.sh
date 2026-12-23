#shellcheck shell=sh
# issue #5424: a workbook in a DNSBL group is read from the DNSBL folder.
# processxlsx with no argument, and with any argument other than dnsbl, keeps
# reading the IP folder.

Describe 'processxlsx() reads a workbook from the folder of its group'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/xlsxdns.XXXXXX")"
		ip="${work}/ip/"
		dns="${work}/dns/"
		bsdtar_bin="$(command -v bsdtar)"
		alias=XlsxFeed
		mkdir -p "${ip}" "${dns}" "${work}/scratch" "${work}/build" "${work}/inner/xl"

		cat > "${work}/run.sh" <<RUNNER
#!/bin/sh
PFB_SOURCED=1
. "${PFB_PKGDIR}/pfblockerng.sh"
pathtar="${bsdtar_bin}"
pfborig="${ip}"
pfbdomainorig="${dns}"
alias=${alias}
tmpxlsx="${work}/scratch/"
errorlog="${work}/error.log"
now='2026-01-01 00:00:00'
ip_placeholder2='127\.1\.7\.7'
processxlsx "\$@"
RUNNER
	}
	cleanup() { rm -rf "${work}"; }
	Before 'setup'
	After 'cleanup'

	# One workbook whose single cell is this text, stored as ${dest}${alias}.raw.
	plant_cell() {
		dest="$1"
		cell="$2"
		printf '<sst><si><t>%s</t></si></sst>' "${cell}" > "${work}/inner/xl/sharedStrings.xml"
		( cd "${work}/inner" && "${bsdtar_bin}" -czf "${work}/build/XlsxFeed.xlsx" xl )
		( cd "${work}/build" && "${bsdtar_bin}" -cf "${dest}${alias}.raw" XlsxFeed.xlsx )
	}

	# What the IP-folder call, which already works, publishes for this one cell.
	expect_from_cell() {
		cell="$1"
		out="$2"
		rm -f "${ip}${alias}.raw" "${ip}${alias}.orig" "${dns}${alias}.raw" "${dns}${alias}.orig"
		plant_cell "${ip}" "${cell}"
		sh "${work}/run.sh" >/dev/null 2>"${work}/oracle.err" || return 1
		cp "${ip}${alias}.orig" "${out}"
	}

	# Different workbooks, same alias, one in each folder. The published lists differ.
	plant_pair() {
		expect_from_cell '198.51.100.10' "${work}/expect-ip" || return 1
		expect_from_cell '203.0.113.20' "${work}/expect-dns" || return 1
		if cmp -s "${work}/expect-ip" "${work}/expect-dns"; then
			echo 'the two workbooks published the same list' >&2
			return 1
		fi
		plant_cell "${ip}" '198.51.100.10'
		plant_cell "${dns}" '203.0.113.20'
		rm -f "${ip}${alias}.orig" "${dns}${alias}.orig"
	}

	ip_orig_is_ip_workbook() {
		cmp -s "${work}/expect-ip" "${ip}${alias}.orig" && echo same || echo different
	}
	dns_orig_is_dns_workbook() {
		cmp -s "${work}/expect-dns" "${dns}${alias}.orig" && echo same || echo different
	}
	ip_orig_unchanged() {
		cmp -s "${work}/ip-before" "${ip}${alias}.orig" && echo same || echo different
	}
	ip_files_unchanged() {
		cmp -s "${work}/ip.raw.before" "${ip}${alias}.raw" &&
			cmp -s "${work}/ip.orig.before" "${ip}${alias}.orig" &&
			echo same || echo different
	}

	It 'reads the IP folder when it is called with no argument'
		plant_pair
		When run sh "${work}/run.sh"
		The status should be success
		The result of function ip_orig_is_ip_workbook should equal 'same'
		The path "${dns}${alias}.orig" should not be exist
	End

	It 'reads the IP folder for an argument other than dnsbl'
		plant_pair
		When run sh "${work}/run.sh" other
		The status should be success
		The result of function ip_orig_is_ip_workbook should equal 'same'
		The path "${dns}${alias}.orig" should not be exist
	End

	It 'reads the DNSBL folder for dnsbl and leaves the IP list byte-identical'
		plant_pair
		sh "${work}/run.sh" >/dev/null
		cp "${ip}${alias}.orig" "${work}/ip-before"
		When run sh "${work}/run.sh" dnsbl
		The status should be success
		The result of function dns_orig_is_dns_workbook should equal 'same'
		The result of function ip_orig_unchanged should equal 'same'
	End

	It 'needs no IP folder for dnsbl: it stages, publishes and counts in the DNSBL folder'
		plant_cell "${dns}" '203.0.113.20'
		sed 's|^pfborig=.*|pfborig="'"${work}"'/none/"|' "${work}/run.sh" > "${work}/run-noip.sh"
		When run sh "${work}/run-noip.sh" dnsbl
		The status should be success
		The stdout should include 'Final count [ 1 ]'
		The contents of file "${dns}${alias}.orig" should equal '203.0.113.20'
		The path "${work}/none" should not be exist
	End

	It 'refuses a missing DNSBL workbook and leaves the IP folder untouched'
		plant_cell "${ip}" '198.51.100.10'
		printf 'PRIOR\n' > "${ip}${alias}.orig"
		cp "${ip}${alias}.raw" "${work}/ip.raw.before"
		cp "${ip}${alias}.orig" "${work}/ip.orig.before"
		When run sh "${work}/run.sh" dnsbl
		The status should be failure
		The stdout should include 'XLSX download file missing'
		The result of function ip_files_unchanged should equal 'same'
		The path "${dns}${alias}.raw" should not be exist
		The path "${dns}${alias}.orig" should not be exist
	End
End

Describe 'the xlsx arm passes its third argument on to processxlsx'
	arm_passes_third_argument() {
		sed -n '/^[[:space:]]*xlsx)$/,/^[[:space:]]*;;$/p' "${PFB_PKGDIR}/pfblockerng.sh" |
			grep -v '^[[:space:]]*#' |
			grep -Eq 'processxlsx[[:space:]]+"\$\{3:-\}"|processxlsx[[:space:]]+"\$3"|processxlsx[[:space:]]+\$\{3:-\}|processxlsx[[:space:]]+\$3([^0-9A-Za-z_]|$)'
	}

	It 'calls processxlsx with the third argument'
		When call arm_passes_third_argument
		The status should be success
	End
End
