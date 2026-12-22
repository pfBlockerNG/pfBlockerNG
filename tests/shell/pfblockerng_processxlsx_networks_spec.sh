#shellcheck shell=sh
# issue #5372: a workbook cell that holds a network or a range of addresses loads as that
# network or range, as the same line of a text list does. processxlsx() lists every address as
# ever, then adds each entry that is exactly one network or one range: so 192.0.2.0/24 gives
# two lines, and nothing the first pass lists can be lost.

Describe 'processxlsx() networks and ranges (issue #5372)'
	setup() {
		work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/xlsxnet.XXXXXX")"
		orig="${work}/orig/"
		bsdtar_bin="$(command -v bsdtar)"
		mkdir -p "${orig}" "${work}/scratch" "${work}/build" "${work}/inner/xl"

		cat > "${work}/run.sh" <<RUNNER
#!/bin/sh
PFB_SOURCED=1
. "${PFB_PKGDIR}/pfblockerng.sh"
pathtar="${bsdtar_bin}"
pfborig="${orig}"
alias=XlsxFeed
tmpxlsx="${work}/scratch/"
errorlog="${work}/error.log"
now='2026-01-01 00:00:00'
ip_placeholder2='127\.1\.7\.7'
processxlsx
RUNNER
	}
	cleanup() { rm -rf "${work}"; }
	Before 'setup'
	After 'cleanup'

	# One workbook with one cell per argument.
	plant_cells() {
		{
			printf '<sst>'
			for cell; do printf '<si><t>%s</t></si>' "${cell}"; done
			printf '</sst>'
		} > "${work}/inner/xl/sharedStrings.xml"
		( cd "${work}/inner" && "${bsdtar_bin}" -czf "${work}/build/XlsxFeed.xlsx" xl )
		( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}XlsxFeed.raw" XlsxFeed.xlsx )
	}

	# What the feed's list holds for a workbook with this one cell, on one line.
	list_of_cell() {
		plant_cells "$1"
		sh "${work}/run.sh" > /dev/null && tr '\n' ' ' < "${orig}XlsxFeed.orig"
	}

	Describe 'a cell that spells out a network or a range'
		Parameters
			'192.0.2.0/24'                  '192.0.2.0 192.0.2.0/24 '
			'0.0.0.0/0'                     '0.0.0.0 0.0.0.0/0 '
			'192.0.2.0/31'                  '192.0.2.0 192.0.2.0/31 '
			'10.0.0.0/08'                   '10.0.0.0 10.0.0.0/08 '
			'192.0.2.0/024'                 '192.0.2.0 192.0.2.0/024 '
			'010.010.010.010/24'            '010.010.010.010 010.010.010.010/24 '
			'198.51.100.7-198.51.100.9'     '198.51.100.7 198.51.100.7-198.51.100.9 198.51.100.9 '
			' 192.0.2.0/24, 10.0.0.0/30 '   '10.0.0.0 10.0.0.0/30 192.0.2.0 192.0.2.0/24 '
			'net 192.0.2.0/24 (abuse)'      '192.0.2.0 192.0.2.0/24 '
		End

		It "adds it to its addresses: $1"
			When call list_of_cell "$1"
			The status should be success
			The output should equal "$2"
		End
	End

	# De-Duplication and Reputation count the rows of a /24. A second row for the same one or two
	# addresses would count them twice: 127 cells with a /32 each would block their whole /24.
	Describe 'an entry its addresses already cover'
		Parameters
			'192.0.2.1/32'                  '192.0.2.1 '
			'192.0.2.1/032'                 '192.0.2.1 '
			'192.0.2.7-192.0.2.7'           '192.0.2.7 '
			'192.0.2.7-192.0.2.8'           '192.0.2.7 192.0.2.8 '
			'192.0.2.8-192.0.2.7'           '192.0.2.7 192.0.2.8 '
			'192.0.2.7-192.0.3.7'           '192.0.2.7 192.0.2.7-192.0.3.7 192.0.3.7 '
		End

		It "is not added: $1"
			When call list_of_cell "$1"
			The status should be success
			The output should equal "$2"
		End
	End

	Describe 'a cell with anything else against an address'
		Parameters
			'192.0.2.1/33'                      '192.0.2.1 '
			'192.0.2.1/240'                     '192.0.2.1 '
			'192.0.2.1/24x'                     '192.0.2.1 '
			'192.0.2.1/24/7'                    '192.0.2.1 '
			'192.0.2.1/'                        '192.0.2.1 '
			'192.0.2.1/255.255.255.0'           '192.0.2.1 255.255.255.0 '
			'http://192.0.2.1/24'               '192.0.2.1 '
			'192.0.2.0/25-192.0.2.128/25'       '192.0.2.0 192.0.2.128 '
			'192.0.2.1/1?x'                      '192.0.2.1 '
			'192.0.2.1/1%20x'                    '192.0.2.1 '
			'http://u:p@192.0.2.1/1?x'           '192.0.2.1 '
			'http://u@192.0.2.1/24'              '192.0.2.1 '
			'http://u@192.0.2.1-192.0.2.9'       '192.0.2.1 192.0.2.9 '
			'192.0.2.1-192.0.2.9?x'              '192.0.2.1 192.0.2.9 '
			'a&amp;192.0.2.1/1'                  '192.0.2.1 '
			'&gt;192.0.2.1-192.0.2.9'            '192.0.2.1 192.0.2.9 '
			'192.0.2.1/24&amp;x=1'               '192.0.2.1 '
			'&quot;192.0.2.1/24&quot;'           '192.0.2.1 '
			'(192.0.2.1/24)'                     '192.0.2.1 '
			'192.0.2.1-24'                      '192.0.2.1 '
			'192.0.2.1 - 192.0.2.9'             '192.0.2.1 192.0.2.9 '
			'192.0.2.1-192.0.2.9-192.0.2.12'    '192.0.2.1 192.0.2.12 192.0.2.9 '
			'192.0.2.1-192.0.2.9/24'            '192.0.2.1 192.0.2.9 '
			'192.0.2.01-192.0.2.9'              '192.0.2.01 192.0.2.9 '
			'192.0.2.1-192.0.2.999'             '192.0.2.1 '
			'host-192.0.2.1'                    '192.0.2.1 '
			'192.0.2.1'                         '192.0.2.1 '
		End

		It "takes the bare addresses, as before: $1"
			When call list_of_cell "$1"
			The status should be success
			The output should equal "$2"
		End
	End

	Describe 'entries that something other than a blank parts'
		entries='10.0.0.0 10.0.0.0/8 192.0.2.0 192.0.2.0/25 198.51.100.7 198.51.100.7-198.51.100.9 198.51.100.9 203.0.113.5 '

		It 'adds networks and ranges that a semicolon, a tab or a line break parts'
			When call list_of_cell "$(printf '192.0.2.0/25;\t10.0.0.0/8\r\n198.51.100.7-198.51.100.9\n203.0.113.5')"
			The status should be success
			The output should equal "${entries}"
		End

		It 'adds them also when the line break or tab is escaped'
			When call list_of_cell '192.0.2.0/25&#10;10.0.0.0/8&#x000A;198.51.100.7-198.51.100.9&#13;&#x9;203.0.113.5'
			The status should be success
			The output should equal "${entries}"
		End
	End

	# Text is read in pieces of 4096 bytes. Where such a cut leaves open what stands against an
	# entry, only the addresses load.
	Describe 'an entry behind a long text'
		letters() { head -c "$1" /dev/zero | tr '\0' a; }
		Parameters
			4092 '&#10;192.0.2.0/24'               '192.0.2.0 '
			4094 '&#10;192.0.2.0/24'               '192.0.2.0 '
			4092 '&#10;198.51.100.7-198.51.100.9'  '198.51.100.7 198.51.100.9 '
			4092 '&#100;10.0.0.0/8'                '10.0.0.0 '
			4093 '&#99;198.51.100.7-198.51.100.9'  '198.51.100.7 198.51.100.9 '
			4091 '&#x2019;192.0.2.0/24'            '192.0.2.0 '
			4092 '&amp;192.0.2.1/1'                '192.0.2.1 '
			4094 '&amp;192.0.2.1/1'                '192.0.2.1 '
			5000 ' 192.0.2.0/24 10.0.0.0/8'        '10.0.0.0 10.0.0.0/8 192.0.2.0 '
			4000 ' 192.0.2.0/24'                   '192.0.2.0 192.0.2.0/24 '
		End

		It "adds nothing that is in doubt: $1 letters, then $2"
			When call list_of_cell "$(letters "$1")$2"
			The status should be success
			The output should equal "$3"
		End
	End

	Describe 'next to the pass that lists the addresses'
		# That pass, as it stood before networks were read.
		addresses_of() {
			octet='(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)'
			"${bsdtar_bin}" -xOf "${work}/build/XlsxFeed.xlsx" xl/sharedStrings.xml |
				LC_ALL=C tr -c 'A-Za-z0-9_.\n\200-\377' '\n' | LC_ALL=C fold -b -w 4096 |
				LC_ALL=C awk 'length($0) >= 4096 { long = 1; next } long { long = 0; next } { print }' |
				grep -aoEw "${octet}\.${octet}\.${octet}\.${octet}" | LC_ALL=C sort -u
		}
		# 13 lengths of text around a cut, 12 separators and 6 entries, each cell with addresses of its own.
		plant_mix() {
			awk 'BEGIN {
				n = split("0 1 4080 4086 4089 4090 4091 4092 4093 4094 4095 4096 4097", len, " ")
				m = split(" |,|;|&#10;|&#x0A;|&#100;|&#x2019;|&amp;|/|-|?|@", sep, "|")
				for (i = 1; i <= 4097; i++) text = text "a"
				printf "<sst>"
				for (i = 1; i <= n; i++) for (j = 1; j <= m; j++) for (k = 0; k < 6; k++) {
					a = (i + 10) "." j "." k
					split(a ".1#" a ".0/24#" a ".1-" a ".9#http://" a ".1/24#" a ".1/33#" a ".1&amp;" a ".2", entry, "#")
					printf "<si><t>%s%s%s</t></si>", substr(text, 1, len[i]), sep[j], entry[k + 1]
				}
				print "</sst>"
			}' > "${work}/inner/xl/sharedStrings.xml"
			( cd "${work}/inner" && "${bsdtar_bin}" -czf "${work}/build/XlsxFeed.xlsx" xl )
			( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}XlsxFeed.raw" XlsxFeed.xlsx )
		}
		address_count() { [ "$(wc -l < "${work}/addresses")" -gt 900 ] && echo enough; }
		lost() { LC_ALL=C comm -23 "${work}/addresses" "${orig}XlsxFeed.orig"; }
		only_networks_added() { LC_ALL=C comm -13 "${work}/addresses" "${orig}XlsxFeed.orig" | grep -vxE '[0-9]+\.[0-9]+\.1\.0/24|[0-9]+\.[0-9]+\.2\.1-[0-9]+\.[0-9]+\.2\.9' || :; }

		It 'loses none of its addresses and adds only entries the cells spell out'
			plant_mix
			addresses_of > "${work}/addresses"
			When run sh "${work}/run.sh"
			The status should be success
			The output should be present
			The result of function address_count should equal 'enough'
			The result of function lost should equal ''
			The result of function only_networks_added should equal ''
		End
	End

	It 'refuses the workbook when only the second read of it fails'
		plant_cells '192.0.2.0/24'
		printf 'PRIOR\n' > "${orig}XlsxFeed.orig"
		cat > "${work}/tar" <<SHIM
#!/bin/sh
case "\$1" in -xOf) [ -e "${work}/read" ] && exit 9; true > "${work}/read" ;; esac
exec "${bsdtar_bin}" "\$@"
SHIM
		chmod +x "${work}/tar"
		sed -i.bak "s|^pathtar=.*|pathtar=${work}/tar|" "${work}/run.sh"
		When run sh "${work}/run.sh"
		The status should equal 9
		The output should include 'XLSX processing failed'
		The contents of file "${orig}XlsxFeed.orig" should equal 'PRIOR'
	End

	It 'reads each cell on its own and lists an entry once'
		plant_cells '192.0.2.9' '192.0.2.0/24' '198.51.100.7-198.51.100.9' '192.0.2.0/24' '192.0.2.0'
		When run sh "${work}/run.sh"
		The status should be success
		The output should include 'Final count [ 6 ]'
		The contents of file "${orig}XlsxFeed.orig" should equal '192.0.2.0
192.0.2.0/24
192.0.2.9
198.51.100.7
198.51.100.7-198.51.100.9
198.51.100.9'
	End
End
