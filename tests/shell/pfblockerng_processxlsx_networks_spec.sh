#shellcheck shell=sh
# issue #5372: a workbook cell that holds a network or a range of addresses loads as that
# network or range, as the same line of a text list does. Only a cell that spells one out is
# read that way: any other text after an address leaves the bare address, as before.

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
			'192.0.2.0/24'                      '192.0.2.0/24 '
			'0.0.0.0/0'                         '0.0.0.0/0 '
			'10.0.0.0/8'                        '10.0.0.0/8 '
			'192.0.2.1/32'                      '192.0.2.1/32 '
			'10.0.0.0/08'                       '10.0.0.0/08 '
			'192.0.2.0/024'                     '192.0.2.0/024 '
			'010.010.010.010/24'                '010.010.010.010/24 '
			'198.51.100.0-198.51.100.255'       '198.51.100.0-198.51.100.255 '
			' 192.0.2.0/24, 198.51.100.0/30 '   '192.0.2.0/24 198.51.100.0/30 '
			'net 192.0.2.0/24 (abuse)'          '192.0.2.0/24 '
		End

		It "keeps it whole: $1"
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

	It 'takes networks and ranges that a semicolon, a tab or a line break parts'
		When call list_of_cell "$(printf '192.0.2.0/25;192.0.2.128/25;\t10.0.0.0/8\r\n198.51.100.7-198.51.100.9\n203.0.113.5')"
		The status should be success
		The output should equal '10.0.0.0/8 192.0.2.0/25 192.0.2.128/25 198.51.100.7-198.51.100.9 203.0.113.5 '
	End

	It 'takes networks and ranges that an escaped line break or tab parts'
		When call list_of_cell '192.0.2.0/25&#10;192.0.2.128/25&#xA;10.0.0.0/8&#x9;198.51.100.7-198.51.100.9&#13;&#10;203.0.113.5'
		The status should be success
		The output should equal '10.0.0.0/8 192.0.2.0/25 192.0.2.128/25 198.51.100.7-198.51.100.9 203.0.113.5 '
	End

	It 'takes them also when the escape has leading zeros'
		When call list_of_cell '192.0.2.0/25&#x0A;192.0.2.128/25&#010;10.0.0.0/8&#x000D;&#x0a;198.51.100.7-198.51.100.9&#0009;203.0.113.5'
		The status should be success
		The output should equal '10.0.0.0/8 192.0.2.0/25 192.0.2.128/25 198.51.100.7-198.51.100.9 203.0.113.5 '
	End

	Describe 'a cell with a long text before its entries'
		letters() { head -c "$1" /dev/zero | tr '\0' a; }
		Parameters
			4097 ' '
			4097 ','
			5000 ';'
			5000 '&#10;'
			9000 ' '
		End

		It "takes the network and the range after $1 letters and '$2'"
			When call list_of_cell "$(letters "$1")${2}192.0.2.0/24${2}198.51.100.7-198.51.100.9"
			The status should be success
			The output should equal '192.0.2.0/24 198.51.100.7-198.51.100.9 '
		End
	End

	It 'takes no network after an escaped character that a cut at 4096 bytes runs through'
		letters() { head -c "$1" /dev/zero | tr '\0' a; }
		plant_cells "$(letters 4094)&amp;192.0.2.1/1" "$(letters 4093)&amp;192.0.2.1/1" "$(letters 4092)&amp;192.0.2.1/1" '198.51.100.20'
		When run sh "${work}/run.sh"
		The status should be success
		The output should be present
		The contents of file "${orig}XlsxFeed.orig" should not include '/1'
		The contents of file "${orig}XlsxFeed.orig" should include '198.51.100.20'
	End

	# A run of cell text is read in pieces of 4096 bytes. Only what stands against the cut
	# may be lost, as whether it is one word with the text after the cut is not known there.
	Describe 'a cell whose text is longer than one piece'
		letters() { head -c "$1" /dev/zero | tr '\0' a; }
		other_entries() { grep -vxE '198\.51\.100\.20|192\.0\.2\.10|192\.0\.2\.128' "${orig}XlsxFeed.orig" || :; }

		It 'takes the host of a URL with a path of 5000 letters'
			When call list_of_cell "http://192.0.2.1/$(letters 5000)"
			The status should be success
			The output should equal '192.0.2.1 '
		End

		It 'takes an address that a dash parts from 5000 letters'
			When call list_of_cell "$(letters 5000)-192.0.2.10"
			The status should be success
			The output should equal '192.0.2.10 '
		End

		Parameters:value 4082 4086 4088 4091 4094 4095 4096

		It "publishes no part of an address the cut runs through or stands against: $1 letters before it"
			plant_cells '198.51.100.20' "$(letters "$1")/192.0.2.10" "$(letters "$1")-192.0.2.128/25"
			When run sh "${work}/run.sh"
			The status should be success
			The output should be present
			The contents of file "${orig}XlsxFeed.orig" should include '198.51.100.20'
			The result of function other_entries should equal ''
		End
	End

	It 'reads each cell on its own and lists an entry once'
		plant_cells '192.0.2.9' '192.0.2.0/24' '198.51.100.7-198.51.100.9' '192.0.2.0/24' '192.0.2.0'
		When run sh "${work}/run.sh"
		The status should be success
		The output should include 'Final count [ 4 ]'
		The contents of file "${orig}XlsxFeed.orig" should equal '192.0.2.0
192.0.2.0/24
192.0.2.9
198.51.100.7-198.51.100.9'
	End
End
