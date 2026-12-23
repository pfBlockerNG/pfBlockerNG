#shellcheck shell=sh
# issue #5372: a workbook cell that holds a network or a range of addresses loads as that
# network or range, as the same line of a text list does. processxlsx() lists every address as
# ever; an entry that is exactly one network or one range then takes the place of the addresses
# it was read from. What the list parser makes of it is pinned by XlsxNetworksParseTest.php.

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
		plant_part "<sst>$(for cell; do printf '<si><t>%s</t></si>' "${cell}"; done)</sst>"
	}

	# One workbook with this shared-strings part.
	plant_part() {
		printf '%s' "$1" > "${work}/inner/xl/sharedStrings.xml"
		( cd "${work}/inner" && "${bsdtar_bin}" -czf "${work}/build/XlsxFeed.xlsx" xl )
		( cd "${work}/build" && "${bsdtar_bin}" -cf "${orig}XlsxFeed.raw" XlsxFeed.xlsx )
	}

	# What the feed's list holds for a workbook with this one cell, on one line.
	list_of_cell() { list_of_cells "$1"; }
	list_of_cells() {
		plant_cells "$@"
		list_of_part
	}
	list_of_part() {
		sh "${work}/run.sh" > /dev/null && tr '\n' ' ' < "${orig}XlsxFeed.orig"
	}

	Describe 'a cell that spells out a network or a range'
		Parameters
			'192.0.2.0/24'                  '192.0.2.0/24 '
			'192.0.2.1/32'                  '192.0.2.1/32 '
			'10.0.0.0/08'                   '10.0.0.0/08 '
			'010.010.010.000/24'            '010.010.010.000/24 '
			' 192.0.2.0/24, 10.0.0.0/30 '   '10.0.0.0/30 192.0.2.0/24 '
			'net 192.0.2.0/24 (abuse)'      '192.0.2.0/24 '
		End

		It "takes it in place of its address: $1"
			When call list_of_cell "$1"
			The status should be success
			The output should equal "$2"
		End
	End

	It 'keeps the address of a /24 that does not end in .0, as the list parser rewrites that one'
		When call list_of_cells '192.0.2.9/24' '198.51.100.9/024' '203.0.113.9/25'
		The status should be success
		The output should equal '192.0.2.9 192.0.2.9/24 198.51.100.9 198.51.100.9/024 203.0.113.9/25 '
	End

	# The list parser turns a range into networks and drops each to its first address when it is
	# larger than the CIDR Limit. The last address of a range is only sure to load by itself when it
	# is even; otherwise it stays listed.
	Describe 'the end addresses of a range'
		Parameters
			'198.51.100.7-198.51.100.10'    '198.51.100.7-198.51.100.10 '
			'198.51.100.7-198.51.100.9'     '198.51.100.7-198.51.100.9 198.51.100.9 '
			'198.51.100.9-198.51.100.7'     '198.51.100.9 198.51.100.9-198.51.100.7 '
			'198.51.100.10-198.51.100.7'    '198.51.100.10-198.51.100.7 '
			'198.51.100.7-198.51.100.7'     '198.51.100.7-198.51.100.7 '
			'9.255.255.255-10.0.0.2'        '9.255.255.255-10.0.0.2 '
		End

		It "stay only where the range may not list them: $1"
			When call list_of_cell "$1"
			The status should be success
			The output should equal "$2"
		End
	End

	Describe 'an address that another cell lists too'
		It 'stays beside the network that starts with it'
			When call list_of_cells '192.0.2.0' '192.0.2.0/24' '198.51.100.7-198.51.100.10' 'http://198.51.100.10/x'
			The status should be success
			The output should equal '192.0.2.0 192.0.2.0/24 198.51.100.10 198.51.100.7-198.51.100.10 '
		End

		It 'does not stay for cells that repeat the network'
			When call list_of_cells '192.0.2.0/24' '192.0.2.0/24' '192.0.2.0/25'
			The status should be success
			The output should equal '192.0.2.0/24 192.0.2.0/25 '
		End
	End

	# A cell may store its text in parts, one for each formatting, or with phonetic text. What
	# stands against an entry may be in the next part.
	Describe 'a cell whose text is stored in more than one part'
		Parameters
			'<r><t>10.20.0.0/1</t></r><r><rPr><b/></rPr><t>6</t></r>'                            '10.20.0.0 '
			'<r><t>http://</t></r><r><t>192.0.2.1/1</t></r><r><t>?x</t></r>'                     '192.0.2.1 '
			'<r><t xml:space="preserve">net </t></r><r><t>192.0.2.0/24</t></r>'                  '192.0.2.0 '
			'<r><t>192.0.2.0/24</t></r><r><t/></r>'                                              '192.0.2.0 '
			'<t>192.0.2.0/24</t><rPh sb="0" eb="1"><t>192.0.2.9-192.0.2.12</t></rPh>'            '192.0.2.0 192.0.2.12 192.0.2.9 '
			'<x:r><x:t>10.20.0.0/1</x:t></x:r><x:r><x:t>6</x:t></x:r>'                            '10.20.0.0 '
			'<t>10.20.0.0/1<!-- c -->6</t>'                                                       '10.20.0.0 '
			'<t>10.20.0.0/1<![CDATA[6]]></t>'                                                     '10.20.0.0 '
			'<r><t>192.0.2.0/24</t></r>'                                                         '192.0.2.0/24 '
			'<r><t xml:space="preserve"> 192.0.2.0/24 </t></r>'                                  '192.0.2.0/24 '
		End

		It "adds nothing, and one part is a whole cell: $1"
			plant_part "<sst><si>$1</si></sst>"
			When call list_of_part
			The status should be success
			The output should equal "$2"
		End

		It 'leaves the cells beside it alone'
			plant_part '<sst><si><t>192.0.2.0/24</t></si><si><r><t>10.20.0.0/1</t></r><r><t>6</t></r></si><si><t>198.51.100.0/25</t></si></sst>'
			When call list_of_part
			The status should be success
			The output should equal '10.20.0.0 192.0.2.0/24 198.51.100.0/25 '
		End

		It 'keeps to it for inline cells and for names with a prefix'
			plant_part '<x:sst><x:si><x:t>192.0.2.0/24</x:t></x:si><is><r><t>10.20.0.0/1</t></r><r><t>6</t></r></is><is><t>198.51.100.0/25</t></is></x:sst>'
			When call list_of_part
			The status should be success
			The output should equal '10.20.0.0 192.0.2.0/24 198.51.100.0/25 '
		End

		It 'adds nothing from text that is not the text of a cell'
			plant_part '<sst note="net 192.0.2.0/24 x"><si note="net 10.0.0.0/8 x"><t>198.51.100.0/25</t></si></sst>'
			When call list_of_part
			The status should be success
			The output should equal '10.0.0.0 192.0.2.0 198.51.100.0/25 '
		End

		It 'adds nothing from a cell that does not end'
			plant_part '<sst><si><t>192.0.2.0/24</t>'
			When call list_of_part
			The status should be success
			The output should equal '192.0.2.0 '
		End
	End

	It 'reads no cell that a sheet holds itself, as before'
		mkdir -p "${work}/inner/xl/worksheets"
		printf '<c t="inlineStr"><is><t>203.0.113.0/24</t></is></c>' > "${work}/inner/xl/worksheets/sheet1.xml"
		When call list_of_cell '192.0.2.0/24'
		The status should be success
		The output should equal '192.0.2.0/24 '
	End

	It 'adds nothing from a cell with more entries than a cell can hold'
		plant_part "$(awk 'BEGIN { printf "<sst><si><t>"; for (i = 0; i < 4097; i++) printf "192.0.2.0/24 "; printf "</t></si><si><t>198.51.100.0/25</t></si></sst>" }')"
		When call list_of_part
		The status should be success
		The output should equal '192.0.2.0 198.51.100.0/25 '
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
		entries='10.0.0.0/8 192.0.2.0/25 198.51.100.7-198.51.100.10 203.0.113.5 '

		It 'adds networks and ranges that a semicolon, a tab or a line break parts'
			When call list_of_cell "$(printf '192.0.2.0/25;\t10.0.0.0/8\r\n198.51.100.7-198.51.100.10\n203.0.113.5')"
			The status should be success
			The output should equal "${entries}"
		End

		It 'adds them also when the line break or tab is escaped'
			When call list_of_cell '192.0.2.0/25&#10;10.0.0.0/8&#x000A;198.51.100.7-198.51.100.10&#13;&#x9;203.0.113.5'
			The status should be success
			The output should equal "${entries}"
		End
	End

	# The piece before a cut may itself read as an entry: 4078 zeros are a prefix length in full.
	It 'adds nothing when the entry itself is cut'
		zeros() { head -c "$1" /dev/zero | tr '\0' 0; }
		When call list_of_cells "192.0.2.0/$(zeros 4084)24" "198.51.100.0/$(zeros 4081)24x"
		The status should be success
		The output should equal '192.0.2.0 198.51.100.0 '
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
			5000 ' 192.0.2.0/24 10.0.0.0/8'        '10.0.0.0/8 192.0.2.0 '
			4000 ' 192.0.2.0/24'                   '192.0.2.0/24 '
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
		# Addresses the list no longer names, less those of a network or range that is listed.
		lost() {
			LC_ALL=C comm -23 "${work}/addresses" "${orig}XlsxFeed.orig" |
				awk -v list="${orig}XlsxFeed.orig" '
					BEGIN { while ((getline line < list) > 0) { split(line, a, /[\/-]/); if (line ~ /[\/-]/) covered[a[1]] = 1 } }
					!($0 in covered)'
		}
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
		The output should include 'Final count [ 5 ]'
		The contents of file "${orig}XlsxFeed.orig" should equal '192.0.2.0
192.0.2.0/24
192.0.2.9
198.51.100.7-198.51.100.9
198.51.100.9'
	End

	# issue #5402: a no-break space beside a network or a range is a blank, raw or
	# escaped. The letter a-grave is not a blank. The a-grave examples run under LC_ALL=C,
	# because the first pass's word match may depend on the locale.
	Describe 'a no-break space beside an entry (issue #5402)'
		It 'takes a network that a no-break space follows'
			When call list_of_cell "$(printf '192.0.2.0/24\302\240')"
			The status should be success
			The output should equal '192.0.2.0/24 '
		End

		It 'takes a network that a no-break space precedes'
			When call list_of_cell "$(printf '\302\240192.0.2.0/24')"
			The status should be success
			The output should equal '192.0.2.0/24 '
		End

		It 'takes a network that a no-break space stands on both sides of'
			When call list_of_cell "$(printf '\302\240192.0.2.0/24\302\240')"
			The status should be success
			The output should equal '192.0.2.0/24 '
		End

		It 'takes a range that a no-break space follows'
			When call list_of_cell "$(printf '198.51.100.7-198.51.100.10\302\240')"
			The status should be success
			The output should equal '198.51.100.7-198.51.100.10 '
		End

		It 'takes a range that a no-break space precedes'
			When call list_of_cell "$(printf '\302\240198.51.100.7-198.51.100.10')"
			The status should be success
			The output should equal '198.51.100.7-198.51.100.10 '
		End

		It 'takes a range that a no-break space stands on both sides of'
			When call list_of_cell "$(printf '\302\240198.51.100.7-198.51.100.10\302\240')"
			The status should be success
			The output should equal '198.51.100.7-198.51.100.10 '
		End

		It 'takes both entries that a no-break space parts'
			When call list_of_cell "$(printf '192.0.2.0/24\302\24010.0.0.0/30')"
			The status should be success
			The output should equal '10.0.0.0/30 192.0.2.0/24 '
		End

		It 'takes a network after a no-break space that follows an escaped character'
			When call list_of_cell "$(printf 'x&amp;\302\240192.0.2.0/24')"
			The status should be success
			The output should equal '192.0.2.0/24 '
		End

		Describe 'an escaped no-break space'
			Parameters
				'&#160;'
				'&#xA0;'
				'&#xa0;'
				'&#00160;'
				'&#x00A0;'
			End

			It "takes a network that $1 follows"
				When call list_of_cell "192.0.2.0/24${1}"
				The status should be success
				The output should equal '192.0.2.0/24 '
			End

			It "takes a network that $1 precedes"
				When call list_of_cell "${1}192.0.2.0/24"
				The status should be success
				The output should equal '192.0.2.0/24 '
			End
		End

		# Whole list, under LC_ALL=C, as the reader gives it when the letter is not a blank.
		Describe 'the letter a-grave beside an entry'
			list_c() {
				plant_cells "$1"
				LC_ALL=C sh "${work}/run.sh" > /dev/null && tr '\n' ' ' < "${orig}XlsxFeed.orig"
			}

			It 'leaves a network that the letter a-grave follows out of the list'
				When call list_c "$(printf '192.0.2.0/24\303\240')"
				The status should be success
				The output should equal '192.0.2.0 '
			End

			It 'leaves a network that the letter a-grave precedes out of the list'
				When call list_c "$(printf '\303\240192.0.2.0/24')"
				The status should be success
				The output should equal '192.0.2.0 '
			End

			It 'leaves a range that the letter a-grave follows out of the list'
				When call list_c "$(printf '198.51.100.7-198.51.100.10\303\240')"
				The status should be success
				The output should equal '198.51.100.10 198.51.100.7 '
			End

			It 'leaves a range that the letter a-grave precedes out of the list'
				When call list_c "$(printf '\303\240198.51.100.7-198.51.100.10')"
				The status should be success
				The output should equal '198.51.100.10 198.51.100.7 '
			End
		End

		It 'takes nothing from a no-break space in a network cell stored in two parts'
			plant_part "$(printf '<sst><si><r><t>192.0.2.0/24</t></r><r><t>\302\240</t></r></si></sst>')"
			When call list_of_part
			The status should be success
			The output should equal '192.0.2.0 '
		End

		It 'takes nothing from a no-break space in a range cell stored in two parts'
			plant_part "$(printf '<sst><si><r><t>198.51.100.7-198.51.100.10</t></r><r><t>\302\240</t></r></si></sst>')"
			When call list_of_part
			The status should be success
			The output should equal '198.51.100.10 198.51.100.7 '
		End

		Describe 'text next to a cut at 4096 bytes'
			letters() { head -c "$1" /dev/zero | tr '\0' a; }

			It 'takes nothing from a network next to that cut'
				When call list_of_cell "$(letters 4091)&#160;192.0.2.0/24"
				The status should be success
				The output should equal '192.0.2.0 '
			End

			It 'takes nothing from a range next to that cut'
				When call list_of_cell "$(letters 4091)&#160;198.51.100.7-198.51.100.10"
				The status should be success
				The output should equal '198.51.100.10 198.51.100.7 '
			End
		End
	End
End
