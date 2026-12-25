#shellcheck shell=sh
# iptoasn() result handling — locks the issue #28 fix (the pre-fix code ran the
# file-exists test -s against $asn, a string variable, instead of -n).

Describe 'iptoasn() result test (issue #28)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/iptoasn.XXXXXX")"
    pathgeoip="${work}/mmdblookup"
    pathasndat="${work}/asn.mmdb"
    touch "$pathasndat"            # skip the on-first-use download branch
    errorlog="${work}/error.log"
    extraslog="${work}/extras.log"
    now="now"
    alias="203.0.113.1"
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'echoes the ASN string when the lookup is non-empty'
    make_geoip_stub "$pathgeoip" 'AS64500 Example'
    When call iptoasn
    The output should include "AS64500"
  End

  It 'echoes nothing when the lookup is empty'
    make_geoip_stub "$pathgeoip" ''
    When call iptoasn
    The output should equal ""
  End

  It 'echoes a result that is also an existing filename (proves -n, not -s)'
    # Pre-fix, -s "${asn}" treats the result as a path: an existing non-empty
    # file makes -s true and the function wrongly echoes "". -n tests contents.
    # The pipeline appends a trailing '|' (grep re-terminates the line, then
    # tr '\n' '|'), so the result — and the file we create to match it — is
    # "<stub output>|".
    expected="${work}/asnentry|"
    printf 'data\n' > "${expected}"
    make_geoip_stub "$pathgeoip" "${work}/asnentry"
    When call iptoasn
    The output should equal "${expected}"
  End
End

# iptoasn() output length (issue #5216): the lookup line is cached and written
# into every IP log row, so each value is limited to 255 bytes (cut at a
# UTF-8 character boundary) and the line to the first eight fields.
Describe 'iptoasn() length limit (issue #5216)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/iptoasn.XXXXXX")"
    pathgeoip="${work}/mmdblookup"
    pathasndat="${work}/asn.mmdb"
    touch "$pathasndat"
    errorlog="${work}/error.log"
    extraslog="${work}/extras.log"
    now="now"
    alias="203.0.113.1"
    true > "${work}/extra"
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  # mmdblookup's output for one record: asn, domain, the name in $work/name,
  # then any "key value" lines in $work/extra as further fields.
  make_record_stub() {
    cat > "$pathgeoip" <<STUB
#!/bin/sh
printf '\n  {\n    "asn": \n      "AS64500" <utf8_string>\n    "domain": \n      "example.net" <utf8_string>\n    "name": \n      "'
cat '${work}/name'
printf '" <utf8_string>\n'
while read -r k v; do printf '    "%s": \n      "%s" <utf8_string>\n' "\$k" "\$v"; done < '${work}/extra'
printf '  }\n\n'
STUB
    chmod +x "$pathgeoip"
  }
  # $1 copies of the string $2, no newline.
  repeat() { LC_ALL=C awk -v n="$1" -v s="$2" 'BEGIN { while (i++ < n) printf "%s", s }'; }
  head_fields='  ASN:  AS64500 | domain:  example.net | name:  '

  It 'leaves an ordinary record as it was'
    printf 'Example Hosting' > "${work}/name"
    make_record_stub
    When call iptoasn
    The output should equal "${head_fields}Example Hosting |"
  End

  It 'keeps an AS name of exactly 255 bytes whole'
    repeat 255 x > "${work}/name"
    make_record_stub
    When call iptoasn
    The output should equal "${head_fields}$(repeat 255 x) |"
  End

  It 'cuts an AS name of 256 bytes to its first 255 bytes'
    repeat 256 x > "${work}/name"
    make_record_stub
    When call iptoasn
    The output should equal "${head_fields}$(repeat 255 x)|"
  End

  It 'cuts a 70,000-byte AS name to its first 255 bytes'
    # Length only, so a failure does not print the whole name.
    repeat 70000 x > "${work}/name"
    make_record_stub
    When call iptoasn
    The length of output should equal "$((${#head_fields} + 256))"
  End

  It 'cuts a multibyte AS name at a character boundary'
    # 200 two-byte characters: byte 255 is the first byte of the 128th one,
    # so the name keeps 127 whole characters (254 bytes).
    repeat 200 'é' > "${work}/name"
    make_record_stub
    When call iptoasn
    The output should equal "${head_fields}$(repeat 127 'é')|"
  End

  It 'keeps only the first eight fields of a record with many keys'
    i=0
    while [ "$i" -lt 40 ]; do i=$((i + 1)); echo "key${i} v${i}" >> "${work}/extra"; done
    printf 'Example Hosting' > "${work}/name"
    make_record_stub
    When call iptoasn
    The output should equal "${head_fields}Example Hosting | key1:  v1 | key2:  v2 | key3:  v3 | key4:  v4 | key5:  v5 |"
  End
End

# iptoasn() separators in a value (issue #6000): "|" ends a field and ":" ends its
# label, so inside a value each becomes a blank, and a value of several lines one line.
Describe 'iptoasn() separators in a value (issue #6000)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/iptoasn.XXXXXX")"
    pathgeoip="${work}/mmdblookup"
    pathasndat="${work}/asn.mmdb"
    touch "$pathasndat"
    errorlog="${work}/error.log"
    extraslog="${work}/extras.log"
    now="now"
    alias="203.0.113.1"
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  # mmdblookup's output for one record with the domain $1 and the name $2 (printf %b).
  make_record_stub() {
    printf '\n  {\n    "asn": \n      "AS64500" <utf8_string>\n    "domain": \n      "%b" <utf8_string>\n    "name": \n      "%b" <utf8_string>\n  }\n\n' "$1" "$2" > "${work}/record"
    printf '#!/bin/sh\ncat "%s"\n' "${work}/record" > "$pathgeoip"
    chmod +x "$pathgeoip"
  }
  head_fields='  ASN:  AS64500 | domain:  example.net | name:  '

  Describe 'in the name'
    Parameters
      'a | and a label'          'Example|asn: AS64511'                    'Example asn AS64511 |'
      'two fields'               'Example | domain: other.example | x'     'Example domain other.example x |'
      'a : alone'                'Example: Hosting'                        'Example Hosting |'
      'a : at the end'           'Example:'                                'Example |'
      'an upper-case label'      'Example ASN: AS64511'                    'Example ASN AS64511 |'
      'an IPv6 address'          'Example 2001:db8::1'                     'Example 2001 db8 1 |'
      'a % sign'                 '100% A%sB: Net'                          '100% A%sB Net |'
      'separators only'          '|:|'                                     '|'
      'a second line'            'Example\nHosting'                        'Example Hosting |'
      'a label on a second line' 'Example\nasn: AS64511'                   'Example asn AS64511 |'
      'a <type> at a line end'   'Example <x>\nasn: AS64511'               'Example |'
      'a first line like a label' 'Example":\nasn: AS64511'              'Example asn AS64511 |'
      'a type without its quote' 'Example <utf8_string>\nasn: AS64511'     'Example |'
      'text after the type'      'Example" <utf8_string> x\nasn: AS64511' 'Example |'
      'a quoted label line'      'Example\n    "asn": \nAS64511'           'Example asn AS64511 |'
    End
    It "makes it blanks: $1"
      make_record_stub 'example.net' "$2"
      When call iptoasn
      The output should equal "${head_fields}$3"
    End
  End

  It 'makes them blanks in the domain, and keeps the name after it'
    make_record_stub 'example.net|name: Other:' 'Example Hosting'
    When call iptoasn
    The output should equal '  ASN:  AS64500 | domain:  example.net name Other | name:  Example Hosting |'
  End

  It 'keeps a domain whose first line looks like a label out of the name'
    make_record_stub 'ab.example":\nname: Other' ''
    When call iptoasn
    The output should equal '  ASN:  AS64500 | domain:  ab.example name Other | name:  |'
  End

  It 'counts a name of many lines as one field'
    make_record_stub 'example.net' "$(i=0; while [ "$i" -lt 20 ]; do i=$((i + 1)); printf 'a%s\n' "$i"; done; echo end)"
    When call iptoasn
    The output should equal "${head_fields}a1 a2 a3 a4 a5 a6 a7 a8 a9 a10 a11 a12 a13 a14 a15 a16 a17 a18 a19 a20 end |"
  End

  It 'leaves the message for an address without a record as it was'
    alias="2001:db8::"
    make_geoip_stub "$pathgeoip" '  Could not find an entry for this IP address (2001:db8::)'
    When call iptoasn
    The output should equal ' Could not find an entry for this IP address (2001:db8::)|'
  End
End

# iptoasn() first-use download (issue #5634): with no asn.mmdb, the IPinfo download is
# tried at most once an hour; the marker file holds the epoch second of the last try. A
# marker dated in the future, or one that holds no number, counts as an hour old. When
# the marker cannot be written, no download is started; a try a feed pass deferred
# (exit 1) is tried again after 5 minutes. The download runs in the background (issue
# #5800), so each case waits for it. pfb_reentry() is replaced by a recorder and
# `date +%s` by the test clock $clock.
Describe 'iptoasn() first-use download back-off (issue #5634)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/iptoasn.XXXXXX")"
    pathgeoip="${work}/mmdblookup"
    make_geoip_stub "$pathgeoip" ''
    pathasndat="${work}/absent-asn.mmdb"
    pathasnretry="${work}/asn.retry"
    errorlog="${work}/error.log"
    extraslog="${work}/extras.log"
    now="now"
    alias="203.0.113.1"
    true > "${work}/reentry.rec"
    reentry_rc=0
    pfb_reentry() { echo "$*" >> "${work}/reentry.rec"; return "${reentry_rc}"; }
    clock=1800000000
    date() { if [ "${1:-}" = '+%s' ]; then echo "${clock}"; else command date "$@"; fi; }
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  # Run iptoasn $1 times; print how many downloads it started.
  downloads_after() {
    _i=0
    while [ "${_i}" -lt "$1" ]; do
      iptoasn >/dev/null 2>&1; wait
      _i=$((_i + 1))
    done
    grep -c '^asn$' "${work}/reentry.rec" || true
  }

  It 'tries the download once for three lookups within an hour'
    When call downloads_after 3
    The output should equal 1
  End

  It 'writes the time of the try to the marker'
    downloads_after 1 >/dev/null
    When call cat "${pathasnretry}"
    The output should equal 1800000000
  End

  It 'does not try again 3599 seconds after the last try'
    echo $((clock - 3599)) > "${pathasnretry}"
    When call downloads_after 1
    The output should equal 0
  End

  It 'tries again 3600 seconds after the last try'
    echo $((clock - 3600)) > "${pathasnretry}"
    When call downloads_after 1
    The output should equal 1
  End

  It 'tries when the marker is dated in the future'
    echo $((clock + 7200)) > "${pathasnretry}"
    When call downloads_after 1
    The output should equal 1
  End

  It 'tries when the marker holds no number'
    echo 'not a time' > "${pathasnretry}"
    When call downloads_after 1
    The output should equal 1
  End

  # After a try the feed pass deferred: downloads after 299 s, then after 300 s.
  deferred_then() {
    reentry_rc=1
    _a="$(downloads_after 2)"
    clock=$((clock + 299))
    iptoasn >/dev/null 2>&1; wait
    _b="$(grep -c '^asn$' "${work}/reentry.rec" || true)"
    clock=$((clock + 1))
    iptoasn >/dev/null 2>&1; wait
    _c="$(grep -c '^asn$' "${work}/reentry.rec" || true)"
    echo "${_a} ${_b} ${_c}"
  }

  It 'tries a download a feed pass deferred again after 5 minutes, not sooner'
    When call deferred_then
    The output should equal '1 1 2'
  End

  It 'keeps the hour after a try that ran'
    downloads_after 1 >/dev/null
    clock=$((clock + 3599))
    When call downloads_after 1
    The output should equal 1
  End

  It 'starts no download when the marker cannot be written'
    pathasnretry="${work}/no-such-dir/asn.retry"
    When call downloads_after 2
    The output should equal 0
  End

  It 'neither downloads nor writes the marker when the database exists'
    pathasndat="${work}/asn.mmdb"
    touch "${pathasndat}"
    When call downloads_after 2
    The output should equal 0
    The path "${work}/asn.retry" should not be exist
  End

  It 'ships the marker path as an init default'
    When call grep -E '^[[:space:]]*pathasnretry=' "${PFB_PKGDIR}/pfblockerng.sh"
    The output should include 'pathasnretry="/var/db/pfblockerng/asn.retry"'
  End
End

# The filter-log daemon waits for this script and reads its output to the end, so the
# first-use download may neither be waited for nor keep that output open (issue #5800).
Describe 'iptoasn() first-use download in the background (issue #5800)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/iptoasn.XXXXXX")"
    pathgeoip="${work}/mmdblookup"
    make_geoip_stub "$pathgeoip" ''
    pathasndat="${work}/asn.mmdb"
    pathasnretry="${work}/asn.retry"
    errorlog="${work}/error.log"
    extraslog="${work}/extras.log"
    now="now"
    alias="203.0.113.1"
    reentry_rc=0
    # A download that goes on until the test lets it end; 'stuck' says the test never did.
    pfb_reentry() {
      _n=0
      until [ -e "${work}/go" ]; do
        _n=$((_n + 1))
        [ "${_n}" -le 100 ] || { true > "${work}/stuck"; break; }
        sleep 0.1
      done
      [ -z "${brings_db:-}" ] || true > "${pathasndat}"
      return "${reentry_rc}"
    }
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  # Until the download has logged its end (at most 20 s).
  download_ended() {
    _n=0
    until grep -q ' ended: ' "${extraslog}" 2>/dev/null || [ "${_n}" -ge 200 ]; do _n=$((_n + 1)); sleep 0.1; done
  }

  # The output of the lookup, read to its end as exec() does, while the download still runs. Descriptor 8 stands for
  # a file the daemon has open, which the script gets as well: PHP's copy of its input.
  lookup_during_download() {
    _out="$(iptoasn 2>&1 8>&1)"
    if [ -e "${work}/stuck" ]; then echo 'the lookup waited for the download'; else echo "${_out}"; fi
    true > "${work}/go"
    download_ended
  }

  It 'gives the lookup its answer while the download still runs'
    When call lookup_during_download
    The output should equal 'Database ASN [ asn.mmdb ] not found. Register for IPinfo Token.'
  End

  # The last line of the extras log after a download that ended with exit $1.
  end_line_after() {
    reentry_rc=$1
    true > "${work}/go"
    iptoasn > /dev/null 2>&1
    download_ended
    sed -n '1s/ \[ now \]$//p; $s/ \[ [-0-9]* [:0-9]* \]$//p' "${extraslog}"
  }

  It 'logs the start and the end of a download that brought the database'
    brings_db=1
    When call end_line_after 0
    The line 1 of output should equal 'Downloading [ IPinfo databases ] in the background'
    The line 2 of output should equal 'Download of [ IPinfo databases ] ended: done'
  End

  It 'logs a download that failed'
    When call end_line_after 124
    The line 2 of output should equal 'Download of [ IPinfo databases ] ended: failed (exit 124), next try in an hour'
    The line 1 of output should be present
  End

  It 'logs a download a running update deferred'
    When call end_line_after 1
    The line 2 of output should equal 'Download of [ IPinfo databases ] ended: deferred by a running update, next try in 5 minutes'
    The line 1 of output should be present
  End

  # The script ends right after it wrote the first marker, before the start of the download.
  failed_start() {
    date() { echo 1800000000; }
    ( asn_retry_mark() { printf '%s\n' "$1" > "${pathasnretry}"; exit 1; }; iptoasn ) > /dev/null 2>&1 || :
    if [ -e "${extraslog}" ]; then _started=started; else _started='not started'; fi
    echo "$(cat "${pathasnretry}") ${_started}"
  }

  It 'keeps the retry after 5 minutes when the script ends before it starts the download'
    When call failed_start
    The output should equal '1799996700 not started'
  End
End
