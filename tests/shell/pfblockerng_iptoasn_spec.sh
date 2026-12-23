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

# iptoasn() first-use download (issue #5634): with no asn.mmdb, the IPinfo download is
# tried at most once an hour, recorded by a marker file; when the marker cannot be
# written, no download is started. pfb_reentry() is replaced by a recorder.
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
    pfb_reentry() { echo "$*" >> "${work}/reentry.rec"; }
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  # Run iptoasn $1 times; print how many downloads it started.
  downloads_after() {
    _i=0
    while [ "${_i}" -lt "$1" ]; do
      iptoasn >/dev/null 2>&1
      _i=$((_i + 1))
    done
    grep -c '^asn$' "${work}/reentry.rec" || true
  }

  It 'tries the download once for three lookups within an hour'
    When call downloads_after 3
    The output should equal 1
  End

  It 'writes the marker when it tries the download'
    downloads_after 1 >/dev/null
    When call test -f "${pathasnretry}"
    The status should be success
  End

  It 'tries again once the marker is more than an hour old'
    touch -t 200001010000 "${pathasnretry}"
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
