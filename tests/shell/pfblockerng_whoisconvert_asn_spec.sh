#shellcheck shell=sh
# whoisconvert() ASN branch accumulation (issue #1075).
#
# The ASN branch used to write its collected prefixes with `>` (truncate) while
# the domain branch appends with `>>`. In a mixed or multi-ASN comma list every
# ASN entry therefore clobbered EVERYTHING collected before it -- a
# "domain,ASN" list kept only the ASN prefixes, and an "ASN,ASN" list kept only
# the last ASN. The branch now captures the entry's prefixes in a variable and
# appends, with per-entry success detected on the variable (the old `[ -s
# .orig ]` check only worked because of the truncation).
#
# The asn.csv rows mirror IPinfo's layout: start_ip,end_ip,asn,name,domain
# (the older examples below use four columns). The collector selects rows by
# the asn column and emits "start-end" ranges.

make_timeout_passthrough() {
  pathtimeout="${work}/timeout"
  cat > "$pathtimeout" <<'EOF'
#!/bin/sh
shift 5
exec "$@"
EOF
  chmod +x "$pathtimeout"
}

Describe 'whoisconvert() ASN branch appends instead of truncating (issue #1075)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/whoisasn.XXXXXX")"
    pfborig="${work}/orig/"; mkdir -p "$pfborig"
    alias="MixedList"
    max="_v4"
    # Domain FIRST, ASN second -- before the fix the ASN entry's `>` write
    # dropped the domain IP collected in the first iteration.
    dedup="good-one.example,AS64500"

    pathhost="${work}/host"
    cat > "$pathhost" <<'EOF'
#!/bin/sh
echo "$3 has address 203.0.113.5"
exit 0
EOF
    chmod +x "$pathhost"
    make_timeout_passthrough

    pathasncsv="${work}/asn.csv"
    cat > "$pathasncsv" <<'EOF'
203.0.113.64,203.0.113.127,AS64500,ExampleNet
2001:db8::,2001:db8::ffff,AS64500,ExampleNet
198.51.100.0,198.51.100.63,AS64501,OtherNet
EOF

    # A prior .orig so a .bk is created; on success it must be removed, and its
    # stale contents must not reappear in the fresh .orig.
    printf '198.51.100.7\n' > "${pfborig}${alias}.orig"
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'keeps BOTH the resolved domain IP and the ASN v4 range in .orig'
    When call whoisconvert
    The status should be success
    The stdout should include 'completed'
    # The domain entry's IP survives the later ASN entry...
    The contents of file "${pfborig}${alias}.orig" should include '203.0.113.5'
    # ...the ASN's v4 range is appended after it...
    The contents of file "${pfborig}${alias}.orig" should include '203.0.113.64-203.0.113.127'
    # ...the v6 row is filtered out in a _v4 run...
    The contents of file "${pfborig}${alias}.orig" should not include '2001:db8'
    # ...and the run is a clean success: no stale .bk data, no failure marker.
    The contents of file "${pfborig}${alias}.orig" should not include '198.51.100.7'
    The path "${pfborig}${alias}.fail" should not be exist
    The path "${pfborig}${alias}.bk" should not be exist
  End
End

Describe 'whoisconvert() accumulates prefixes across a multi-ASN list (issue #1075)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/whoisasn2.XXXXXX")"
    pfborig="${work}/orig/"; mkdir -p "$pfborig"
    alias="TwoAsnList"
    max="_v4"
    dedup="AS64500,AS64501"

    # No domain entries, but whoisconvert() references ${pathhost} only in the
    # domain branch -- still define it so an accidental call fails loudly.
    pathhost="${work}/host"
    printf '#!/bin/sh\nexit 1\n' > "$pathhost"
    chmod +x "$pathhost"

    pathasncsv="${work}/asn.csv"
    cat > "$pathasncsv" <<'EOF'
203.0.113.64,203.0.113.127,AS64500,ExampleNet
198.51.100.0,198.51.100.63,AS64501,OtherNet
EOF
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'accumulates BOTH ASN ranges across the two ASN entries'
    When call whoisconvert
    The status should be success
    The stdout should include 'Collecting ASN: AS64501'
    The contents of file "${pfborig}${alias}.orig" should include '203.0.113.64-203.0.113.127'
    The contents of file "${pfborig}${alias}.orig" should include '198.51.100.0-198.51.100.63'
    The path "${pfborig}${alias}.fail" should not be exist
  End
End

Describe 'whoisconvert() ASN branch keeps only v6 ranges in a _v6 run (issue #1075)'
  # Behaviour-preserving oracle for the vtype filter axis: a single-ASN v6 run
  # collected correctly even before the append fix -- pin it so the rework of
  # the collect/append block cannot regress the v6 side.
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/whoisasn6.XXXXXX")"
    pfborig="${work}/orig/"; mkdir -p "$pfborig"
    alias="V6List"
    max="_v6"
    dedup="AS64500"

    pathhost="${work}/host"
    printf '#!/bin/sh\nexit 1\n' > "$pathhost"
    chmod +x "$pathhost"

    pathasncsv="${work}/asn.csv"
    cat > "$pathasncsv" <<'EOF'
203.0.113.64,203.0.113.127,AS64500,ExampleNet
2001:db8::,2001:db8::ffff,AS64500,ExampleNet
EOF
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'lands the v6 range and filters the v4 row'
    When call whoisconvert
    The status should be success
    The stdout should include 'Collecting ASN: AS64500'
    The contents of file "${pfborig}${alias}.orig" should include '2001:db8::-2001:db8::ffff'
    The contents of file "${pfborig}${alias}.orig" should not include '203.0.113.64'
    The path "${pfborig}${alias}.fail" should not be exist
  End
End

Describe 'whoisconvert() ASN entry with no matching rows fails and restores (issue #1075)'
  # Failure-path pin: the per-entry success check moved from `[ -s .orig ]` to
  # the captured variable -- an ASN with no rows in asn.csv must still touch
  # .fail and, with nothing collected, restore the previous .orig from .bk.
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/whoisasnf.XXXXXX")"
    pfborig="${work}/orig/"; mkdir -p "$pfborig"
    alias="FailList"
    max="_v4"
    dedup="AS64599"

    pathhost="${work}/host"
    printf '#!/bin/sh\nexit 1\n' > "$pathhost"
    chmod +x "$pathhost"

    pathasncsv="${work}/asn.csv"
    cat > "$pathasncsv" <<'EOF'
203.0.113.64,203.0.113.127,AS64500,ExampleNet
EOF

    printf '198.51.100.7\n' > "${pfborig}${alias}.orig"
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'touches .fail and restores the last-good .orig'
    When call whoisconvert
    The status should be success
    The stdout should include 'Failed to collect ASN'
    The stdout should include 'Restoring previous data'
    The path "${pfborig}${alias}.fail" should be exist
    The contents of file "${pfborig}${alias}.orig" should equal '198.51.100.7'
  End
End

Describe 'whoisconvert() ASN branch selects rows by the asn column only (issue #4605)'
  # The free-text name column follows the asn column: a row of another AS whose
  # name is AS64500, or whose quoted name holds ,AS64500, is not an AS64500 row.
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/whoisasnc.XXXXXX")"
    pfborig="${work}/orig/"; mkdir -p "$pfborig"
    alias="ColList"
    pathhost="${work}/host"
    printf '#!/bin/sh\nexit 1\n' > "$pathhost"
    chmod +x "$pathhost"
    pathasncsv="${work}/asn.csv"
    cat > "$pathasncsv" <<'EOF'
start_ip,end_ip,asn,name,domain
203.0.113.64,203.0.113.127,AS64500,Example Net,example.net
2001:db8::,2001:db8::ffff,AS64500,Example Net,example.net
198.51.100.0,198.51.100.63,AS64501,AS64500,example.org
198.51.100.64,198.51.100.127,AS64502,"Foo,AS64500,Bar",foo.example
2001:db8:1::,2001:db8:1::ffff,AS64501,AS64500,example.org
203.0.113.0,203.0.113.63,AS164500,Prefix Net,example.com
203.0.113.192,203.0.113.255,AS6450012,Long Net,example.com
198.51.100.192,198.51.100.255,AS64505,AS64504,example.org
EOF
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'collects only the v4 row whose asn column is the queried AS'
    max="_v4"
    dedup="AS64500"
    When call whoisconvert
    The status should be success
    The stdout should include 'Collecting ASN: AS64500'
    The contents of file "${pfborig}${alias}.orig" should equal '203.0.113.64-203.0.113.127'
    The path "${pfborig}${alias}.fail" should not be exist
  End

  It 'collects only the v6 row whose asn column is the queried AS'
    max="_v6"
    dedup="AS64500"
    When call whoisconvert
    The status should be success
    The stdout should include 'Collecting ASN: AS64500'
    The contents of file "${pfborig}${alias}.orig" should equal '2001:db8::-2001:db8::ffff'
    The path "${pfborig}${alias}.fail" should not be exist
  End

  It 'fails an AS named only by another row and restores the previous list'
    max="_v4"
    dedup="AS64504"
    printf '192.0.2.7\n' > "${pfborig}${alias}.orig"
    When call whoisconvert
    The status should be success
    The stdout should include 'Failed to collect ASN'
    The path "${pfborig}${alias}.fail" should be exist
    The contents of file "${pfborig}${alias}.orig" should equal '192.0.2.7'
  End
End

Describe 'whoisconvert() ASN branch reads a quoted name that spans lines as one row (issue #4605)'
  # AS64500 owns the 203.0.113.0/24 rows and 2001:db8::; 192.0.2.0/24 and
  # 2001:db8:2:: appear only in row-shaped lines inside another row's quoted field.
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/whoisasnm.XXXXXX")"
    pfborig="${work}/orig/"; mkdir -p "$pfborig"
    alias="MultiList"
    dedup="AS64500"
    pathasncsv="${work}/asn.csv"
    {
      printf 'start_ip,end_ip,asn,name,domain\n'
      # a quote inside an unquoted name is text: the rows after it stay rows
      printf '203.0.113.0,203.0.113.15,AS64500,Stray 5" Net,example.net\n'
      printf '203.0.113.16,203.0.113.31,AS64500,"Say ""Hi"", Inc",example.net\n'
      # two lines, CRLF
      printf '198.51.100.0,198.51.100.15,AS64503,"Example Org\r\n'
      printf '192.0.2.0,192.0.2.15,AS64500,Ltd",example.org\r\n'
      printf '203.0.113.32,203.0.113.47,AS64500,AfterTwoLines,example.net\r\n'
      # three lines, the middle ones row-shaped
      printf '198.51.100.16,198.51.100.31,AS64503,"Three\n'
      printf '192.0.2.16,192.0.2.31,AS64500,line,example.org\n'
      printf '2001:db8:2::,2001:db8:2::ffff,AS64500,line,example.org\n'
      printf 'Name",example.org\n'
      printf '203.0.113.48,203.0.113.63,AS64500,AfterThreeLines,example.net\n'
      # a doubled quote, or a lone one before text, does not close the field
      printf '198.51.100.32,198.51.100.47,AS64503,"Example ""Org""\n'
      printf '192.0.2.32,192.0.2.47,AS64500,5" Net,example.org\n'
      printf '192.0.2.48,192.0.2.63,AS64500,Ltd",example.org\n'
      # the queried AS's own row may open the name
      printf '203.0.113.64,203.0.113.79,AS64500,"Own\n'
      printf '192.0.2.64,192.0.2.79,AS64500,end",example.net\n'
      # the first field may be the quoted one
      printf '"198.51.100.48\n'
      printf '192.0.2.80,192.0.2.95,AS64500,x",198.51.100.63,AS64503,Name,example.org\n'
      # a second quoted field may be the one that spans lines
      printf '198.51.100.80,198.51.100.95,AS64503,"Two, Fields","example.org\n'
      printf '192.0.2.96,192.0.2.111,AS64500,x"\n'
      # a row cut off at its asn column is not a row
      printf '192.0.2.112,192.0.2.127,AS64500\n'
      printf '192.0.2.128,AS64500,AS64500\n'
      # an empty quoted field, and a quoted last field before CRLF, are closed
      printf '203.0.113.80,203.0.113.95,AS64500,"",example.net\n'
      printf '203.0.113.96,203.0.113.111,AS64500,QuotedDomain,"example.net"\r\n'
      printf '2001:db8::,2001:db8::ffff,AS64500,V6Net,example.net\n'
      printf '203.0.113.112,203.0.113.127,AS64500,LastRow,example.net\n'
    } > "$pathasncsv"
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'collects every v4 row of the AS and no line inside a quoted field'
    max="_v4"
    When call whoisconvert
    The status should be success
    The stdout should include 'Collecting ASN: AS64500'
    The contents of file "${pfborig}${alias}.orig" should equal "$(printf '%s\n' \
      203.0.113.0-203.0.113.15 203.0.113.16-203.0.113.31 203.0.113.32-203.0.113.47 \
      203.0.113.48-203.0.113.63 203.0.113.64-203.0.113.79 203.0.113.80-203.0.113.95 \
      203.0.113.96-203.0.113.111 203.0.113.112-203.0.113.127)"
    The path "${pfborig}${alias}.fail" should not be exist
  End

  It 'collects the v6 row of the AS and no line inside a quoted field'
    max="_v6"
    When call whoisconvert
    The status should be success
    The stdout should include 'Collecting ASN: AS64500'
    The contents of file "${pfborig}${alias}.orig" should equal '2001:db8::-2001:db8::ffff'
    The path "${pfborig}${alias}.fail" should not be exist
  End

  It 'fails the AS and keeps the previous list when the last quoted field never closes'
    # Rows may be hidden behind that quote, so the ranges before it are not the AS's whole list.
    max="_v4"
    printf '198.51.100.64,198.51.100.79,AS64503,"Cut off\n' >> "$pathasncsv"
    printf '203.0.113.128,203.0.113.143,AS64500,Hidden,example.net\n' >> "$pathasncsv"
    printf '203.0.113.200\n' > "${pfborig}${alias}.orig"
    When call whoisconvert
    The status should be success
    The stdout should include 'Failed to collect ASN'
    The stdout should include 'Restoring previous data'
    The path "${pfborig}${alias}.fail" should be exist
    The contents of file "${pfborig}${alias}.orig" should equal '203.0.113.200'
  End
End
