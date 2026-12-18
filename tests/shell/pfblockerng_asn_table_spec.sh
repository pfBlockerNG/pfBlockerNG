#shellcheck shell=sh
# asn_table() builds the ASN lookup list the group editor offers (pfblockerng_asn.txt),
# one "AS<number> [ <name> ]" line per AS number, from IPinfo's asn.csv
# (start_ip,end_ip,asn,name,domain). A name is a CSV field: a quoted one may hold a comma
# or run over several lines, and the table must show it whole.

Describe 'asn_table() reads the name as one CSV field'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/asntable.XXXXXX")"
    pathasncsv="${work}/asn.csv"
    pathasntable="${work}/pfblockerng_asn.txt"
    extraslog="${work}/extras.log"
    errorlog="${work}/error.log"
    now='test-now'
  }
  leftovers() { find "$work" -name '*.tmp*' | wc -l | tr -d ' '; }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'keeps a comma inside a quoted name (the issue repro)'
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS13335,"Cloudflare, Inc.",cloudflare.com\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS13335 [ Cloudflare, Inc. ]'
    The contents of file "$extraslog" should include 'ASN Lookup Table has been updated [ test-now ]'
  End

  It 'joins a quoted name that runs over several lines and adds no line for its continuation'
    printf 'start_ip,end_ip,asn,name,domain\n198.51.100.0,198.51.100.63,AS64501,"Example\n64500,Continuation, Ltd",example.org\n203.0.113.0,203.0.113.63,AS64502,PlainNet,example.net\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS64501 [ Example 64500,Continuation, Ltd ]
AS64502 [ PlainNet ]'
  End

  It 'keeps one line per AS number in numeric order, as before'
    printf 'start_ip,end_ip,asn,name,domain\n203.0.113.64,203.0.113.127,AS64500,FirstName,example.net\n2001:db8::,2001:db8::ffff,AS64500,SecondName,example.net\n198.51.100.0,198.51.100.63,AS9,NineNet,example.org\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS9 [ NineNet ]
AS64500 [ FirstName ]'
  End

  It 'drops the quotes of a doubled quote inside a name, as before'
    printf 'start_ip,end_ip,asn,name,domain\n203.0.113.0,203.0.113.63,AS64503,"The ""Best"", Net",example.com\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS64503 [ The Best, Net ]'
  End

  It 'reads CRLF line ends the same as LF'
    printf 'start_ip,end_ip,asn,name,domain\r\n203.0.113.0,203.0.113.63,AS64504,"Crlf, Net",example.com\r\n203.0.113.64,203.0.113.127,AS64505,PlainCrlf,example.com\r\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS64504 [ Crlf, Net ]
AS64505 [ PlainCrlf ]'
  End

  It 'treats a quote inside an unquoted name as text'
    printf 'start_ip,end_ip,asn,name,domain\n203.0.113.0,203.0.113.63,AS64506,Joe "Q" Net,example.com\n203.0.113.64,203.0.113.127,AS64507,NextNet,example.com\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS64506 [ Joe Q Net ]
AS64507 [ NextNet ]'
  End

  It 'joins a quoted name over CRLF line ends without a carriage return'
    printf 'start_ip,end_ip,asn,name,domain\r\n203.0.113.0,203.0.113.63,AS64508,"Crlf\r\nMulti, Net"\r\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS64508 [ Crlf Multi, Net ]'
  End

  It 'joins a quoted name that runs over three lines'
    printf 'start_ip,end_ip,asn,name,domain\n203.0.113.0,203.0.113.63,AS64509,"First\nMiddle, Inc\nLast",example.com\n203.0.113.64,203.0.113.127,AS64510,AfterNet,example.com\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS64509 [ First Middle, Inc Last ]
AS64510 [ AfterNet ]'
  End

  It 'keeps the previous table and logs the failure when a quote never closes'
    printf 'AS1 [ Old ]\n' > "$pathasntable"
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS1,One,a.com\n2.0.0.0,2.0.0.255,AS2,Two,b.com\n3.0.0.0,3.0.0.255,AS3,Three,c.com\n4.0.0.0,4.0.0.255,AS100,"Bad Co" ,b.com\n5.0.0.0,5.0.0.255,AS5,Five,e.com\n6.0.0.0,6.0.0.255,AS6,Six,f.com\n' > "$pathasncsv"
    When call asn_table
    The status should be failure
    The contents of file "$pathasntable" should equal 'AS1 [ Old ]'
    The output should include 'ASN Lookup Table not updated'
    The contents of file "$errorlog" should include 'ASN Lookup Table not updated'
    The path "$extraslog" should not be exist
  End

  It 'keeps the previous table when a later quoted name would close a bad quote'
    printf 'AS1 [ Old ]\n' > "$pathasntable"
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS1,One,a.com\n1.1.0.0,1.1.0.255,AS2,Two,a.com\n1.2.0.0,1.2.0.255,AS3,Three,a.com\n2.0.0.0,2.0.0.255,AS100,"Bad Co" ,b.com\n5.0.0.0,5.0.0.255,AS5,Five,e.com\n6.0.0.0,6.0.0.255,AS6,Six,f.com\n7.0.0.0,7.0.0.255,AS7,"Seven, Inc",g.com\n8.0.0.0,8.0.0.255,AS8,Eight,h.com\n9.0.0.0,9.0.0.255,AS9,Nine,i.com\n' > "$pathasncsv"
    When call asn_table
    The status should be failure
    The output should include 'not updated'
    The contents of file "$pathasntable" should equal 'AS1 [ Old ]'
    The path "$extraslog" should not be exist
  End

  It 'keeps the previous table when the last name is cut off inside its quotes'
    printf 'AS1 [ Old ]\n' > "$pathasntable"
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS1,One,a.com\n2.0.0.0,2.0.0.255,AS2,"Two, Inc\n' > "$pathasncsv"
    When call asn_table
    The status should be failure
    The output should include 'not updated'
    The contents of file "$pathasntable" should equal 'AS1 [ Old ]'
  End

  It 'leaves no temporary file behind after a failed read'
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS1,"Open,x.com\n' > "$pathasncsv"
    When call asn_table
    The status should be failure
    The output should include 'not updated'
    The result of function leftovers should equal '0'
  End

  It 'keeps the previous table when asn.csv has no rows after its header'
    printf 'AS1 [ Old ]\n' > "$pathasntable"
    printf 'start_ip,end_ip,asn,name,domain\n' > "$pathasncsv"
    When call asn_table
    The status should be failure
    The output should include 'not updated'
    The contents of file "$pathasntable" should equal 'AS1 [ Old ]'
  End

  It 'keeps the previous table when asn.csv is empty'
    printf 'AS1 [ Old ]\n' > "$pathasntable"
    true > "$pathasncsv"
    When call asn_table
    The status should be failure
    The output should include 'not updated'
    The contents of file "$pathasntable" should equal 'AS1 [ Old ]'
  End

  It 'leaves no temporary file behind after a successful run'
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS1,One,a.com\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The result of function leftovers should equal '0'
    The contents of file "$pathasntable" should equal 'AS1 [ One ]'
  End

  It 'clears the fields of the previous record: a short row gets an empty name'
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS1,"Long, Name",a.com\n"2.0.0.0",2.0.0.255,AS2\n"3.0.0.0","3.0.0.255",AS3\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS1 [ Long, Name ]
AS2 [  ]
AS3 [  ]'
  End

  It 'adds no line for a row with an empty or missing asn field, quoted or not'
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS1,One,a.com\n2.0.0.0,2.0.0.255,,Two,b.com\n"3.0.0.0",3.0.0.255,,"Three, Inc",c.com\n"4.0.0.0",4.0.0.255\n' > "$pathasncsv"
    When call asn_table
    The status should be success
    The contents of file "$pathasntable" should equal 'AS1 [ One ]'
  End

  It 'keeps the previous table and leaves no temporary file when sort fails part way'
    shim="${work}/shim"; mkdir "$shim"
    printf '#!/bin/sh\nhead -n 1\nexit 1\n' > "$shim/sort"; chmod +x "$shim/sort"
    printf 'AS1 [ Old ]\n' > "$pathasntable"
    printf 'start_ip,end_ip,asn,name,domain\n1.0.0.0,1.0.0.255,AS5,Five,a.com\n2.0.0.0,2.0.0.255,AS6,Six,b.com\n' > "$pathasncsv"
    PATH="$shim:$PATH"
    When call asn_table
    The status should be failure
    The output should include 'not updated'
    The contents of file "$pathasntable" should equal 'AS1 [ Old ]'
    The result of function leftovers should equal '0'
  End
End
