#shellcheck shell=sh
# whoisconvert() first-use download (issue #5691): with no asn.csv, the IPinfo
# download is tried at most once per update, however many AS entries a list has,
# and it follows the hourly marker iptoasn() keeps (issue #5634). pfb_reentry()
# is replaced by a recorder and `date +%s` by the test clock $clock.

Describe 'whoisconvert() first-use download back-off (issue #5691)'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/whoisasn.XXXXXX")"
    pfborig="${work}/orig/"; mkdir -p "${pfborig}"
    alias='RouteList'
    max='_v4'
    dedup='AS64500,AS64501,AS64502,AS64503,AS64504'
    pathasncsv="${work}/absent-asn.csv"
    pathasnretry="${work}/asn.retry"
    errorlog="${work}/error.log"
    now='now'
    true > "${work}/reentry.rec"
    pfb_reentry() { echo "$*" >> "${work}/reentry.rec"; }
    clock=1800000000
    date() { if [ "${1:-}" = '+%s' ]; then echo "${clock}"; else command date "$@"; fi; }
  }
  cleanup() { rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  # Run whoisconvert once; print how many downloads it started.
  downloads() {
    whoisconvert >/dev/null 2>&1
    grep -c '^asn_shell scheduled$' "${work}/reentry.rec" || true
  }

  It 'tries the download once for a list of five AS entries'
    When call downloads
    The output should equal 1
  End

  It 'writes the time of the try to the marker'
    downloads >/dev/null
    When call cat "${pathasnretry}"
    The output should equal 1800000000
  End

  It 'does not try within the hour of the last try, also one iptoasn() made'
    echo $((clock - 3599)) > "${pathasnretry}"
    When call downloads
    The output should equal 0
  End

  It 'tries again 3600 seconds after the last try'
    echo $((clock - 3600)) > "${pathasnretry}"
    When call downloads
    The output should equal 1
  End

  It 'starts no download when the marker cannot be written'
    pathasnretry="${work}/no-such-dir/asn.retry"
    When call downloads
    The output should equal 0
  End

  It 'still names the missing database for each AS entry'
    downloads >/dev/null
    When call grep -c 'Database ASN \[ asn.csv \] not found' "${errorlog}"
    The output should equal 5
  End
End
