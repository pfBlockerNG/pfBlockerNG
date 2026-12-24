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

# Fresh box, ASN reporting on, no database yet. An Update holds the lock, so the
# filter-log daemon's iptoasn() try is deferred (exit 1) and only that try has
# touched the marker. The AS list later in that Update must still download.
# A try that ran (any exit but that deferral) still counts for the hour.
# iptoasn() starts the download in the background (issue #5800): wait for it.
Describe 'whoisconvert() after a daemon lookup the Update deferred'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/whoisasn.XXXXXX")"
    pfborig="${work}/orig/"; mkdir -p "${pfborig}"
    alias='203.0.113.1'
    max='_v4'
    dedup='AS64500'
    pathgeoip="${work}/mmdblookup"
    make_geoip_stub "$pathgeoip" ''
    pathasndat="${work}/absent-asn.mmdb"
    pathasncsv="${work}/absent-asn.csv"
    pathasnretry="${work}/asn.retry"
    errorlog="${work}/error.log"
    extraslog="${work}/extras.log"
    now='now'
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

  # Daemon lookup, then the AS list. Print "<list downloads> <daemon tries> <marker the daemon left>".
  list_after_lookup() {
    reentry_rc="$1"
    iptoasn >/dev/null 2>&1
    wait
    _mark="$(cat "${pathasnretry}")"
    alias='RouteList'
    whoisconvert >/dev/null 2>&1
    _list=$(grep -c '^asn_shell scheduled$' "${work}/reentry.rec" || true)
    _daemon=$(grep -c '^asn$' "${work}/reentry.rec" || true)
    echo "${_list} ${_daemon} ${_mark}"
  }

  It 'downloads when the only marker is the daemon try the Update deferred'
    When call list_after_lookup 1
    The output should equal '1 1 d1800000000'
  End

  It 'does not download within the hour of a try that reached the server and failed'
    When call list_after_lookup 2
    The output should equal '0 1 1800000000'
  End

  # $1 at the clock, then 299 s later, then 300 s later: wait, wait, due.
  deferred_window() {
    printf '%s\n' "d${clock}" > "${pathasnretry}"
    if asn_retry_due "${clock}"; then _a=due; else _a=wait; fi
    if asn_retry_due "$((clock + 299))"; then _b=due; else _b=wait; fi
    if asn_retry_due "$((clock + 300))"; then _c=due; else _c=wait; fi
    echo "${_a} ${_b} ${_c}"
  }

  It 'tries a deferred mark again after 5 minutes, not sooner'
    When call deferred_window
    The output should equal 'wait wait due'
  End

  It 'counts a deferred mark dated in the future as due'
    printf '%s\n' "d$((clock + 7200))" > "${pathasnretry}"
    When call asn_retry_due "${clock}"
    The status should be success
  End

  It 'counts a fresh deferred mark as due when the caller is the Update'
    printf '%s\n' "d${clock}" > "${pathasnretry}"
    When call asn_retry_due "${clock}" update
    The status should be success
  End
End
