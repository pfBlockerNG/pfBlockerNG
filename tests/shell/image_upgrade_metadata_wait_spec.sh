#shellcheck shell=sh
# image_upgrade_metadata_wait_spec.sh — issues #2458, #2488.
#
# image-upgrade.sh reads `pkg config ABI`, runs `pkg upgrade`, samples the
# exported artifact's ABI and powers the verify VM off, each one immediately
# after wait_guest_ssh returns. SSH answering is not a settled box: pfSense
# clears its boot flag before rc.update_pkg_metadata starts, and that job
# rewrites pkg's effective ABI while it runs (#2242 measured ABI 15 with no
# metadata process at 10:16:37Z and ABI 16 with the job active 26s later).
#
# So wait_guest_ssh also waits for the metadata job, using the same predicate
# tests/smoke/helpers.py uses: `gone` means the guest is between boot stages,
# `idle` means boot has finished with no job and no sentinel (retried once), and
# `present` is done. A refused device ID (#4491) is the only other way to go on.
#
# Hermetic: lifts the helpers out of the script and drives them with a stub
# guest runner — no VM, no ssh.

Describe 'image-upgrade.sh package-metadata wait'
  SCRIPT="${PFB_ROOT}/scripts/image-upgrade.sh"

  setup() {
    WORK="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/upgmeta.XXXXXX")"
    COUNT="${WORK}/count"
    SLEEP_ARG="${WORK}/sleep-arg"
    printf '0\n' > "$COUNT"
    export WORK COUNT SLEEP_ARG
  }
  teardown() { rm -rf "$WORK"; }
  BeforeEach 'setup'
  AfterEach 'teardown'

  # run_wait WORDS — drive pfb_wait_pkg_metadata with a stub ssh_guest that
  # answers the space-separated WORDS in order, repeating the last one forever.
  # The cap has headroom over the longest row (the late-start row succeeds on
  # probe 4) so that reordering the deadline check cannot flip a row to a
  # timeout failure for a reason it does not pin.
  run_wait() {
    _words="$1" _retry_seconds="${2:-0}" _wall_retry_seconds="${3:-${2:-0}}" sh -c '
      set -e
      log()  { printf "==> %s\n" "$*"; }
      warn() { printf "WARNING: %s\n" "$*" >&2; }
      die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^# pfb_wait_pkg_metadata BEGIN/,/^# pfb_wait_pkg_metadata END/p" "$1")"
      METADATA_INTERVAL=1
      sleep() { :; }
      date() {
        if [ -f "$COUNT.retry" ]; then printf "%s\n" "$_wall_retry_seconds"; else printf "0\n"; fi
      }
      python3() {
        _monotonic=0
        _wall=0
        if [ -f "$COUNT.retry" ]; then _monotonic=$_retry_seconds; _wall=$_wall_retry_seconds; fi
        command python3 -c "
import sys, time
monotonic, wall = map(int, sys.argv[2:])
time.monotonic_ns = lambda: monotonic * 1000000000
time.monotonic = lambda: float(monotonic)
time.time_ns = lambda: wall * 1000000000
time.time = lambda: float(wall)
exec(sys.argv[1])
" "$2" "$_monotonic" "$_wall"
      }
      ssh_guest() {
        if [ "$1" = "/etc/rc.update_pkg_metadata now" ]; then
          printf "retry:%s\n" "${PFB_IMAGE_SSH_TIMEOUT:-unbounded}" >> "$COUNT.retry"
          return
        fi
        case "$1" in
          *"pfSense-upgrade -uf"*)
            printf "diagnostics:%s\n" "${PFB_IMAGE_SSH_TIMEOUT:-unbounded}" >> "$COUNT.diagnostics"
            printf "%s\n" "${_native_output:-native refresh error}"
            # pfSense-upgrade takes -C but has no -j option.
            case "$1" in *" -C -j"*) printf "Illegal option -j\n" ;; esac
            return 7
            ;;
        esac
        _n=$(cat "$COUNT"); _n=$((_n + 1)); printf "%s\n" "$_n" > "$COUNT"
        _i=0
        _pick=
        for _w in $_words; do
          _i=$((_i + 1))
          if [ -z "$_pick" ] && [ "$_i" -ge "$_n" ]; then
            _pick=$_w
          fi
        done
        [ -n "$_pick" ] || _pick=$_w
        printf "%s\r\n" "$_pick"
      }
      pfb_wait_pkg_metadata "${METADATA_TIMEOUT:-10}"
    ' _ "$SCRIPT"
  }

  It 'keeps polling when the first probe finds no metadata job yet'
    # `gone` on the first probe is the normal boot (#2242's 10:16:37Z sample),
    # not a finished job — so the wait must not stop there.
    When call run_wait 'gone gone running present'
    The status should be success
    The contents of file "$COUNT" should equal '4'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'returns as soon as the sentinel is present'
    When call run_wait 'running present'
    The status should be success
    The contents of file "$COUNT" should equal '2'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'retries the native refresh once when boot has finished without a marker'
    When call run_wait 'gone idle idle running present'
    The status should be success
    The contents of file "$COUNT.retry" should equal 'retry:9'
    The contents of file "$COUNT" should equal '5'
    The stderr should include 'native refresh error'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'charges the synchronous retry to the existing metadata budget'
    When call run_wait 'gone idle idle present' 8
    The path "$COUNT.diagnostics" should not be exist
    The status should be failure
    The stderr should include 'did not settle within 10s'
    The stdout should include 'retrying the pfSense package metadata refresh'
    The contents of file "$COUNT" should equal '3'
    The contents of file "$COUNT.retry" should equal 'retry:9'
  End

  It 'charges the metadata retry when the wall clock steps back'
    When call run_wait 'gone idle idle present' 8 -9
    The status should be failure
    The stderr should include 'did not settle within 10s'
    The stdout should include 'retrying the pfSense package metadata refresh'
    The contents of file "$COUNT" should equal '3'
  End

  run_without_local_clock() {
    mkdir "$WORK/bin"
    touch "$WORK/guest.key"
    printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/oras"
    printf '#!/bin/sh\nexit 1\n' > "$WORK/bin/python3"
    printf '#!/bin/sh\ntouch "$WORK/ssh-used"\nexit 1\n' > "$WORK/bin/ssh"
    chmod +x "$WORK/bin/oras" "$WORK/bin/python3" "$WORK/bin/ssh"
    PATH="$WORK/bin:$PATH" sh "$SCRIPT" --from 2.8 --ssh-key "$WORK/guest.key" --proxmox root@fixture
  }

  It 'rejects a missing monotonic clock before connecting to the KVM host'
    When call run_without_local_clock
    The status should be failure
    The stderr should include 'local Python 3.7+'
    The path "$WORK/ssh-used" should not be exist
  End

  run_without_local_timeout() {
    mkdir "$WORK/bin"
    touch "$WORK/guest.key"
    for tool in dirname grep head sed sh touch tr; do
      ln -s "$(command -v "$tool")" "$WORK/bin/$tool"
    done
    printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/oras"
    printf '#!/bin/sh\nprintf "123\\n"\n' > "$WORK/bin/python3"
    printf '#!/bin/sh\ntouch "$WORK/ssh-used"\nexit 1\n' > "$WORK/bin/ssh"
    chmod +x "$WORK/bin/oras" "$WORK/bin/python3" "$WORK/bin/ssh"
    PATH="$WORK/bin" sh "$SCRIPT" --from 2.8 --ssh-key "$WORK/guest.key" --proxmox root@fixture
  }

  It 'rejects a missing timeout before connecting to the KVM host'
    When call run_without_local_timeout
    The status should be failure
    The stderr should include 'local timeout or gtimeout'
    The path "$WORK/ssh-used" should not be exist
  End

  run_with_gtimeout_only() {
    mkdir "$WORK/bin"
    cat > "$WORK/bin/gtimeout" <<'GTO'
#!/bin/sh
printf '%s\n' "$*"
shift 3
exec "$@"
GTO
    printf '#!/bin/sh\nprintf "ssh invoked\\n"\n' > "$WORK/bin/ssh"
    chmod +x "$WORK/bin/gtimeout" "$WORK/bin/ssh"
    sh -c '
      set -eu
      die() { printf "%s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^ssh_guest() {/,/^}/p" "$1")"
      selector="$(sed -n "/^IMAGE_TIMEOUT_BIN=/{p;n;p;}" "$1")"
      PX_REMOTE=0 GUEST_PORT=2222 GUEST_KEY="$WORK/guest.key"
      PATH="$WORK/bin"
      eval "$selector"
      PFB_IMAGE_SSH_TIMEOUT=9 ssh_guest "/etc/rc.update_pkg_metadata now"
    ' _ "$SCRIPT"
  }

  It 'uses gtimeout for bounded guest SSH when it is the only timeout executable'
    When call run_with_gtimeout_only
    The status should be success
    The stdout should include '-k 5 9 ssh -p 2222'
    The stdout should include 'root@127.0.0.1 /etc/rc.update_pkg_metadata now'
    The stdout should include 'ssh invoked'
  End

  probe_line_count() {
    sh -c '
      eval "$(sed -n "/^# pfb_wait_pkg_metadata BEGIN/,/^# pfb_wait_pkg_metadata END/p" "$1")"
      printf "%s\n" "$PFB_METADATA_PROBE" | awk "END {print NR}"
    ' _ "$SCRIPT"
  }

  It 'keeps the single-quoted probe on one line for the guest login shell'
    When call probe_line_count
    The stdout should equal '1'
  End

  It 'waits through the gap between the stage-three upgrade and the boot refresh'
    When call run_wait 'running gone running present'
    The status should be success
    The contents of file "$COUNT" should equal '4'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'dies when the retried job exits without publishing a marker after boot'
    When call run_wait 'running idle running idle'
    The status should be failure
    The stderr should include 'pfSense_version.rc'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'dies when the job never stops running before the deadline'
    When call run_wait 'idle running'
    The status should be failure
    The stderr should include 'did not settle'
    The stdout should include 'waiting for the pfSense package metadata refresh'
    The contents of file "$COUNT.retry" should equal 'retry:10'
    The path "$COUNT.diagnostics" should not be exist
  End

  It 'dies when the first job never stops running before the deadline'
    When call run_wait 'running'
    The status should be failure
    The stderr should include 'did not settle'
    The stdout should include 'waiting for the pfSense package metadata refresh'
    The path "$COUNT.retry" should not be exist
  End

  It 'dies when the job never appears before the deadline'
    # A box where the metadata job never runs must not be handed to `pkg add`
    # or powered off silently: the wait ends by dying, never by returning.
    When call run_wait 'gone'
    The status should be failure
    The stderr should include 'did not settle'
    The stdout should include 'waiting for the pfSense package metadata refresh'
    The path "$COUNT.diagnostics" should not be exist
  End

  It 'reports bounded vendor diagnostics when the retried guest stays idle'
    When call run_wait 'idle'
    The status should be failure
    The stdout should include 'retrying the pfSense package metadata refresh'
    The stderr should include 'native refresh error'
    The stderr should include 'did not settle within 10s'
    The stderr should not include 'Illegal option'
    The contents of file "$COUNT.diagnostics" should equal 'diagnostics:30'
  End

  # Issue #4491: Netgate's server can refuse the guest's device ID. Nothing the
  # job can do settles the metadata then, so an unlicensed image goes on without it.
  REFUSED='10405 0fa8e7b4 device fingerprint not recognized'

  run_wait_refused() {
    TYPE="$1" _native_output="$2" run_wait "${3:-idle}"
  }

  It 'goes on without the marker when the server refuses a CE guest device ID'
    When call run_wait_refused ce "$REFUSED
pfSense-upgrade -uf exit: 1"
    The status should be success
    The stdout should include 'retrying the pfSense package metadata refresh'
    The stderr should include 'device fingerprint not recognized'
    The stderr should include 'continuing without the package metadata'
    # Found on the first idle probe after the retry, not at the deadline.
    The contents of file "$COUNT" should equal '2'
  End

  It 'goes on when the refused refresh was seen running first'
    When call run_wait_refused ce "$REFUSED
pfSense-upgrade -uf exit: 1" 'idle running idle'
    The status should be success
    The stdout should include 'retrying the pfSense package metadata refresh'
    The stderr should include 'continuing without the package metadata'
  End

  It 'still dies when the server refuses a Plus guest device ID'
    When call run_wait_refused plus "$REFUSED
pfSense-upgrade -uf exit: 1"
    The status should be failure
    The stdout should include 'retrying the pfSense package metadata refresh'
    The stderr should include 'did not settle within 10s'
    The stderr should not include 'continuing without the package metadata'
  End

  It 'still dies when a refused refresh was cut off before it finished'
    When call run_wait_refused ce "$REFUSED"
    The status should be failure
    The stdout should include 'retrying the pfSense package metadata refresh'
    The stderr should include 'did not settle within 10s'
    The stderr should not include 'continuing without the package metadata'
  End

  It 'still dies when the refresh succeeded despite the refusal text'
    When call run_wait_refused ce "$REFUSED
pfSense-upgrade -uf exit: 0"
    The status should be failure
    The stdout should include 'retrying the pfSense package metadata refresh'
    The stderr should include 'did not settle within 10s'
    The stderr should not include 'continuing without the package metadata'
  End

  It 'still dies when the refresh of a CE guest fails for another reason'
    When call run_wait_refused ce 'failed to fetch the repo data
pfSense-upgrade -uf exit: 1'
    The status should be failure
    The stdout should include 'retrying the pfSense package metadata refresh'
    The stderr should include 'did not settle within 10s'
    The stderr should not include 'continuing without the package metadata'
  End

  # run_wait_zero_interval — METADATA_INTERVAL=0 would leave the elapsed counter
  # pinned at 0 and the deadline unreachable, i.e. an unbounded wait. `timeout`
  # bounds the example so a regression fails the row instead of hanging the suite.
  run_wait_zero_interval() {
    timeout 10 sh -c '
      set -e
      log()  { printf "==> %s\n" "$*"; }
      die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^# pfb_wait_pkg_metadata BEGIN/,/^# pfb_wait_pkg_metadata END/p" "$1")"
      METADATA_INTERVAL=0
      sleep() { :; }
      ssh_guest() { printf "gone\r\n"; }
      pfb_wait_pkg_metadata 4
    ' _ "$SCRIPT"
  }

  # A non-numeric cap makes the `-ge` deadline test error on every iteration
  # (dash: "Illegal number"), so the loop never reaches its failure path — the
  # same unbounded-wait class as a zero interval, on the other variable.
  run_wait_bad_timeout() {
    timeout 10 sh -c '
      set -e
      log()  { printf "==> %s\n" "$*"; }
      die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^# pfb_wait_pkg_metadata BEGIN/,/^# pfb_wait_pkg_metadata END/p" "$1")"
      METADATA_INTERVAL=600 # the whole 600 s fallback in one sleep: two probes, not 601
      sleep() { :; }
      ssh_guest() { printf "gone\r\n"; }
      pfb_wait_pkg_metadata not-a-number
    ' _ "$SCRIPT"
  }

  # run_wait_counted TIMEOUT_ARG [INTERVAL] — same stub, but counting probes,
  # so the number before the wait dies directly reports both effective values:
  # probes = cap / interval + 1.
  run_wait_counted() {
    _arg="$1" _interval="${2:-5}" timeout 20 sh -c '
      set -e
      log()  { printf "==> %s\n" "$*"; }
      die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^# pfb_wait_pkg_metadata BEGIN/,/^# pfb_wait_pkg_metadata END/p" "$1")"
      METADATA_INTERVAL="$_interval"
      sleep() { :; }
      ssh_guest() {
        _n=$(cat "$COUNT"); _n=$((_n + 1)); printf "%s\n" "$_n" > "$COUNT"
        printf "gone\r\n"
      }
      pfb_wait_pkg_metadata "$_arg"
    ' _ "$SCRIPT"
  }

  # run_wait_interval_once INTERVAL — settle on probe two and record the one
  # effective sleep argument, so an overflow fallback is observable under dash.
  run_wait_interval_once() {
    _interval="$1" sh -c '
      set -e
      log()  { :; }
      die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^# pfb_wait_pkg_metadata BEGIN/,/^# pfb_wait_pkg_metadata END/p" "$1")"
      METADATA_INTERVAL="$_interval"
      sleep() { printf "%s\n" "$1" > "$SLEEP_ARG"; }
      ssh_guest() {
        _n=$(cat "$COUNT"); _n=$((_n + 1)); printf "%s\n" "$_n" > "$COUNT"
        if [ "$_n" -eq 1 ]; then printf "gone\r\n"; else printf "present\r\n"; fi
      }
      pfb_wait_pkg_metadata 20
    ' _ "$SCRIPT"
  }

  It 'falls back to the documented 600s cap when the timeout is unusable'
    # Pins the fallback VALUE, not just that something bounded happens: the message
    # names the cap, and with a 60s interval the wait keeps to it in 11 probes.
    When call run_wait_counted not-a-number 60
    The status should be failure
    The stderr should include 'did not settle within 600s'
    The contents of file "$COUNT" should equal '11'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'falls back when the metadata timeout exceeds shell integer range'
    When call run_wait_counted 99999999999999999999999999 60
    The status should be failure
    The stderr should include 'did not settle within 600s'
    The contents of file "$COUNT" should equal '11'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'treats a zero timeout as fail-on-first-probe, not as unusable'
    # Pins the -ge 0 boundary: 0 is a legitimate cap meaning "probe once, then
    # give up", so it must NOT be swept into the 600s fallback.
    When call run_wait_counted 0
    The status should be failure
    The stderr should include 'did not settle'
    The contents of file "$COUNT" should equal '1'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'falls back to the documented 5s interval when it has trailing whitespace'
    # With a 20s cap, interval 5 dies on probe 5; whitespace-bearing 7 dies on
    # probe 4. The count distinguishes strict decimal validation from test(1).
    When call run_wait_counted 20 '7 '
    The status should be failure
    The stderr should include 'did not settle'
    The contents of file "$COUNT" should equal '5'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'falls back when the metadata interval is zero-padded zero'
    When call run_wait_counted 20 00
    The status should be failure
    The stderr should include 'did not settle'
    The contents of file "$COUNT" should equal '5'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'falls back when the metadata interval has a leading zero'
    When call run_wait_interval_once 09
    The status should be success
    The contents of file "$SLEEP_ARG" should equal '5'
    The contents of file "$COUNT" should equal '2'
  End

  It 'falls back when the metadata interval exceeds shell integer range'
    When call run_wait_interval_once 99999999999999999999999999
    The status should be success
    The contents of file "$SLEEP_ARG" should equal '5'
    The contents of file "$COUNT" should equal '2'
  End

  It 'stays bounded when the timeout is not a number'
    When call run_wait_bad_timeout
    The status should be failure
    The stderr should include 'did not settle within 600s'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  It 'stays bounded when the poll interval is zero'
    When call run_wait_zero_interval
    The status should be failure
    The stderr should include 'did not settle'
    The stdout should include 'waiting for the pfSense package metadata refresh'
  End

  # run_ssh_wait — drive the REAL wait_guest_ssh with SSH answering
  # immediately, and record whether it waits for package metadata too.
  run_ssh_wait() {
    sh -c '
      set -e
      log()  { printf "==> %s\n" "$*"; }
      die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^# wait_guest_ssh BEGIN/,/^# wait_guest_ssh END/p" "$1")"
      sleep() { :; }
      ssh_guest() { :; }
      pfb_wait_pkg_metadata() { printf "metadata-waited\n"; }
      wait_guest_ssh 30
    ' _ "$SCRIPT"
  }

  # run_ssh_wait_counted TIMEOUT — keep SSH unreachable and count every probe.
  # The real outer timeout is only a salvage guard for an unbounded regression;
  # the crafted failure plus exact count are the behavioural oracle.
  run_ssh_wait_counted() {
    _timeout="$1" timeout 10 sh -c '
      set -e
      die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^# wait_guest_ssh BEGIN/,/^# wait_guest_ssh END/p" "$1")"
      REMOTE_DIR=/tmp
      sleep() { :; }
      ssh_guest() {
        # Builtins only: 121 probes must fit the cap on a busy machine.
        IFS= read -r _n < "$COUNT"; _n=$((_n + 1)); printf "%s\n" "$_n" > "$COUNT"
        return 1
      }
      pfb_wait_pkg_metadata() { printf "metadata-waited\n"; }
      wait_guest_ssh "$_timeout"
    ' _ "$SCRIPT"
    _status=$?
    if [ "$_status" -eq 124 ]; then
      printf 'stuck/environment: wait_guest_ssh exceeded salvage cap\n' >&2
      return 125
    fi
    return "$_status"
  }

  It 'falls back to the documented 600s SSH cap when timeout is nonnumeric'
    When call run_ssh_wait_counted not-a-number
    The status should be failure
    The stderr should include 'VM did not answer SSH within 600s'
    The contents of file "$COUNT" should equal '121'
    The output should not include 'metadata-waited'
  End

  It 'falls back to the documented 600s SSH cap when timeout has trailing whitespace'
    When call run_ssh_wait_counted '7 '
    The status should be failure
    The stderr should include 'VM did not answer SSH within 600s'
    The contents of file "$COUNT" should equal '121'
    The output should not include 'metadata-waited'
  End

  It 'falls back when the SSH timeout exceeds shell integer range'
    When call run_ssh_wait_counted 99999999999999999999999999
    The status should be failure
    The stderr should include 'VM did not answer SSH within 600s'
    The contents of file "$COUNT" should equal '121'
    The output should not include 'metadata-waited'
  End

  It 'treats a zero SSH timeout as fail-on-first-probe'
    When call run_ssh_wait_counted 0
    The status should be failure
    The stderr should include 'VM did not answer SSH within 0s'
    The contents of file "$COUNT" should equal '1'
    The output should not include 'metadata-waited'
  End

  It 'honours a positive decimal SSH timeout'
    When call run_ssh_wait_counted 10
    The status should be failure
    The stderr should include 'VM did not answer SSH within 10s'
    The contents of file "$COUNT" should equal '3'
    The output should not include 'metadata-waited'
  End

  It 'waits for package metadata before any caller reads pkg state'
    When call run_ssh_wait
    The status should be success
    The output should include 'metadata-waited'
  End

  # The OS-upgrade path never calls wait_guest_ssh: after pfSense-upgrade reboots
  # the box it polls /etc/version itself and breaks the moment the version
  # differs. /etc/version is written by the installer BEFORE
  # rc.update_pkg_metadata runs, so that poll answers while pkg's effective ABI
  # is still being rewritten -- and everything after it reads or writes the pkg
  # database (dependency reconcile, health gate) and then powers the disk off for
  # export. It needs the same settle gate (issue #2458).
  #
  # run_upgraded_wait VERSIONS — drive pfb_wait_upgraded_box with a stub guest
  # answering the space-separated VERSIONS in order, repeating the last forever.
  run_upgraded_wait() {
    _words="$1" sh -c '
      set -e
      log()  { printf "==> %s\n" "$*"; }
      die()  { printf "ERROR: %s\n" "$*" >&2; exit 1; }
      eval "$(sed -n "/^# pfb_wait_upgraded_box BEGIN/,/^# pfb_wait_upgraded_box END/p" "$1")"
      UPGRADE_TIMEOUT=45
      sleep() { :; }
      pfb_wait_pkg_metadata() { printf "metadata-waited\n"; }
      ssh_guest() {
        _n=$(cat "$COUNT"); _n=$((_n + 1)); printf "%s\n" "$_n" > "$COUNT"
        _i=0
        _pick=
        for _w in $_words; do
          _i=$((_i + 1))
          if [ -z "$_pick" ] && [ "$_i" -ge "$_n" ]; then
            _pick=$_w
          fi
        done
        [ -n "$_pick" ] || _pick=$_w
        printf "%s\r\n" "$_pick"
      }
      pfb_wait_upgraded_box 2.8.0-RELEASE /tmp/upgrade.log
      printf "NEW_VER=%s\n" "$NEW_VER"
    ' _ "$SCRIPT"
  }

  It 'waits for package metadata after the upgraded box reports its new version'
    When call run_upgraded_wait '2.8.0-RELEASE 2.8.0-RELEASE 2.9.0-RELEASE'
    The status should be success
    The output should include 'NEW_VER=2.9.0-RELEASE'
    The output should include 'metadata-waited'
  End

  It 'dies when the upgraded box never reports a new version'
    When call run_upgraded_wait '2.8.0-RELEASE'
    The status should be failure
    The stderr should include 'version did not change'
    The output should not include 'metadata-waited'
  End
End
