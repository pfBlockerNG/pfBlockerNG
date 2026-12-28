#shellcheck shell=sh disable=SC2016,SC2034,SC2154,SC2329
#
# A script that is started takes its fixed paths and tools from itself. A variable of the same name in the shell that starts it
# changes nothing (#6237). Each example starts a copy of the script whose fixed paths are folders of the test, with the variables
# set to other folders and programs of the test, so nothing outside the test is read, written or run.

Describe 'pfblockerng.sh sets its fixed paths itself (#6237)'
  # ${box}: where the fixed paths of the copy are. ${other}: where the variables of the calling shell point.
  setup() {
    box="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbfixed.XXXXXX")"
    other="${box}/other"
    mkdir -p "${box}/var/db/rrd" "${box}/var/unbound" "${box}/var/log/pfblockerng" "${box}/etc" "${box}/pkg" "${other}/chroot" "${other}/pkg"
    echo 'FIXED' > "${box}/pkg/pfb_unbound.py"
    echo 'OTHER' > "${other}/pkg/pfb_unbound.py"
    pfb_script_with "${PFB_PKGDIR}/pfblockerng.sh" "${box}/pfblockerng.sh" \
      '/var/' "${box}/var/" '/usr/local/etc/' "${box}/etc/" '/usr/local/pkg/pfblockerng' "${box}/pkg" "$@"
  }
  cleanup() { rm -rf "${box}"; }
  After 'cleanup'

  # Start the copy in a shell that has a variable for every one of them.
  start() {
    env -u PFB_SOURCED PFB_REENTRY_TIMEOUT=600 PFB_IP_PLACEHOLDER=127.1.7.7 \
      pfbchroot="${other}/chroot" pfbpkgdir="${other}/pkg" pfbdb="${other}/db" dnsblarchive="${other}/archive.tar" \
      pathtar="${other}/tar" errorlog="${other}/error.log" pfbowner=54321 pfbunbound=54322 pfbgroup=54323 \
      sh "${box}/pfblockerng.sh" "$@" 2>/dev/null
  }

  # The copy prints the values its functions get, in place of running a command.
  values() {
    setup '[ -n "${PFB_SOURCED:-}" ] && [ "${0##*/}" != pfblockerng.sh ] && return 0 2>/dev/null' \
      'for _v in pfbchroot pfbpkgdir pfbdb dnsblarchive pathtar errorlog pfbowner pfbunbound pfbgroup; do eval "echo \"\${_v}=\${${_v}}\""; done; exit 0'
    start none | sed "s|${box}|BOX|"
  }

  It 'gives its functions the fixed values'
    When call values
    The output should equal 'pfbchroot=BOX/var/unbound
pfbpkgdir=BOX/pkg
pfbdb=BOX/var/db/pfblockerng/
dnsblarchive=BOX/etc/pfb_dnsbl_cache.tar
pathtar=/usr/bin/tar
errorlog=BOX/var/log/pfblockerng/error.log
pfbowner=0
pfbunbound=unbound
pfbgroup=unbound'
  End

  staged() {
    setup
    start dnsbl_cache stage
    echo "status:$?"
    cat "${box}/var/unbound/pfb_unbound.py"
    ls -A "${other}/chroot"
  }

  It 'puts the DNSBL files in the folder of the Resolver'
    When call staged
    The output should equal 'status:0
FIXED'
  End

  # A run removes its own temporary folder at the end, and only that one.
  removed() {
    setup
    mkdir "${other}/kept"
    env -u PFB_SOURCED tmpdir="${other}/kept" PFB_REENTRY_TIMEOUT=600 PFB_IP_PLACEHOLDER=127.1.7.7 \
      sh "${box}/pfblockerng.sh" none >/dev/null 2>&1
    ls "${other}"
  }

  It 'removes no folder that a variable of the calling shell names'
    When call removed
    The output should include 'kept'
  End

  temporary() {
    setup '[ -n "${PFB_SOURCED:-}" ] && [ "${0##*/}" != pfblockerng.sh ] && return 0 2>/dev/null' \
      'pfb_ensure_tmpdir; [ -d "${tmpdir}" ] && echo made; rm -rf "${tmpdir:?}"; exit 0'
    env -u PFB_SOURCED pfb_tmpdir_ready=1 TMPDIR="${box}" PFB_REENTRY_TIMEOUT=600 PFB_IP_PLACEHOLDER=127.1.7.7 \
      sh "${box}/pfblockerng.sh" none 2>/dev/null
  }

  It 'makes its temporary folder whatever the calling shell holds'
    When call temporary
    The output should equal 'made'
  End
End
