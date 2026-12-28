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
    mkdir -p "${box}/var/unbound" "${box}/etc" "${box}/pkg" "${other}/chroot" "${other}/pkg" "${other}/db"
    echo 'FIXED' > "${box}/pkg/pfb_core_include.inc"
    echo 'OTHER' > "${other}/pkg/pfb_core_include.inc"
    echo 'KEPT' > "${other}/db/geoip.txt"
    pfb_script_with "${PFB_PKGDIR}/pfblockerng.sh" "${box}/pfblockerng.sh" \
      '/var/' "${box}/var/" '/usr/local/etc/' "${box}/etc/" '/usr/local/pkg/pfblockerng' "${box}/pkg" "$@"
  }
  cleanup() { rm -rf "${box}"; }
  After 'cleanup'

  # Start the copy in a shell that has a variable for every one of them.
  start() {
    env -u PFB_SOURCED PFB_REENTRY_TIMEOUT=600 \
      pfbchroot="${other}/chroot" pfbpkgdir="${other}/pkg" dnsblarchive="${other}/archive.tar" \
      pathtar="${other}/tar" errorlog="${other}/error.log" pfbmount="${other}/mount" pfbumount="${other}/umount" \
      pfbpkgdb="${other}/db" pfboutpostdir="${other}/outpost" pfbowner="$(id -u)" pfbcoretree="${other}/db/" \
      sh "${box}/pfblockerng.sh" "$@" 2>/dev/null
  }

  # The copy prints the values its functions get, in place of running a command.
  values() {
    setup '[ -n "${PFB_SOURCED:-}" ] && return 0 2>/dev/null' \
      'for _v in pfbchroot pfbpkgdir dnsblarchive pathtar errorlog pfbmount pfbumount pfbpkgdb pfboutpostdir pfbowner pfbcoretree; do eval "echo \"\${_v}=\${${_v}}\""; done; exit 0'
    start none | sed "s|${box}|BOX|"
  }

  It 'gives its functions the fixed values'
    When call values
    The output should equal 'pfbchroot=BOX/var/unbound
pfbpkgdir=BOX/pkg
dnsblarchive=BOX/etc/pfb_dnsbl_cache.tar
pathtar=/usr/bin/tar
errorlog=BOX/var/log/pfblockerng/error.log
pfbmount=/sbin/mount
pfbumount=/sbin/umount
pfbpkgdb=BOX/var/db/pfblockerng
pfboutpostdir=BOX/var/db/pfb_outpost
pfbowner=0
pfbcoretree=BOX/var/db/pfblockerng/'
  End

  staged() {
    setup
    start dnsbl_cache stage
    echo "status:$?"
    cat "${box}/var/unbound/pfb_core_include.inc"
    ls -A "${other}/chroot"
  }

  It 'puts the hook in the folder of the Resolver'
    When call staged
    The output should equal 'status:0
FIXED'
  End

  retired() {
    setup
    start pkgdb_retire
    echo "status:$?"
    cat "${other}/db/geoip.txt"
  }

  It 'removes nothing in a folder that a variable names'
    When call retired
    The output should equal 'status:0
KEPT'
  End
End
