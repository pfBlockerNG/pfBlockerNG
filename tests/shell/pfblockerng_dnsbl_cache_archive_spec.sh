#shellcheck shell=sh
# shellcheck disable=SC2329  # the stand-ins are invoked by the sourced dnsbl_cache()
# pfblockerng.sh dnsbl_cache save and restore: what the RAM-disk archive takes, and what the caller is told.
#
# The module refuses every list when one file the manifest names is missing. So a save that cannot take something in use
# writes no archive. The last good one stays for the next boot, as .old: that name tells the next Update to save again.

Describe 'pfblockerng.sh dnsbl_cache archive (RAM disk)'
  BeforeAll 'pfb_source'

  USED='pfb_py_raw.0123456789abcdef0123456789abcdef'
  UNUSED='pfb_py_raw.fedcba9876543210fedcba9876543210'

  # Root is this user here. The published lists are in ${USED}.
  # shellcheck disable=SC2034  # read by the sourced dnsbl_cache()
  setup_archive() {
    sandbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbar.XXXXXX")"
    pfbchroot="${sandbox}/chroot"
    pfbpkgdir="${sandbox}/pkg"
    pfbdb="${sandbox}/db"
    dnsblarchive="${sandbox}/etc/pfb_dnsbl_cache.tar"
    errorlog="${sandbox}/error.log"
    pathtar='/usr/bin/tar'
    pfbowner="$(id -u)"
    pfbgroup="$(id -gn)"
    pfbunbound="$(( $(id -u) + 1 ))"
    mkdir -p "${pfbpkgdir}" "${pfbdb}" "${sandbox}/etc" "${sandbox}/outside" "${pfbchroot}/${USED}"
    echo 'PY-CODE-v1' > "${pfbpkgdir}/pfb_unbound.py"
    echo 'listed.example' > "${pfbchroot}/${USED}/feed.raw"
    echo "{\"feeds\":[{\"raw\":\"${USED}/feed.raw\"}]}" > "${pfbchroot}/pfb_py_sources.json"
    echo 'SETTINGS' > "${pfbchroot}/pfb_unbound.ini"
    true > "${errorlog}"
    chown() { :; }
    chgrp() { :; }
  }

  # A folder of this user counts as another user's. Files are not affected.
  other_owner_of() {
    other="$1"
    find() {
      case "$*" in "${pfbchroot}/${other} "*"-type d"*) return 0 ;; *) command find "$@" ;; esac
    }
  }

  members() {
    "${pathtar}" -tf "${dnsblarchive}.zst" 2>/dev/null | sed -e "s#^${sandbox}/##" -e 's#/$##' | LC_ALL=C sort
  }

  # Every file with the archive's name: a new archive, or the last good one of the test.
  archives() {
    _found=''
    for _e in "${dnsblarchive}".*; do
      [ -f "${_e}" ] || continue
      if grep -qx 'LAST-GOOD' "${_e}"; then _found="${_found} ${_e##*.}=last"; else _found="${_found} ${_e##*.}=new"; fi
    done
    echo "archive:${_found# }"
  }

  save_and_tell() {
    dnsbl_cache save 2>/dev/null >/dev/null
    echo "status:$?"
    unset -f find 2>/dev/null
    archives
    echo "log:$(sed "s#${sandbox}/##g" "${errorlog}")"
  }

  other_kinds() (
    setup_archive
    ln -s "${sandbox}/outside" "${pfbchroot}/pfb_py_link"
    ln -s "${sandbox}/nowhere" "${pfbchroot}/pfb_py_dangling"
    mkfifo "${pfbchroot}/pfb_py_pipe"
    echo 'TWO' > "${sandbox}/outside/two"
    ln "${sandbox}/outside/two" "${pfbchroot}/pfb_unbound.two"
    mkdir "${pfbchroot}/${UNUSED}"
    echo 'gone.example' > "${pfbchroot}/${UNUSED}/feed.raw"
    other_owner_of "${UNUSED}"
    echo 'COUNT' > "${pfbchroot}/pfb_py_count"
    echo 'ORIG' > "${pfbdb}/top-1m.csv.zip.orig"
    ln -s "${sandbox}/outside/two" "${pfbdb}/top-1m.csv.zip.md5"
    save_and_tell
    members
    rm -rf "${sandbox}"
  )

  It "save takes regular files with one name and root's folders, and leaves the rest out without a word"
    When call other_kinds
    The output should equal "status:0
archive:zst=new
log:
chroot/pfb_py_count
chroot/${USED}
chroot/${USED}/feed.raw
chroot/pfb_py_sources.json
chroot/pfb_unbound.ini
db/top-1m.csv.zip.orig"
  End

  # A list that is held back is the file of the publication before, under a second name.
  held_list() (
    setup_archive
    ln "${pfbchroot}/${USED}/feed.raw" "${sandbox}/outside/held"
    save_and_tell
    members
    rm -rf "${sandbox}"
  )

  It "save takes a list in root's folder that has a second name"
    When call held_list
    The output should equal "status:0
archive:zst=new
log:
chroot/${USED}
chroot/${USED}/feed.raw
chroot/pfb_py_sources.json
chroot/pfb_unbound.ini"
  End

  # $1: owner (the folder is another user's) or link; $2: the archive there is, or none; $3: how the manifest writes a slash.
  folder_in_use() (
    setup_archive
    [ "$2" = none ] || echo 'LAST-GOOD' > "${dnsblarchive}.$2"
    [ "$3" = plain ] || echo "{\"feeds\":[{\"raw\":\"${USED}\\/feed.raw\"}]}" > "${pfbchroot}/pfb_py_sources.json"
    if [ "$1" = link ]; then
      mv "${pfbchroot}/${USED}" "${sandbox}/outside/lists"
      ln -s "${sandbox}/outside/lists" "${pfbchroot}/${USED}"
    else
      other_owner_of "${USED}"
    fi
    save_and_tell
    rm -rf "${sandbox}"
  )

  Describe "a folder the manifest names that is not root's"
    Parameters
      owner zst  plain   old=last
      link  zst  plain   old=last
      owner zst  escaped old=last
      owner bz2  plain   old=last
      owner old  plain   old=last
      owner none plain   ''
    End

    It "save writes no archive, keeps the last good one as .old and names the folder ($1, $2, $3)"
      When call folder_in_use "$1" "$2" "$3"
      The output should equal "status:1
archive:$4
log:The DNSBL archive for the RAM disk was not written: chroot/${USED} is in use and cannot be saved"
    End
  End

  save_after_the_cause() (
    setup_archive
    echo 'LAST-GOOD' > "${dnsblarchive}.zst"
    other_owner_of "${USED}"
    save_and_tell | head -2
    unset -f find
    save_and_tell
    members
    rm -rf "${sandbox}"
  )

  It "the next save writes a new archive once the folder is root's again, and retires the .old one"
    When call save_after_the_cause
    The output should equal "status:1
archive:old=last
status:0
archive:zst=new
log:The DNSBL archive for the RAM disk was not written: chroot/${USED} is in use and cannot be saved
chroot/${USED}
chroot/${USED}/feed.raw
chroot/pfb_py_sources.json
chroot/pfb_unbound.ini"
  End

  # The settings, the manifest and TOP1M get one name of root's first, as before each start of the Resolver.
  data_file_with_second_name() (
    setup_archive
    ln "${pfbchroot}/pfb_unbound.ini" "${pfbchroot}/pfb_unbound.second"
    save_and_tell
    members
    find "${pfbchroot}/pfb_unbound.ini" -links 1 -exec grep "" {} +
    rm -rf "${sandbox}"
  )

  It "save takes the settings when they had a second name"
    When call data_file_with_second_name
    The output should equal "status:0
archive:zst=new
log:
chroot/${USED}
chroot/${USED}/feed.raw
chroot/pfb_py_sources.json
chroot/pfb_unbound.ini
chroot/pfb_unbound.second
SETTINGS"
  End

  data_file_not_copied() (
    setup_archive
    echo 'LAST-GOOD' > "${dnsblarchive}.zst"
    ln "${pfbchroot}/pfb_unbound.ini" "${sandbox}/outside/second"
    chgrp() { return 1; }
    save_and_tell
    rm -rf "${sandbox}"
  )

  It "save writes no archive without the settings when they keep a second name"
    When call data_file_not_copied
    The output should equal 'status:1
archive:old=last
log:The DNSBL archive for the RAM disk was not written: chroot/pfb_unbound.ini is in use and cannot be saved'
  End

  # A file that is neither root's nor the module's is removed, as before each start. The last good archive has a usable one.
  data_file_of_another() (
    setup_archive
    echo 'LAST-GOOD' > "${dnsblarchive}.zst"
    ln "${pfbchroot}/pfb_unbound.ini" "${sandbox}/outside/second"
    chmod 0600 "${pfbchroot}/pfb_unbound.ini"
    save_and_tell
    echo "removed:$([ -e "${pfbchroot}/pfb_unbound.ini" ] || echo yes)"
    rm -rf "${sandbox}"
  )

  It "save writes no archive without the settings when they had to be removed"
    When call data_file_of_another
    The output should equal 'status:1
archive:old=last
log:The DNSBL archive for the RAM disk was not written: chroot/pfb_unbound.ini is in use and cannot be saved
removed:yes'
  End

  files_and_times() { find "${pfbchroot}" -printf '%P %i %T@ %C@ %n\n' | LC_ALL=C sort; }

  save_changes_nothing() (
    setup_archive
    _before="$(files_and_times)"
    dnsbl_cache save 2>/dev/null
    echo "status:$?"
    if [ "$(files_and_times)" = "${_before}" ]; then echo 'folder:unchanged'; else files_and_times; fi
    rm -rf "${sandbox}"
  )

  It "save writes nothing in the Resolver's folder when its files are in order"
    When call save_changes_nothing
    The output should equal 'status:0
folder:unchanged'
  End

  # $1: what fails while an archive is restored: tar, copy (a shipped file), nothing, or none (there is no archive).
  restore_and_tell() (
    setup_archive
    [ "$1" = none ] || dnsbl_cache save 2>/dev/null
    rm -rf "${pfbchroot}"
    case "$1" in
      tar)
        printf '%s\n' '#!/bin/sh' '/usr/bin/tar "$@"' 'exit 1' > "${sandbox}/tar"
        command chmod +x "${sandbox}/tar"
        pathtar="${sandbox}/tar"
        ;;
      copy) cat() { case "$1" in */pfb_unbound.py) return 1 ;; *) command cat "$@" ;; esac; } ;;
    esac
    dnsbl_cache restore 2>/dev/null >/dev/null
    echo "status:$?"
    unset -f cat 2>/dev/null
    echo "settings:$(cat "${pfbchroot}/pfb_unbound.ini" 2>/dev/null)"
    echo "code:$(cat "${pfbchroot}/pfb_unbound.py" 2>/dev/null)"
    echo "log:$(cat "${errorlog}")"
    rm -rf "${sandbox}"
  )

  Describe 'a restore'
    Parameters
      tar     1 SETTINGS PY-CODE-v1 'Not all DNSBL files could be restored to the RAM disk'
      copy    1 SETTINGS ''         'Not all DNSBL files could be restored to the RAM disk'
      nothing 0 SETTINGS PY-CODE-v1 ''
      none    0 ''       PY-CODE-v1 ''
    End

    It "restores what it can and reports a failure ($1 fails)"
      When call restore_and_tell "$1"
      The output should equal "status:$2
settings:$3
code:$4
log:$5"
    End
  End

  # $1: what has the name of the log folder at the boot: nothing, folder, file or link; $2: whether tar works.
  restore_and_log_folder() (
    setup_archive
    dnsbl_cache save 2>/dev/null
    _logs="${sandbox}/log"
    # shellcheck disable=SC2034  # read by the sourced dnsbl_cache()
    errorlog="${_logs}/error.log"
    case "$1" in
      folder) mkdir "${_logs}"; chmod 0750 "${_logs}" ;;
      file) echo 'FILE' > "${_logs}" ;;
      link) ln -s "${sandbox}/nowhere" "${_logs}" ;;
    esac
    if [ "$2" = fails ]; then
      printf '%s\n' '#!/bin/sh' 'exit 1' > "${sandbox}/tar"
      chmod +x "${sandbox}/tar"
      # shellcheck disable=SC2030,SC2031  # each example has its own
      pathtar="${sandbox}/tar"
    fi
    umask 077
    dnsbl_cache restore 2>/dev/null >/dev/null
    echo "status:$?"
    if [ -L "${_logs}" ]; then echo 'a link'
    elif [ -d "${_logs}" ]; then echo "a folder $(stat -c '%a' "${_logs}"):$(cat "${errorlog}")"
    elif [ -f "${_logs}" ]; then echo "a file:$(cat "${_logs}")"
    else echo 'nothing'
    fi
    if [ -e "${sandbox}/nowhere" ]; then echo 'made where the link points'; fi
    rm -rf "${sandbox}"
  )

  # On a RAM disk the restore runs before anything has made the log folder. A folder of root's, mode 0755, is what
  # pfb_log_folder_reset() makes and accepts.
  Describe 'the log folder at the boot'
    Parameters
      nothing fails 1 'a folder 755:Not all DNSBL files could be restored to the RAM disk'
      nothing works 0 nothing
      folder  fails 1 'a folder 750:Not all DNSBL files could be restored to the RAM disk'
      file    fails 1 'a file:FILE'
      link    fails 1 'a link'
    End

    It "is made only for a line, and only when nothing has its name ($1, tar $2)"
      When call restore_and_log_folder "$1" "$2"
      The output should equal "status:$3
$4"
    End
  End

  # An archive of an earlier version can hold any kind of name.
  earlier_archive() (
    setup_archive
    ln -s "${sandbox}/outside" "${pfbchroot}/pfb_py_link"
    ln "${pfbchroot}/pfb_unbound.ini" "${pfbchroot}/pfb_unbound.second"
    if [ "$1" = bz2 ]; then
      /usr/bin/tar -Pjcf "${dnsblarchive}.bz2" "${pfbchroot}"/pfb_* 2>/dev/null
    else
      /usr/bin/tar -Pcf "${dnsblarchive}.zst" --zstd "${pfbchroot}"/pfb_* 2>/dev/null
    fi
    rm -rf "${pfbchroot}"
    dnsbl_cache restore 2>/dev/null
    echo "status:$?"
    cat "${pfbchroot}/pfb_unbound.ini" "${pfbchroot}/${USED}/feed.raw"
    rm -rf "${sandbox}"
  )

  Describe 'an archive of an earlier version'
    Parameters:value zst bz2

    It "is restored ($1)"
      When call earlier_archive "$1"
      The output should equal 'status:0
SETTINGS
listed.example'
    End
  End

  # $1: verb; $2: folder. The script itself, as PHP and the boot run it.
  script_status() {
    env -u PFB_SOURCED pfbchroot="$2" pfbpkgdir="${pfbpkgdir}" pfbowner="$(( $(id -u) + 1 ))" pfbunbound="$(id -u)" \
      sh "${PFB_PKGDIR}/pfblockerng.sh" dnsbl_cache "$1" >/dev/null 2>&1
    echo "status:$?"
    rm -rf "${sandbox}"
  }

  It "the script exits with 1 when save writes no archive"
    setup_archive
    When call script_status save "${pfbchroot}"
    The output should equal 'status:1'
  End

  It "the script exits with 1 when a restore cannot put the files in place"
    setup_archive
    echo 'FILE' > "${sandbox}/file"
    When call script_status restore "${sandbox}/file/chroot"
    The output should equal 'status:1'
  End
End
