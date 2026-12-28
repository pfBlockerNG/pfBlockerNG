#shellcheck shell=sh
# shellcheck disable=SC2030,SC2031,SC2329  # each example is its own subshell; the stand-ins are invoked by the sourced dnsbl_cache()
# pfblockerng.sh dnsbl_cache: the folders the mounts of the Resolver go on are real folders of root's, at their own places.
#
# Root is this user here. A folder is mounted when its device is not the one of the folder it is in: a stand-in for stat gives
# the folders in ${mounts}, and what is below them, a device of their own.

Describe 'pfblockerng.sh dnsbl_cache makes the folders for the mounts'
  BeforeAll 'pfb_source'

  FOLDERS='usr usr/local usr/local/bin usr/local/lib usr/local/share usr/local/share/GeoIP var var/log var/log/pfblockerng lib dev'

  # shellcheck disable=SC2034  # read by the sourced dnsbl_cache()
  setup_mounts() {
    umask 022
    sandbox="$(cd "$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbmt.XXXXXX")" && pwd -P)"
    pfbchroot="${sandbox}/chroot"
    pfbpkgdir="${sandbox}/pkg"
    pfbdb="${sandbox}/db"
    dnsblarchive="${sandbox}/pfb_dnsbl_cache.tar"
    pfbowner="$(id -u)"
    errorlog="${sandbox}/error.log"
    mounts=''
    mkdir -p "${pfbchroot}" "${pfbpkgdir}" "${sandbox}/outside"
    # chown by name is about the folder of the Resolver itself, which needs the group of a real box.
    chown() {
      [ "$(last_of "$@")" = . ] || return 0
      pwd -P >> "${sandbox}/taken-over"
      command chown "$@"
    }
  }

  last_of() { shift "$(( $# - 1 ))"; echo "$1"; }

  stat() {
    if [ "$1 $2" = '-c %d' ]; then
      for _m in ${mounts}; do
        case "${3%/.}" in "${_m}"|"${_m}"/*) echo "99${#_m}"; return ;; esac
      done
    fi
    command stat "$@"
  }

  # Each folder that is a real one, of this user, and closed to others.
  good_folders() {
    for _g in ${FOLDERS}; do
      if [ -n "$(command find "${pfbchroot}/${_g}" -prune -type d -perm 0755 -user "$(id -u)" 2>/dev/null)" ]; then
        printf '%s\n' "${_g}"
      fi
    done
  }

  all_good() {
    if [ "$(good_folders | paste -sd' ' -)" = "${FOLDERS}" ]; then echo 'all folders'; else echo 'only:'; good_folders; fi
  }

  leftovers() { echo "leftovers:$(find "${pfbchroot}" -mindepth 1 -maxdepth 1 -name '.*' | wc -l | tr -d ' ')"; }

  # Inode, mode, owner and the time of the last change of each folder.
  state() { for _g in ${FOLDERS}; do command stat -c '%i %a %u %z %n' "${pfbchroot}/${_g}" 2>/dev/null; done; }

  run() { dnsbl_cache "$1" >/dev/null 2>&1; echo "status:$?"; }

  # What is at the name $2 before the verb $1 runs: $3.
  at_the_name() (
    setup_mounts
    mkdir -p "${pfbchroot}/${2%/*}"
    [ "${2}" = "${2#*/}" ] && rmdir "${pfbchroot}/${2}"
    case "$3" in
      link) ln -s "${sandbox}/outside" "${pfbchroot}/$2" ;;
      dangling) ln -s "${sandbox}/none" "${pfbchroot}/$2" ;;
      file) echo 'CONTENT' > "${pfbchroot}/$2" ;;
    esac
    run "$1"
    all_good
    echo "outside:$(ls -A "${sandbox}/outside" | wc -l | tr -d ' ') none:$([ -e "${sandbox}/none" ] && echo made)"
    leftovers
    grep -c "/$2 " "${errorlog}"
    rm -rf "${sandbox}"
  )

  Describe 'something else has the name of a folder'
    Parameters
      stage  var                   link
      stage  dev                   link
      stage  dev                   file
      stage  usr/local/share       link
      stage  usr/local/share/GeoIP link
      mounts usr                   link
      mounts usr/local             file
      mounts usr/local/bin         link
      mounts usr/local/lib         link
      mounts lib                   link
      mounts lib                   file
      mounts dev                   dangling
      mounts var/log/pfblockerng   link
    End

    It "$1 puts a folder at $2 in place of a $3, and leaves alone what it points to"
      When call at_the_name "$1" "$2" "$3"
      The output should equal 'status:0
all folders
outside:0 none:
leftovers:0
1'
    End
  End

  # The Resolver does not start without the mounts on these. A mount can be behind a link here, and only "mounts" is followed
  # by new ones. $1: a name, $2: what is there. Every other verb runs, then "mounts".
  left_alone() (
    setup_mounts
    case "$1" in */*) mkdir -p "${pfbchroot}/${1%/*}" ;; esac
    if [ "$2" = link ]; then ln -s "${sandbox}/outside" "${pfbchroot}/$1"; else echo 'CONTENT' > "${pfbchroot}/$1"; fi
    before="$(command stat -c '%i %F' "${pfbchroot}/$1")"
    run stage
    grep -c "${pfbchroot}/$1 " "${errorlog}"
    wc -l < "${errorlog}" | tr -d ' '
    for _v in own teardown save restore remove; do dnsbl_cache "${_v}" >/dev/null 2>&1; done
    [ "$(command stat -c '%i %F' "${pfbchroot}/$1")" = "${before}" ] && echo 'left as it is'
    echo "outside:$(ls -A "${sandbox}/outside" | wc -l | tr -d ' ')"
    good_folders | grep -v '^usr\|^lib' | paste -sd' ' -
    run mounts
    all_good
    rm -rf "${sandbox}"
  )

  Describe 'no folder has a name the Resolver cannot start without'
    Parameters
      usr           link
      usr/local     link
      usr/local/bin link
      usr/local/lib link
      lib           link
      usr           file
      lib           file
    End

    It "only mounts replaces the $2 at $1, stage leaves it and says so"
      When call left_alone "$1" "$2"
      The output should equal 'status:1
1
1
left as it is
outside:0
var var/log var/log/pfblockerng dev
status:0
all folders'
    End
  End

  # The first step fails for a moment, for example on a full disk. The mounts were then made through the link.
  stage_after_failed_mounts() (
    setup_mounts
    ln -s "${sandbox}/outside" "${pfbchroot}/lib"
    mkdir() { [ "$(last_of "$@")" != "${pfbchroot}/lib" ] && command mkdir "$@"; }
    run mounts
    unset -f mkdir
    run stage
    [ -L "${pfbchroot}/lib" ] && echo 'the link stays'
    rm -rf "${sandbox}"
  )

  It 'stage keeps a link the mounts step could not replace'
    When call stage_after_failed_mounts
    The output should equal 'status:1
status:1
the link stays'
  End

  # $1: the verb. At the boot of a RAM disk restore finds nothing at all.
  empty_chroot() (
    setup_mounts
    rmdir "${pfbchroot}"
    run "$1"
    all_good
    find "${pfbchroot}" -prune -perm 1775 | wc -l | tr -d ' '
    [ -e "${errorlog}" ] || echo 'nothing logged'
    rm -rf "${sandbox}"
  )

  Describe 'nothing is there'
    Parameters:value mounts stage restore

    It "$1 makes the folder of the Resolver and all folders in it"
      When call empty_chroot "$1"
      The output should equal 'status:0
all folders
1
nothing logged'
    End
  End

  # $1: the folder with the mode or the owner of $2.
  other_owner() (
    setup_mounts
    run mounts >/dev/null
    echo 'KEPT' > "${pfbchroot}/usr/local/lib/kept"
    echo 'KEPT' > "${pfbchroot}/var/kept"
    if [ "$2" = mode ]; then
      chmod 0777 "${pfbchroot}/$1"
    else
      chmod 0700 "${pfbchroot}/$1"
      # Another owner's until chown was called in the folder.
      foreign="${pfbchroot}/$1"
      find() {
        if [ "$1" = "${foreign}" ] && ! grep -qxF "${foreign}" "${sandbox}/taken-over" 2>/dev/null; then return 0; fi
        command find "$@"
      }
    fi
    inode="$(ls -di "${pfbchroot}/$1")"
    run stage
    all_good
    [ "$(ls -di "${pfbchroot}/$1")" = "${inode}" ] && echo 'the same folder'
    cat "${pfbchroot}/usr/local/lib/kept" "${pfbchroot}/var/kept"
    sed "s#${pfbchroot}/##" "${sandbox}/taken-over"
    rm -rf "${sandbox}"
  )

  Describe "a folder that is not root's alone"
    Parameters
      usr           owner
      usr/local/lib owner
      var           mode
    End

    It "stage takes over $1 ($2) where it is, with what is in it"
      When call other_owner "$1" "$2"
      The output should equal "status:0
all folders
the same folder
KEPT
KEPT
$1"
    End
  End

  # A mount shows the folder of the host, whatever its owner and mode are. $1: "linked" when a parent of the chroot is a link.
  mounted() (
    setup_mounts
    if [ "$1" = linked ]; then
      mkdir "${sandbox}/real"
      ln -s "${sandbox}/real" "${sandbox}/linked"
      pfbchroot="${sandbox}/linked/chroot"
    fi
    run mounts >/dev/null
    chmod 0777 "${pfbchroot}/var/log/pfblockerng" "${pfbchroot}/lib"
    mounts="${pfbchroot}/var/log/pfblockerng"
    run stage
    command find "${pfbchroot}/var/log/pfblockerng" -prune -perm 0777 | wc -l | tr -d ' '
    sed 's#.*/chroot/##' "${sandbox}/taken-over"
    rm -rf "${sandbox}"
  )

  Describe 'a mounted folder'
    Parameters
      plain
      linked
    End

    It "stage changes no folder of the host through a mount, and takes over one that is not mounted (chroot: $1)"
      When call mounted "$1"
      The output should equal 'status:0
1
lib'
    End
  End

  # $1: the parent that is mounted. The folder of the host has an open one, a link and a missing one in it.
  mounted_parent() (
    setup_mounts
    mkdir -p "${pfbchroot}/usr/local/share/GeoIP"
    chmod 0777 "${pfbchroot}/usr/local/share/GeoIP"
    ln -s "${sandbox}/outside" "${pfbchroot}/usr/local/bin"
    mounts="${pfbchroot}/$1"
    before="$(cd "${pfbchroot}/usr" && command find . -printf '%p %m %i %C@\n')"
    run mounts
    [ "$(cd "${pfbchroot}/usr" && command find . -printf '%p %m %i %C@\n')" = "${before}" ] && echo 'the folder of the host is unchanged'
    good_folders | grep -v '^usr' | paste -sd' ' -
    [ -e "${errorlog}" ] || echo 'nothing logged'
    rm -rf "${sandbox}"
  )

  Describe 'a parent of the folders is mounted'
    Parameters:value usr usr/local

    It "mounts changes nothing below it and makes the other folders ($1)"
      When call mounted_parent "$1"
      The output should equal 'status:0
the folder of the host is unchanged
var var/log var/log/pfblockerng lib dev
nothing logged'
    End
  End

  linked_parent() (
    setup_mounts
    mkdir "${sandbox}/real"
    ln -s "${sandbox}/real" "${sandbox}/linked"
    pfbchroot="${sandbox}/linked/chroot"
    run mounts
    all_good
    [ -e "${errorlog}" ] || echo 'nothing logged'
    rm -rf "${sandbox}"
  )

  It 'mounts works when a parent of the Resolver folder is a link'
    When call linked_parent
    The output should equal 'status:0
all folders
nothing logged'
  End

  # $1: the command that fails. usr is a link, and dev is missing.
  failing() (
    setup_mounts
    ln -s "${sandbox}/outside" "${pfbchroot}/usr"
    case "$1" in
      mkdir) mkdir() { [ "$(last_of "$@")" != "${pfbchroot}/usr" ] && command mkdir "$@"; } ;;
      mktemp) mktemp() { return 1; } ;;
      mv) mv() { return 1; } ;;
    esac
    run mounts
    unset -f mkdir mktemp mv
    [ -L "${pfbchroot}/usr" ] && echo 'the link stays'
    good_folders | paste -sd' ' -
    echo "outside:$(ls -A "${sandbox}/outside" | wc -l | tr -d ' ')"
    leftovers
    grep -c "${pfbchroot}/usr " "${errorlog}"
    rm -rf "${sandbox}"
  )

  Describe 'a folder cannot be put in place'
    Parameters:value mkdir mktemp mv

    It "mounts leaves what is there, makes the other folders and says so ($1 fails)"
      When call failing "$1"
      The output should equal 'status:1
the link stays
var var/log var/log/pfblockerng lib dev
outside:0
leftovers:0
1'
    End
  End

  # $1: how stat fails.
  no_device() (
    setup_mounts
    mkdir -m 0777 "${pfbchroot}/usr"
    if [ "$1" = fails ]; then stat() { return 1; }; else stat() { :; }; fi
    run mounts
    [ -e "${sandbox}/taken-over" ] || echo 'no owner changed'
    command find "${pfbchroot}/usr" -perm 0777 | wc -l | tr -d ' '
    good_folders | paste -sd' ' -
    grep -c "${pfbchroot}/usr " "${errorlog}"
    wc -l < "${errorlog}" | tr -d ' '
    rm -rf "${sandbox}"
  )

  Describe 'the device of a folder cannot be read'
    Parameters:value fails empty

    It "mounts changes nothing in that folder, makes the others and says so ($1)"
      When call no_device "$1"
      The output should equal 'status:1
no owner changed
1
var var/log var/log/pfblockerng lib dev
1
1'
    End
  End

  # Any mkdir, mktemp, mv, rm, chmod or change of owner for the folders.
  second_run() (
    setup_mounts
    run stage >/dev/null
    before="$(state)"
    mkdir() { echo "mkdir $*" >> "${sandbox}/calls"; command mkdir "$@"; }
    mktemp() { echo "mktemp $*" >> "${sandbox}/calls"; command mktemp "$@"; }
    mv() { echo "mv $*" >> "${sandbox}/calls"; command mv "$@"; }
    run stage
    run mounts
    [ "$(state)" = "${before}" ] && echo 'unchanged'
    grep -v "^mkdir -p ${pfbchroot}$" "${sandbox}/calls"
    [ -e "${sandbox}/taken-over" ] || [ -e "${errorlog}" ] || echo 'nothing done, nothing logged'
    rm -rf "${sandbox}"
  )

  It 'stage and mounts change nothing when all folders are right'
    When call second_run
    The output should equal 'status:0
status:0
unchanged
nothing done, nothing logged'
  End

  untouched_configuration() (
    setup_mounts
    echo 'CONF' > "${pfbchroot}/unbound.conf"
    run mounts
    ls -A "${pfbchroot}" | LC_ALL=C sort | paste -sd' ' -
    cat "${pfbchroot}/unbound.conf"
    rm -rf "${sandbox}"
  )

  It 'mounts touches no configuration file and stages nothing'
    When call untouched_configuration
    The output should equal 'status:0
dev lib unbound.conf usr var
CONF'
  End

  # The exit status of the script itself. $1: the folder.
  script_exits() (
    setup_mounts
    echo 'FILE' > "${sandbox}/file"
    pfb_sandbox_script "${sandbox}/$1" "${pfbowner}" || return
    env -u PFB_SOURCED sh "${sandbox}/pfblockerng.sh" dnsbl_cache mounts >/dev/null 2>&1
    echo "$?"
    rm -rf "${sandbox}"
  )

  It 'the script exits with the status of mounts'
    When call script_exits file/chroot
    The output should equal 1
  End
End
