#shellcheck shell=sh
# shellcheck disable=SC2030,SC2031,SC2329  # each example is its own subshell; the stand-ins are invoked by the sourced dnsbl_cache()
# pfblockerng.sh dnsbl_cache: removing a folder from the folder of the Resolver never removes what a mount in it shows.
#
# FreeBSD's rm -x does not go into a mount, and then it fails because the folder of the mount stays. GNU rm has no -x, so
# "freebsd" runs the script with stand-ins for FreeBSD's rm, mv and stat. In them a folder named "mounted" is a mount, and so is
# ${mount_point}. rm -x empties a mount it is given itself, and mv refuses to move one.

Describe 'pfblockerng.sh dnsbl_cache removes folders without what is mounted in them'
  BeforeAll 'pfb_source'

  # shellcheck disable=SC2034  # read by the sourced dnsbl_cache()
  setup_rm() {
    umask 022
    sandbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbrm.XXXXXX")"
    pfbchroot="${sandbox}/chroot"
    pfbpkgdir="${sandbox}/pkg"
    pfbdb="${sandbox}/db"
    dnsblarchive="${sandbox}/pfb_dnsbl_cache.tar"
    pfbowner="$(id -u)"
    errorlog="${sandbox}/error.log"
    mkdir -p "${pfbchroot}" "${pfbpkgdir}"
    echo 'PY-CODE-v1' > "${pfbpkgdir}/pfb_unbound.py"
    chown() { :; }
  }

  # FreeBSD: rm [-rfx] path ...
  freebsd_tools() {
    stat() {
      case "$1 $2" in
        '-f %d')
          case "${3%/.}" in
            "${mount_point:-/}"|"${mount_point:-/}"/*|*/mounted) echo 99 ;;
            *) command stat -c %d "$3" ;;
          esac
          ;;
        *) return 1 ;;
      esac
    }
    # -h is what GNU's -T does to a link. No folder takes a name here.
    mv() {
      if [ "$1" = -fh ]; then _options=-fT; shift; else _options=-f; fi
      [ "$1" != "${mount_point:-}" ] || return 1
      command mv "${_options}" "$@"
    }
    rm() {
      case "$1" in
        -*x*) shift ;;
        *) command rm "$@"; return ;;
      esac
      for _path in "$@"; do
        [ -e "${_path}" ] || [ -L "${_path}" ] || continue
        if [ "${_path}" = "${mount_point:-}" ]; then
          command find "${_path}" -mindepth 1 -delete
          return 1
        fi
        command find "${_path}" -depth ! -path '*/mounted' ! -path '*/mounted/*' ! \( -type d ! -empty \) -delete
        # The parents of a mount stay with it. Folders that are empty by now do not.
        command find "${_path}" -depth -type d -empty ! -path '*/mounted' -delete 2>/dev/null
        [ ! -e "${_path}" ] || return 1
      done
    }
  }

  # $1: a name in the folder of the Resolver. It is a folder with a file and a mount in it.
  folder_with_a_mount() (
    setup_rm
    freebsd_tools
    mkdir -p "${pfbchroot}/$1/in/mounted"
    echo 'HOST' > "${pfbchroot}/$1/in/mounted/file"
    echo 'OLD' > "${pfbchroot}/$1/old"
    if [ "$1" = leases ]; then
      find() { case "$*" in "${pfbchroot}/leases -prune"*-user*) ;; *) command find "$@" ;; esac; }
    fi
    dnsbl_cache stage >/dev/null 2>&1
    unset -f find
    echo "host:$(cat "$(command find "${pfbchroot}" -path '*/mounted/file')")"
    echo "old files:$(command find "${pfbchroot}" -name old | wc -l | tr -d ' ')"
    command rm -rf "${sandbox}"
  )

  Describe 'a folder that has to go has a mount in it'
    Parameters
      pfb_py_ss.txt    'a data file'
      unbound.conf     'a configuration file'
      pfb_unbound.py   'a shipped file'
      leases           'the leases'
    End

    It "stage removes the folder at the name of $2 ($1) but not the files of the mount"
      When call folder_with_a_mount "$1"
      The output should equal 'host:HOST
old files:0'
    End
  End

  # $1: a name in the folder of the Resolver that is a mount itself.
  mount_at_the_name() (
    setup_rm
    freebsd_tools
    mount_point="${pfbchroot}/$1"
    mkdir "${mount_point}"
    echo 'HOST' > "${mount_point}/file"
    if [ "$1" = leases ]; then
      find() { case "$*" in "${pfbchroot}/leases -prune"*-user*) ;; *) command find "$@" ;; esac; }
    fi
    dnsbl_cache stage >/dev/null 2>&1
    echo "status:$?"
    unset -f find
    cat "${mount_point}/file" 2>&1
    grep -c "${mount_point} was not removed" "${errorlog}" 2>/dev/null
    command find "${pfbchroot}" -mindepth 1 -maxdepth 1 -name '.*' | wc -l | tr -d ' '
    command rm -rf "${sandbox}"
  )

  Describe 'something is mounted at the name itself'
    Parameters
      pfb_py_ss.txt    'a data file'
      leases           'the leases'
    End

    It "stage keeps what is mounted at the name of $2 ($1) and says so"
      When call mount_at_the_name "$1"
      The output should equal 'status:1
HOST
1
0'
    End
  End

  Describe 'something is mounted at the name itself, and mv refuses to move it'
    Parameters
      unbound.conf     'a configuration file'
      pfb_unbound.py   'a shipped file'
    End

    It "stage keeps what is mounted at the name of $2 ($1) and leaves nothing behind"
      When call mount_at_the_name "$1"
      The line 1 of output should equal 'status:1'
      The line 2 of output should equal 'HOST'
      The line 3 of output should equal 0
    End
  End

  # leases/ is a mount and root's. The names of what chown and chmod are asked to change are recorded.
  mounted_leases() (
    setup_rm
    freebsd_tools
    mkdir "${pfbchroot}/leases"
    [ "$1" = plain ] || mount_point="${pfbchroot}/leases"
    chown() { echo "$*" >> "${sandbox}/calls"; }
    chmod() { echo "$*" >> "${sandbox}/calls"; command chmod "$@"; }
    dnsbl_cache own >/dev/null 2>&1
    grep -c 'leases$' "${sandbox}/calls"
    command rm -rf "${sandbox}"
  )

  Describe 'the leases folder of root'
    Parameters
      plain   2
      mounted 0
    End

    It "own sets its owner and mode, but not through a mount ($1)"
      When call mounted_leases "$1"
      The output should equal "$2"
    End
  End

  # Without a mount nothing is left of a folder. $1: whose tools.
  folder_without_a_mount() (
    setup_rm
    [ "$1" = gnu ] || freebsd_tools
    for _n in pfb_py_ss.txt unbound.conf pfb_unbound.py; do
      mkdir -p "${pfbchroot}/${_n}/in"
      echo 'OLD' > "${pfbchroot}/${_n}/in/old"
    done
    dnsbl_cache stage >/dev/null 2>&1
    echo "$?"
    command find "${pfbchroot}" -name old | wc -l | tr -d ' '
    command find "${pfbchroot}" -mindepth 1 -maxdepth 1 -name '.*' | wc -l | tr -d ' '
    cat "${pfbchroot}/pfb_unbound.py"
    command rm -rf "${sandbox}"
  )

  Describe 'a folder without a mount'
    Parameters:value freebsd gnu

    It "stage removes it whole and reports success ($1)"
      When call folder_without_a_mount "$1"
      The output should equal '0
0
0
PY-CODE-v1'
    End
  End
End
