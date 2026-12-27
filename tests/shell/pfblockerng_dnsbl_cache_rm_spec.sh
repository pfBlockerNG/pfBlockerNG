#shellcheck shell=sh
# shellcheck disable=SC2030,SC2031,SC2329  # each example is its own subshell; the stand-ins are invoked by the sourced dnsbl_cache()
# pfblockerng.sh dnsbl_cache: removing a folder from the folder of the Resolver never removes what a mount in it shows.
#
# FreeBSD's rm -x does not go into a mount, and then it fails because the folder of the mount stays. GNU rm has no -x, so
# "freebsd" runs the script with stand-ins for FreeBSD's rm, mv and stat. In the stand-in a folder named "mounted" is a mount.

Describe 'pfblockerng.sh dnsbl_cache removes folders without what is mounted in them'
  BeforeAll 'pfb_source'

  # shellcheck disable=SC2034  # read by the sourced dnsbl_cache()
  setup_rm() {
    umask 022
    sandbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbrm.XXXXXX")"
    pfbchroot="${sandbox}/chroot"
    pfbpkgdir="${sandbox}/pkg"
    pfbowner="$(id -u)"
    errorlog="${sandbox}/error.log"
    mkdir -p "${pfbchroot}" "${pfbpkgdir}"
    echo 'PY-CODE-v1' > "${pfbpkgdir}/pfb_unbound.py"
    chown() { :; }
  }

  # FreeBSD: rm [-rfx] path ...
  freebsd_tools() {
    # GNU's stat only.
    stat() { case "$1" in --version) return 1 ;; *) command stat "$@" ;; esac; }
    # -h is what GNU's -T does to a link. No folder takes a name here.
    mv() { case "$1" in -fh) shift; command mv -fT "$@" ;; *) command mv "$@" ;; esac; }
    rm() {
      case "$1" in
        -*x*) shift ;;
        *) command rm "$@"; return ;;
      esac
      for _path in "$@"; do
        [ -e "${_path}" ] || [ -L "${_path}" ] || continue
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
