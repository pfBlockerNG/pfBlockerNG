#shellcheck shell=sh
# shellcheck disable=SC2329  # the stand-ins are invoked by the sourced dnsbl_cache()
# pfblockerng.sh dnsbl_cache: a new file gets exactly its name, also when a folder, or a link to one, has the name by then.
#
# mv differs between the systems. FreeBSD's moves into a folder that has the name of the target. With -h it does not follow
# a link to a folder, but it still moves into a real one, and that is a success for it. GNU mv -T refuses a real folder and
# replaces a link. "freebsd" runs the script with a stand-in for FreeBSD's mv and stat, "gnu" with the tools of the host.

Describe 'pfblockerng.sh dnsbl_cache gives a file its name'
  BeforeAll 'pfb_source'

  # shellcheck disable=SC2034  # read by the sourced dnsbl_cache()
  setup_move() {
    sandbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbmv.XXXXXX")"
    pfbchroot="${sandbox}/chroot"
    pfbpkgdir="${sandbox}/pkg"
    pfbdb="${sandbox}/db"
    dnsblarchive="${sandbox}/pfb_dnsbl_cache.tar"
    pfbowner="$(id -u)"
    errorlog="${sandbox}/error.log"
    mkdir -p "${pfbchroot}" "${pfbpkgdir}" "${sandbox}/outside"
    echo 'PY-CODE-v1' > "${pfbpkgdir}/pfb_unbound.py"
    for _n in unbound.conf access_lists.conf host_entries.conf dhcpleases_entries.conf domainoverrides.conf remotecontrol.conf; do
      echo "${_n}" > "${pfbchroot}/${_n}"
    done
    chown() { :; }
  }

  # FreeBSD: mv [-fh] source target
  freebsd_mv() {
    _follow=1
    while true; do
      case "$1" in
        -*[!fh]*) echo "usage: mv [-f | -i | -n] [-hv] source target" >&2; return 64 ;;
        -*h*) _follow=''; shift ;;
        -*) shift ;;
        *) break ;;
      esac
    done
    if [ ! -d "$2" ] || { [ -z "${_follow}" ] && [ -L "$2" ]; }; then
      command mv -fT "$1" "$2"
    else
      command mv -f "$1" "$2/"
    fi
  }

  on_system() {
    if [ "$1" = freebsd ]; then
      # GNU's stat only.
      stat() { case "$1" in --version) return 1 ;; *) command stat "$@" ;; esac; }
      host_mv() { freebsd_mv "$@"; }
    else
      host_mv() { command mv "$@"; }
    fi
  }

  last_of() { shift "$(( $# - 1 ))"; echo "$1"; }

  # What has the name ($1: folder or link) takes it at the moment of the move to $2.
  name_is_taken() {
    taken="$1" target="$2"
    mv() {
      if [ "$(last_of "$@")" = "${target}" ] && [ ! -e "${sandbox}/taken" ]; then
        true > "${sandbox}/taken"
        if [ "${taken}" = link ]; then
          ln -s "${sandbox}/outside" "${target}"
        else
          mkdir "${target}"
          echo 'THEIRS' > "${target}/theirs"
        fi
      fi
      host_mv "$@"
    }
  }

  # $1: system, $2: what takes the name of a shipped file while it is put in place.
  stage_while_taken() (
    setup_move
    on_system "$1"
    _py="${pfbchroot}/pfb_unbound.py"
    name_is_taken "$2" "${_py}"
    dnsbl_cache stage 2>/dev/null
    echo "status:$?"
    if [ -d "${_py}" ]; then echo "a folder with:$(ls -A "${_py}" | paste -sd, -)"; else echo "a file with:$(cat "${_py}")"; fi
    echo "outside:$(ls -A "${sandbox}/outside" | wc -l | tr -d ' ')"
    echo "leftovers:$(find "${pfbchroot}" -mindepth 1 -maxdepth 1 -name '.*' | wc -l | tr -d ' ')"
    dnsbl_cache stage 2>/dev/null
    echo "next status:$?"
    if [ -L "${_py}" ]; then echo 'next: a link'; else echo "next:$(cat "${_py}" 2>/dev/null)"; fi
    rm -rf "${sandbox}"
  )

  Describe 'a folder takes the name'
    Parameters:value freebsd gnu

    It "stage says that the file is not in place, leaves nothing in the folder, and the next stage puts it there ($1)"
      When call stage_while_taken "$1" folder
      The output should equal 'status:1
a folder with:theirs
outside:0
leftovers:0
next status:0
next:PY-CODE-v1'
    End
  End

  Describe 'a link to a folder takes the name'
    Parameters:value freebsd gnu

    It "stage replaces the link and puts nothing where it points ($1)"
      When call stage_while_taken "$1" link
      The output should equal 'status:0
a file with:PY-CODE-v1
outside:0
leftovers:0
next status:0
next:PY-CODE-v1'
    End
  End

  # $1: system. A folder has the name of a shipped file, and the new file cannot get the name.
  folder_and_failing_move() (
    setup_move
    on_system "$1"
    _py="${pfbchroot}/pfb_unbound.py"
    mkdir "${_py}"
    echo 'EARLIER' > "${_py}/earlier"
    mv() {
      _source="$(shift "$(( $# - 2 ))"; echo "$1")"
      if [ -f "${_source}" ] && [ "$(last_of "$@")" = "${pfbchroot}/pfb_unbound.py" ]; then return 1; fi
      host_mv "$@"
    }
    dnsbl_cache stage 2>/dev/null
    echo "status:$?"
    echo "in the folder:$(cat "${_py}/earlier" 2>/dev/null)"
    echo "leftovers:$(find "${pfbchroot}" -mindepth 1 -maxdepth 1 -name '.*' | wc -l | tr -d ' ')"
    mv() { host_mv "$@"; }
    dnsbl_cache stage 2>/dev/null
    echo "next status:$?"
    echo "next:$(cat "${_py}" 2>/dev/null)"
    echo "leftovers:$(find "${pfbchroot}" -mindepth 1 -maxdepth 1 -name '.*' | wc -l | tr -d ' ')"
    rm -rf "${sandbox}"
  )

  Describe 'a folder has the name and the move fails'
    Parameters:value freebsd gnu

    It "stage keeps the folder and what is in it, and the next stage replaces it ($1)"
      When call folder_and_failing_move "$1"
      The output should equal 'status:1
in the folder:EARLIER
leftovers:0
next status:0
next:PY-CODE-v1
leftovers:0'
    End
  End

  # $1: system. unbound.conf has another owner, its copy cannot be made, and a folder takes the name before it is moved back.
  configuration_moved_back() (
    setup_move
    on_system "$1"
    _conf="${pfbchroot}/unbound.conf"
    echo 'CONFIGURATION' > "${_conf}"
    find() {
      case "$*" in "${pfbchroot}/unbound.conf -prune"*-user*) ;; *) command find "$@" ;; esac
    }
    # The copy of unbound.conf is the only one that is made from a file with this content.
    cat() { if [ -f "$1" ] && grep -q CONFIGURATION "$1"; then return 1; fi; command cat "$@"; }
    name_is_taken folder "${_conf}"
    dnsbl_cache own 2>/dev/null
    echo "status:$?"
    unset -f find cat
    echo "in the folder:$(ls -A "${_conf}" | paste -sd, -)"
    echo "content kept:$(grep -rl CONFIGURATION "${pfbchroot}" | wc -l | tr -d ' ')"
    rm -rf "${sandbox}"
  )

  Describe 'a folder takes the name before a file is moved back'
    Parameters:value freebsd gnu

    It "own keeps the content of the file outside that folder and says so ($1)"
      When call configuration_moved_back "$1"
      The output should equal 'status:1
in the folder:theirs
content kept:1'
    End
  End
End
