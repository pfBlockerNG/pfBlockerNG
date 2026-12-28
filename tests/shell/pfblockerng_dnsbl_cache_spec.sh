#shellcheck shell=sh
# pfblockerng.sh dnsbl_cache (#468) — keep DNSBL alive across a RAM-disk /var reboot.
#
# Pins the three subcommands against a sandbox chroot:
#   stage   -- copies the SHIPPED files into the chroot and creates the nullfs/devfs
#              mount-point dirs (the fresh-MFS fix that made pfb_python_mount fail).
#   teardown -- removes the SHIPPED files from the chroot (DNSBL and pfB-DNS off), but the two hooks.
#   remove  -- removes the two hooks too (the package goes).
#   save    -- archives ONLY the GENERATED set (pfb_py_* + pfb_unbound.ini), never the
#              shipped files (those come from /usr/local on restore -> no stale code).
#   restore -- untars the generated set THEN stages the shipped files; round-trips the
#              generated state and re-stages current shipped code over an empty chroot.
#
# pfb_archive_compress writes "<base>.zst"; pfb_archive_extract also reads the "<base>.bz2"
# of an older version. The tests resolve the archive via pfb_spec_archive_path().
#
# Off-appliance the chown to root:unbound fails (no such group, and not root);
# that is harmless and not the behaviour under test, so each example runs the function
# through a wrapper that swallows the chown noise and the resulting non-zero status.
# Before-state is asserted where a transition is claimed (the wiped chroot is empty
# before restore; the archive carries the generated file and NOT the shipped one).

# Echo the archive that exists for a base (<base>.zst or <base>.bz2), else nothing.
pfb_spec_archive_path() {
  for _e in zst bz2; do
    if [ -f "${1}.${_e}" ]; then echo "${1}.${_e}"; return 0; fi
  done
  return 0
}

Describe 'pfblockerng.sh dnsbl_cache (#468)'
  BeforeAll 'pfb_source'

  # shellcheck disable=SC2034  # consumed by the sourced dnsbl_cache() at runtime
  setup_sandbox() {
    sandbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbdc.XXXXXX")"
    # The locations the sourced dnsbl_cache() reads.
    pfbchroot="${sandbox}/chroot"
    pfbpkgdir="${sandbox}/pkg"
    pfbdb="${sandbox}/db"
    dnsblarchive="${sandbox}/pfb_dnsbl_cache.tar"   # extension-less BASE
    pathtar="/usr/bin/tar"
    errorlog="${sandbox}/error.log"
    mkdir -p "${pfbpkgdir}" "${pfbdb}"
    pfbunbound="$(id -u)"   # who unbound is here
    # The shipped files (current code in /usr/local).
    echo 'PY-CODE-v1' > "${pfbpkgdir}/pfb_unbound.py"
    echo 'RULES-CODE-v1' > "${pfbpkgdir}/pfb_dnsbl_regex_rules.py"
    echo 'INC-CODE-v1' > "${pfbpkgdir}/pfb_unbound_include.inc"
    echo 'HSTS-v1' > "${pfbpkgdir}/pfb_py_hsts.txt"
    echo 'WRAPPER-CODE-v1' > "${pfbpkgdir}/pfb_python.sh"
    chmod +x "${pfbpkgdir}/pfb_python.sh"
    echo 'PSL-AUTHORITY-v1' > "${pfbpkgdir}/dnsbl_psl"
    # The DNS proxy's Unbound observer ships under dns_proxy/ and lands flat in the chroot (pfb_upstream_observer.py).
    mkdir -p "${pfbpkgdir}/dns_proxy"
    echo 'OBSERVER-v1' > "${pfbpkgdir}/dns_proxy/pfb_upstream_observer.py"
    echo 'OBSERVER-INC-v1' > "${pfbpkgdir}/dns_proxy/pfb_upstream_observer_include.inc"
  }

  cleanup_sandbox() {
    rm -rf "${sandbox}"
  }

  # Run dnsbl_cache and discard the off-appliance chown failure (status + stderr).
  dc() {
    dnsbl_cache "$1" 2>/dev/null || true
  }

  # List archive members (codec-agnostic: tar auto-detects), basename only.
  tar_list() {
    /usr/bin/tar -tf "$(pfb_spec_archive_path "${dnsblarchive}")" 2>/dev/null | sed 's#.*/##'
  }

  tar_list_full() {
    /usr/bin/tar -tf "$(pfb_spec_archive_path "${dnsblarchive}")" 2>/dev/null
  }

  top1m_cksum() {
    cksum "${1}" 2>/dev/null || echo 'MISSING'
  }

  save_restore_top1m() {
    dc save
    echo "ARCHIVE:$(pfb_spec_archive_path "${dnsblarchive}")"
    tar_list_full
    rm -rf "${pfbchroot}" "${pfbdb}"
    dc restore
  }

  It 'stage copies all shipped files and the PSL authority, then creates mount-point dirs'
    setup_sandbox
    # Before: the chroot does not exist at all (fresh MFS).
    When call dc stage
    # The shipped files landed in the chroot.
    The path "${pfbchroot}/pfb_unbound.py" should be exist
    The path "${pfbchroot}/pfb_dnsbl_regex_rules.py" should be exist
    The path "${pfbchroot}/pfb_unbound_include.inc" should be exist
    The path "${pfbchroot}/pfb_py_hsts.txt" should be exist
    The path "${pfbchroot}/pfb_python.sh" should be executable
    The path "${pfbchroot}/dnsbl_psl" should be exist
    # The mount-point dirs exist (the fresh-MFS fix).
    The path "${pfbchroot}/lib" should be directory
    The path "${pfbchroot}/dev" should be directory
    The path "${pfbchroot}/var/log/pfblockerng" should be directory
    The path "${pfbchroot}/usr/local/share/GeoIP" should be directory
    cleanup_sandbox
  End

  It 'stage copies the upstream observer from dns_proxy/ flat into the chroot'
    setup_sandbox
    When call dc stage
    The contents of file "${pfbchroot}/pfb_upstream_observer.py" should equal 'OBSERVER-v1'
    The path "${pfbchroot}/dns_proxy" should not be exist
    cleanup_sandbox
  End

  It 'stage replaces a stale observer with the shipped one'
    setup_sandbox
    mkdir -p "${pfbchroot}"
    echo 'OBSERVER-STALE' > "${pfbchroot}/pfb_upstream_observer.py"
    When call dc stage
    The contents of file "${pfbchroot}/pfb_upstream_observer.py" should equal 'OBSERVER-v1'
    cleanup_sandbox
  End

  It 'stage copies the observer boot hook (pfSense requires <python_script>_include.inc) flat into the chroot'
    setup_sandbox
    When call dc stage
    The contents of file "${pfbchroot}/pfb_upstream_observer_include.inc" should equal 'OBSERVER-INC-v1'
    cleanup_sandbox
  End

  hooks_after() {
    for _m in "$@"; do
      dnsbl_cache "${_m}" 2>/dev/null
      echo "${_m}:$(cat "${pfbchroot}/pfb_unbound_include.inc" "${pfbchroot}/pfb_upstream_observer_include.inc" 2>/dev/null | paste -sd, -)"
    done
  }

  # pfSense runs a hook as soon as the Resolver names it, so both files stay installed.
  It 'teardown keeps the two hooks, and only remove takes them away'
    setup_sandbox
    When call hooks_after stage teardown remove
    The output should equal 'stage:INC-CODE-v1,OBSERVER-INC-v1
teardown:INC-CODE-v1,OBSERVER-INC-v1
remove:'
    cleanup_sandbox
  End

  It 'teardown stages the hooks in a chroot that has none (a RAM disk that came up with DNSBL off)'
    setup_sandbox
    When call hooks_after teardown
    The output should equal 'teardown:INC-CODE-v1,OBSERVER-INC-v1'
    The path "${pfbchroot}/_include.inc" should be empty file
    The path "${pfbchroot}/pfb_unbound.py" should not be exist
    cleanup_sandbox
  End

  observer_staged() {
    if [ -f "${pfbchroot}/pfb_upstream_observer.py" ]; then echo staged; else echo absent; fi
  }

  observer_teardown_before_after() {
    observer_staged
    dnsbl_cache teardown 2>/dev/null
    observer_staged
  }

  It 'teardown removes the staged upstream observer'
    setup_sandbox
    dc stage
    When call observer_teardown_before_after
    The line 1 of output should equal 'staged'
    The line 2 of output should equal 'absent'
    cleanup_sandbox
  End

  It 'remove takes all shipped files from a chroot path with spaces'
    setup_sandbox
    pfbchroot="${sandbox}/chroot path"
    dc stage
    When call dc remove
    The status should be success
    The path "${pfbchroot}/pfb_dnsbl_regex_rules.py" should not be exist
    The path "${pfbchroot}/pfb_unbound.py" should not be exist
    The path "${pfbchroot}/pfb_unbound_include.inc" should not be exist
    The path "${pfbchroot}/pfb_py_hsts.txt" should not be exist
    The path "${pfbchroot}/pfb_python.sh" should not be exist
    The path "${pfbchroot}/dnsbl_psl" should not be exist
    cleanup_sandbox
  End

  remove_twice() {
    dnsbl_cache remove 2>/dev/null
    first=$?
    dnsbl_cache remove 2>/dev/null
    second=$?
    printf '%s:%s\n' "${first}" "${second}"
  }

  It 'remove is idempotent when all files are already absent'
    setup_sandbox
    pfbchroot="${sandbox}/chroot path"
    dc stage
    dc remove
    When call remove_twice
    The output should equal '0:0'
    The path "${pfbchroot}/dnsbl_psl" should not be exist
    cleanup_sandbox
  End

  # Unbound's user keeps its own files in this folder; the folder and the files of the package and of pfSense are root's.
  folder_owner_after() (
    setup_sandbox
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { printf '%s\n' "$*" | sed "s#${sandbox}/##"; }
    dnsbl_cache "$1"
    find "${pfbchroot}" -prune -perm 1775 | sed "s#^${sandbox}/##"
    cleanup_sandbox
  )

  It "stage makes the chroot root:unbound 1775"
    When call folder_owner_after stage
    The output should equal '-f root:unbound chroot
-hf root:unbound chroot/leases
chroot'
  End

  It "teardown makes the chroot root:unbound 1775 too"
    When call folder_owner_after teardown
    The output should equal '-f root:unbound chroot
-hf root:unbound chroot/leases
chroot'
  End

  inode() { ls -di "$1" | awk '{ print $1 }'; }

  # The files unbound.conf includes, as pfSense writes them.
  make_includes() {
    for _n in access_lists.conf host_entries.conf dhcpleases_entries.conf domainoverrides.conf remotecontrol.conf; do
      echo "${_n}" > "${pfbchroot}/${_n}"
    done
  }

  # "held" when unbound.conf is the file that keeps the name until pfSense writes it: no setting in it, and an include that
  # does not exist, so Unbound does not start with it. Otherwise its content.
  conf_state() {
    _conf="${pfbchroot}/unbound.conf"
    [ -f "${_conf}" ] || { echo 'no file'; return; }
    _inc="$(sed -n 's/^include: //p' "${_conf}")"
    if [ -n "${_inc}" ] && [ ! -e "${_inc}" ] && [ "$(grep -vc '^#' "${_conf}")" = 1 ]; then echo 'held'; else cat "${_conf}"; fi
  }

  # $1: the user the files should have; $2: "second" gives each file a second name (hard link).
  # Prints for each file whether it was replaced, and what it holds.
  stage_over_files_of() {
    umask 022
    mkdir -p "${pfbchroot}" "${sandbox}/second"
    make_includes
    _names='unbound.conf access_lists.conf _include.inc pfb_unbound.py pfb_unbound_include.inc pfb_upstream_observer_include.inc dnsbl_psl'
    for _n in ${_names}; do
      cat "${pfbpkgdir}/${_n}" "${pfbpkgdir}/dns_proxy/${_n}" 2>/dev/null > "${pfbchroot}/${_n}"
      [ -s "${pfbchroot}/${_n}" ] || echo 'OTHER' > "${pfbchroot}/${_n}"
      inode "${pfbchroot}/${_n}" > "${sandbox}/${_n}.inode"
      if [ "${2:-}" = second ]; then ln "${pfbchroot}/${_n}" "${sandbox}/second/${_n}"; fi
    done
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$1"
    dc stage
    unset pfbowner
    for _n in ${_names}; do
      if [ "$(inode "${pfbchroot}/${_n}")" = "$(cat "${sandbox}/${_n}.inode")" ]; then _s='same'; else _s='new'; fi
      if [ "${_n}" = unbound.conf ]; then echo "${_n}:${_s}:$(conf_state)"; else echo "${_n}:${_s}:$(cat "${pfbchroot}/${_n}")"; fi
    done
    echo "staged leftovers:$(find "${pfbchroot}" -name '*.??????' ! -name '*.*.*' -o -name '*.*.??????' | wc -l | tr -d ' ')"
    echo "modes:$(find "${pfbchroot}" -type f ! -perm 0644 | sed 's#.*/##')"
  }

  REPLACED='unbound.conf:new:OTHER
access_lists.conf:new:OTHER
_include.inc:new:
pfb_unbound.py:new:PY-CODE-v1
pfb_unbound_include.inc:new:INC-CODE-v1
pfb_upstream_observer_include.inc:new:OBSERVER-INC-v1
dnsbl_psl:new:PSL-AUTHORITY-v1
staged leftovers:0
modes:pfb_python.sh'

  # An earlier version gave these files to unbound. unbound.conf and the files it includes keep their content, since Unbound
  # can restart before pfSense writes them again.
  It "stage installs the files again as root's when they have another owner"
    setup_sandbox
    When call stage_over_files_of "$(( $(id -u) + 1 ))"
    The output should equal "${REPLACED}"
    cleanup_sandbox
  End

  # A file with a second name is not one pfSense or the package wrote here: its content is not copied. unbound.conf is
  # held until pfSense writes all of its files again.
  It "stage starts over with a file that has a second name"
    setup_sandbox
    When call stage_over_files_of "$(id -u)" second
    The output should equal "$(echo "${REPLACED}" | sed -e 's/^\(unbound.conf:new\):OTHER$/\1:held/' -e 's/:OTHER$/:/')"
    cleanup_sandbox
  End

  It "stage leaves files that are root's as they are"
    setup_sandbox
    When call stage_over_files_of "$(id -u)"
    The output should equal 'unbound.conf:same:OTHER
access_lists.conf:same:OTHER
_include.inc:new:
pfb_unbound.py:same:PY-CODE-v1
pfb_unbound_include.inc:same:INC-CODE-v1
pfb_upstream_observer_include.inc:same:OBSERVER-INC-v1
dnsbl_psl:same:PSL-AUTHORITY-v1
staged leftovers:0
modes:pfb_python.sh'
    cleanup_sandbox
  End

  stage_twice() {
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)"
    dc stage
    echo 'PY-CODE-v2' > "${pfbpkgdir}/pfb_unbound.py"
    echo 'OBSERVER-INC-v2' > "${pfbpkgdir}/dns_proxy/pfb_upstream_observer_include.inc"
    dc stage
    unset pfbowner
    cat "${pfbchroot}/pfb_unbound.py" "${pfbchroot}/pfb_upstream_observer_include.inc"
  }

  It "stage updates a file that a new package changed"
    setup_sandbox
    When call stage_twice
    The output should equal 'PY-CODE-v2
OBSERVER-INC-v2'
    cleanup_sandbox
  End

  # pfSense looks for <python_script>_include.inc also when the Resolver names no script.
  It 'stage installs an empty hook for a Resolver without a script'
    setup_sandbox
    When call dc stage
    The path "${pfbchroot}/_include.inc" should be empty file
    cleanup_sandbox
  End

  # pfSense writes these in place; until it does, unbound.conf is held and the files it includes are empty files of root's.
  names_unbound_includes() {
    mkdir -p "${pfbchroot}"
    mkfifo "${pfbchroot}/unbound.conf" "${pfbchroot}/host_entries.conf"
    ln -s "${sandbox}" "${pfbchroot}/leases"
    dc stage
    for _n in unbound.conf access_lists.conf host_entries.conf dhcpleases_entries.conf domainoverrides.conf remotecontrol.conf; do
      if [ "${_n}" = unbound.conf ]; then
        echo "${_n}:$(conf_state)"
      elif [ -f "${pfbchroot}/${_n}" ] && [ ! -s "${pfbchroot}/${_n}" ]; then
        echo "${_n}:empty"
      else
        echo "${_n}:other"
      fi
    done
    if [ -d "${pfbchroot}/leases" ] && [ ! -L "${pfbchroot}/leases" ]; then find "${pfbchroot}/leases" -prune -perm 0755 | sed 's#.*/##'; fi
  }

  It "stage makes unbound.conf and the files it includes when they are missing or no regular files"
    setup_sandbox
    When call names_unbound_includes
    The output should equal 'unbound.conf:held
access_lists.conf:empty
host_entries.conf:empty
dhcpleases_entries.conf:empty
domainoverrides.conf:empty
remotecontrol.conf:empty
leases'
    cleanup_sandbox
  End

  # Kea's script keeps its files in this folder.
  leases_after_stage() {
    mkdir -p "${pfbchroot}/leases"
    echo 'KEA' > "${pfbchroot}/leases/leases4.conf"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$1"
    dc stage
    unset pfbowner
    ls -A "${pfbchroot}/leases" | wc -l | tr -d ' '
    find "${pfbchroot}/leases" -prune -type d -perm 0755 | sed 's#.*/##'
  }

  It "stage keeps the files in root's leases folder"
    setup_sandbox
    When call leases_after_stage "$(id -u)"
    The output should equal '1
leases'
    cleanup_sandbox
  End

  It "stage makes the leases folder again when it has another owner"
    setup_sandbox
    When call leases_after_stage "$(( $(id -u) + 1 ))"
    The output should equal '0
leases'
    cleanup_sandbox
  End

  file_named_leases() {
    mkdir -p "${pfbchroot}"
    echo 'OTHER' > "${pfbchroot}/leases"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)"
    dc stage
    unset pfbowner
    find "${pfbchroot}/leases" -prune -type d -perm 0755 | sed 's#.*/##'
  }

  It "stage replaces a file named leases with a folder"
    setup_sandbox
    When call file_named_leases
    The output should equal 'leases'
    cleanup_sandbox
  End

  # Every file pfSense writes here: the owner changes and the content stays, or it starts over.
  configuration_files() {
    umask 022
    mkdir -p "${pfbchroot}" "${sandbox}/outside"
    echo 'CONTENT' > "${sandbox}/outside/file"
    chmod 0600 "${sandbox}/outside/file"
    for _n in unbound.conf access_lists.conf host_entries.conf dhcpleases_entries.conf domainoverrides.conf remotecontrol.conf; do
      if [ "${_n}" = "$1" ]; then ln "${sandbox}/outside/file" "${pfbchroot}/${_n}"; else echo "${_n}" > "${pfbchroot}/${_n}"; fi
    done
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(( $(id -u) + 1 ))"
    dc own
    unset pfbowner
    for _n in unbound.conf access_lists.conf host_entries.conf dhcpleases_entries.conf domainoverrides.conf remotecontrol.conf; do
      if [ "${_n}" = unbound.conf ]; then echo "${_n}:$(conf_state)"; else echo "${_n}:$(cat "${pfbchroot}/${_n}")"; fi
    done
    find "${sandbox}/outside/file" -perm 0600 -links 1 | wc -l | tr -d ' '
  }

  It "own keeps the content of each configuration file"
    setup_sandbox
    When call configuration_files none
    The output should equal 'unbound.conf:unbound.conf
access_lists.conf:access_lists.conf
host_entries.conf:host_entries.conf
dhcpleases_entries.conf:dhcpleases_entries.conf
domainoverrides.conf:domainoverrides.conf
remotecontrol.conf:remotecontrol.conf
1'
    cleanup_sandbox
  End

  Describe 'a configuration file with a second name'
    Parameters
      unbound.conf
      access_lists.conf
      host_entries.conf
      dhcpleases_entries.conf
      domainoverrides.conf
      remotecontrol.conf
    End

    It "own copies nothing from a file with a second name, and pfSense's files start over ($1)"
      setup_sandbox
      When call configuration_files "$1"
      The line 1 of output should equal 'unbound.conf:held'
      The output should not include 'CONTENT'
      The line 7 of output should equal '1'
      cleanup_sandbox
    End
  End

  # A complete set of root's files, but for $1.
  conf_without() {
    mkdir -p "${pfbchroot}"
    make_includes
    echo 'CONF' > "${pfbchroot}/unbound.conf"
    case "$1" in
      empty) true > "${pfbchroot}/unbound.conf" ;;
      *) rm "${pfbchroot}/$1" ;;
    esac
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)"
    dc own
    _first="$(inode "${pfbchroot}/unbound.conf")"
    dc own
    unset pfbowner
    conf_state
    if [ "$(inode "${pfbchroot}/unbound.conf")" = "${_first}" ]; then echo 'same'; fi
  }

  # Unbound does not start without a file unbound.conf includes, and an empty one in its place would drop its settings. pfSense
  # writes all of them again only with unbound.conf. It only makes sure dhcpleases_entries.conf exists.
  Describe 'a configuration that is not complete'
    Parameters
      unbound.conf held
      empty held
      access_lists.conf held
      host_entries.conf held
      domainoverrides.conf held
      remotecontrol.conf held
      dhcpleases_entries.conf CONF
    End

    It "own leaves unbound.conf for pfSense to write when a file is missing ($1: $2)"
      setup_sandbox
      When call conf_without "$1"
      The output should equal "$2
same"
      cleanup_sandbox
    End
  End

  # A full disk still takes an empty file, but not the one that keeps the name unbound.conf. An empty file beside the
  # configuration in use would drop its settings for good. $1: what is wrong with access_lists.conf.
  no_room_for_the_held_file() {
    mkdir -p "${pfbchroot}"
    make_includes
    echo 'CONF' > "${pfbchroot}/unbound.conf"
    if [ "$1" = missing ]; then rm "${pfbchroot}/access_lists.conf"; else ln "${pfbchroot}/access_lists.conf" "${sandbox}/second"; fi
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    mktemp() {
      case "$*" in
        */.unbound.conf.*) return 1 ;;
        *) command mktemp "$@" ;;
      esac
    }
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { :; }
    dnsbl_cache own 2>/dev/null
    echo "status:$?"
    unset -f mktemp
    conf_state
    if [ -e "${pfbchroot}/access_lists.conf" ]; then echo 'made'; else echo 'not made'; fi
    dnsbl_cache own 2>/dev/null
    echo "status:$?"
    unset -f chown
    unset pfbowner
    conf_state
    if [ -e "${pfbchroot}/access_lists.conf" ]; then echo 'made'; else echo 'not made'; fi
  }

  Describe 'without room for the held file'
    Parameters
      missing
      second
    End

    It "own makes no empty file beside the configuration in use, and the next call starts over ($1)"
      setup_sandbox
      When call no_room_for_the_held_file "$1"
      The output should equal 'status:1
CONF
not made
status:0
held
made'
      cleanup_sandbox
    End
  End

  # $1: the command that fails, as on a full disk. A file that cannot be written again stays as it is, and the caller is told.
  own_with_failing() (
    setup_sandbox
    mkdir -p "${pfbchroot}"
    echo 'CONF' > "${pfbchroot}/unbound.conf"
    echo 'OLD' > "${pfbchroot}/pfb_unbound.py"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(( $(id -u) + 1 ))"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { :; }
    eval "$1() { return 1; }"
    dnsbl_cache stage 2>/dev/null
    echo "status:$?"
    unset -f "$1"
    cat "${pfbchroot}/unbound.conf" "${pfbchroot}/pfb_unbound.py"
    find "${pfbchroot}" -name '.*' ! -path "${pfbchroot}" | wc -l | tr -d ' '
    cleanup_sandbox
  )

  It "stage reports a copy that failed and leaves the file and no remains"
    When call own_with_failing cat
    The output should equal 'status:1
CONF
OLD
0'
  End

  It "stage reports a temporary file it could not make"
    When call own_with_failing mktemp
    The output should equal 'status:1
CONF
OLD
0'
  End

  stage_with_failing_mv() (
    setup_sandbox
    dc stage
    echo 'PY-CODE-v2' > "${pfbpkgdir}/pfb_unbound.py"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { :; }
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    mv() { return 1; }
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)"
    dnsbl_cache stage 2>/dev/null
    echo "status:$?"
    unset -f mv
    cat "${pfbchroot}/pfb_unbound.py"
    find "${pfbchroot}" -name '.*' ! -path "${pfbchroot}" | wc -l | tr -d ' '
    cleanup_sandbox
  )

  It "stage reports a file it could not rename into place"
    When call stage_with_failing_mv
    The output should equal 'status:1
PY-CODE-v1
0'
  End

  stage_succeeds() (
    setup_sandbox
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { :; }
    for _verb in stage own teardown; do
      dnsbl_cache "${_verb}"
      echo "${_verb}:$?"
    done
    cleanup_sandbox
  )

  It "stage, own and teardown report success"
    When call stage_succeeds
    The output should equal 'stage:0
own:0
teardown:0'
  End

  # The PHP side reads the exit status of the script itself. $1: the folder.
  script_status() {
    pfb_sandbox_script "$1" 0 || return
    for _verb in stage own teardown; do
      env -u PFB_SOURCED sh "${sandbox}/pfblockerng.sh" dnsbl_cache "${_verb}" >/dev/null 2>&1
      echo "${_verb}:$?"
    done
  }

  It "the script exits with the status of stage, own and teardown"
    setup_sandbox
    When call script_status "${pfbchroot}"
    The output should equal 'stage:0
own:0
teardown:0'
    cleanup_sandbox
  End

  It "the script exits with 1 when the folder cannot be made"
    setup_sandbox
    echo 'FILE' > "${sandbox}/file"
    When call script_status "${sandbox}/file/chroot"
    The output should equal 'stage:1
own:1
teardown:1'
    cleanup_sandbox
  End

  executable_conf() {
    umask 022
    mkdir -p "${pfbchroot}"
    make_includes
    echo 'CONF' > "${pfbchroot}/unbound.conf"
    chmod 0755 "${pfbchroot}/unbound.conf"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(( $(id -u) + 1 ))"
    dc own
    unset pfbowner
    find "${pfbchroot}/unbound.conf" -perm 0644 -exec cat {} +
  }

  It "own makes unbound.conf mode 0644"
    setup_sandbox
    When call executable_conf
    The output should equal 'CONF'
    cleanup_sandbox
  End

  # The folder cannot be made, and a link has its name by then.
  leases_not_made() (
    setup_sandbox
    command mkdir -p "${pfbchroot}" "${sandbox}/outside"
    chmod 0700 "${sandbox}/outside"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { :; }
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    mkdir() {
      case "$*" in
        */leases) ln -s "${sandbox}/outside" "${pfbchroot}/leases"; return 1 ;;
        *) command mkdir "$@" ;;
      esac
    }
    dnsbl_cache own 2>/dev/null
    echo "status:$?"
    find "${sandbox}/outside" -prune -perm 0700 | wc -l | tr -d ' '
    cleanup_sandbox
  )

  It "own changes no mode when the leases folder could not be made"
    When call leases_not_made
    The output should equal 'status:1
1'
  End

  # The files PHP writes for the module. $1: whose they are (root, unbound, another); $2: what is at the names (file, second,
  # world: a second name with another group, private, link, folder).
  # Prints for each file whether it is a new one, its content and its mode, and what else changed.
  data_files() (
    setup_sandbox
    umask 022
    mkdir -p "${pfbchroot}" "${sandbox}/outside"
    make_includes
    echo 'CONF' > "${pfbchroot}/unbound.conf"
    _names='pfb_unbound.ini pfb_py_whitelist.txt pfb_py_vip pfb_py_sources.json pfb_py_ss.txt pfb_py_top1m.txt pfb_py_reload pfb_py_control'
    for _n in ${_names}; do
      case "$2" in
        link) echo 'OTHER' > "${sandbox}/outside/${_n}"; ln -s "${sandbox}/outside/${_n}" "${pfbchroot}/${_n}" ;;
        folder) mkdir -p "${pfbchroot}/${_n}/in" ;;
        second|world) echo "${_n}" > "${pfbchroot}/${_n}"; chmod 0644 "${pfbchroot}/${_n}" ;;
        *) echo "${_n}" > "${pfbchroot}/${_n}"; chmod 0600 "${pfbchroot}/${_n}" ;;
      esac
      if [ "$2" = second ] || [ "$2" = world ] || [ "$2" = private ]; then ln "${pfbchroot}/${_n}" "${sandbox}/outside/${_n}"; fi
      inode "${pfbchroot}/${_n}" > "${sandbox}/${_n}.inode"
    done
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chgrp() { echo "${2##*/}" >> "${sandbox}/$1"; }
    # A file gets its name with its mode.
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    mv() {
      command mv "$@"
      case " ${_names} " in *" ${3##*/} "*) command find "$3" -prune ! -perm 0640 >> "${sandbox}/other-mode" ;; esac
    }
    # Only root can give a file another owner, so root and unbound get this user's number, or one that is not.
    # shellcheck disable=SC2034  # read by dnsbl_cache
    case "$1" in
      root) pfbowner="$(id -u)" pfbunbound="$(( $(id -u) + 1 ))" ;;
      unbound) pfbowner="$(( $(id -u) + 1 ))" pfbunbound="$(id -u)" ;;
      *) pfbowner="$(( $(id -u) + 1 ))" pfbunbound="$(( $(id -u) + 2 ))" ;;
    esac
    # shellcheck disable=SC2034  # read by dnsbl_cache
    if [ "$2" = world ]; then pfbgroup="$(( $(id -g) + 1 ))"; else pfbgroup="$(id -gn)"; fi
    dc own
    unset -f mv
    for _n in ${_names}; do
      if [ ! -e "${pfbchroot}/${_n}" ] && [ ! -L "${pfbchroot}/${_n}" ]; then echo "${_n}:none"; continue; fi
      if [ "$(inode "${pfbchroot}/${_n}")" = "$(cat "${sandbox}/${_n}.inode")" ]; then _s='same'; else _s='new'; fi
      echo "${_n}:${_s}:$(cat "${pfbchroot}/${_n}" 2>/dev/null):$(find "${pfbchroot}/${_n}" -prune -perm 0640 | wc -l | tr -d ' ')"
    done
    echo "group unbound before it has its name:$(grep -c '^[.]' "${sandbox}/unbound" 2>/dev/null)"
    echo "named with another mode:$(cat "${sandbox}/other-mode" 2>/dev/null | wc -l | tr -d ' ')"
    echo "outside:$(cat "${sandbox}"/outside/* 2>/dev/null | tr '\n' ' ')"
    echo "conf:$(conf_state)"
    echo "leftovers:$(find "${pfbchroot}" -mindepth 1 -maxdepth 1 -name '.*' | wc -l | tr -d ' ')"
    cleanup_sandbox
  )

  DATA_KEPT='pfb_unbound.ini:new:pfb_unbound.ini:1
pfb_py_whitelist.txt:new:pfb_py_whitelist.txt:1
pfb_py_vip:new:pfb_py_vip:1
pfb_py_sources.json:new:pfb_py_sources.json:1
pfb_py_ss.txt:new:pfb_py_ss.txt:1
pfb_py_top1m.txt:new:pfb_py_top1m.txt:1
pfb_py_reload:new:pfb_py_reload:1
pfb_py_control:new:pfb_py_control:1'
  DATA_OTHER='OTHER OTHER OTHER OTHER OTHER OTHER OTHER OTHER '
  DATA_NAMES='pfb_py_control pfb_py_reload pfb_py_sources.json pfb_py_ss.txt pfb_py_top1m.txt pfb_py_vip pfb_py_whitelist.txt pfb_unbound.ini '

  # An earlier version gave these files to unbound, or wrote them in place and left them so.
  It "own keeps the content of the module's data files in new files, readable by their group"
    When call data_files unbound file
    The output should equal "${DATA_KEPT}
group unbound before it has its name:8
named with another mode:0
outside:
conf:CONF
leftovers:0"
  End

  It "own leaves data files that are root's as they are"
    When call data_files root file
    The output should equal "$(echo "${DATA_KEPT}" | sed -e 's/:new:/:same:/' -e 's/:1$/:0/')
group unbound before it has its name:
named with another mode:0
outside:
conf:CONF
leftovers:0"
  End

  # The module can load it at any time, also before the next Update: a file of the package stays in use.
  Describe 'a data file with a second name'
    Parameters:value second world

    It "own keeps the content of data files that have a second name ($1)"
      When call data_files root "$1"
      The output should equal "${DATA_KEPT}
group unbound before it has its name:8
named with another mode:0
outside:${DATA_NAMES}
conf:CONF
leftovers:0"
    End
  End

  # The next pass writes the file. pfSense's files are not affected.
  Describe 'a data file that is not a file of its own'
    Parameters
      root private "${DATA_NAMES}"
      root link "${DATA_OTHER}"
      root folder ''
      another file ''
      another second "${DATA_NAMES}"
    End

    It "own removes it ($1: $2)"
      When call data_files "$1" "$2"
      The output should equal "$(echo "${DATA_KEPT}" | sed 's/:.*/:none/')
group unbound before it has its name:
named with another mode:0
outside:$3
conf:CONF
leftovers:0"
    End
  End

  # Without room for a new file the earlier one stays as it is, and the script says so.
  data_file_without_room() (
    setup_sandbox
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { :; }
    dc own
    [ "$1" = missing ] || echo 'EARLIER' > "${pfbchroot}/pfb_unbound.ini"
    chmod 0600 "${pfbchroot}/pfb_unbound.ini" 2>/dev/null
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    mktemp() { return 1; }
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chgrp() { echo 'CHGRP'; }
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)"
    # Only the settings are not root's yet.
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    find() { case "$1:$*" in */pfb_unbound.ini:*-user*) ;; *) command find "$@" ;; esac; }
    dnsbl_cache own 2>/dev/null
    echo "status:$?"
    command find "${pfbchroot}/pfb_unbound.ini" -perm 0600 -exec cat {} + 2>/dev/null
    cleanup_sandbox
  )

  It "own leaves a data file as it is when no new one can be made"
    When call data_file_without_room earlier
    The output should equal 'status:1
EARLIER'
  End

  # Without the group the module could not read the new file: the earlier one stays.
  data_file_without_group() (
    setup_sandbox
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { :; }
    dc own
    echo 'EARLIER' > "${pfbchroot}/pfb_unbound.ini"
    chmod 0644 "${pfbchroot}/pfb_unbound.ini"
    ln "${pfbchroot}/pfb_unbound.ini" "${sandbox}/second"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chgrp() { return 1; }
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)" pfbgroup="$(id -gn)"
    dnsbl_cache own 2>/dev/null
    echo "status:$?"
    find "${pfbchroot}/pfb_unbound.ini" -links 2 -exec cat {} +
    find "${pfbchroot}" -name '.*' ! -path "${pfbchroot}" | wc -l | tr -d ' '
    cleanup_sandbox
  )

  It "own leaves a data file as it is when its group cannot be set"
    When call data_file_without_group
    The output should equal 'status:1
EARLIER
0'
  End

  # One command fails while own copies the settings, a file of root's with a second name. $1: the command, or none.
  data_copy_fails() (
    setup_sandbox
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { :; }
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chgrp() { :; }
    dc own
    _ini="${pfbchroot}/pfb_unbound.ini"
    echo 'EARLIER' > "${_ini}"
    chmod 0754 "${_ini}"
    ln "${_ini}" "${sandbox}/second"
    # Each stand-in notes when the name is not in use.
    in_use() { [ -e "${_ini}" ] || echo 'no name' >> "${sandbox}/gone"; }
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    case "$1" in
      ln) ln() { in_use; return 1; } ;;
      cat) cat() { in_use; case "$1" in */pfb_unbound.ini) printf 'EAR'; return 1 ;; *) command cat "$@" ;; esac; } ;;
      chmod) chmod() { in_use; case "$*" in 0640*pfb_unbound.ini*) return 1 ;; *) command chmod "$@" ;; esac; } ;;
      mv) mv() { in_use; case "$3" in */pfb_unbound.ini) return 1 ;; *) command mv "$@" ;; esac; } ;;
    esac
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)" pfbgroup="$(id -gn)"
    dnsbl_cache own 2>/dev/null
    echo "status:$?"
    in_use
    unset -f ln cat chmod mv 2>/dev/null
    echo "content:$(cat "${_ini}")"
    echo "earlier file, mode 0754:$(find "${_ini}" -links 2 -perm 0754 | wc -l | tr -d ' ')"
    echo "name in use:$([ -e "${sandbox}/gone" ] || echo always)"
    echo "folders and copies left:$(find "${pfbchroot}" -mindepth 1 -name '.*' | wc -l | tr -d ' ')"
    cleanup_sandbox
  )

  Describe 'a command that fails while a data file is copied'
    Parameters:value ln cat chmod mv

    It "own keeps the earlier file and says so ($1)"
      When call data_copy_fails "$1"
      The output should equal 'status:1
content:EARLIER
earlier file, mode 0754:1
name in use:always
folders and copies left:0'
    End
  End

  It "own puts the copy in place when no command fails"
    When call data_copy_fails none
    The output should equal 'status:0
content:EARLIER
earlier file, mode 0754:0
name in use:always
folders and copies left:0'
  End

  It "own reports success when there is no data file to write again"
    When call data_file_without_room missing
    The output should equal 'status:0'
  End

  # own checks a file and copies that same file, also when the name is given to something else in between.
  data_name_changes() (
    setup_sandbox
    dc own
    _ss="${pfbchroot}/pfb_py_ss.txt"
    echo 'ROWS' > "${_ss}"
    chmod 0644 "${_ss}"
    ln "${_ss}" "${sandbox}/second"
    echo 'OTHER' > "${sandbox}/other"
    chmod 0600 "${sandbox}/other"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chgrp() { :; }
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    find() {
      command find "$@"
      case "$*" in *pfb_py_ss.txt*-perm*) command rm -f "${_ss}"; ln -s "${sandbox}/other" "${_ss}" ;; esac
    }
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)" pfbgroup="$(id -gn)"
    dc own
    unset -f find
    grep -l OTHER "${pfbchroot}"/* "${pfbchroot}"/.[!.]* 2>/dev/null | while read -r _g; do [ -L "${_g}" ] || echo "copied:${_g##*/}"; done
    find "${sandbox}/other" -perm 0600 -exec cat {} +
    cleanup_sandbox
  )

  It "own copies only the file it has checked"
    When call data_name_changes
    The output should equal 'OTHER'
  End

  # The module can start at any time: the name is in use while its file is copied. The earlier file's mode is not changed.
  data_file_in_use() (
    setup_sandbox
    dc own
    echo 'EARLIER' > "${pfbchroot}/pfb_unbound.ini"
    chmod 0750 "${pfbchroot}/pfb_unbound.ini"
    ln "${pfbchroot}/pfb_unbound.ini" "${sandbox}/second"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chgrp() { :; }
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    cat() {
      case "$1" in */pfb_unbound.ini) [ -e "${pfbchroot}/pfb_unbound.ini" ] || echo 'no name' >> "${sandbox}/gone" ;; esac
      command cat "$@"
    }
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(( $(id -u) + 1 ))" pfbgroup="$(id -gn)"
    dc own
    unset -f cat
    cat "${pfbchroot}/pfb_unbound.ini" "${sandbox}/gone" 2>/dev/null
    find "${sandbox}/second" -perm 0750 | wc -l | tr -d ' '
    cleanup_sandbox
  )

  It "own leaves the name in use and the earlier file's mode as it was"
    When call data_file_in_use
    The output should equal 'EARLIER
1'
  End

  # A publication keeps the earlier TOP1M list under a second name until it is done. own can run beside it.
  top1m_backup_left() (
    setup_sandbox
    mkdir -p "${pfbchroot}"
    echo 'TOP1M' > "${pfbchroot}/pfb_py_top1m.txt"
    ln "${pfbchroot}/pfb_py_top1m.txt" "${pfbchroot}/.pfbtop1m_prev_x1"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(id -u)"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbgroup="$(id -gn)"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chgrp() { :; }
    dc own
    cat "${pfbchroot}/pfb_py_top1m.txt" "${pfbchroot}/.pfbtop1m_prev_x1"
    cleanup_sandbox
  )

  It "own keeps the TOP1M list and its backup"
    When call top1m_backup_left
    The output should equal 'TOP1M
TOP1M'
  End

  # Links and folders at the names of files.
  stage_over_other_names() {
    mkdir -p "${pfbchroot}/_include.inc/in" "${pfbchroot}/pfb_unbound.py" "${sandbox}/outside"
    chmod 0700 "${sandbox}/outside"
    echo 'CONTENT' > "${sandbox}/outside/file"
    ln -s "${sandbox}/outside" "${pfbchroot}/pfb_unbound_include.inc"
    ln -s "${sandbox}/outside/file" "${pfbchroot}/dnsbl_psl"
    ln -s "${sandbox}/outside/file" "${pfbchroot}/unbound.conf"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(( $(id -u) + 1 ))"
    dc stage
    unset pfbowner
    find "${sandbox}/outside" -prune -perm 0700 | wc -l | tr -d ' '
    ls "${sandbox}/outside"
    cat "${sandbox}/outside/file"
    grep -l CONTENT "${pfbchroot}"/* 2>/dev/null
    for _n in _include.inc pfb_unbound.py pfb_unbound_include.inc dnsbl_psl; do
      if [ -L "${pfbchroot}/${_n}" ]; then echo "${_n}:link"; elif [ -d "${pfbchroot}/${_n}" ]; then echo "${_n}:folder"; else echo "${_n}:file:$(cat "${pfbchroot}/${_n}")"; fi
    done
  }

  It "stage puts files where links and folders were, and leaves what they point to alone"
    setup_sandbox
    When call stage_over_other_names
    The output should equal '1
file
CONTENT
_include.inc:file:
pfb_unbound.py:file:PY-CODE-v1
pfb_unbound_include.inc:file:INC-CODE-v1
dnsbl_psl:file:PSL-AUTHORITY-v1'
    cleanup_sandbox
  End

  # aliastables() makes the folder at the boot of a RAM disk, before anything else does.
  aliastables_folder() (
    setup_sandbox
    pfbchroot="${sandbox}/new"
    # shellcheck disable=SC2034  # read by aliastables
    aliasarchive="${sandbox}/none.tar" USE_MFS_TMPVAR=1
    # shellcheck disable=SC2329  # invoked indirectly by aliastables
    pfb_ensure_mfs() { :; }
    # shellcheck disable=SC2329  # invoked indirectly by aliastables
    chown() { printf '%s\n' "$*" | sed "s#${sandbox}/##"; }
    aliastables
    find "${pfbchroot}" -prune -perm 1775 | sed "s#^${sandbox}/##"
    ls -A "${pfbchroot}" | LC_ALL=C sort
    cleanup_sandbox
  )

  # With DNSBL and pfB-DNS off this is the only step that prepares the folder at boot.
  It "aliastables prepares the chroot at the boot of a RAM disk"
    When call aliastables_folder
    The output should equal '-f root:unbound new
-hf root:unbound new/leases
new
_include.inc
access_lists.conf
dhcpleases_entries.conf
domainoverrides.conf
host_entries.conf
leases
pfb_unbound_include.inc
pfb_upstream_observer_include.inc
remotecontrol.conf
unbound.conf'
  End

  It 'stage copies the PSL authority by basename'
    setup_sandbox
    When call dc stage
    The contents of file "${pfbchroot}/dnsbl_psl" should equal 'PSL-AUTHORITY-v1'
    The contents of file "${pfbpkgdir}/dnsbl_psl" should equal 'PSL-AUTHORITY-v1'
    cleanup_sandbox
  End

  It 'stage is a no-op for the PSL authority when the shipped file is absent'
    setup_sandbox
    rm -f "${pfbpkgdir}/dnsbl_psl"
    When call dc stage
    The status should be success
    The path "${pfbchroot}/dnsbl_psl" should not be exist
    cleanup_sandbox
  End

  It 'save archives the generated set only (never the shipped files)'
    setup_sandbox
    pfbowner="$(id -u)"   # who root is here
    dc stage
    # A generation-consistent manifest + versioned raw dir + stale stage.
    generation='pfb_py_raw.0123456789abcdef0123456789abcdef'
    stage='pfb_py_raw.stage.abcdef0123456789abcdef0123456789'
    mkdir "${pfbchroot}/${generation}" "${pfbchroot}/${stage}"
    echo 'rawdata' > "${pfbchroot}/${generation}/feed.raw"
    echo 'partial' > "${pfbchroot}/${stage}/feed.raw"
    echo "{\"feeds\":[{\"raw\":\"${generation}/feed.raw\"}]}" > "${pfbchroot}/pfb_py_sources.json"
    true > "${pfbchroot}/pfb_py_sources.lock"
    echo 'ini' > "${pfbchroot}/pfb_unbound.ini"
    When call dc save
    # An archive was written.
    arc="$(pfb_spec_archive_path "${dnsblarchive}")"
    The path "$arc" should be exist
    # The archive carries the GENERATED files ...
    The result of "tar_list()" should include 'pfb_py_sources.json'
    The result of "tar_list_full()" should include "${generation}/feed.raw"
    The result of "tar_list()" should not include "${stage}"
    The result of "tar_list()" should not include 'pfb_py_sources.lock'
    The result of "tar_list()" should include 'pfb_unbound.ini'
    # ... and NOT the shipped files (re-staged from /usr/local on restore).
    The result of "tar_list()" should not include 'pfb_py_hsts.txt'
    The result of "tar_list()" should not include 'pfb_unbound_include.inc'
    # ... nor pfb_dnsbl_regex_rules.py (issue #1765): its basename matches
    # neither the pfb_unbound*/pfb_py_* archive glob, so it is shipped, not
    # generated -- re-staged from /usr/local on restore, same as the others.
    The result of "tar_list()" should not include 'pfb_dnsbl_regex_rules.py'
    # ... nor the shipped PSL authority (issue #1541): staged into the chroot by
    # `dc stage` above, but SHIPPED -- outside the pfb_unbound*/pfb_py_* archive
    # globs and re-staged from /usr/local on restore. Archiving it would
    # reinstate a stale authority on restore; this row pins that the staged
    # copy stays out of the archive.
    The result of "tar_list()" should not include 'dnsbl_psl'
    cleanup_sandbox
  End

  It 'save and restore preserves TOP1M detector sidecars and excludes transient DB files'
    setup_sandbox
    pfbdb="${sandbox}/db path [top1m]"
    mkdir -p "${pfbdb}" "${pfbchroot}"
    for _suffix in orig xxhash128 md5 source orig.etag orig.lastmod; do
      printf 'TOP1M-%s\n' "${_suffix}" > "${pfbdb}/top-1m.csv.zip.${_suffix}"
    done
    printf 'transient\n' > "${pfbdb}/.pfbtop1m_stage"
    printf 'unrelated\n' > "${pfbdb}/other.db"
    printf 'TOP1M-GENERATED\n' > "${pfbchroot}/pfb_py_top1m.txt"
    top1m_orig_cksum="$(cksum "${pfbdb}/top-1m.csv.zip.orig")"
    top1m_xxh_cksum="$(cksum "${pfbdb}/top-1m.csv.zip.xxhash128")"
    top1m_md5_cksum="$(cksum "${pfbdb}/top-1m.csv.zip.md5")"
    top1m_source_cksum="$(cksum "${pfbdb}/top-1m.csv.zip.source")"
    top1m_etag_cksum="$(cksum "${pfbdb}/top-1m.csv.zip.orig.etag")"
    top1m_lastmod_cksum="$(cksum "${pfbdb}/top-1m.csv.zip.orig.lastmod")"
    When call save_restore_top1m
    The output should include 'ARCHIVE:'
    The output should include "${pfbdb}/top-1m.csv.zip.orig"
    The output should include "${pfbdb}/top-1m.csv.zip.xxhash128"
    The output should include "${pfbdb}/top-1m.csv.zip.md5"
    The output should include "${pfbdb}/top-1m.csv.zip.source"
    The output should include "${pfbdb}/top-1m.csv.zip.orig.etag"
    The output should include "${pfbdb}/top-1m.csv.zip.orig.lastmod"
    The output should include "${pfbchroot}/pfb_py_top1m.txt"
    The output should not include "${pfbdb}/.pfbtop1m_stage"
    The output should not include "${pfbdb}/other.db"
    The contents of file "${pfbchroot}/pfb_py_top1m.txt" should equal 'TOP1M-GENERATED'
    The value "$(top1m_cksum "${pfbdb}/top-1m.csv.zip.orig")" should equal "${top1m_orig_cksum}"
    The value "$(top1m_cksum "${pfbdb}/top-1m.csv.zip.xxhash128")" should equal "${top1m_xxh_cksum}"
    The value "$(top1m_cksum "${pfbdb}/top-1m.csv.zip.md5")" should equal "${top1m_md5_cksum}"
    The value "$(top1m_cksum "${pfbdb}/top-1m.csv.zip.source")" should equal "${top1m_source_cksum}"
    The value "$(top1m_cksum "${pfbdb}/top-1m.csv.zip.orig.etag")" should equal "${top1m_etag_cksum}"
    The value "$(top1m_cksum "${pfbdb}/top-1m.csv.zip.orig.lastmod")" should equal "${top1m_lastmod_cksum}"
    The path "${pfbdb}/.pfbtop1m_stage" should not be exist
    The path "${pfbdb}/other.db" should not be exist
    cleanup_sandbox
  End

  It 'save archives only existing TOP1M detector sidecars'
    setup_sandbox
    printf 'TOP1M-ORIG\n' > "${pfbdb}/top-1m.csv.zip.orig"
    When call dc save
    The result of "tar_list_full()" should include "${pfbdb}/top-1m.csv.zip.orig"
    The result of "tar_list_full()" should not include "${pfbdb}/top-1m.csv.zip.xxhash128"
    The result of "tar_list_full()" should not include "${pfbdb}/top-1m.csv.zip.md5"
    The result of "tar_list_full()" should not include "${pfbdb}/top-1m.csv.zip.source"
    The result of "tar_list_full()" should not include "${pfbdb}/top-1m.csv.zip.orig.etag"
    The result of "tar_list_full()" should not include "${pfbdb}/top-1m.csv.zip.orig.lastmod"
    cleanup_sandbox
  End

  # Wrapper: report the wiped-chroot before-state, then restore — so the test proves
  # restore CAUSED the generated state to reappear (not a leftover from before).
  restore_and_report() {
    if [ -e "${pfbchroot}/pfb_py_sources.json" ]; then
      echo 'PRE:present'
    else
      echo 'PRE:wiped'
    fi
    dc restore
    echo 'POST:restored'
  }

  It 'restore round-trips the generated state and re-stages current shipped code'
    setup_sandbox
    dc stage
    echo 'MANIFEST-v1' > "${pfbchroot}/pfb_py_sources.json"
    echo 'ini-v1' > "${pfbchroot}/pfb_unbound.ini"
    dc save
    # Simulate a RAM-disk reboot: wipe the whole chroot.
    rm -rf "${pfbchroot}"
    # Bump the shipped code in /usr/local to prove restore re-stages CURRENT code.
    echo 'PY-CODE-v2' > "${pfbpkgdir}/pfb_unbound.py"
    When call restore_and_report
    # Before: the chroot was wiped; After: restore ran.
    The output should include 'PRE:wiped'
    The output should include 'POST:restored'
    # The generated state came back from the archive (round-trip).
    The contents of file "${pfbchroot}/pfb_py_sources.json" should equal 'MANIFEST-v1'
    The contents of file "${pfbchroot}/pfb_unbound.ini" should equal 'ini-v1'
    # The shipped code is the CURRENT /usr/local copy (v2), not a stale archived v1.
    The contents of file "${pfbchroot}/pfb_unbound.py" should equal 'PY-CODE-v2'
    # Mount-point dirs are present again after restore.
    The path "${pfbchroot}/lib" should be directory
    cleanup_sandbox
  End

  It 'restore round-trips a manifest with its referenced versioned raw generation'
    setup_sandbox
    pfbowner="$(id -u)"   # who root is here
    dc stage
    generation='pfb_py_raw.0123456789abcdef0123456789abcdef'
    mkdir "${pfbchroot}/${generation}"
    echo 'RAW-v1' > "${pfbchroot}/${generation}/feed.raw"
    echo "{\"feeds\":[{\"raw\":\"${generation}/feed.raw\"}]}" > "${pfbchroot}/pfb_py_sources.json"
    dc save
    rm -rf "${pfbchroot}"
    When call dc restore
    The path "${pfbchroot}/${generation}" should be directory
    The contents of file "${pfbchroot}/${generation}/feed.raw" should equal 'RAW-v1'
    The contents of file "${pfbchroot}/pfb_py_sources.json" should include "${generation}/feed.raw"
    cleanup_sandbox
  End

  It 're-stages the CURRENT TLD oracle on restore, not a stale archived copy (issue #1255)'
    setup_sandbox
    dc stage
    dc save
    rm -rf "${pfbchroot}"
    # Bump the shipped oracle to prove restore re-stages CURRENT code, like pfb_unbound.py.
    echo 'PSL-AUTHORITY-v2' > "${pfbpkgdir}/dnsbl_psl"
    When call dc restore
    The contents of file "${pfbchroot}/dnsbl_psl" should equal 'PSL-AUTHORITY-v2'
    cleanup_sandbox
  End

  # issue #4843: an archive saved by an earlier build holds the count as root's, and the Python module
  # (user unbound) cannot write a root-owned file. $1: root's user id here; $2: "second" gives the count a second name.
  restore_count_of() (
    setup_sandbox
    mkdir -p "${pfbchroot}"
    echo '26813' > "${pfbchroot}/pfb_py_count"
    if [ "${2:-}" = second ]; then ln "${pfbchroot}/pfb_py_count" "${pfbchroot}/pfb_py_count2"; fi
    dc save
    rm -rf "${pfbchroot}"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$1"
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() { case "$3" in */pfb_py_count) echo 'CHOWN-COUNT' ;; esac; }
    dnsbl_cache restore
    cat "${pfbchroot}/pfb_py_count" 2>/dev/null || echo 'no count'
    cleanup_sandbox
  )

  It "restore removes a count that is root's, and the module writes a new one (issue #4843)"
    When call restore_count_of "$(id -u)"
    The output should equal 'no count'
  End

  It "restore removes a count that is root's when it has a second name too"
    When call restore_count_of "$(id -u)" second
    The output should equal 'no count'
  End

  It "restore keeps the module's own count"
    When call restore_count_of "$(( $(id -u) + 1 ))"
    The output should equal '26813'
  End

  restore_without_count() (
    setup_sandbox
    dc restore
    ls "${pfbchroot}/pfb_py_count" 2>/dev/null || echo 'no count'
    cleanup_sandbox
  )

  It 'restore leaves a missing count alone (issue #4843)'
    When call restore_without_count
    The output should equal 'no count'
  End

  It 'restore with no archive still stages the shipped files (first boot / no prior save)'
    setup_sandbox
    # No save() ran, so no archive exists — restore must still stage the shipped files.
    When call dc restore
    arc="$(pfb_spec_archive_path "${dnsblarchive}")"
    The value "$arc" should equal ''
    The path "${pfbchroot}/pfb_unbound.py" should be exist
    The path "${pfbchroot}/lib" should be directory
    cleanup_sandbox
  End
End

# The shared archive helpers (#468) back BOTH the DNSBL cache and the IP aliastables.
# Round-trip + the read of an older .bz2 + the retire-on-write.
Describe 'pfblockerng.sh archive helpers (#468)'
  BeforeAll 'pfb_source'

  # shellcheck disable=SC2034  # pathtar is read by the sourced helpers
  setup_arc() {
    arcbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbarc.XXXXXX")"
    pathtar="/usr/bin/tar"
    arc_base="${arcbox}/data.tar"   # extension-less BASE; compress appends .zst
    arc_bz2="${arc_base}.bz2"
    # A payload file to archive, addressed with an absolute path so -P keeps it.
    payload="${arcbox}/payload.txt"
    echo 'PAYLOAD-v1' > "${payload}"
  }
  cleanup_arc() { rm -rf "${arcbox}"; }

  It 'compress writes an archive and extract round-trips it'
    setup_arc
    When call pfb_archive_compress "${arc_base}" "${payload}"
    The status should be success
    # An archive exists.
    arc="$(pfb_spec_archive_path "${arc_base}")"
    The path "$arc" should be exist
    # Before: remove the payload so extract must restore it.
    rm -f "${payload}"
    pfb_archive_extract "${arc_base}" 2>/dev/null
    The contents of file "${payload}" should equal 'PAYLOAD-v1'
    cleanup_arc
  End

  # Wrapper: report the legacy-present before-state, then compress -- proving the legacy
  # bz2 was there first and a verified write retired it.
  compress_and_report() {
    if [ -f "${arc_bz2}" ]; then echo 'PRE:legacy-present'; else echo 'PRE:legacy-absent'; fi
    pfb_archive_compress "${arc_base}" "${payload}"
    if pfb_spec_archive_path "${arc_base}" >/dev/null && [ -n "$(pfb_spec_archive_path "${arc_base}")" ]; then
      echo 'POST:archive-present'
    fi
  }

  It 'compress leaves exactly one current archive (retiring a pre-existing bz2)'
    setup_arc
    # Given: a pre-existing legacy bz2 archive (an old install).
    /usr/bin/tar -Pjcf "${arc_bz2}" "${payload}"
    When call compress_and_report
    The status should be success
    The output should include 'PRE:legacy-present'
    The output should include 'POST:archive-present'
    cleanup_arc
  End

  # issue #713 bug 7: POSIX sh has no pipefail, so the OLD `tar -Pcf - ... | zstd
  # ...` pipe silently discarded a failed/truncated tar's exit status (only
  # zstd's mattered), and "zstd -tq" verifies only the zstd FRAMING, not tar
  # completeness -- so a truncated tar stream still compressed into a small but
  # VALID .zst, publishing a corrupt archive AND deleting the still-good .bz2.
  # A tar stand-in that dies mid-write (simulates a killed process / disk-full /
  # a genuinely truncated source) reproduces the exact shape: it writes SOME
  # bytes then exits non-zero, same as a real truncated tar stream would.
  write_faketar() {
    cat > "${arcbox}/faketar" <<'EOF'
#!/bin/sh
printf 'PARTIAL-NOT-A-COMPLETE-TAR-STREAM'
exit 2
EOF
    chmod +x "${arcbox}/faketar"
  }

  # Wrapper: report the pre-existing .bz2's validity, run compress with a tar
  # that dies mid-stream, then report compress's own exit status plus the
  # POST-run .bz2 validity -- so the example proves the failed attempt neither
  # published a corrupt .zst nor damaged the pre-existing backup (not just that
  # a .bz2 happens to exist afterwards).
  faketar_compress_and_report() {
    # Given: a pre-existing, verified-good .bz2 backup (as if from a prior run).
    /usr/bin/tar -Pjcf "${arc_bz2}" "${payload}"
    if /usr/bin/tar -Ptjf "${arc_bz2}" >/dev/null 2>&1; then echo 'PRE:bz2-valid'; else echo 'PRE:bz2-invalid'; fi
    write_faketar
    pathtar="${arcbox}/faketar"
    pfb_archive_compress "${arc_base}" "${payload}"
    echo "COMPRESS_RC:$?"
    pathtar='/usr/bin/tar'
    if /usr/bin/tar -Ptjf "${arc_base}.old" >/dev/null 2>&1; then echo 'POST:old-valid'; else echo 'POST:old-invalid'; fi
  }

  It 'compress never publishes a corrupt .zst and never loses the pre-existing .bz2 when tar fails (issue #713 bug 7)'
    setup_arc
    When call faketar_compress_and_report
    The output should include 'PRE:bz2-valid'
    The output should include 'COMPRESS_RC:1'
    # The pre-existing .bz2 is kept as .old: still a valid, complete archive.
    The output should include 'POST:old-valid'
    # No .zst was ever published -- a truncated tar must never reach the
    # "zstd -tq passed, publish it" branch.
    The path "${arc_base}.zst" should not be exist
    The path "${arc_base}.old" should be exist
    payload_content="$(/usr/bin/tar -Pxjf "${arc_base}.old" -O)"
    The value "$payload_content" should equal 'PAYLOAD-v1'
    # No leftover mktemp temp files from the failed attempt.
    leftover="$(find "${arcbox}" -maxdepth 1 -name "$(basename "${arc_base}").??????" 2>/dev/null)"
    The value "$leftover" should equal ''
    cleanup_arc
  End

  # Wrapper: report the no-archive before-state, then extract from the bz2.
  extract_legacy_and_report() {
    if [ -f "${arc_base}.zst" ]; then echo 'PRE:zst-present'; else echo 'PRE:zst-absent'; fi
    pfb_archive_extract "${arc_base}"
    echo 'POST:extracted'
  }

  It 'extract reads a bz2 archive when no zst exists (legacy install upgrade)'
    setup_arc
    # Given: only a bz2 archive exists (no zst yet -- pre-upgrade).
    /usr/bin/tar -Pjcf "${arc_bz2}" "${payload}"
    rm -f "${payload}"
    When call extract_legacy_and_report
    The output should include 'PRE:zst-absent'
    The output should include 'POST:extracted'
    # Then: the payload is restored from the bz2 archive.
    The contents of file "${payload}" should equal 'PAYLOAD-v1'
    cleanup_arc
  End
End
