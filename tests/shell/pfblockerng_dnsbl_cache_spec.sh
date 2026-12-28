#shellcheck shell=sh
# pfblockerng.sh dnsbl_cache (#468) — keep DNSBL alive across a RAM-disk /var reboot.
#
# Pins the subcommands against a sandbox chroot:
#   stage   -- drops the retired files and creates the nullfs/devfs mount-point dirs
#              (the fresh-MFS fix that made pfb_python_mount fail).
#   teardown -- removes the retired files from the chroot.
#   restore -- stages over an empty chroot (nothing is archived since #4303).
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
    # Overridable locations the sourced dnsbl_cache() reads.
    pfbchroot="${sandbox}/chroot"
    pfbpkgdir="${sandbox}/pkg"
    pfbdb="${sandbox}/db"
    dnsblarchive="${sandbox}/pfb_dnsbl_cache.tar"   # extension-less BASE
    pathtar="/usr/bin/tar"
    mkdir -p "${pfbpkgdir}" "${pfbdb}"
    # The shipped files (current code in /usr/local).
    echo 'RULES-CODE-v1' > "${pfbpkgdir}/pfb_dnsbl_regex_rules.py"
    echo 'INC-CODE-v1' > "${pfbpkgdir}/pfb_unbound_include.inc"
    echo 'WRAPPER-CODE-v1' > "${pfbpkgdir}/pfb_python.sh"
    chmod +x "${pfbpkgdir}/pfb_python.sh"
    echo 'PSL-AUTHORITY-v1' > "${pfbpkgdir}/dnsbl_psl"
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

  It 'stage creates the mount-point dirs and stages no file'
    setup_sandbox
    # Before: the chroot does not exist at all (fresh MFS).
    When call dc stage
    # The retired module's mount hook is not staged: no unbound.conf names pfb_unbound.py here (#3795).
    The path "${pfbchroot}/pfb_unbound_include.inc" should not be exist
    # Core reads the package's PSL itself (#4449).
    The path "${pfbchroot}/dnsbl_psl" should not be exist
    # The retired files are not staged even though the package still ships two of them under /usr/local (#3791).
    The path "${pfbchroot}/pfb_dnsbl_regex_rules.py" should not be exist
    The path "${pfbchroot}/pfb_python.sh" should not be exist
    # The mount-point dirs exist (the fresh-MFS fix).
    The path "${pfbchroot}/lib" should be directory
    The path "${pfbchroot}/dev" should be directory
    The path "${pfbchroot}/var/log/pfblockerng" should be directory
    The path "${pfbchroot}/usr/local/share/GeoIP" should be directory
    cleanup_sandbox
  End

  # Every file an older package staged into the chroot that nothing reads any more (#3791).
  plant_retired() {
    mkdir -p "${pfbchroot}/__pycache__"
    echo 'PY-CODE-OLD' > "${pfbchroot}/pfb_unbound.py"
    echo 'FP-OLD' > "${pfbchroot}/pfb_py_module.applied"
    echo 'RULES-OLD' > "${pfbchroot}/pfb_dnsbl_regex_rules.py"
    echo 'WRAPPER-OLD' > "${pfbchroot}/pfb_python.sh"
    echo 'PYC-OLD' > "${pfbchroot}/__pycache__/pfb_unbound.cpython-311.pyc"
  }

  It 'stage removes what an older package left in the chroot: the module, its fingerprint, the regex rules, the wrapper and __pycache__ (#3791)'
    setup_sandbox
    mkdir -p "${pfbchroot}"
    plant_retired
    When call dc stage
    The path "${pfbchroot}/pfb_unbound.py" should not be exist
    The path "${pfbchroot}/pfb_py_module.applied" should not be exist
    The path "${pfbchroot}/pfb_dnsbl_regex_rules.py" should not be exist
    The path "${pfbchroot}/pfb_python.sh" should not be exist
    The path "${pfbchroot}/__pycache__" should not be exist
    cleanup_sandbox
  End

  # The files the decider read from /var/unbound before Core built its snapshot from the package's own copies (#4449)
  core_reads_none() {
    mkdir -p "${pfbchroot}"
    for _n in dnsbl_psl pfb_py_ss.txt pfb_py_top1m.txt pfb_py_data.txt pfb_py_zone.txt pfb_py_data.txt.raw pfb_py_zone.txt.raw; do
      echo 'OLD' > "${pfbchroot}/${_n}"
    done
    dc stage
    ls -A "${pfbchroot}" | grep -v '^\(lib\|dev\|var\|usr\|pfb\|leases\|_include.inc\)$' || echo 'none left'
  }

  It 'stage removes the files Core no longer reads from the chroot, and stages none (#4449)'
    setup_sandbox
    When call core_reads_none
    The output should equal 'none left'
    cleanup_sandbox
  End

  # The Resolver hook (#4672): pfSense loads it from the chroot in rc.bootup, where a RAM-disk /var starts empty.
  hook_restored() {
    rm -rf "${pfbchroot}"
    echo 'HOOK-v1' > "${pfbpkgdir}/pfb_core_include.inc"
    dc restore
    cat "${pfbchroot}/pfb_core_include.inc"
    echo 'HOOK-v2' > "${pfbpkgdir}/pfb_core_include.inc"
    dc stage
    cat "${pfbchroot}/pfb_core_include.inc"
    dc teardown
    cat "${pfbchroot}/pfb_core_include.inc"
  }

  # DNSBL off tears down while pfB-DNS may be on: the hook stays until the package goes (pfb_dns_proxy_deinstall()).
  It "restore and stage put the package's Resolver hook in the chroot, and teardown leaves it (#4672)"
    setup_sandbox
    When call hook_restored
    The output should equal 'HOOK-v1
HOOK-v2
HOOK-v2'
    cleanup_sandbox
  End

  # The Unbound Python module's other files (#4619), seen on the owner's firewall after the 26.07 -> 26.10 upgrade, beside
  # what is live in the chroot: Unbound's conf, the Resolver hook, and the DNS statistics Core moves into its
  # own folder at start (--dns-stats-from).
  module_leftovers() {
    mkdir -p "${pfbchroot}"
    for _n in pfb_py_reload pfb_py_reload.applied pfb_unbound.ini pfb_py_whitelist.txt pfb_py_sources.lock \
      pfb_py_cache.sqlite.invalid pfb_py_sources.json pfb_dns_decider.applied pfb_py_ss.raw \
      unbound.conf pfb_core_include.inc pfb_py_dnsbl.sqlite pfb_py_resolver.sqlite; do
      echo 'OLD' > "${pfbchroot}/${_n}"
    done
    dc stage
    ls -A "${pfbchroot}" | grep -v '^\(lib\|dev\|var\|usr\|pfb\|leases\|_include.inc\)$' | LC_ALL=C sort
  }

  It "stage removes the Unbound Python module's leftovers and keeps the live files (#4619)"
    setup_sandbox
    When call module_leftovers
    The output should equal 'pfb_core_include.inc
pfb_py_dnsbl.sqlite
pfb_py_resolver.sqlite
unbound.conf'
    cleanup_sandbox
  End

  It 'teardown removes what an older package left in the chroot (#3791)'
    setup_sandbox
    dc stage
    plant_retired
    When call dc teardown
    The path "${pfbchroot}/pfb_unbound.py" should not be exist
    The path "${pfbchroot}/pfb_py_module.applied" should not be exist
    The path "${pfbchroot}/pfb_dnsbl_regex_rules.py" should not be exist
    The path "${pfbchroot}/pfb_python.sh" should not be exist
    cleanup_sandbox
  End

  # Unbound's conf still naming the retired module (#3838). An upgrade whose removal of Unbound's python settings
  # config.xml refused leaves unbound.conf loading pfb_unbound.py, and pfBlockerNG restarts Unbound from that conf:
  # deleting the script under it makes that start fail, so DNS is down. The conf in the chroot decides, at deletion.
  name_module_in_conf() {
    printf 'server:\n\tmodule-config: "python validator iterator"\npython:\npython-script: pfb_unbound.py\n' > "${pfbchroot}/unbound.conf"
  }
  name_observer_in_conf() {
    printf 'server:\n\tmodule-config: "python validator iterator"\npython:\npython-script: pfb_upstream_observer.py\n' > "${pfbchroot}/unbound.conf"
  }
  # The script and the rules it imports, by what a dnsbl_cache run left of them.
  module_files_state() {
    for _n in pfb_unbound.py pfb_dnsbl_regex_rules.py; do
      if [ -e "${pfbchroot}/${_n}" ]; then echo "${_n}:kept"; else echo "${_n}:gone"; fi
    done
  }
  # Before-state, a run under a conf that names the module, then the same run once the conf names another script.
  named_then_not() {
    [ -e "${pfbchroot}/pfb_unbound.py" ] && echo 'PRE:module-present'
    dc "$1"
    module_files_state
    name_observer_in_conf
    dc "$1"
    module_files_state
  }

  It 'stage keeps the module and its rules while unbound.conf still names pfb_unbound.py, and drops them once it does not (#3838)'
    setup_sandbox
    mkdir -p "${pfbchroot}"
    plant_retired
    name_module_in_conf
    When call named_then_not stage
    The line 1 of output should equal 'PRE:module-present'
    The line 2 of output should equal 'pfb_unbound.py:kept'
    The line 3 of output should equal 'pfb_dnsbl_regex_rules.py:kept'
    The line 4 of output should equal 'pfb_unbound.py:gone'
    The line 5 of output should equal 'pfb_dnsbl_regex_rules.py:gone'
    # What Unbound does not load goes either way.
    The path "${pfbchroot}/pfb_py_module.applied" should not be exist
    The path "${pfbchroot}/pfb_python.sh" should not be exist
    cleanup_sandbox
  End

  It 'teardown keeps the module and its rules while unbound.conf still names pfb_unbound.py, and drops them once it does not (#3838)'
    setup_sandbox
    dc stage
    plant_retired
    name_module_in_conf
    When call named_then_not teardown
    The line 1 of output should equal 'PRE:module-present'
    The line 2 of output should equal 'pfb_unbound.py:kept'
    The line 3 of output should equal 'pfb_dnsbl_regex_rules.py:kept'
    The line 4 of output should equal 'pfb_unbound.py:gone'
    The line 5 of output should equal 'pfb_dnsbl_regex_rules.py:gone'
    The path "${pfbchroot}/pfb_py_module.applied" should not be exist
    cleanup_sandbox
  End

  It 'retire keeps the module and its rules while unbound.conf still names pfb_unbound.py, and drops them once it does not (#3896)'
    setup_sandbox
    dc stage
    plant_retired
    echo 'HSTS-old' > "${pfbchroot}/pfb_py_hsts.txt"
    name_module_in_conf
    When call named_then_not retire
    The line 1 of output should equal 'PRE:module-present'
    The line 2 of output should equal 'pfb_unbound.py:kept'
    The line 3 of output should equal 'pfb_dnsbl_regex_rules.py:kept'
    The line 4 of output should equal 'pfb_unbound.py:gone'
    The line 5 of output should equal 'pfb_dnsbl_regex_rules.py:gone'
    The path "${pfbchroot}/pfb_py_module.applied" should not be exist
    # The HSTS list goes with the retired set (#4053).
    The path "${pfbchroot}/pfb_py_hsts.txt" should not be exist
    cleanup_sandbox
  End

  # The retired module's mount hook (pfb_unbound_include.inc) follows the module (#3795): pfSense runs it before it
  # starts Unbound and it nullfs-mounts the folders pfb_unbound.py reads, so it stays exactly while unbound.conf
  # still names the module, and goes once it does not.
  include_state() {
    if [ -e "${pfbchroot}/pfb_unbound_include.inc" ]; then
      echo "include:$(cat "${pfbchroot}/pfb_unbound_include.inc")"
    else
      echo 'include:gone'
    fi
  }
  include_named_then_not() {
    include_state
    dc "$1"
    include_state
    name_observer_in_conf
    dc "$1"
    include_state
  }
  plant_old_include() {
    mkdir -p "${pfbchroot}"
    echo 'INC-OLD' > "${pfbchroot}/pfb_unbound_include.inc"
  }

  It 'stage restages the package mount hook while unbound.conf still names pfb_unbound.py, and drops it once it does not (#3795)'
    setup_sandbox
    plant_old_include
    name_module_in_conf
    When call include_named_then_not stage
    The line 1 of output should equal 'include:INC-OLD'
    The line 2 of output should equal 'include:INC-CODE-v1'
    The line 3 of output should equal 'include:gone'
    cleanup_sandbox
  End

  It 'teardown keeps the mount hook while unbound.conf still names pfb_unbound.py, and drops it once it does not (#3795)'
    setup_sandbox
    plant_old_include
    name_module_in_conf
    When call include_named_then_not teardown
    The line 1 of output should equal 'include:INC-OLD'
    The line 2 of output should equal 'include:INC-OLD'
    The line 3 of output should equal 'include:gone'
    cleanup_sandbox
  End

  # The hook's nullfs mounts outlive it until reboot (#3917): an older package's hook mounted these (lib twice: stacked
  # mounts), and pfSense's own python mounts (usr/local/lib) sit beside them. Fake mount(8)/umount(8) over a mount
  # table file; the fake umount takes `-t nullfs <dir>` and drops the topmost mount on <dir> only.
  fake_mounts() {
    mounttab="${sandbox}/mounttab"
    true > "${mounttab}"
    for _d in lib lib var/log/pfblockerng usr/local/share/GeoIP usr/local/lib; do
      echo "/${_d} on ${pfbchroot}/${_d} (nullfs, local, read-only)" >> "${mounttab}"
    done
    pfbmount="${sandbox}/mount"
    pfbumount="${sandbox}/umount"
    printf '#!/bin/sh\ncat "%s"\n' "${mounttab}" > "${pfbmount}"
    # shellcheck disable=SC2016  # $3 and the awk fields belong to the fake umount
    printf '#!/bin/sh\n[ "$1 $2" = "-t nullfs" ] || exit 64\nawk -v m=" on $3 (" '"'"'!d && index($0, m) { d = 1; next } 1'"'"' "%s" > "%s.new"; mv "%s.new" "%s"\n' \
      "${mounttab}" "${mounttab}" "${mounttab}" "${mounttab}" > "${pfbumount}"
    chmod +x "${pfbmount}" "${pfbumount}"
  }
  mounts_named_then_not() {
    dc "$1"
    echo "named:$(sed 's#^/\([^ ]*\) .*#\1#' "${mounttab}" | tr '\n' ' ')"
    name_observer_in_conf
    dc "$1"
    echo "observer:$(sed 's#^/\([^ ]*\) .*#\1#' "${mounttab}" | tr '\n' ' ')"
  }

  It 'retire unmounts the retired hook'"'"'s chroot mounts once unbound.conf stops naming pfb_unbound.py, and leaves the others (#3917)'
    setup_sandbox
    plant_old_include
    name_module_in_conf
    fake_mounts
    When call mounts_named_then_not retire
    The line 1 of output should equal 'named:lib lib var/log/pfblockerng usr/local/share/GeoIP usr/local/lib '
    The line 2 of output should equal 'observer:usr/local/lib '
    cleanup_sandbox
  End

  It 'teardown unmounts the retired hook'"'"'s chroot mounts once unbound.conf stops naming pfb_unbound.py, and leaves the others (#3917)'
    setup_sandbox
    plant_old_include
    name_module_in_conf
    fake_mounts
    When call mounts_named_then_not teardown
    The line 1 of output should equal 'named:lib lib var/log/pfblockerng usr/local/share/GeoIP usr/local/lib '
    The line 2 of output should equal 'observer:usr/local/lib '
    cleanup_sandbox
  End

  # What the run says on stderr when it keeps the module (dc discards stderr with the off-appliance chown noise).
  stage_says() {
    dnsbl_cache stage 2>&1 >/dev/null | grep 'pfb_unbound.py' || true
  }

  It 'stage says why it keeps the module (#3838)'
    setup_sandbox
    mkdir -p "${pfbchroot}"
    plant_retired
    name_module_in_conf
    When call stage_says
    The output should include 'unbound.conf still names it'
    cleanup_sandbox
  End

  # Saying why is a courtesy: a run that cannot write it (stderr closed) keeps the module all the same.
  stage_with_stderr_closed() {
    dnsbl_cache stage 2>&- || true
    module_files_state
  }

  It 'stage keeps the module when it cannot say why (#3838)'
    setup_sandbox
    mkdir -p "${pfbchroot}"
    plant_retired
    name_module_in_conf
    When call stage_with_stderr_closed
    The line 1 of output should equal 'pfb_unbound.py:kept'
    The line 2 of output should equal 'pfb_dnsbl_regex_rules.py:kept'
    cleanup_sandbox
  End

  # The upstream observer and its boot hook an older package staged (#4303 retired them): gone once unbound.conf names
  # no observer, kept while it does (an upgrade whose removal of Unbound's python settings config.xml refused: Unbound
  # does not start from a conf whose python-script is missing).
  plant_old_observer() {
    mkdir -p "${pfbchroot}"
    echo 'OBSERVER-OLD' > "${pfbchroot}/pfb_upstream_observer.py"
    echo 'OBSERVER-INC-OLD' > "${pfbchroot}/pfb_upstream_observer_include.inc"
  }
  observer_state() {
    for _n in pfb_upstream_observer.py pfb_upstream_observer_include.inc; do
      if [ -e "${pfbchroot}/${_n}" ]; then echo "${_n}:$(cat "${pfbchroot}/${_n}")"; else echo "${_n}:gone"; fi
    done
  }
  observer_after() {
    observer_state
    dc "$1"
    observer_state
  }

  It 'stage drops the observer and its boot hook an older package staged once unbound.conf names no observer (#4303)'
    setup_sandbox
    plant_old_observer
    name_module_in_conf
    When call observer_after stage
    The line 1 of output should equal 'pfb_upstream_observer.py:OBSERVER-OLD'
    The line 2 of output should equal 'pfb_upstream_observer_include.inc:OBSERVER-INC-OLD'
    The line 3 of output should equal 'pfb_upstream_observer.py:gone'
    The line 4 of output should equal 'pfb_upstream_observer_include.inc:gone'
    cleanup_sandbox
  End

  It 'stage keeps the observer and its boot hook, as they are, while unbound.conf still names pfb_upstream_observer.py (#4303)'
    setup_sandbox
    plant_old_observer
    name_observer_in_conf
    When call observer_after stage
    The line 3 of output should equal 'pfb_upstream_observer.py:OBSERVER-OLD'
    The line 4 of output should equal 'pfb_upstream_observer_include.inc:OBSERVER-INC-OLD'
    cleanup_sandbox
  End

  It 'teardown removes the retired files from a chroot path with spaces'
    setup_sandbox
    pfbchroot="${sandbox}/chroot path"
    dc stage
    plant_retired
    for _f in dnsbl_psl pfb_unbound_include.inc pfb_py_hsts.txt; do echo 'OLD' > "${pfbchroot}/${_f}"; done
    When call dc teardown
    The status should be success
    The path "${pfbchroot}/pfb_dnsbl_regex_rules.py" should not be exist
    The path "${pfbchroot}/pfb_unbound.py" should not be exist
    The path "${pfbchroot}/pfb_unbound_include.inc" should not be exist
    The path "${pfbchroot}/pfb_py_hsts.txt" should not be exist
    The path "${pfbchroot}/pfb_python.sh" should not be exist
    The path "${pfbchroot}/dnsbl_psl" should not be exist
    cleanup_sandbox
  End

  teardown_twice() {
    dnsbl_cache teardown 2>/dev/null
    first=$?
    dnsbl_cache teardown 2>/dev/null
    second=$?
    printf '%s:%s\n' "${first}" "${second}"
  }

  It 'teardown is idempotent when all files are already absent'
    setup_sandbox
    pfbchroot="${sandbox}/chroot path"
    dc stage
    dc teardown
    When call teardown_twice
    The output should equal '0:0'
    cleanup_sandbox
  End

  # Unbound runs as its own user, and pfSense trusts files of this folder as root: the folder is root's and sticky, so
  # that user makes files there and replaces its own, never root's. Only root writes in its pfb folder.
  stage_root_chown() (
    setup_sandbox
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() {
      case "$3" in
        "${pfbchroot}") printf '%s %s CHROOT\n' "$1" "$2" ;;
        "${pfbchroot}/pfb") printf '%s %s PFB\n' "$1" "$2" ;;
      esac
    }
    mkdir -p "${pfbchroot}/pfb"
    chmod 0777 "${pfbchroot}/pfb"
    dnsbl_cache stage
    find "${pfbchroot}" -prune -perm 1775 | sed "s#^${sandbox}/##"
    find "${pfbchroot}/pfb" -prune -perm 0755 | sed "s#^${sandbox}/##"
    cleanup_sandbox
  )

  It "stage makes the chroot root's and sticky, and its pfb folder root's alone, without recursive ownership changes"
    When call stage_root_chown
    The output should equal '-f root:unbound CHROOT
-hf root:unbound PFB
chroot
chroot/pfb'
  End

  inode() { ls -di "$1" | awk '{ print $1 }'; }

  # $1: the owner the files should have. The second name of each file stands for one Unbound's user still holds open.
  stage_over_files_of() {
    umask 022
    mkdir -p "${pfbchroot}" "${sandbox}/held"
    echo 'HOOK' > "${pfbpkgdir}/pfb_core_include.inc"
    for _n in unbound.conf pfb_core_include.inc _include.inc; do
      echo 'HOOK' > "${pfbchroot}/${_n}"
      ln "${pfbchroot}/${_n}" "${sandbox}/held/${_n}"
    done
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$1"
    dc stage
    for _n in unbound.conf pfb_core_include.inc _include.inc; do
      if [ "$(inode "${pfbchroot}/${_n}")" = "$(inode "${sandbox}/held/${_n}")" ]; then _s='same'; else _s='new'; fi
      echo "${_n}:${_s}:$(cat "${pfbchroot}/${_n}")"
    done
    find "${pfbchroot}" -name '*.??????' | wc -l | tr -d ' '
    find "${pfbchroot}" -type f ! -perm 0644 | wc -l | tr -d ' '
    unset pfbowner
  }

  # unbound.conf keeps what it holds, since Unbound may restart from it; pfSense runs the two hooks, so theirs is never kept.
  It "stage replaces the files root trusts that are Unbound's user's"
    setup_sandbox
    When call stage_over_files_of "$(( $(id -u) + 1 ))"
    The output should equal 'unbound.conf:new:HOOK
pfb_core_include.inc:new:HOOK
_include.inc:new:
0
0'
    cleanup_sandbox
  End

  It "stage leaves the files that are root's already alone"
    setup_sandbox
    When call stage_over_files_of "$(id -u)"
    The output should equal 'unbound.conf:same:HOOK
pfb_core_include.inc:same:HOOK
_include.inc:same:HOOK
0
0'
    cleanup_sandbox
  End

  # pfSense runs <python_script>_include.inc as root also when the Resolver names no script: nobody else may take that name.
  It 'stage holds the name of the hook pfSense runs when the Resolver names no script'
    setup_sandbox
    When call dc stage
    The path "${pfbchroot}/_include.inc" should be empty file
    cleanup_sandbox
  End

  # Links and folders Unbound's user may have made while the folder was its own: root writes, copies and chmods through none.
  stage_over_planted() {
    mkdir -p "${pfbchroot}/_include.inc/in" "${sandbox}/victim"
    chmod 0700 "${sandbox}/victim"
    echo 'SECRET' > "${sandbox}/victim/file"
    ln -s "${sandbox}/victim" "${pfbchroot}/pfb"
    ln -s "${sandbox}/victim" "${pfbchroot}/pfb_core_include.inc"
    ln -s "${sandbox}/victim/file" "${pfbchroot}/unbound.conf"
    echo 'HOOK' > "${pfbpkgdir}/pfb_core_include.inc"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$(( $(id -u) + 1 ))"
    dc stage
    unset pfbowner
    find "${sandbox}/victim" -prune -perm 0700 | wc -l | tr -d ' '
    ls "${sandbox}/victim"
    cat "${sandbox}/victim/file" "${pfbchroot}/pfb_core_include.inc"
    grep -l SECRET "${pfbchroot}"/* 2>/dev/null
    for _n in pfb pfb_core_include.inc _include.inc; do
      if [ -L "${pfbchroot}/${_n}" ]; then echo "${_n}:link"; elif [ -d "${pfbchroot}/${_n}" ]; then echo "${_n}:folder"; else echo "${_n}:file"; fi
    done
  }

  It "stage follows no link in the chroot, and a folder keeps no name of a file"
    setup_sandbox
    When call stage_over_planted
    The output should equal '1
file
SECRET
HOOK
pfb:folder
pfb_core_include.inc:file
_include.inc:file'
    cleanup_sandbox
  End

  # Unbound's user could fill pfb/ while the folder was its own. Root renames, copies and reads these three there; what else is
  # in it stays, since the live unbound.conf may include it. $1: whose the plain files are
  stage_over_a_filled_pfb_of() {
    mkdir -p "${pfbchroot}/pfb/unbound.tmp/in"
    mkfifo "${pfbchroot}/pfb/pfb_dnsbl.reload"
    echo 'BACKUP' > "${pfbchroot}/pfb/unbound.bk"
    echo 'LISTS' > "${pfbchroot}/pfb/access_lists.conf"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$1"
    dc stage
    unset pfbowner
    ls "${pfbchroot}/pfb"
  }

  It "stage removes a folder and a pipe at the names of root's files in pfb, and leaves the rest"
    setup_sandbox
    When call stage_over_a_filled_pfb_of "$(id -u)"
    The output should equal 'access_lists.conf
unbound.bk'
    cleanup_sandbox
  End

  It "stage removes Unbound's user's files at the names of root's files in pfb"
    setup_sandbox
    When call stage_over_a_filled_pfb_of "$(( $(id -u) + 1 ))"
    The output should equal 'access_lists.conf'
    cleanup_sandbox
  End

  # pfSense's kea2unbound writes in leases/ as root, through whatever link it finds there, and unbound.conf includes what it holds.
  # $1: whose the folder is
  stage_over_leases_of() {
    mkdir -p "${pfbchroot}/leases"
    echo 'LEASES' > "${pfbchroot}/leases/leases4.conf"
    chmod 0711 "${pfbchroot}/leases"
    # shellcheck disable=SC2034  # read by dnsbl_cache
    pfbowner="$1"
    dc stage
    unset pfbowner
    ls "${pfbchroot}/leases"
    find "${pfbchroot}/leases" -prune -type d \( -perm 0711 -o -perm 0750 \) | sed "s#^${sandbox}/##"
    find "${pfbchroot}/leases" -prune -perm 0750 | wc -l | tr -d ' '
  }

  It "stage leaves a leases folder of root's as it is"
    setup_sandbox
    When call stage_over_leases_of "$(id -u)"
    The output should equal 'leases4.conf
chroot/leases
0'
    cleanup_sandbox
  End

  It "stage replaces a leases folder that is Unbound's user's"
    setup_sandbox
    When call stage_over_leases_of "$(( $(id -u) + 1 ))"
    The output should equal 'chroot/leases
1'
    cleanup_sandbox
  End

  stage_over_a_leases_link() {
    mkdir -p "${pfbchroot}" "${sandbox}/victim"
    echo 'SECRET' > "${sandbox}/victim/leases4.conf"
    ln -s "${sandbox}/victim" "${pfbchroot}/leases"
    dc stage
    if [ -L "${pfbchroot}/leases" ]; then echo 'link'; elif [ -d "${pfbchroot}/leases" ]; then echo 'folder'; fi
    cat "${sandbox}/victim/leases4.conf"
  }

  It 'stage holds the name of the leases folder, and follows no link there'
    setup_sandbox
    When call stage_over_a_leases_link
    The output should equal 'folder
SECRET'
    cleanup_sandbox
  End

  # Unbound's user makes the folder again before root can: it must not become root's with what that user put there.
  stage_loses_the_leases_name() {
    mkdir -p "${pfbchroot}"
    ( mkdir() {
        case "$*" in *"/leases") command mkdir -m 0777 "${pfbchroot}/leases"; return 1 ;; esac
        command mkdir "$@"
      }
      chown() { case "$*" in *"/leases") echo "OWNED leases" ;; esac; }
      dnsbl_cache stage 2>/dev/null )
    echo 'end'
  }

  It "stage does not give root a leases folder it could not make"
    setup_sandbox
    When call stage_loses_the_leases_name
    The output should equal 'end'
    cleanup_sandbox
  End

  # Root reads unbound.conf at each stage: a pipe at its name would hold that up for good.
  stage_over_no_file() {
    mkdir -p "${pfbchroot}"
    if [ "$1" = 'pipe' ]; then mkfifo "${pfbchroot}/unbound.conf"; else mkdir -p "${pfbchroot}/unbound.conf/in"; fi
    dc stage &
    _pid=$!
    # a reader the pipe holds up outlives the stage, and with it this example: opening the pipe lets it go
    ( sleep 5; kill -9 "${_pid}"; [ ! -p "${pfbchroot}/unbound.conf" ] || : <> "${pfbchroot}/unbound.conf" ) >/dev/null 2>&1 &
    _dog=$!
    if wait "${_pid}" 2>/dev/null; then echo 'done'; else echo 'STUCK'; fi
    kill "${_dog}" 2>/dev/null
    if [ -e "${pfbchroot}/unbound.conf" ]; then echo 'still there'; else echo 'gone'; fi
  }

  Describe 'unbound.conf'
    Parameters
      pipe
      folder
    End

    It "stage removes a ${1} at its name"
      setup_sandbox
      When call stage_over_no_file "$1"
      The output should equal 'done
gone'
      cleanup_sandbox
    End
  End

  # Unbound's folder is taken over with DNSBL off as well: a pass stages its patch of unbound.conf in pfb/ either way.
  It "teardown makes the chroot's pfb folder too"
    setup_sandbox
    When call dc teardown
    The path "${pfbchroot}/pfb" should be directory
    cleanup_sandbox
  End

  kept_hook_over_a_link() {
    mkdir -p "${pfbchroot}"
    plant_retired
    name_module_in_conf
    echo 'SECRET' > "${sandbox}/victim"
    ln -s "${sandbox}/victim" "${pfbchroot}/pfb_unbound_include.inc"
    dc retire
    cat "${sandbox}/victim" "${pfbchroot}/pfb_unbound_include.inc"
  }

  It "retire restages the kept module's mount hook without following a link"
    setup_sandbox
    When call kept_hook_over_a_link
    The output should equal 'SECRET
INC-CODE-v1'
    cleanup_sandbox
  End

  It 'restore with no archive makes the chroot (first boot / no prior save)'
    setup_sandbox
    # Nothing is archived any more (#4303).
    When call dc restore
    arc="$(pfb_spec_archive_path "${dnsblarchive}")"
    The value "$arc" should equal ''
    # A wiped chroot has no unbound.conf naming pfb_unbound.py, so the module's mount hook stays out (#3795).
    The path "${pfbchroot}/pfb_unbound_include.inc" should not be exist
    The path "${pfbchroot}/lib" should be directory
    cleanup_sandbox
  End

  It 'restore removes every DNSBL archive an older version left (#4303)'
    setup_sandbox
    for _ext in zst bz2 old; do true > "${dnsblarchive}.${_ext}"; done
    When call dc restore
    The path "${dnsblarchive}.zst" should not be exist
    The path "${dnsblarchive}.bz2" should not be exist
    The path "${dnsblarchive}.old" should not be exist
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
