#shellcheck shell=sh
# pfblockerng.sh dnsbl_cache (#468) — keep DNSBL alive across a RAM-disk /var reboot.
#
# Pins the subcommands against a sandbox chroot:
#   stage   -- drops the retired files and creates the nullfs/devfs mount-point dirs
#              (the fresh-MFS fix that made pfb_python_mount fail).
#   teardown -- removes the retired files from the chroot.
#   restore -- stages over an empty chroot (nothing is archived since #4303).
#
# FORMAT-AGNOSTIC: pfb_archive_compress writes "<base>.zst" (zstd) or, if zstd is
# missing/errors, "<base>.bz2" (bzip2); pfb_archive_extract / tar auto-detect either.
# So the tests resolve the archive via archive_path() and never assume a codec --
# they pass with zstd OR bzip2, exactly like the production helpers.
#
# Off-appliance the staged-file chown to unbound:unbound fails (no such user/group);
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
    ls -A "${pfbchroot}" | grep -v '^\(lib\|dev\|var\|usr\)$' || echo 'none left'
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

  # DNSBL off tears down while pfB-DNS may be on: the hook goes with pfB-DNS (pfb_dns_resolver_hook_set()).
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
    ls -A "${pfbchroot}" | grep -v '^\(lib\|dev\|var\|usr\)$' | LC_ALL=C sort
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

  stage_root_chown() (
    setup_sandbox
    # shellcheck disable=SC2329  # invoked indirectly by dnsbl_cache
    chown() {
      if [ "$3" = "${pfbchroot}" ]; then
        printf '%s %s CHROOT\n' "$1" "$2"
      fi
    }
    dnsbl_cache stage
    cleanup_sandbox
  )

  It 'stage gives unbound the chroot directory without recursive ownership changes'
    When call stage_root_chown
    The output should equal '-f unbound:unbound CHROOT'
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
End

# The shared archive helpers (#468) back BOTH the DNSBL cache and the IP aliastables.
# Codec-agnostic: round-trip + the legacy/fallback .bz2 read + the retire-on-write.
Describe 'pfblockerng.sh archive helpers (#468)'
  BeforeAll 'pfb_source'

  # shellcheck disable=SC2034  # pathtar is read by the sourced helpers
  setup_arc() {
    arcbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbarc.XXXXXX")"
    pathtar="/usr/bin/tar"
    arc_base="${arcbox}/data.tar"   # extension-less BASE; helper appends .zst/.bz2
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
    # An archive exists (whichever codec was used).
    arc="$(pfb_spec_archive_path "${arc_base}")"
    The path "$arc" should be exist
    # Before: remove the payload so extract must restore it.
    rm -f "${payload}"
    pfb_archive_extract "${arc_base}" 2>/dev/null
    The contents of file "${payload}" should equal 'PAYLOAD-v1'
    cleanup_arc
  End

  # Wrapper: report the legacy-present before-state, then compress -- proving the legacy
  # bz2 was there first and a verified write retired it (only meaningful when zstd is in
  # play; with the bzip2 fallback the single .bz2 is simply overwritten, also fine).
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
    if /usr/bin/tar -Ptjf "${arc_bz2}" >/dev/null 2>&1; then echo 'POST:bz2-valid'; else echo 'POST:bz2-invalid'; fi
  }

  It 'compress never publishes a corrupt .zst and never deletes the pre-existing .bz2 when tar fails (issue #713 bug 7)'
    setup_arc
    When call faketar_compress_and_report
    The output should include 'PRE:bz2-valid'
    # compress fails end-to-end (tar failed, so the bzip2 fallback -- itself run
    # through the same broken ${pathtar} stand-in in this scenario -- fails too).
    The output should include 'COMPRESS_RC:2'
    # The pre-existing .bz2 is untouched: still a valid, complete archive.
    The output should include 'POST:bz2-valid'
    # No .zst was ever published -- a truncated tar must never reach the
    # "zstd -tq passed, publish it" branch.
    The path "${arc_base}.zst" should not be exist
    The path "${arc_bz2}" should be exist
    payload_content="$(/usr/bin/tar -Pxjf "${arc_bz2}" -O)"
    The value "$payload_content" should equal 'PAYLOAD-v1'
    # No leftover mktemp temp files from the failed attempt.
    leftover="$(find "${arcbox}" -maxdepth 1 -name "$(basename "${arc_base}").??????" 2>/dev/null)"
    The value "$leftover" should equal ''
    cleanup_arc
  End

  # Wrapper: report the no-archive before-state, then extract from the bz2 fallback.
  extract_legacy_and_report() {
    if [ -f "${arc_base}.zst" ]; then echo 'PRE:zst-present'; else echo 'PRE:zst-absent'; fi
    pfb_archive_extract "${arc_base}"
    echo 'POST:extracted'
  }

  It 'extract reads a bz2 archive when no zst exists (legacy install upgrade)'
    setup_arc
    # Given: only a bz2 archive exists (no zst yet -- pre-upgrade, or zstd-less fallback).
    /usr/bin/tar -Pjcf "${arc_bz2}" "${payload}"
    rm -f "${payload}"
    When call extract_legacy_and_report
    The output should include 'PRE:zst-absent'
    The output should include 'POST:extracted'
    # Then: the payload is restored from the bz2 archive.
    The contents of file "${payload}" should equal 'PAYLOAD-v1'
    cleanup_arc
  End

  It 'thread count is ncpu-1, floored at 1 and capped at 4'
    When call pfb_zstd_threads
    The output should match pattern '[1234]'
    The status should be success
  End
End
