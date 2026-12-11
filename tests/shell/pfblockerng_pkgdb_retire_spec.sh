#shellcheck shell=sh
# issue #4619: an upgrade removes the files that earlier layouts left at the top of root's database folder,
# /var/db/pfblockerng, and nothing that current code still reads or writes there.
#
# Seeded like the owner's firewall after the 26.07 -> 26.10 upgrade and the 3.2.21 downgrade of #4586: the leftovers
# the issue lists, beside what is live (the settings snapshots the released packages restore, Core's subfolder core/,
# a file Core moves into core/ at its next start, an admin's own file and folder). Each example prints the whole tree
# after the run, so a failure shows the expected and actual listings side by side.

Describe 'pfblockerng.sh pkgdb_retire (#4619)'
  BeforeAll 'pfb_source'

  # shellcheck disable=SC2034  # pfbpkgdb and pfbowner are read by the sourced pkgdb_retire()
  setup() {
    sandbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbpkgdb4619.XXXXXX")"
    pfbpkgdb="${sandbox}/pfblockerng"
    pfbowner="$(id -u)"
    mkdir -p "${pfbpkgdb}/core" "${sandbox}/outside"
    echo 'not the package' > "${sandbox}/outside/keep.txt"
  }
  cleanup() {
    rm -rf "${sandbox}"
  }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  # The files the issue lists from the owner's firewall, and the driver files that moved to /var/db/pfb_outpost.
  LEFTOVERS='ALL_4.txt ALL_6.txt top-1m.csv.zip.raw pfb_py_dnsbl.sqlite pfb_py_dnsbl.sqlite-wal pfb_py_resolver.sqlite
asn_cache.sqlite ip_cache.sqlite geoip.txt DNSBLIP_v4.txt.fp DNSBLIP_v6.txt.fp pfB_Deny_Aggregated_v4.lst
pfB_Deny_Aggregated_v6.lst pfb_recompute_v4.members pfb_recompute_v4.counts pfb_recompute_v6.members
pfb_recompute_v6.counts ip_lists.xxhash128 pfb_apply_cursors.json pfb_apply_reconcile.lock pfb_due_ledger.json
pfb_due_ledger.json.lock pfb_feed_pass.lock pfb_geo_catalog.jsonl pfb_outpost_issues.json pfb_ss_refresh.lock
pfb_sync_copied.json pfb_sync_copied.json.lock pfb_sync_receive.json pfb_sync_receive.json.lock pfb_sync_status.json
pfb_sync_status.json.lock pfb_sync_findings.json pfb_sync_send.json pfbdnsblsuppression.txt software_update.json
.pfb_cron_disable .pfb_software_panel pfb_resync_lifecycle.json core_settings_failed core_revision.key
crowdsec_rules.on'

  seed_leftovers() {
    for _n in ${LEFTOVERS}; do
      echo "left by an earlier layout: ${_n}" > "${pfbpkgdb}/${_n}"
    done
    # 3.2.21 recreated folders that core/ already holds: Core never moves them, so nothing reads them
    mkdir -p "${pfbpkgdb}/deny" "${pfbpkgdb}/native/sub" "${pfbpkgdb}/core/deny" "${pfbpkgdb}/core/native"
    echo 'stale' > "${pfbpkgdb}/deny/pfB_Old.txt"
    echo 'stale' > "${pfbpkgdb}/native/sub/pfB_Old.txt"
    # a link inside a stale folder goes as a link: what it names stays
    ln -s "${sandbox}/outside/keep.txt" "${pfbpkgdb}/deny/link_out"
    ln -s "${sandbox}/outside" "${pfbpkgdb}/native/dir_out"
    # a file of Core's that core/ already holds: the top copy is never moved and never read
    echo 'stale' > "${pfbpkgdb}/masterfile"
    echo 'Core list' > "${pfbpkgdb}/core/masterfile"
  }

  seed_live() {
    echo 'snapshot' > "${pfbpkgdb}/settings-4.0.xml"
    echo 'snapshot' > "${pfbpkgdb}/settings-4.1.xml"
    # Core's subfolder is never entered: a name the list carries stays there
    echo 'Core' > "${pfbpkgdb}/core/ALL_4.txt"
    echo 'Core' > "${pfbpkgdb}/core/ip_lists.xxhash128"
    # Core moves these into core/ at its next start (moveCoreDB, #4450): core/ holds no copy yet
    echo '4.0 list' > "${pfbpkgdb}/DNSBLIP_v4.txt"
    mkdir -p "${pfbpkgdb}/permit"
    echo '4.0 list' > "${pfbpkgdb}/permit/pfB_PRI1.txt"
    # an admin's own file at the top, which the UI's local-feed help suggests
    echo 'admin feed' > "${pfbpkgdb}/my_feed.txt"
  }

  tree() {
    find "${sandbox}" -mindepth 1 | sed "s#^${sandbox}/##" | LC_ALL=C sort
  }

  LIVE_TREE='outside
outside/keep.txt
pfblockerng
pfblockerng/DNSBLIP_v4.txt
pfblockerng/core
pfblockerng/core/ALL_4.txt
pfblockerng/core/deny
pfblockerng/core/ip_lists.xxhash128
pfblockerng/core/masterfile
pfblockerng/core/native
pfblockerng/my_feed.txt
pfblockerng/permit
pfblockerng/permit/pfB_PRI1.txt
pfblockerng/settings-4.0.xml
pfblockerng/settings-4.1.xml'

  retire_seeded() {
    seed_leftovers
    seed_live
    pkgdb_retire
    tree
  }

  It 'removes every leftover and stale folder, and keeps the live files, core/ and what links name'
    When call retire_seeded
    The status should be success
    The output should equal "${LIVE_TREE}"
  End

  retire_twice() {
    seed_leftovers
    seed_live
    pkgdb_retire
    pkgdb_retire
    tree
  }

  It 'is idempotent: a second run finds nothing to remove and fails nothing'
    When call retire_twice
    The status should be success
    The output should equal "${LIVE_TREE}"
  End

  # Another account's files stay: the run is asked to remove the files of a uid that owns none of them.
  retire_as_other() {
    seed_leftovers
    seed_live
    _before="$(tree)"
    pfbowner="$(($(id -u) + 1))"
    pkgdb_retire
    [ "$(tree)" = "${_before}" ] && echo 'unchanged'
  }

  It "never removes a file or folder of another account"
    When call retire_as_other
    The output should equal 'unchanged'
  End

  # A leftover name, or a stale folder name, that is a link: the link stays and what it names stays.
  retire_links() {
    ln -s "${sandbox}/outside/keep.txt" "${pfbpkgdb}/ALL_4.txt"
    mkdir -p "${pfbpkgdb}/core/match"
    ln -s "${sandbox}/outside" "${pfbpkgdb}/match"
    pkgdb_retire
    tree
  }

  It 'never follows a link at a leftover name or a stale folder name'
    When call retire_links
    The output should equal 'outside
outside/keep.txt
pfblockerng
pfblockerng/ALL_4.txt
pfblockerng/core
pfblockerng/core/match
pfblockerng/match'
  End

  # The database folder itself a link: nothing is removed through it.
  retire_through_link() {
    mv "${pfbpkgdb}" "${sandbox}/real"
    ln -s "${sandbox}/real" "${pfbpkgdb}"
    echo 'left' > "${sandbox}/real/ALL_4.txt"
    pkgdb_retire
    tree
  }

  It 'removes nothing when the database folder is a link'
    When call retire_through_link
    The output should equal 'outside
outside/keep.txt
pfblockerng
real
real/ALL_4.txt
real/core'
  End

  # core/ is never a stale twin of itself, even when Core keeps a folder of that name inside it.
  retire_core_in_core() {
    mkdir -p "${pfbpkgdb}/core/core"
    echo 'Core list' > "${pfbpkgdb}/core/masterfile"
    pkgdb_retire
    tree
  }

  It 'keeps core/ when core/ holds a folder named core'
    When call retire_core_in_core
    The output should equal 'outside
outside/keep.txt
pfblockerng
pfblockerng/core
pfblockerng/core/core
pfblockerng/core/masterfile'
  End

  It 'does nothing on a box with no database folder'
    rm -rf "${pfbpkgdb}"
    When call pkgdb_retire
    The status should be success
    The path "${pfbpkgdb}" should not be exist
  End
End
