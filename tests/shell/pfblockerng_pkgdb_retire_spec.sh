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

  # shellcheck disable=SC2034  # pfbpkgdb, pfboutpostdir and pfbowner are read by the sourced pkgdb_retire()
  setup() {
    sandbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbpkgdb4619.XXXXXX")"
    pfbpkgdb="${sandbox}/pfblockerng"
    pfboutpostdir="${sandbox}/pfb_outpost"
    pfbowner="$(id -u)"
    mkdir -p "${pfbpkgdb}/core" "${pfboutpostdir}" "${sandbox}/outside"
    echo 'not the package' > "${sandbox}/outside/keep.txt"
  }
  cleanup() {
    rm -rf "${sandbox}"
  }
  BeforeEach 'setup'
  AfterEach 'cleanup'

  # Files nothing writes at the top any more: the issue's list from the owner's firewall, and the rest of what the
  # removed PHP update pass, the Unbound Python module and the 4.0 driver wrote there.
  LEFTOVERS='ALL_4.txt ALL_6.txt top-1m.csv.zip.raw geoip.txt DNSBLIP_v4.txt.fp DNSBLIP_v6.txt.fp pfbdnsblsuppression.txt
pfbsuppression.txt pfbsuppression_v6.txt ip_lists.xxhash128 asn_cache.sqlite asn_cache.sqlite-wal asn_cache.sqlite-shm asn_cache.sqlite.invalid
ip_cache.sqlite ip_cache.sqlite-wal ip_cache.sqlite-shm ip_cache.sqlite.invalid
pfb_py_dnsbl.sqlite pfb_py_dnsbl.sqlite-wal pfb_py_dnsbl.sqlite-shm
pfb_py_resolver.sqlite pfb_py_resolver.sqlite-wal pfb_py_resolver.sqlite-shm
pfB_Deny_Aggregated_v4.lst pfB_Deny_Aggregated_v6.lst pfB_Permit_Aggregated_v4.lst pfB_Permit_Aggregated_v6.lst
pfB_Match_Aggregated_v4.lst pfB_Match_Aggregated_v6.lst pfB_Native_Aggregated_v4.lst pfB_Native_Aggregated_v6.lst
pfb_recompute_v4.members pfb_recompute_v4.counts pfb_recompute_v6.members pfb_recompute_v6.counts
pfb_apply_cursors.json pfb_apply_reconcile.lock pfb_feed_pass.lock pfb_geo_catalog.jsonl pfb_outpost_issues.json
pfb_ss_refresh.lock pfb_resync_lifecycle.json core_settings_failed core_revision.key core_revision.key.lock
crowdsec_rules.on pfb_due_ledger.json.lock pfb_sync_status.json.lock pfb_sync_findings.json.lock
pfb_sync_send.json.lock pfb_sync_receive.json.lock pfb_sync_copied.json.lock'

  # The driver files 4.0 kept at the top, which the install copies into /var/db/pfb_outpost (PFB_OUTPOST_ADOPTED).
  ADOPTED='pfb_due_ledger.json pfb_sync_status.json pfb_sync_findings.json pfb_sync_send.json pfb_sync_receive.json
pfb_sync_copied.json .pfb_cron_disable .pfb_software_panel software_update.json'

  seed_leftovers() {
    for _n in ${LEFTOVERS}; do
      echo "left by an earlier layout: ${_n}" > "${pfbpkgdb}/${_n}"
    done
    # each moved driver file with the copy the install made of it (same time, as pfb_outpost_adopt() keeps it)
    for _n in ${ADOPTED}; do
      echo "4.0 ${_n}" > "${pfbpkgdb}/${_n}"
      cp -p "${pfbpkgdb}/${_n}" "${pfboutpostdir}/${_n}"
    done
    # 3.2.21 recreated folders that core/ already holds: Core never moves them, so nothing reads them
    mkdir -p "${pfbpkgdb}/deny" "${pfbpkgdb}/native/sub" "${pfbpkgdb}/.hidden" "${pfbpkgdb}/core/deny" \
      "${pfbpkgdb}/core/native" "${pfbpkgdb}/core/.hidden"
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
    # an admin's own file at the top, which the UI's local-feed help suggests, even beside a core/ file of its name:
    # only Core's own files have a twin that makes the top copy dead
    echo 'admin feed' > "${pfbpkgdb}/my_feed.txt"
    echo 'Core' > "${pfbpkgdb}/core/my_feed.txt"
  }

  tree() {
    find "${sandbox}" -mindepth 1 | sed "s#^${sandbox}/##" | LC_ALL=C sort
  }

  # The driver's folder keeps its copies, and nothing else is ever written there.
  OUTPOST_TREE="$(for _n in ${ADOPTED}; do echo "pfb_outpost/${_n}"; done)"

  LIVE_TREE="$(LC_ALL=C sort <<EOF
outside
outside/keep.txt
pfb_outpost
${OUTPOST_TREE}
pfblockerng
pfblockerng/DNSBLIP_v4.txt
pfblockerng/core
pfblockerng/core/.hidden
pfblockerng/core/ALL_4.txt
pfblockerng/core/deny
pfblockerng/core/ip_lists.xxhash128
pfblockerng/core/masterfile
pfblockerng/core/my_feed.txt
pfblockerng/core/native
pfblockerng/my_feed.txt
pfblockerng/permit
pfblockerng/permit/pfB_PRI1.txt
pfblockerng/settings-4.0.xml
pfblockerng/settings-4.1.xml
EOF
)"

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
    pkgdb_retire && pkgdb_retire && tree
  }

  It 'is idempotent: a second run finds nothing to remove and fails nothing'
    When call retire_twice
    The status should be success
    The output should equal "${LIVE_TREE}"
  End

  # A moved driver file goes only once the driver's folder holds a copy of it: one the install could not copy (a full
  # disk) stays. A later one a downgraded build wrote at the top goes too: the driver reads only its own copy.
  retire_unadopted() {
    echo 'ledger' > "${pfbpkgdb}/pfb_due_ledger.json"
    cp -p "${pfbpkgdb}/pfb_due_ledger.json" "${pfboutpostdir}/pfb_due_ledger.json"
    echo 'not copied' > "${pfbpkgdb}/.pfb_cron_disable"
    echo 'driver copy' > "${pfboutpostdir}/pfb_sync_status.json"
    touch -t 202601010000 "${pfboutpostdir}/pfb_sync_status.json"
    echo 'written after the downgrade' > "${pfbpkgdb}/pfb_sync_status.json"
    pkgdb_retire
    tree
  }

  It 'removes a moved driver file only when the driver holds a copy of it'
    When call retire_unadopted
    The output should equal 'outside
outside/keep.txt
pfb_outpost
pfb_outpost/pfb_due_ledger.json
pfb_outpost/pfb_sync_status.json
pfblockerng
pfblockerng/.pfb_cron_disable
pfblockerng/core'
  End

  # A link in the driver's folder is no copy the install made: the top file it may name stays.
  retire_outpost_link() {
    echo 'ledger' > "${pfbpkgdb}/pfb_due_ledger.json"
    ln -s "${pfbpkgdb}/pfb_due_ledger.json" "${pfboutpostdir}/pfb_due_ledger.json"
    pkgdb_retire
    tree
  }

  It 'keeps a moved driver file when the driver holds only a link at its name'
    When call retire_outpost_link
    The output should equal 'outside
outside/keep.txt
pfb_outpost
pfb_outpost/pfb_due_ledger.json
pfblockerng
pfblockerng/core
pfblockerng/pfb_due_ledger.json'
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

  # A stale folder holding a file of another account stays whole: rm -rf would take that file with it.
  retire_foreign_inside() {
    mkdir -p "${pfbpkgdb}/deny" "${pfbpkgdb}/core/deny"
    echo 'not root' > "${pfbpkgdb}/deny/theirs.txt"
    chown nobody "${pfbpkgdb}/deny/theirs.txt"
    pkgdb_retire
    tree
  }

  It "keeps a stale folder that holds another account's file"
    Skip if 'chown to another account needs root (the ci image runs as root)' [ "$(id -u)" -ne 0 ]
    When call retire_foreign_inside
    The output should equal 'outside
outside/keep.txt
pfb_outpost
pfblockerng
pfblockerng/core
pfblockerng/core/deny
pfblockerng/deny
pfblockerng/deny/theirs.txt'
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
pfb_outpost
pfblockerng
pfblockerng/ALL_4.txt
pfblockerng/core
pfblockerng/core/match
pfblockerng/match'
  End

  # A twin in core/ that is a link proves nothing: the top entry stays.
  retire_linked_twins() {
    mkdir -p "${pfbpkgdb}/deny" "${sandbox}/outside/deny"
    echo 'stale' > "${pfbpkgdb}/masterfile"
    echo 'elsewhere' > "${sandbox}/outside/masterfile"
    ln -s "${sandbox}/outside/deny" "${pfbpkgdb}/core/deny"
    ln -s "${sandbox}/outside/masterfile" "${pfbpkgdb}/core/masterfile"
    pkgdb_retire
    tree
  }

  It 'keeps a top entry whose twin in core/ is a link'
    When call retire_linked_twins
    The output should equal 'outside
outside/deny
outside/keep.txt
outside/masterfile
pfb_outpost
pfblockerng
pfblockerng/core
pfblockerng/core/deny
pfblockerng/core/masterfile
pfblockerng/deny
pfblockerng/masterfile'
  End

  # core/ itself a link: nothing at the top counts as its twin.
  retire_core_link() {
    mkdir -p "${sandbox}/outside/deny" "${pfbpkgdb}/deny"
    rmdir "${pfbpkgdb}/core"
    ln -s "${sandbox}/outside" "${pfbpkgdb}/core"
    pkgdb_retire
    tree
  }

  It 'removes no twin when core/ is a link'
    When call retire_core_link
    The output should equal 'outside
outside/deny
outside/keep.txt
pfb_outpost
pfblockerng
pfblockerng/core
pfblockerng/deny'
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
pfb_outpost
pfblockerng
real
real/ALL_4.txt
real/core'
  End

  # core/ is never a stale twin of itself, even when Core keeps a folder of that name inside it.
  retire_core_in_core() {
    mkdir -p "${pfbpkgdb}/core/core"
    pkgdb_retire
    tree
  }

  It 'keeps core/ when core/ holds a folder named core'
    When call retire_core_in_core
    The output should equal 'outside
outside/keep.txt
pfb_outpost
pfblockerng
pfblockerng/core
pfblockerng/core/core'
  End

  It 'does nothing on a box with no database folder'
    rm -rf "${pfbpkgdb}"
    When call pkgdb_retire
    The status should be success
    The path "${pfbpkgdb}" should not be exist
  End
End
