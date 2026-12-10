#shellcheck shell=sh
# pfblockerng.sh aliastables (issue #4450): the boot restore of the RAM-disk archive writes only the driver's paths.
#
# The archive is the driver's (pfb_aliastables): the alias mirrors, the DNSBL conf and the driver's due ledger. An archive an
# older package wrote also holds the due ledger at its old path in Core's database folder; root extracting it there would
# write Core's tree, which after the privilege drop (#4229) another user controls. The restore drops every member under a
# Core folder (pfbcoretree) and extracts the rest. Members carry absolute paths (tar -P), so the sandbox's are absolute too.

Describe 'pfblockerng.sh aliastables restore (#4450)'
  BeforeAll 'pfb_source'

  # shellcheck disable=SC2034  # consumed by the sourced aliastables() at runtime
  setup_sandbox() {
    sandbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfbat.XXXXXX")"
    aliasarchive="${sandbox}/aliastables.tar"   # extension-less BASE
    pathtar="/usr/bin/tar"
    pfbcoretree="${sandbox}/core/"
    pfb_mfs_ready=1
    USE_MFS_TMPVAR=1
    mkdir -p "${sandbox}/aliastables" "${sandbox}/outpost" "${sandbox}/core"
    echo 'pfB_Abuse members' > "${sandbox}/aliastables/pfB_Abuse_v4.txt"
    echo 'driver ledger' > "${sandbox}/outpost/pfb_due_ledger.json"
    echo 'old ledger' > "${sandbox}/core/pfb_due_ledger.json"
    pfb_archive_compress "${aliasarchive}" "${sandbox}/aliastables/pfB_Abuse_v4.txt" \
      "${sandbox}/outpost/pfb_due_ledger.json" "${sandbox}/core/pfb_due_ledger.json"
    # the RAM disk comes up empty
    rm -rf "${sandbox}/aliastables" "${sandbox}/outpost" "${sandbox}/core"
  }

  cleanup_sandbox() {
    rm -rf "${sandbox}"
  }

  # The restore, without the /var/unbound it creates for the Resolver on a real box.
  restore() {
    (
      mkdir() { case "$1" in /var/unbound) : ;; *) command mkdir "$@" ;; esac; }
      chown() { :; }
      chgrp() { :; }
      aliastables
    ) >/dev/null 2>&1
    find "${sandbox}" -type f ! -name 'aliastables.tar.*' | sed "s#^${sandbox}/##" | LC_ALL=C sort
  }

  It "extracts the driver's members and drops the member under Core's folder"
    setup_sandbox
    When call restore
    The line 1 of output should equal 'aliastables/pfB_Abuse_v4.txt'
    The line 2 of output should equal 'outpost/pfb_due_ledger.json'
    The lines of output should equal 2
    cleanup_sandbox
  End
End
