#shellcheck shell=sh

# issue #4949: a save that fails must keep the last good archive, whichever step fails.
Describe 'RAM-disk archives are replaced only by a complete new one'
  BeforeAll 'pfb_source'

  setup_publish() {
    publishbox="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/pfb-publish.XXXXXX")"
    publishbase="${publishbox}/archive.tar"
    printf 'PAYLOAD' > "${publishbox}/payload"
    cat > "${publishbox}/tar" <<'SH'
#!/bin/sh
printf 'PARTIAL' > "$2"
exit 2
SH
    chmod +x "${publishbox}/tar"
  }
  Before 'setup_publish'
  After 'cleanup_publish'
  cleanup_publish() { rm -rf "${publishbox}"; }

  # Save with one broken step, little room, or neither, then print the status and every file the archive name has.
  publish_with_broken() (
    pathtar='/usr/bin/tar'
    # shellcheck disable=SC2329  # the doubles are invoked by pfb_archive_compress
    case "$1" in
      tar) pathtar="${publishbox}/tar" ;;
      zstd) zstd() { return 1; } ;;
      mv) mv() { return 1; } ;;
      mktemp) mktemp() { return 1; } ;;
      room) # for the archive, but not for an uncompressed copy of the files
        { printf 'PAYLOAD'; yes '' | head -c 1048576; } > "${publishbox}/payload"
        ulimit -f 200 ;;
    esac
    if pfb_archive_compress "${publishbase}" "${publishbox}/payload" 2>/dev/null; then echo saved; else echo failed; fi
    for _f in "${publishbase}".*; do
      [ -f "${_f}" ] || continue
      if grep -qx 'LAST-GOOD' "${_f}"; then
        echo "${_f##*/} LAST-GOOD"
      else
        echo "${_f##*/} $(/usr/bin/tar -xOf "${_f}" "${publishbox}/payload" 2>/dev/null)"
      fi
    done
  )

  Describe 'a failed save'
    Parameters
      tar zst old
      tar bz2 old
      tar old old
      zstd zst old
      zstd bz2 old
      mktemp zst old
      mv zst zst
      mv bz2 bz2
    End

    It "keeps the last good .$2 as .$3 and leaves nothing else when $1 fails"
      printf 'LAST-GOOD' > "${publishbase}.$2"
      When call publish_with_broken "$1"
      The output should equal "failed
archive.tar.$3 LAST-GOOD"
    End
  End

  It 'leaves a missing archive missing after a failed save, so the next pass retries'
    When call publish_with_broken tar
    The output should equal 'failed'
  End

  Describe 'a successful save'
    Parameters
      bz2
      old
    End

    It "replaces an old .$1 by a complete .zst"
      printf 'LAST-GOOD' > "${publishbase}.$1"
      When call publish_with_broken nothing
      The output should equal 'saved
archive.tar.zst PAYLOAD'
    End
  End

  restore_after_failed_save() {
    pathtar='/usr/bin/tar'
    pfb_archive_compress "${publishbase}" "${publishbox}/payload"
    publish_with_broken tar
    rm -f "${publishbox}/payload"
    pfb_archive_extract "${publishbase}"
    cat "${publishbox}/payload"
  }

  It 'restores the last good archive after a failed save'
    When call restore_after_failed_save
    The line 1 of output should equal 'failed'
    The line 2 of output should equal 'archive.tar.old PAYLOAD'
    The line 3 of output should equal 'PAYLOAD'
    The stderr should be defined
  End

  # A power loss between the publish and the clean-up can leave more than one archive.
  restore_and_fail_with_all_three() {
    pathtar='/usr/bin/tar'
    for _v in old bz2 zst; do
      printf 'from-%s' "${_v}" > "${publishbox}/payload"
      /usr/bin/tar -Pcf "${publishbase}.${_v}" "${publishbox}/payload" 2>/dev/null
    done
    pfb_archive_extract "${publishbase}"
    echo "restored $(cat "${publishbox}/payload")"
    mv "${publishbase}.zst" "${publishbox}/aside"
    pfb_archive_extract "${publishbase}"
    echo "without .zst restored $(cat "${publishbox}/payload")"
    mv "${publishbox}/aside" "${publishbase}.zst"
    publish_with_broken tar
  }

  It 'restores and keeps the newest of several archives'
    When call restore_and_fail_with_all_three
    The output should equal 'restored from-zst
without .zst restored from-bz2
failed
archive.tar.old from-zst'
  End

  It 'saves when the disk has room for the archive but not for an uncompressed copy'
    When call publish_with_broken room
    The output should equal 'saved
archive.tar.zst PAYLOAD'
  End
End
