#shellcheck shell=sh
# emptyfiles() writes the placeholder IP into every zero-byte deny list. It must treat a
# deny file name as one opaque path: a name holding spaces or glob characters, placed
# through the Log Browser Clear action, must never be split into words and expanded
# against the caller's working directory.

Describe 'emptyfiles() writes the placeholder into empty deny lists only'
  setup() {
    work="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/emptyfiles.XXXXXX")"
    pfbdeny="${work}/deny/"
    ip_placeholder="127.1.7.7"
    mkdir -p "${pfbdeny}" "${work}/cwd"
    # A caller's working directory holding files that must survive the call.
    printf 'keep\n' > "${work}/cwd/unrelated.php"
    printf 'keep\n' > "${work}/cwd/b.txt"
    cd "${work}/cwd" || return 1
  }
  cleanup() { cd / && rm -rf "$work"; }
  BeforeAll 'pfb_source'
  Before 'setup'
  After 'cleanup'

  It 'fills an empty list and leaves a populated list alone'
    true > "${pfbdeny}Empty.txt"
    printf '1.2.3.4\n' > "${pfbdeny}Full.txt"

    When call emptyfiles

    The status should be success
    The contents of file "${pfbdeny}Empty.txt" should equal '127.1.7.7'
    The contents of file "${pfbdeny}Full.txt" should equal '1.2.3.4'
  End

  It 'does not expand a glob or word split inside an empty list name'
    # Given a zero-byte deny file whose name holds a space and a glob that would match
    # the caller's files if it were split and expanded.
    true > "${pfbdeny}a *.php b.txt"
    printf '1.2.3.4\n' > "${pfbdeny}Full.txt"

    When call emptyfiles

    # Then only that one file gets the placeholder; nothing in the working directory or
    # in the deny folder is rewritten.
    The status should be success
    The contents of file "${pfbdeny}a *.php b.txt" should equal '127.1.7.7'
    The contents of file "${work}/cwd/unrelated.php" should equal 'keep'
    The contents of file "${work}/cwd/b.txt" should equal 'keep'
    The contents of file "${pfbdeny}Full.txt" should equal '1.2.3.4'
  End

  It 'does not write through a link named like an empty list'
    # Given a link whose name ends in .txt and whose target is a populated file.
    printf 'target\n' > "${work}/target"
    ln -s "${work}/target" "${pfbdeny}Linked.txt"

    When call emptyfiles

    The status should be success
    The contents of file "${work}/target" should equal 'target'
  End

  # A zero-size FIFO named like a list: opening it for writing would park the pass (or feed a
  # process another account started). Only -type f keeps it out, so a reader waits on it.
  emptyfiles_beside_a_fifo() {
    mkfifo "${pfbdeny}Fifo.txt" || return 1
    timeout 3 cat "${pfbdeny}Fifo.txt" > "${work}/fifo_out" &
    reader=$!
    emptyfiles
    status=$?
    wait "${reader}" 2>/dev/null
    return "${status}"
  }

  It 'does not open a FIFO named like an empty list'
    When call emptyfiles_beside_a_fifo

    The status should be success
    The contents of file "${work}/fifo_out" should equal ''
  End
End
