#shellcheck shell=sh
# .githooks/pre-push mirrored-branch rule (issue #4335): an agent push of a branch
# mirrored from another repository skips the identity and signature checks for
# commits reachable from refs/upstream/*, where the mirroring fetch records them.
# Every other outgoing commit is still checked.
#
# Fixture: a bare push remote, a bare upstream, clone B (a co-maintainer who
# publishes unsigned commits upstream) and clone A (the agent, configured user
# A <a@example.com>, SSH-signing). A fetches upstream by URL only, never as a remote.

Describe 'agent push of a mirrored branch (issue #4335)'
  pre_push="${PFB_ROOT}/.githooks/pre-push"
  REFUSED='Agent commits must use the configured user identity'

  setup() {
    scrub_git_env
    base="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/prepushupstream.XXXXXX")"
    ssh-keygen -q -t ed25519 -N '' -C a@example.com -f "${base}/signing_key"
    { printf 'a@example.com '; cat "${base}/signing_key.pub"; } >"${base}/allowed_signers"
    git_fixture init -q --bare "${base}/remote.git"
    git_fixture init -q --bare "${base}/upstream.git"
    git_fixture clone -q "${base}/upstream.git" "${base}/B" 2>/dev/null
    git_fixture -C "${base}/B" config user.email b@example.com
    git_fixture -C "${base}/B" config user.name B
    git_fixture -C "${base}/B" config commit.gpgsign false
    ( cd "${base}/B" && git_fixture checkout -q -b devel && echo one > f \
        && git_fixture add f && git_fixture commit -q -m base \
        && git_fixture push -q origin devel && git_fixture push -q "${base}/remote.git" devel )
    git_fixture clone -q "${base}/remote.git" "${base}/A" 2>/dev/null
    git_fixture -C "${base}/A" config user.email a@example.com
    git_fixture -C "${base}/A" config user.name A
    git_fixture -C "${base}/A" config gpg.format ssh
    git_fixture -C "${base}/A" config user.signingkey "${base}/signing_key"
    git_fixture -C "${base}/A" config gpg.ssh.allowedSignersFile "${base}/allowed_signers"
    git_fixture -C "${base}/A" config commit.gpgsign true
    ( cd "${base}/B" && echo two > f && git_fixture add f \
        && git_fixture commit -q -m upstream && git_fixture push -q origin devel )
    upstream_sha="$(git_fixture -C "${base}/B" rev-parse HEAD)"
  }

  cleanup() {
    rm -rf "$base"
  }

  BeforeEach 'setup'
  AfterEach 'cleanup'

  agent_env() {
    env -u CLAUDE_CODE_USER_EMAIL -u CODEX_THREAD_ID -u COPILOT_AGENT_PROMPT \
      -u COPILOT_CLI -u GROK_SESSION_ID -u GROK_AGENT -u OMP_CLI -u PI_CLI \
      CLAUDECODE=1 "$@"
  }

  # Push "$1" (a commit) to refs/heads/devel of the push remote, as the agent.
  push_devel() {
    remote_tip="$(git_fixture -C "${base}/A" rev-parse refs/remotes/origin/devel)"
    cd "${base}/A" && printf 'refs/heads/devel %s refs/heads/devel %s\n' "$1" "$remote_tip" \
      | agent_env sh "$pre_push" origin "${base}/remote.git"
  }

  # Fetch upstream's devel by URL into refs/upstream/devel, as a mirroring step does.
  fetch_upstream() {
    git_fixture -C "${base}/A" fetch -q "${base}/upstream.git" refs/heads/devel:refs/upstream/devel
  }

  mirror_recorded() {
    fetch_upstream || return 1
    push_devel "$upstream_sha"
  }

  # The first mirror into a fork creates the branch: the hook sees no remote commit.
  mirror_new_branch() {
    fetch_upstream || return 1
    cd "${base}/A" && printf 'refs/heads/mirror %s refs/heads/mirror %s\n' "$upstream_sha" \
      0000000000000000000000000000000000000000 | agent_env sh "$pre_push" origin "${base}/remote.git"
  }

  mirror_unrecorded() {
    git_fixture -C "${base}/A" fetch -q "${base}/upstream.git" devel || return 1
    push_devel "$upstream_sha"
  }

  # The agent adds its own commit, as B, on top of the recorded mirror.
  mirror_plus_foreign() {
    fetch_upstream || return 1
    cd "${base}/A" || return 1
    git_fixture checkout -q -B work "$upstream_sha" || return 1
    echo three > f
    git_fixture add f || return 1
    GIT_COMMITTER_NAME=B GIT_COMMITTER_EMAIL=b@example.com \
      git_fixture -c core.hooksPath=/dev/null -c commit.gpgsign=false commit -q -m extra || return 1
    push_devel "$(git_fixture rev-parse HEAD)"
  }

  It 'M1: accepts already-published upstream commits recorded under refs/upstream/'
    When run mirror_recorded
    The status should equal 0
    The stderr should equal ''
  End

  It 'M4: accepts a recorded mirror pushed as a new branch'
    When run mirror_new_branch
    The status should equal 0
    The stderr should equal ''
  End

  It 'M2: still checks upstream commits the fetch did not record'
    When run mirror_unrecorded
    The status should equal 1
    The stderr should equal "$REFUSED"
  End

  It 'M3: still checks a new commit on top of the recorded mirror'
    When run mirror_plus_foreign
    The status should equal 1
    The stderr should equal "$REFUSED"
  End
End
