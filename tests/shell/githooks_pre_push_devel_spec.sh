#shellcheck shell=sh
# .githooks/pre-push: only the repository owner pushes to devel. Agents use the owner's account, so GitHub
# cannot tell them apart; the hook refuses the push of an agent session. The examples give the hook what git
# gives it: the remote's name and URL, and one line per ref on stdin.

Describe 'pre-push: an agent does not push to devel'
  hook="${PFB_ROOT}/.githooks/pre-push"
  https="https://github.com/pfBlockerNG/pfBlockerNG.git"

  commit=2222222222222222222222222222222222222222
  # What git sends as the local commit when a push deletes the branch. The hook's other checks skip it, so the
  # pushes that must pass use it.
  delete=0000000000000000000000000000000000000000

  # $1: the marker of an agent, or HUMAN=1; $2: the remote's URL; $3: the local commit; $4: the remote ref.
  push_to() {
    marker=$1 url=$2
    printf 'HEAD %s %s 1111111111111111111111111111111111111111\n' "$delete" refs/heads/topic "$3" "$4" |
      env -u CLAUDECODE -u CODEX_THREAD_ID -u COPILOT_AGENT_PROMPT -u COPILOT_CLI \
        -u GROK_SESSION_ID -u GROK_AGENT -u OMP_CLI -u PI_CLI "$marker" sh "$hook" origin "$url"
  }

  Context 'refused, with the rule and the queue command'
    Parameters
      CLAUDECODE=1       "$https" "$delete"
      CLAUDECODE=1       "$https"
      CODEX_THREAD_ID=x  "$https"
      COPILOT_CLI=1      "$https"
      CLAUDECODE=1       https://github.com/pfblockerng/pfblockerng
      CLAUDECODE=1       git@github.com:pfBlockerNG/pfBlockerNG.git
      CLAUDECODE=1       ssh://git@github.com/pfBlockerNG/pfBlockerNG.git
    End

    It "$1 to $2${3:+, deleting it}"
      When run push_to "$1" "$2" "${3:-$commit}" refs/heads/devel
      The status should equal 1
      The stderr should include "agents never push to 'devel'"
      The stderr should include '.agents/policy/landing.md'
      The stderr should include 'gh pr merge N --squash --match-head-commit'
    End
  End

  Context 'allowed'
    Parameters
      "the owner to devel"          HUMAN=1      "$https"                                refs/heads/devel
      "an agent to its own branch"  CLAUDECODE=1 "$https"                                refs/heads/fix/devel
      "an agent to a fork's devel"  CLAUDECODE=1 https://github.com/someone/pfBlockerNG  refs/heads/devel
    End

    It "$1"
      When run push_to "$2" "$3" "$delete" "$4"
      The status should equal 0
      The stderr should equal ''
    End
  End
End
