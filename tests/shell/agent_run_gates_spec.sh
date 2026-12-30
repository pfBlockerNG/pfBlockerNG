#shellcheck shell=sh
# run-gates.sh gates_for(): the touched-file-type -> canonical-gate-command mapping
# (.agents/policy/delegation.md "Canonical gates" table). Pins per-file gates (php -l /
# sh -n / shellcheck emit one command per file), whole-suite gates firing once, and empty
# input -> no gates.

Describe 'run-gates.sh gates_for()'
  # shellcheck disable=SC2034 # consumed by the Included script's source-only guard
  AGENT_SOURCE_ONLY=1
  Include scripts/agent/run-gates.sh

  # issue #2016: the re-entry-bounds gate is emitted for a .php/.inc OR .sh diff, and
  # exactly ONCE when both are touched -- a duplicated gate is the defect this counts.
  count_reentry_gate() { gates_for | grep -c 'scripts/check_reentry_bounds.py --self-test'; }

  # issue #3425: the full ShellSpec gate line, pinned byte-for-byte (gate_command()
  # keys on this exact string).
  # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
  shellspec_gate='shellspec --shell $(command -v dash || command -v sh)'
  count_shellspec_gate() { gates_for | grep -cF "$shellspec_gate"; }

  It 'maps a Python file to the four Python gates'
    Data "tests/test_x.py"
    When call gates_for
    The line 1 of output should equal 'uv run --locked pytest'
    The line 2 of output should equal 'uv run --locked ruff check .'
    The line 3 of output should equal 'uv run --locked ruff format --check .'
    The line 4 of output should equal 'uv run --locked mypy tests/'
    The line 5 of output should equal "$shellspec_gate"
    The lines of output should equal 5
  End

  It 'maps PHP files to per-file lint, the toggle-registry and re-entry-bounds gates, and the three suite gates'
    Data
      #|src/a.inc
      #|src/b.php
    End
    When call gates_for
    The line 1 of output should equal 'uv run --locked python scripts/check_composer_vendor.py'
    # issue #2123: the red canary runs first in the same command, so a rotted matcher
    # fails the gate instead of greening the real scan.
    The line 2 of output should equal 'uv run --locked python scripts/check_toggle_registry.py --self-test && uv run --locked python scripts/check_toggle_registry.py'
    # issue #2016: nested pfblockerng.php re-entries must stay bounded at the seam. Same
    # red-canary-first shape, emitted directly after the toggle-registry gate.
    The line 3 of output should equal 'uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py'
    The line 4 of output should equal 'php -l src/a.inc'
    The line 5 of output should equal 'php -l src/b.php'
    The line 6 of output should equal 'vendor/bin/phpunit'
    The line 7 of output should equal 'composer phpstan'
    The line 8 of output should equal 'composer phpcs -- --standard=phpcs.xml.dist src/'
    The line 9 of output should equal "$shellspec_gate"
    The lines of output should equal 9
  End

  It 'emits the re-entry-bounds gate exactly once for a PHP-only diff'
    Data
      #|src/a.inc
      #|src/b.php
    End
    When call count_reentry_gate
    The output should equal '1'
  End

  It 'maps shell files to the re-entry-bounds gate, per-file sh -n + shellcheck, and the dash-pinned shellspec'
    Data "scripts/agent/x.sh"
    When call gates_for
    # issue #2016: pfblockerng.sh owns four of the eight blocking re-entry sites, so a
    # shell-only diff carries the gate too -- first line of the shell bucket.
    The line 1 of output should equal 'uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py'
    The line 2 of output should equal 'sh -n scripts/agent/x.sh'
    The line 3 of output should equal 'shellcheck scripts/agent/x.sh'
    # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
    The line 4 of output should equal 'shellspec --shell $(command -v dash || command -v sh)'
    The lines of output should equal 4
  End

  It 'emits the re-entry-bounds gate exactly once for a shell-only diff'
    Data "scripts/agent/x.sh"
    When call count_reentry_gate
    The output should equal '1'
  End

  It 'emits the re-entry-bounds gate exactly once for a mixed PHP + shell diff'
    # Both buckets want the gate; emitting it twice would run the same scan twice and
    # report two verdicts for one question.
    Data
      #|src/a.php
      #|scripts/b.sh
    End
    When call count_reentry_gate
    The output should equal '1'
  End

  It 'keeps the re-entry-bounds gate in its PHP-bucket position for a mixed PHP + shell diff'
    Data
      #|src/a.php
      #|scripts/b.sh
    End
    When call gates_for
    The line 1 of output should equal 'uv run --locked python scripts/check_composer_vendor.py'
    The line 2 of output should equal 'uv run --locked python scripts/check_toggle_registry.py --self-test && uv run --locked python scripts/check_toggle_registry.py'
    The line 3 of output should equal 'uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py'
    The line 4 of output should equal 'php -l src/a.php'
    The line 5 of output should equal 'vendor/bin/phpunit'
    The line 6 of output should equal 'composer phpstan'
    The line 7 of output should equal 'composer phpcs -- --standard=phpcs.xml.dist src/'
    The line 8 of output should equal 'sh -n scripts/b.sh'
    The line 9 of output should equal 'shellcheck scripts/b.sh'
    # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
    The line 10 of output should equal 'shellspec --shell $(command -v dash || command -v sh)'
    The lines of output should equal 10
  End

  It 'emits the ShellSpec gate exactly once when several buckets and both selection arms want it'
    # tests/x.php hits the any-non-Markdown arm, AGENTS.md the guarded-Markdown arm, and
    # scripts/y.sh the shell bucket: one gate line, not one per reason.
    Data
      #|tests/x.php
      #|AGENTS.md
      #|scripts/y.sh
    End
    When call count_shellspec_gate
    The output should equal '1'
  End

  It 'wraps the selected pytest gate with JUnit, canary, and real check'
    When call gate_command 'uv run --locked pytest'
    The output should include '--junitxml="$PFB_SKIP_REPORT_DIR/pytest.xml"'
    The output should include '--suite pytest'
    The output should include 'skip-allowlist-canary.xml'
  End

  It 'wraps the selected PHPUnit gate with JUnit, canary, and real check'
    When call gate_command 'vendor/bin/phpunit'
    The output should include '--log-junit "$PFB_SKIP_REPORT_DIR/phpunit.xml"'
    The output should include '--suite phpunit'
    The output should include 'skip-allowlist-canary.xml'
  End

  It 'wraps the selected ShellSpec gate with JUnit, canary, and real check'
    # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
    When call gate_command 'shellspec --shell $(command -v dash || command -v sh)'
    The output should include '-o junit --reportdir "$PFB_SKIP_REPORT_DIR/shellspec"'
    The output should include '--suite shellspec'
    The output should include 'skip-allowlist-canary.xml'
  End

  It 'syntax-checks an out-of-scope shell file but does not shellcheck it'
    # The hook + CI shellcheck only src/, scripts/ and .claude/hooks/; tests/ specs and
    # skill helpers are outside that production-tooling scope.
    Data
      #|tests/shell/agent_work_branch_spec.sh
      #|.agents/skills/release/helper.sh
    End
    When call gates_for
    The line 1 of output should equal 'uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py'
    The line 2 of output should equal 'sh -n tests/shell/agent_work_branch_spec.sh'
    The line 3 of output should equal 'sh -n .agents/skills/release/helper.sh'
    # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
    The line 4 of output should equal 'shellspec --shell $(command -v dash || command -v sh)'
    The lines of output should equal 4
    The output should not include 'shellcheck'
  End

  It 'shellchecks only the in-scope files of a mixed in/out-of-scope shell diff'
    Data
      #|src/usr/local/pkg/pfblockerng/pfblockerng.sh
      #|.claude/hooks/x.sh
      #|tests/shell/y_spec.sh
    End
    When call gates_for
    The line 1 of output should equal 'uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py'
    The line 2 of output should equal 'sh -n src/usr/local/pkg/pfblockerng/pfblockerng.sh'
    The line 3 of output should equal 'shellcheck src/usr/local/pkg/pfblockerng/pfblockerng.sh'
    The line 4 of output should equal 'sh -n .claude/hooks/x.sh'
    The line 5 of output should equal 'shellcheck .claude/hooks/x.sh'
    The line 6 of output should equal 'sh -n tests/shell/y_spec.sh'
    # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
    The line 7 of output should equal 'shellspec --shell $(command -v dash || command -v sh)'
    The lines of output should equal 7
  End

  It 'maps Markdown to markdownlint'
    Data "docs/misc/notes.md"
    When call gates_for
    The output should equal 'npx markdownlint-cli2'
  End

  It 'ignores every legacy file type'
    Data
      #|legacy/old.py
      #|legacy/old.sh
      #|legacy/old.md
    End
    When call gates_for
    The output should equal ''
  End

  It 'combines gate families for a mixed diff'
    Data
      #|a.py
      #|scripts/b.sh
    End
    When call gates_for
    The output should include 'uv run --locked pytest'
    The output should include 'shellcheck scripts/b.sh'
  End

  It 'refuses to build a command from an unsafe path that feeds a per-file gate'
    Data "evil\$(touch pwned).sh"
    When call gates_for
    The line 1 of output should equal "printf 'unsafe filename in diff\\n' >&2; false"
  End

  # issue #3175: under a UTF-8 locale GNU grep classifies a path list carrying an
  # invalid UTF-8 byte as binary and silently drops the matching lines, so a byte
  # path used to vanish before the unsafe-filename guard ever saw it. The mapping
  # must be locale-independent: under an explicitly hostile ambient locale the byte
  # path still reaches the guard, and the clean survivor keeps its own gate.
  utf8_gates_for() {
    ( LC_ALL=C.UTF-8; export LC_ALL
      printf 'src/bad\377name.sh\ntests/skip-allowlist.txt\n' | gates_for )
  }

  # House pattern (pfblockerng_recompute_spec.sh): the locale-independence premise
  # needs C.UTF-8 to exist -- without it the example would pass green while
  # exercising nothing, so it skips instead.
  c_utf8_unavailable() { ! locale -a 2>/dev/null | grep -qiE '^C\.UTF-?8$'; }

  It 'refuses an unsafe path carrying an invalid UTF-8 byte under a UTF-8 locale'
    Skip if 'requires C.UTF-8 to exercise invalid-byte handling' c_utf8_unavailable
    When call utf8_gates_for
    The line 1 of output should equal "printf 'unsafe filename in diff\\n' >&2; false"
    The line 2 of output should equal 'uv run --locked pytest'
    The line 3 of output should equal "$shellspec_gate"
    The lines of output should equal 3
  End

  # issue #3425: the ShellSpec arms read the same raw path bytes, so their greps must pin
  # LC_ALL=C too -- under a UTF-8 locale `.` cannot match an invalid byte.
  utf8_path_gates_for() {
    ( LC_ALL=C.UTF-8; export LC_ALL
      printf "$1\n" | gates_for )
  }

  It 'selects ShellSpec for a non-Markdown path carrying an invalid UTF-8 byte under a UTF-8 locale'
    Skip if 'requires C.UTF-8 to exercise invalid-byte handling' c_utf8_unavailable
    When call utf8_path_gates_for 'tests/fixtures/bad\377.txt'
    The output should equal "$shellspec_gate"
  End

  It 'selects ShellSpec for guarded Markdown carrying an invalid UTF-8 byte under a UTF-8 locale'
    Skip if 'requires C.UTF-8 to exercise invalid-byte handling' c_utf8_unavailable
    When call utf8_path_gates_for 'tests/bad\377.md'
    The output should include "$shellspec_gate"
  End

  It 'keeps aggregate gates for an unsafe-named Python file (no per-file interpolation)'
    Data "my file.py"
    When call gates_for
    The line 1 of output should equal 'uv run --locked pytest'
    The line 5 of output should equal "$shellspec_gate"
    The lines of output should equal 5
  End

  It 'ignores an unsafe-named file that has no gates at all'
    Data
      #|legacy/ADRs/ADR_04/07_Unbound_(next_only).txt
      #|scripts/ok.py
    End
    When call gates_for
    The line 1 of output should equal 'uv run --locked pytest'
    The output should not include 'unsafe filename'
  End

  # issue #3166: the allowlist checker and its red canary ride the pytest gate, so an
  # allowlist-only diff must select that gate -- a malformed allowlist has to fail locally.
  It 'maps a skip-allowlist-only diff to the pytest gate'
    Data "tests/skip-allowlist.txt"
    When call gates_for
    The line 1 of output should equal 'uv run --locked pytest'
    The line 2 of output should equal "$shellspec_gate"
    The lines of output should equal 2
  End

  # issue #3174: every suite gate proves its red canary against
  # tests/fixtures/skip-allowlist-canary.xml first, so an edit that stops the canary
  # from being un-allowlistable must select that same gate locally -- a fixture-only
  # diff used to match no bucket and the broken canary shipped silently.
  It 'maps a skip-allowlist-canary-fixture-only diff to the pytest gate'
    Data "tests/fixtures/skip-allowlist-canary.xml"
    When call gates_for
    The line 1 of output should equal 'uv run --locked pytest'
    The line 2 of output should equal "$shellspec_gate"
    The lines of output should equal 2
  End

  It 'emits the pytest gate once when the diff touches both the allowlist and a Python file'
    Data
      #|tests/skip-allowlist.txt
      #|tests/test_x.py
    End
    When call gates_for
    The output should equal "$(printf '%s\n%s\n%s\n%s\n%s' 'uv run --locked pytest' 'uv run --locked ruff check .' 'uv run --locked ruff format --check .' 'uv run --locked mypy tests/' "$shellspec_gate")"
  End

  # The arms match the whole line: a near-miss path must not select the pytest suite,
  # or an unrelated .txt or fixture edit pays for it. ShellSpec alone is selected -- its
  # truncate-survival guard scans every file under tests/.
  It 'keeps a near-miss allowlist or canary path off the pytest gate'
    Data
      #|tests/fixtures/other.txt
      #|tests/skip-allowlist.txt.bak
      #|tests/fixtures/skip-allowlist-canary.xml.bak
      #|other/tests/skip-allowlist.txt
    End
    When call gates_for
    The output should equal "$shellspec_gate"
  End

  It 'emits nothing for file types with no gates'
    Data "docs/images/diagram.png"
    When call gates_for
    The output should equal ''
  End

  # issue #3425: every path a repository-wide ShellSpec guard scans selects the full
  # gate, not only *.sh. Rows follow the guards: truncate_survival (src/ scripts/ tests/,
  # every tracked file), parity_guard (workflow YAML), agent_config_parity (agent configs),
  # plus CI's shell-tests job, which runs for every path but Markdown and docs/.
  Describe 'a path a repository-wide ShellSpec guard scans'
    Parameters
      'src/usr/local/pkg/pfblockerng/pfblockerng.inc'
      'src/usr/local/share/pfSense-pkg-pfBlockerNG/info.xml'
      'src/usr/local/pkg/pfblockerng/pfb_unbound.py'
      'src/usr/local/www/pfblockerng/pfblockerng.js'
      'scripts/build-pkg-portable.py'
      'scripts/release-notes-prompt.txt'
      'tests/php/DnsblServiceRestartTest.php'
      'tests/fixtures/docs/x.txt'
      'tests/fixtures/x.md.bak'
      'tests/fixtures/other.txt'
      'tests/fixtures/feed_corpus/sample.bin'
      'src/usr/local/www/pfblockerng/vendor/codemirror/LICENSES.md'
      'scripts/README.md'
      'tests/shell/README.md'
      '.github/workflows/test.yml'
      '.codex/config.toml'
      '.codex/agents/planner.toml'
      '.agents/model-tiers.conf'
      '.claude/workflows/review.js'
      '.claude/skills/release'
      'AGENTS.md'
      'GROK.md'
      'CLAUDE.md'
      '.github/copilot-instructions.md'
      '.github/agents/planner.agent.md'
      '.agents/policy/landing.md'
      '.agents/context/claude-adapter.md'
      '.agents/context/codex-adapter.md'
      '.agents/context/copilot-adapter.md'
      '.agents/context/grok-adapter.md'
      '.agents/context/omp-adapter.md'
      '.agents/skills/subsystem-sweep/SKILL.md'
      '.claude/skills/example/SKILL.md'
      'composer.json'
      '.githooks/pre-commit'
      'README.MD'
    End

    It "selects ShellSpec for '$1'"
      Data "$1"
      When call gates_for
      The output should include "$shellspec_gate"
    End
  End

  # Markdown and docs/ stay on the markdownlint-only path (test.yml's paths-ignore), and
  # the guarded-Markdown arm is anchored: a look-alike path no guard reads selects nothing.
  Describe 'a path no repository-wide ShellSpec guard scans'
    Parameters
      'docs/x.sh'
      'docs/tests/x.md'
      'docs/x.php'
      'README.md'
      'CONTRIBUTING.md'
      '.agents/policy/workflow.md'
      '.agents/context/repository-intelligence.md'
      '.agents/skills/release/references/notes.md'
      '.claude/agents/adversarial-reviewer.md'
      '.claude/rules/smoke.md'
      'legacy/ADRs/x.php'
      'x/AGENTS.md'
      'docs/AGENTS.md'
      '.agents/skills/a/b/SKILL.md'
      '.agents/context/adapter.md'
      '.github/agents/x.md'
      'x/.github/copilot-instructions.md'
      'x/.agents/policy/landing.md'
      '.claude/skills/a/b/SKILL.md'
    End

    It "leaves ShellSpec unselected for '$1'"
      Data "$1"
      When call gates_for
      The output should not include 'shellspec'
    End
  End
End

Describe 'run-gates.sh Composer vendor guard'
  gitc() { git_fixture -C "$repo" -c user.email=t@t -c user.name=t "$@"; }
  make_repo() {
    scrub_git_env
    repo="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/rungatesphp.XXXXXX")"
    git_fixture -C "$repo" init -q
    gitc config commit.gpgsign false
    mkdir -p "$repo/src" "$repo/vendor/bin"
    printf 'base\n' > "$repo/README"
    gitc add -A; gitc commit -qm base
    base_sha=$(gitc rev-parse HEAD)
    printf '<?php echo 1;\n' > "$repo/src/a.php"
    gitc add -A; gitc commit -qm php

    stubdir="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/rungatesphpstub.XXXXXX")"
    checker_marker="$stubdir/checker-ran"
    php_marker="$stubdir/php-ran"
    composer_marker="$stubdir/composer-ran"
    phpunit_marker="$stubdir/phpunit-ran"
    # The vendor checker runs through the locked uv environment, so `uv` is the tool
    # run_gate resolves for that gate; the stub stands in for the whole invocation.
    pairing_marker="$stubdir/pairing-ran"
    {
      printf '%s\n' '#!/bin/sh' \
        'if [ "$1" = scripts/check_skip_allowlist.py ]; then' \
        '  case "$*" in *skip-allowlist-canary.xml*) exit 1 ;; esac' \
        '  for report do :; done' \
        '  [ -f "$report" ] || exit 2' \
        '  exit 0' \
        'fi' \
        'cat >/dev/null'
      printf 'touch "%s"\nexit 0\n' "$pairing_marker"
    } > "$stubdir/python3"
    printf '#!/bin/sh\ntouch "%s"\nprintf "version mismatch: phpstan/phpstan (locked 2.2.5; installed 2.2.1)\\nremediation: composer install --no-interaction\\n"\nexit 1\n' "$checker_marker" > "$stubdir/uv"
    printf '#!/bin/sh\ntouch "%s"\nexit 0\n' "$php_marker" > "$stubdir/php"
    printf '#!/bin/sh\ntouch "%s"\nexit 0\n' "$composer_marker" > "$stubdir/composer"
    {
      printf '%s\n' '#!/bin/sh' 'report=' \
        'while [ "$#" -gt 0 ]; do' \
        '  if [ "$1" = --log-junit ]; then shift; report=$1; fi' \
        '  shift' \
        'done' \
        'printf "<testsuites/>\\n" > "$report"'
      printf 'touch "%s"\nexit 0\n' "$phpunit_marker"
    } > "$repo/vendor/bin/phpunit"
    # issue #3425: a PHP diff now selects the full ShellSpec gate; this stub keeps the rows
    # that run the whole plan from nesting the real suite, inside the minimal-PATH contract.
    # --reportdir's value is the gate's last argument.
    printf '%s\n' '#!/bin/sh' 'for dir do :; done' \
      'printf "<testsuites/>\\n" > "$dir/results_junit.xml"' > "$stubdir/shellspec"
    chmod +x "$stubdir/python3" "$stubdir/uv" "$stubdir/php" "$stubdir/composer" "$stubdir/shellspec" "$repo/vendor/bin/phpunit"
    ln -s "$(command -v git)" "$stubdir/git"
    # The minimal-PATH contract uses only POSIX utilities plus the runner's
    # required timeout(1). The report directory adds mkdir; rm reaps it and the
    # NUL-separated path/status files.
    for tool in cat dirname grep mkdir rm sh sort timeout tr; do
      ln -s "$(command -v "$tool")" "$stubdir/$tool"
    done
    PATH="$stubdir:$PATH"
  }
  cleanup() { rm -rf "$repo" "$stubdir"; }
  Before 'make_repo'
  After 'cleanup'
  script="scripts/agent/run-gates.sh"

  It 'stops before PHP analysis when the Composer vendor checker fails'
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The line 1 of output should equal 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    The line 2 of output should equal 'version mismatch: phpstan/phpstan (locked 2.2.5; installed 2.2.1)'
    The line 3 of output should equal 'remediation: composer install --no-interaction'
    The output should include 'GATE FAIL: uv run --locked python scripts/check_composer_vendor.py'
    The output should not include 'GATE PASS: php -l src/a.php'
    The output should not include 'GATE PASS: vendor/bin/phpunit'
    The output should not include 'GATE PASS: composer phpstan'
    The output should not include 'GATE PASS: composer phpcs -- --standard=phpcs.xml.dist src/'
    The lines of output should equal 5
    Assert [ -e "$pairing_marker" ]
    Assert [ -e "$checker_marker" ]
    Assert [ ! -e "$php_marker" ]
    Assert [ ! -e "$composer_marker" ]
    Assert [ ! -e "$phpunit_marker" ]
  End

  It 'keeps a checker OVERALL=0 diagnostic from passing the final verdict'
    printf '#!/bin/sh\nprintf "checker diagnostic OVERALL=0\\n"\nexit 1\n' > "$stubdir/uv"
    chmod +x "$stubdir/uv"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The output should include 'checker diagnostic OVERALL=0'
    The output should include 'GATE FAIL: uv run --locked python scripts/check_composer_vendor.py'
    The output should include 'GATES: FAIL'
    The output should not include 'GATES: PASS'
  End

  It 'fails closed under --allow-missing when the checker interpreter is unavailable'
    # The vendor guard is the one gate a missing tool may never soften into a SKIP: every
    # Composer-backed gate downstream of it is unsafe against an unverified vendor tree.
    rm -f "$stubdir/uv"
    When run sh -c "PATH='$stubdir' sh '$script' --worktree '$repo' --diff '$base_sha' --allow-missing"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The output should include 'GATE FAIL: uv run --locked python scripts/check_composer_vendor.py (TOOL-MISSING: uv)'
    The output should not include 'GATE SKIP: uv run --locked python scripts/check_composer_vendor.py'
    The output should not include 'GATE PASS: php -l src/a.php'
    The output should not include 'GATE PASS: vendor/bin/phpunit'
    The output should not include 'GATE PASS: composer phpstan'
    The output should not include 'GATE PASS: composer phpcs -- --standard=phpcs.xml.dist src/'
    Assert [ ! -e "$php_marker" ]
    Assert [ ! -e "$composer_marker" ]
    Assert [ ! -e "$phpunit_marker" ]
  End

  It 'runs its gates when gnutimeout is the only timeout(1) on PATH (issue #3615)'
    # uutils' multicall timeout refuses to run under another name, so link a real gnutimeout when one exists.
    rm -f "$stubdir/timeout"
    ln -s "$(command -v gnutimeout || command -v timeout)" "$stubdir/gnutimeout"
    When run sh -c "PATH='$stubdir' sh '$script' --worktree '$repo' --diff '$base_sha'"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The line 1 of output should equal 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    The output should include 'GATE FAIL: uv run --locked python scripts/check_composer_vendor.py'
    The output should not include 'TOOL-MISSING: timeout'
  End

  It 'suppresses successful Composer checker diagnostics while running PHP gates'
    printf '#!/bin/sh\ntouch "%s"\nprintf "checker stdout\\n"\nprintf "checker stderr\\n" >&2\nexit 0\n' "$checker_marker" > "$stubdir/uv"
    chmod +x "$stubdir/uv"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The status should equal 0
    The output should not include 'checker stdout'
    The output should not include 'checker stderr'
    The stderr should not include 'checker stderr'
    The output should include 'GATE PASS: uv run --locked python scripts/check_composer_vendor.py'
    The output should include 'GATE PASS: php -l src/a.php'
    The output should include 'GATE PASS: vendor/bin/phpunit'
    The output should include 'GATE PASS: composer phpstan'
    The output should include 'GATE PASS: composer phpcs -- --standard=phpcs.xml.dist src/'
    The output should include 'GATES: PASS'
    Assert [ -e "$checker_marker" ]
    Assert [ -e "$php_marker" ]
    Assert [ -e "$composer_marker" ]
    Assert [ -e "$phpunit_marker" ]
  End
  # issue #3143: under a root runner composer aborts ("Do not run Composer as
  # root/super user ... Aborting") before running either Composer-backed gate, so both
  # gates fail for a reason unrelated to the diff. The stub below observes what a real
  # composer invocation would inherit; both invocations must carry the authorization.
  It 'passes superuser authorization to both composer gate invocations'
    composer_env="$stubdir/composer-env"
    printf '#!/bin/sh\nprintf "%%s" "$COMPOSER_ALLOW_SUPERUSER" >> "%s"\nexit 0\n' "$composer_env" > "$stubdir/composer"
    printf '#!/bin/sh\ntouch "%s"\nexit 0\n' "$checker_marker" > "$stubdir/uv"
    chmod +x "$stubdir/composer" "$stubdir/uv"
    unset COMPOSER_ALLOW_SUPERUSER
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: composer phpstan'
    The output should include 'GATE PASS: composer phpcs -- --standard=phpcs.xml.dist src/'
    The contents of file "$composer_env" should equal '11'
  End
End

Describe 'run-gates.sh main (fixture repo, stubbed tools)'
  gitc() { git_fixture -C "$repo" -c user.email=t@t -c user.name=t "$@"; }
  make_repo() {
    scrub_git_env
    # Controlled stubs isolate run-gates wiring from the real checker/tool suites.
    stubdir="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/gatestub.XXXXXX")"
    repo="$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/rungates.XXXXXX")"
    git_fixture -C "$repo" init -q
    # Under scripts/ so the files are in shellcheck's scope (src, scripts, .claude/hooks).
    mkdir -p "$repo/scripts/agent" "$repo/tests"
    printf '#!/bin/sh\n# gone-marker: content distinct from kept.sh so git reports a\n# genuine deletion (identical content collapses to an R100 rename)\ntrue\n' > "$repo/scripts/gone.sh"
    gitc add -A; gitc commit -qm base
    base_sha=$(gitc rev-parse HEAD)
    gitc rm -q scripts/gone.sh
    mkdir -p "$repo/scripts"
    printf '#!/bin/sh\ntrue\n' > "$repo/scripts/kept.sh"
    printf 'paired\n' > "$repo/tests/coverage-pairing.fixture"
    gitc add -A; gitc commit -qm head
    marker="$stubdir/last-gate-ran"
    pairing_raw="$stubdir/pairing.raw"
    pairing_lines="$stubdir/pairing.lines"
    require_pair="$stubdir/require-pair"
    {
      printf '%s\n' '#!/bin/sh' \
        'if [ "$1" = scripts/check_skip_allowlist.py ]; then' \
        '  case "$*" in *skip-allowlist-canary.xml*) exit 1 ;; esac' \
        '  for report do :; done' \
        '  [ -f "$report" ] || exit 2' \
        '  exit 0' \
        'fi'
      printf 'cat > "%s"\ntr "\\0" "\\n" < "%s" > "%s"\nif [ -e "%s" ]; then grep -q "^tests/" "%s"; fi\n' \
        "$pairing_raw" "$pairing_raw" "$pairing_lines" "$require_pair" "$pairing_lines"
    } > "$stubdir/python3"
    {
      printf '%s\n' '#!/bin/sh' 'reportdir=' \
        'while [ "$#" -gt 0 ]; do' \
        '  if [ "$1" = --reportdir ]; then shift; reportdir=$1; fi' \
        '  shift' \
        'done' \
        'printf "<testsuites/>\\n" > "$reportdir/results_junit.xml"'
      printf 'touch "%s"\n' "$marker"
    } > "$stubdir/shellspec"
    printf '#!/bin/sh\nexit 0\n' > "$stubdir/shellcheck"
    # issue #2016: a .sh diff now plans the re-entry-bounds gate, which runs through uv.
    printf '#!/bin/sh\nexit 0\n' > "$stubdir/uv"
    chmod +x "$stubdir/python3" "$stubdir/shellspec" "$stubdir/shellcheck" "$stubdir/uv"
    PATH="$stubdir:$PATH"
  }
  cleanup() { rm -rf "$repo" "$stubdir"; }
  Before 'make_repo'
  After 'cleanup'
  script="scripts/agent/run-gates.sh"

  It 'executes EVERY planned gate including the last one, and passes'
    When run sh -c "TMPDIR='$stubdir' sh '$script' --worktree '$repo' --diff '$base_sha'"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The line 1 of output should equal 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    # issue #2016: the re-entry-bounds gate leads the shell bucket, so it is gate 2 here.
    The line 2 of output should equal 'GATE PASS: uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py'
    The output should include 'GATE PASS: sh -n scripts/kept.sh'
    The output should include 'GATE PASS: shellspec'
    The line 6 of output should equal 'GATES: PASS'
    Assert [ -e "$marker" ]
    Assert [ ! -e "$stubdir"/pfb-run-gates-skip-reports.* ]
  End

  # issue #3421: the verdict prints only at the end, so a stuck gate must not look like
  # a silent runner -- each gate is named on stderr as it starts.
  It 'names each gate on stderr as it starts, in plan order'
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The status should equal 0
    The line 1 of stderr should equal 'GATE RUN: python3 scripts/check_coverage_pairing.py --name-status-z'
    The line 2 of stderr should equal 'GATE RUN: uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py'
    The stderr should include 'GATE RUN: shellspec --shell $(command -v dash || command -v sh)'
    The output should include 'GATES: PASS'
  End

  It 'fails (never skips) a gate that outlives its deadline, naming it'
    printf '#!/bin/sh\ntrap "" TERM\nsh -c '"'"'trap "" TERM; while true; do sleep 1; done'"'"' &\nwait\n' > "$stubdir/shellspec"
    When run sh "$script" --worktree "$repo" --diff "$base_sha" --gate-timeout 1 --allow-missing
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The output should include 'GATE FAIL: shellspec'
    The output should include '(TIMEOUT: 1s)'
    The output should not include 'GATE SKIP'
    The output should include 'GATES: FAIL'
  End


  interrupt_runner() {
    signal_lock="$stubdir/signal-lock"
    signal_scratch="$stubdir/signal-scratch"
    signal_ready="$stubdir/signal-ready"
    signal_runner="$stubdir/signal-runner"
    cat > "$stubdir/shellspec" <<CHECK
#!/bin/sh
# issue #3432: ignore timeout's rebroadcast TERM so cleanup completes; the stall
# makes a runner that signals without waiting exit before it, and the files then stay.
trap 'trap "" HUP INT TERM; sleep 1; kill -0 "\$(cat "$signal_runner")" && rm -f "$signal_lock" "$signal_scratch"; exit 1' HUP INT TERM
# Park in wait before signalling ready: a foreground sleep would defer the trap.
sleep 300 &
touch "$signal_lock" "$signal_scratch" "$signal_ready"
wait
CHECK
    sh "$script" --worktree "$repo" --diff "$base_sha" >/dev/null 2>&1 &
    runner_pid=$!
    echo "$runner_pid" > "$signal_runner"
    tries=0
    while [ ! -e "$signal_ready" ]; do
      if ! kill -0 "$runner_pid" 2>/dev/null; then
        wait "$runner_pid"
        echo "the runner ended with status $? before its gate signalled ready"
        return 1
      fi
      tries=$((tries + 1))
      # The count only bounds a runner that is stuck.
      if [ "$tries" -ge 6000 ]; then
        # TERM lets the runner reap its gate; KILL after its 10 s grace bounds a stuck runner.
        kill -TERM "$runner_pid"
        tries=0
        while kill -0 "$runner_pid" 2>/dev/null && [ "$tries" -lt 150 ]; do
          tries=$((tries + 1))
          sleep 0.1
        done
        kill -KILL "$runner_pid" 2>/dev/null
        wait "$runner_pid"
        echo 'STUCK/ENVIRONMENT: gate never signalled ready'
        return 1
      fi
      sleep 0.01
    done
    kill -TERM "$runner_pid"
    wait "$runner_pid"
    runner_status=$?
    printf 'status=%s lock=%s scratch=%s\n' "$runner_status" \
      "$([ -e "$signal_lock" ] && echo present || echo gone)" \
      "$([ -e "$signal_scratch" ] && echo present || echo gone)"
  }

  It 'reaps the active gate before an interrupted runner exits'
    When call interrupt_runner
    The status should equal 0
    The output should equal 'status=143 lock=gone scratch=gone'
  End
  It 'rejects a gate deadline that is not a positive whole number of seconds'
    When run sh "$script" --worktree "$repo" --diff "$base_sha" --gate-timeout 0
    The status should equal 2
    The stderr should include 'usage:'
    The output should equal ''
  End

  It 'preserves a selected suite failure and cleans its report directory'
    printf '#!/bin/sh\nexit 37\n' > "$stubdir/shellspec"
    chmod +x "$stubdir/shellspec"
    When run sh -c "TMPDIR='$stubdir' sh '$script' --worktree '$repo' --diff '$base_sha'"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The output should include 'GATE FAIL: shellspec --shell $(command -v dash || command -v sh)'
    The output should include 'GATES: FAIL'
    The output should not include 'red canary failed'
    Assert [ ! -e "$stubdir"/pfb-run-gates-skip-reports.* ]
  End

  It 'fails when the checker accepts the known-skip canary'
    {
      printf '%s\n' '#!/bin/sh' \
        'if [ "$1" = scripts/check_skip_allowlist.py ]; then exit 0; fi'
      printf 'cat > "%s"\ntr "\\0" "\\n" < "%s" > "%s"\n' \
        "$pairing_raw" "$pairing_raw" "$pairing_lines"
    } > "$stubdir/python3"
    chmod +x "$stubdir/python3"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The output should include 'red canary failed: an unlisted skip did not fail the gate'
    The output should include 'GATE FAIL: shellspec --shell $(command -v dash || command -v sh)'
    The output should include 'GATES: FAIL'
  End

  It 'feeds exact NUL status records to the first checker gate'
    expected=$(printf 'D\nscripts/gone.sh\nA\nscripts/kept.sh\nA\ntests/coverage-pairing.fixture')
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    The contents of file "$pairing_lines" should equal "$expected"
  End

  It 'propagates an unpaired release-only checker failure outside plan mode'
    unpaired_base=$(gitc rev-parse HEAD)
    printf '#!/bin/sh\n# unpaired release edit\ntrue\n' > "$repo/scripts/kept.sh"
    gitc add scripts/kept.sh
    gitc commit -qm unpaired
    touch "$require_pair"
    expected=$(printf 'M\nscripts/kept.sh')
    When run sh "$script" --worktree "$repo" --diff "$unpaired_base"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The line 1 of output should equal 'GATE FAIL: python3 scripts/check_coverage_pairing.py --name-status-z'
    The output should include 'GATES: FAIL'
    The contents of file "$pairing_lines" should equal "$expected"
  End

  It 'runs later gates after an ordinary failure and keeps the final failure verdict'
    printf '#!/bin/sh\nexit 1\n' > "$stubdir/shellcheck"
    chmod +x "$stubdir/shellcheck"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The output should include 'GATE FAIL: shellcheck scripts/kept.sh'
    The output should include 'GATE PASS: shellspec'
    The output should include 'GATES: FAIL'
    Assert [ -e "$marker" ]
  End

  # issue #1865: a failing gate previously discarded its own stdout/stderr, so
  # `GATE FAIL: <cmd>` alone carried no diagnostic content.
  It 'prints a failing generic gate stdout before its own GATE FAIL line'
    printf '#!/bin/sh\nprintf "shellcheck stdout diagnostic\\n"\nexit 1\n' > "$stubdir/shellcheck"
    chmod +x "$stubdir/shellcheck"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The line 1 of output should equal 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    The line 3 of output should equal 'GATE PASS: sh -n scripts/kept.sh'
    The line 4 of output should equal 'shellcheck stdout diagnostic'
    The line 5 of output should equal 'GATE FAIL: shellcheck scripts/kept.sh'
    The output should include 'GATE PASS: shellspec'
    The output should include 'GATES: FAIL'
    Assert [ -e "$marker" ]
  End

  It 'prints a failing generic gate stderr before its own GATE FAIL line (combined capture)'
    printf '#!/bin/sh\nprintf "shellcheck stderr diagnostic\\n" >&2\nexit 1\n' > "$stubdir/shellcheck"
    chmod +x "$stubdir/shellcheck"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The status should equal 1
    The line 1 of output should equal 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    The line 3 of output should equal 'GATE PASS: sh -n scripts/kept.sh'
    The line 4 of output should equal 'shellcheck stderr diagnostic'
    The line 5 of output should equal 'GATE FAIL: shellcheck scripts/kept.sh'
    The stderr should include 'GATE RUN: shellcheck scripts/kept.sh'
  End

  It 'preserves every line, in order, for a multi-line failing gate'
    printf '#!/bin/sh\nprintf "line one\\nline two\\nline three\\n"\nexit 1\n' > "$stubdir/shellcheck"
    chmod +x "$stubdir/shellcheck"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The line 1 of output should equal 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    The line 3 of output should equal 'GATE PASS: sh -n scripts/kept.sh'
    The line 4 of output should equal 'line one'
    The line 5 of output should equal 'line two'
    The line 6 of output should equal 'line three'
    The line 7 of output should equal 'GATE FAIL: shellcheck scripts/kept.sh'
  End

  It 'keeps a PASSING generic gate diagnostics fully suppressed on stdout and stderr'
    printf '#!/bin/sh\nprintf "should not appear stdout\\n"\nprintf "should not appear stderr\\n" >&2\nexit 0\n' > "$stubdir/shellcheck"
    chmod +x "$stubdir/shellcheck"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The status should equal 0
    The output should not include 'should not appear'
    The stderr should not include 'should not appear'
    The output should include 'GATE PASS: shellcheck scripts/kept.sh'
    The line 6 of output should equal 'GATES: PASS'
  End

  It 'does not let a failing gate own OVERALL=0 output corrupt the final verdict'
    printf '#!/bin/sh\nprintf "diagnostic OVERALL=0\\n"\nexit 1\n' > "$stubdir/shellcheck"
    chmod +x "$stubdir/shellcheck"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The output should include 'diagnostic OVERALL=0'
    The output should include 'GATE FAIL: shellcheck scripts/kept.sh'
    The output should include 'GATES: FAIL'
    The output should not include 'GATES: PASS'
  End

  # issue #1865: the OVERALL= sentinel strip must be positional, not pattern-based --
  # a captured gate line beginning at column 0 with `OVERALL=` must survive.
  It 'keeps a captured column-0 OVERALL= line in a failing gate report'
    printf '#!/bin/sh\nprintf "before\\nOVERALL=0\\nafter\\n"\nexit 1\n' > "$stubdir/shellcheck"
    chmod +x "$stubdir/shellcheck"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The line 1 of output should equal 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    The line 3 of output should equal 'GATE PASS: sh -n scripts/kept.sh'
    The line 4 of output should equal 'before'
    The line 5 of output should equal 'OVERALL=0'
    The line 6 of output should equal 'after'
    The line 7 of output should equal 'GATE FAIL: shellcheck scripts/kept.sh'
    The output should include 'GATES: FAIL'
    The output should not include 'GATES: PASS'
  End

  # issue #1865: an empty capture must not leave a stray blank line before GATE FAIL.
  It 'emits no blank line for a failing gate with empty stdout and stderr'
    printf '#!/bin/sh\nexit 1\n' > "$stubdir/shellcheck"
    chmod +x "$stubdir/shellcheck"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 1
    The line 1 of output should equal 'GATE PASS: python3 scripts/check_coverage_pairing.py --name-status-z'
    The line 3 of output should equal 'GATE PASS: sh -n scripts/kept.sh'
    The line 4 of output should equal 'GATE FAIL: shellcheck scripts/kept.sh'
  End

  It 'ignores deleted files instead of failing on their ghosts'
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should not include 'gone.sh'
    The output should include 'GATES: PASS'
  End

  # issue #1194: a gate command that reads stdin (the full PHPUnit suite does) must
  # not consume the command loop's remaining gate lines — they silently vanished
  # with neither a GATE line nor a SKIP, and GATES: PASS still printed.
  It 'runs the gates queued after a stdin-reading gate command'
    stdin_eating_gate() {
      printf '#!/bin/sh\ncat >/dev/null\nexit 0\n' > "$stubdir/shellcheck"
      sh "$script" --worktree "$repo" --diff "$base_sha"
    }
    When call stdin_eating_gate
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: shellcheck scripts/kept.sh'
    The output should include 'GATE PASS: shellspec'
    Assert [ -e "$marker" ]
  End

  # issue #1293: --diff must see uncommitted work too, else running gates BEFORE
  # committing (the normal iterate-while-working flow) plans zero gates and prints
  # a bare, misleading GATES: PASS.
  It 'plans gates for an uncommitted UNSTAGED edit even when the committed diff is empty'
    head_sha=$(gitc rev-parse HEAD)
    printf '#!/bin/sh\n# unstaged edit, never committed\ntrue\n' > "$repo/scripts/kept.sh"
    When run sh "$script" --worktree "$repo" --diff "$head_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: sh -n scripts/kept.sh'
    The output should include 'GATE PASS: shellcheck scripts/kept.sh'
    The line 6 of output should equal 'GATES: PASS'
    The lines of output should equal 6
  End

  It 'plans gates for a STAGED (git add, not committed) edit identically'
    head_sha=$(gitc rev-parse HEAD)
    printf '#!/bin/sh\n# staged edit, never committed\ntrue\n' > "$repo/scripts/kept.sh"
    gitc add scripts/kept.sh
    When run sh "$script" --worktree "$repo" --diff "$head_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: sh -n scripts/kept.sh'
    The output should include 'GATE PASS: shellcheck scripts/kept.sh'
    The line 6 of output should equal 'GATES: PASS'
    The lines of output should equal 6
  End

  It 'lists a file touched by both a commit and a further uncommitted edit exactly once'
    printf '#!/bin/sh\n# further uncommitted edit atop the committed one\ntrue\n' > "$repo/scripts/kept.sh"
    When run sh "$script" --worktree "$repo" --diff "$base_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: sh -n scripts/kept.sh'
    The output should include 'GATE PASS: shellcheck scripts/kept.sh'
    The line 6 of output should equal 'GATES: PASS'
    The lines of output should equal 6
  End

  # See run-gates.sh's staged/unstaged split comment for why: a lone `diff HEAD`
  # misses this shape.
  It 'plans gates for a staged edit whose working-tree copy was reverted back to HEAD'
    head_sha=$(gitc rev-parse HEAD)
    printf '#!/bin/sh\n# staged edit\ntrue\n' > "$repo/scripts/kept.sh"
    gitc add scripts/kept.sh
    # Direct overwrite, NOT `git checkout` (which would reset the index too):
    # index keeps the staged edit, working tree goes back to HEAD's exact bytes.
    printf '#!/bin/sh\ntrue\n' > "$repo/scripts/kept.sh"
    When run sh "$script" --worktree "$repo" --diff "$head_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: sh -n scripts/kept.sh'
    The output should include 'GATE PASS: shellcheck scripts/kept.sh'
    The line 6 of output should equal 'GATES: PASS'
    The lines of output should equal 6
  End

  # CodeRabbit review of #1293's fix: neither `diff --cached` nor bare `diff`
  # surfaces a file that was never `git add`ed at all.
  It 'plans gates for a brand-new file that was never git add-ed'
    head_sha=$(gitc rev-parse HEAD)
    printf '#!/bin/sh\n# never staged, never committed\ntrue\n' > "$repo/scripts/brand_new.sh"
    When run sh "$script" --worktree "$repo" --diff "$head_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: sh -n scripts/brand_new.sh'
    The output should include 'GATE PASS: shellcheck scripts/brand_new.sh'
    The line 6 of output should equal 'GATES: PASS'
    The lines of output should equal 6
  End

  # Delta re-review of the untracked-files fix: --exclude-standard must respect
  # .gitignore, not just "untracked" -- a gitignored scratch file must stay excluded
  # even while a genuine untracked file alongside it gets planned.
  It 'excludes a gitignored untracked file while still planning a real untracked one'
    head_sha=$(gitc rev-parse HEAD)
    printf 'ignored.sh\n' > "$repo/.gitignore"
    printf '#!/bin/sh\n# would gate if not excluded\ntrue\n' > "$repo/scripts/ignored.sh"
    printf '#!/bin/sh\n# real untracked file alongside the ignored one\ntrue\n' > "$repo/scripts/brand_new.sh"
    When run sh "$script" --worktree "$repo" --diff "$head_sha"
    The stderr should include 'GATE RUN:'
    The status should equal 0
    The output should include 'GATE PASS: sh -n scripts/brand_new.sh'
    The output should include 'GATE PASS: shellcheck scripts/brand_new.sh'
    The output should not include 'ignored.sh'
    The line 6 of output should equal 'GATES: PASS'
    The lines of output should equal 6
  End

  # issue #3431: suites read files whose removal breaks them, so deletions and rename
  # sources select aggregate suites; per-file gates still receive live paths only.
  # seed PATH... commits each PATH (fresh content) and records seed_sha before it goes.
  seed() {
    for p do
      mkdir -p "$(dirname "$repo/$p")"
      printf 'seed %s\n' "$p" > "$repo/$p"
    done
    gitc add -A; gitc commit -qm seed
    seed_sha=$(gitc rev-parse HEAD)
  }
  # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
  shellspec_gate='shellspec --shell $(command -v dash || command -v sh)'
  reentry_gate='uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py'
  # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
  go_gate='cd go && gofmt_out=$(gofmt -l .) && test -z "$gofmt_out" && go vet ./... && GORACE=atexit_sleep_ms=0 go test -exec "'"'"'$PWD/../scripts/agent/private-net.sh'"'"'" -race -count=1 -timeout 20m ./... && CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -o /dev/null ./... && CGO_ENABLED=0 GOOS=freebsd GOARCH=arm64 go build -o /dev/null ./... && sh ../scripts/govulncheck-scan.sh'

  It 'plans ShellSpec for a committed deletion of a config only ShellSpec reads'
    seed .agents/model-tiers.conf
    gitc rm -q .agents/model-tiers.conf; gitc commit -qm gone
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The line 2 of output should equal "$shellspec_gate"
    The lines of output should equal 2
  End

  It 'plans the PHP suites, but no php -l, for a staged deletion of a PHP source'
    seed src/usr/local/pkg/x.inc
    gitc rm -q src/usr/local/pkg/x.inc
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The output should include 'vendor/bin/phpunit'
    The output should include 'composer phpstan'
    The output should not include 'php -l'
  End

  It 'plans only the always-on pairing gate for a docs-only Markdown deletion'
    seed docs/x.md
    gitc rm -q docs/x.md; gitc commit -qm gone
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The line 1 of output should equal 'python3 scripts/check_coverage_pairing.py --name-status-z'
    The lines of output should equal 1
  End

  It 'plans the PHP suites for a rename source but per-file gates for its destination only'
    seed src/a.inc
    gitc mv src/a.inc src/b.sh
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The output should include 'vendor/bin/phpunit'
    The output should include 'sh -n src/b.sh'
    The output should not include 'a.inc'
  End

  It 'plans the PHP suites for a committed rename source but per-file gates for its destination only'
    seed src/a.inc
    gitc mv src/a.inc src/b.sh; gitc commit -qm moved
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The output should include 'vendor/bin/phpunit'
    The output should include 'sh -n src/b.sh'
    The output should not include 'a.inc'
  End

  It 'plans ShellSpec for a deleted Markdown file a ShellSpec guard reads'
    seed AGENTS.md
    gitc rm -q AGENTS.md; gitc commit -qm gone
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The line 2 of output should equal "$shellspec_gate"
    The lines of output should equal 2
  End

  It 'plans pytest for a deleted skip allowlist'
    seed tests/skip-allowlist.txt
    gitc rm -q tests/skip-allowlist.txt; gitc commit -qm gone
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The line 2 of output should equal 'uv run --locked pytest'
  End

  It 'plans the shell suites but no sh -n or shellcheck for a deleted shell script'
    seed scripts/x.sh
    gitc rm -q scripts/x.sh; gitc commit -qm gone
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The line 2 of output should equal "$reentry_gate"
    The line 3 of output should equal "$shellspec_gate"
    The lines of output should equal 3
  End

  It 'keeps a deleted legacy/ path off every suite'
    seed legacy/old.sh legacy/old.py legacy/old.inc
    gitc rm -q -r legacy; gitc commit -qm gone
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The lines of output should equal 1
  End

  It 'plans pytest for an unstaged working-tree deletion of a Python file'
    seed tests/test_gone.py
    rm "$repo/tests/test_gone.py"
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The output should include 'uv run --locked pytest'
    The output should not include 'test_gone.py'
  End

  It 'plans suites for a deleted metacharacter-named script without refusing or embedding it'
    seed 'scripts/a;b.sh'
    gitc rm -q 'scripts/a;b.sh'; gitc commit -qm gone
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The output should include "$shellspec_gate"
    The output should not include 'unsafe filename'
    The output should not include 'a;b'
  End

  It 'plans the Go gate for a committed deletion of a go/ file'
    seed go/pfb_dns_gateway/acl.go
    gitc rm -q go/pfb_dns_gateway/acl.go; gitc commit -qm gone
    When run sh "$script" --worktree "$repo" --diff "$seed_sha" --plan
    The status should equal 0
    The line 2 of output should equal "$go_gate"
    The line 3 of output should equal "$shellspec_gate"
    The lines of output should equal 3
  End
End

# issue #1865: the GENERIC-gate TOOL-MISSING/SKIP path (as opposed to the Composer
# checker's own FAIL-on-missing special case, covered above) has no prior coverage;
# pinned directly against run_gate() so it stays independent of any tool actually
# installed on the runner's real PATH.
Describe 'run-gates.sh run_gate() TOOL-MISSING path for a GENERIC gate'
  # shellcheck disable=SC2034 # consumed by the Included script's source-only guard
  AGENT_SOURCE_ONLY=1
  Include scripts/agent/run-gates.sh

  It 'reports SKIP (never FAIL) for a generic gate whose tool is missing, and still fails the run'
    worktree=$(pwd)
    allow_missing=0
    overall=0
    When call run_gate 'nonexistent_tool_xyz123 --version'
    The stderr should equal 'GATE RUN: nonexistent_tool_xyz123 --version'
    The status should equal 0
    The output should equal 'GATE SKIP: nonexistent_tool_xyz123 --version (TOOL-MISSING: nonexistent_tool_xyz123)'
    The variable overall should equal 1
  End

  It 'honors --allow-missing for a generic gate whose tool is missing'
    worktree=$(pwd)
    allow_missing=1
    overall=0
    When call run_gate 'nonexistent_tool_xyz123 --version'
    The stderr should equal 'GATE RUN: nonexistent_tool_xyz123 --version'
    The status should equal 0
    The output should equal 'GATE SKIP: nonexistent_tool_xyz123 --version (TOOL-MISSING: nonexistent_tool_xyz123)'
    The variable overall should equal 0
  End
End

# issue #3513: a diff touching go/** (one module since #4303) runs the Go gate -- gofmt, vet, tests, both FreeBSD
# cross-builds and the reachable-vulnerability scan -- ahead of ShellSpec, selected by path like every other bucket.
Describe 'run-gates.sh Go gate selection'
  # shellcheck disable=SC2034 # consumed by the Included script's source-only guard
  AGENT_SOURCE_ONLY=1
  Include scripts/agent/run-gates.sh

  # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
  go_gate='cd go && gofmt_out=$(gofmt -l .) && test -z "$gofmt_out" && go vet ./... && GORACE=atexit_sleep_ms=0 go test -exec "'"'"'$PWD/../scripts/agent/private-net.sh'"'"'" -race -count=1 -timeout 20m ./... && CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -o /dev/null ./... && CGO_ENABLED=0 GOOS=freebsd GOARCH=arm64 go build -o /dev/null ./... && sh ../scripts/govulncheck-scan.sh'
  # shellcheck disable=SC2016 # the literal $( ) is the pinned command text
  shellspec_gate='shellspec --shell $(command -v dash || command -v sh)'

  Describe 'a path under go/'
    Parameters
      'go/pfb_dns_gateway/acl.go'
      'go/go.mod'
      'go/pfb_dns_gateway/cmd/pfb_doq_probe/main.go'
      'go/pfb_core/server.go'
      'go/pfb_crowdsec/daemon.go'
      'go/README.txt'
    End

    It "selects the Go gate for '$1', then ShellSpec"
      Data "$1"
      When call gates_for
      The line 1 of output should equal "$go_gate"
      The line 2 of output should equal "$shellspec_gate"
      The lines of output should equal 2
    End
  End

  It 'selects the Go gate for the script that starts its test binaries'
    Data 'scripts/agent/private-net.sh'
    When call gates_for
    The output should include "$go_gate"
  End

  It 'emits the Go gate exactly once for several go/ files'
    Data
      #|go/pfb_dns_gateway/acl.go
      #|go/pfb_dns_gateway/acl_test.go
      #|go/go.mod
      #|go/pfb_core/server.go
      #|go/pfb_crowdsec/daemon.go
    End
    When call gates_for
    The output should equal "$go_gate
$shellspec_gate"
  End

  It 'places the Go gate after the Python gates and before ShellSpec in a mixed diff'
    Data
      #|tests/test_x.py
      #|go/pfb_dns_gateway/acl.go
    End
    When call gates_for
    The line 4 of output should equal 'uv run --locked mypy tests/'
    The line 5 of output should equal "$go_gate"
    The line 6 of output should equal "$shellspec_gate"
    The lines of output should equal 6
  End

  Describe 'a path outside go/'
    Parameters
      'tests/test_x.py'
      'scripts/agent/x.sh'
      'src/go/x.go'
      'ago/x.go'
      'docs/go/x.md'
      'tests/go/fixture.txt'
      'legacy/go/x.go'
    End

    It "leaves the Go gate unselected for '$1'"
      Data "$1"
      When call gates_for
      The output should not include 'go vet'
      The output should not include 'gofmt'
    End
  End
End

Describe 'run-gates.sh front end gate selection'
  # shellcheck disable=SC2034 # consumed by the Included script's source-only guard
  AGENT_SOURCE_ONLY=1
  Include scripts/agent/run-gates.sh

  Parameters
    'webui/src/main.tsx' 1
    'webui/package-lock.json' 1
    'src/usr/local/pkg/pfblockerng/i18n/en.json' 1
    'src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc' 1
    'src/usr/local/pkg/pfblockerng/pfblockerng.inc' 0
    'tools/webassets/package.json' 0
    'docs/webui/x.md' 0
  End

  It "counts $2 front end gate for '$1'"
    front_end_gates() { gates_for | grep -cFx 'npm --prefix webui ci --no-audit --no-fund && npm --prefix webui run check && npm --prefix webui test && npm --prefix webui run build && vendor/bin/phpunit tests/php/InterfaceTextsTest.php' || :; }
    Data "$1"
    When call front_end_gates
    The output should equal "$2"
  End
End

# issue #3513: the Go gate resolves `go` from PATH, then /usr/local/go/bin, and a missing
# toolchain FAILS the gate -- never a SKIP, not even under --allow-missing. The stubs log
# each call so the whole && chain is observable without a real toolchain.
Describe 'run-gates.sh Go gate toolchain resolution'
  # shellcheck disable=SC2034 # consumed by the Included script's source-only guard
  AGENT_SOURCE_ONLY=1
  Include scripts/agent/run-gates.sh

  # The behaviour rows run the line gates_for() really emits; the selection rows above pin its bytes.

  setup() {
    workdir=$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/gogate.XXXXXX")
    worktree=$workdir
    mkdir -p "$workdir/go/pfb_dns_gateway" "$workdir/scripts" "$workdir/reports" "$workdir/path_bin" "$workdir/fallback_bin" "$workdir/bare_bin"
    cp scripts/govulncheck-scan.sh "$workdir/scripts/"
    skip_report_dir=$workdir/reports
    gate_timeout=60 allow_missing=0 overall=0
    calls=$workdir/calls
    # Just enough tools for run_gate itself; deliberately no go, whatever the host has.
    for tool in sh timeout rm cat; do ln -s "$(command -v "$tool")" "$workdir/bare_bin/$tool"; done
    bare_path=$workdir/bare_bin
    go_fallback=$workdir/fallback_bin
    go_gate=$(printf 'go/pfb_dns_gateway/acl.go\n' | gates_for | sed -n 1p)
    unset VULNDB
  }
  cleanup() { rm -rf "$workdir"; }
  Before 'setup'
  After 'cleanup'

  # stub_toolchain DIR LABEL [GOFMT_OUTPUT] [FAIL_SUBCOMMAND]: FAIL_SUBCOMMAND govulncheck makes the scan of the arm64
  # build report a reachable vulnerability (its exit 3).
  stub_toolchain() {
    printf '#!/bin/sh\nprintf "gofmt[%s] %%s\\n" "$*" >> "%s"\nprintf "%%s" "%s"\n' "$2" "$calls" "${3-}" > "$1/gofmt"
    printf '#!/bin/sh\nprintf "go[%s] %%s|%%s|%%s|%%s\\n" "$*" "${CGO_ENABLED-}" "${GOOS-}" "${GOARCH-}" >> "%s"\n[ "$1" != "%s" ]\n' "$2" "$calls" "${4-none}" > "$1/go"
    printf '#!/bin/sh\nprintf "govulncheck[%s] %%s|%%s|%%s|%%s\\n" "$*" "${CGO_ENABLED-}" "${GOOS-}" "${GOARCH-}" >> "%s"\n[ "%s:$GOARCH" != govulncheck:arm64 ] || exit 3\n' "$2" "$calls" "${4-none}" > "$1/govulncheck"
    chmod +x "$1/gofmt" "$1/go" "$1/govulncheck"
  }
  # Run the gate with PATH narrowed in a subshell; report the verdict variable the runner sets.
  run_go_gate() {
    (
      PATH=$1
      run_gate "$go_gate"
      printf 'overall=%s\n' "$overall"
    )
  }

  It 'fails (never skips) the gate when go is on neither PATH nor the fallback directory'
    When call run_go_gate "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include 'TOOL-MISSING: go'
    The output should include "GATE FAIL: $go_gate"
    The output should not include 'GATE SKIP'
    The output should include 'overall=1'
  End

  It 'still fails under --allow-missing when the toolchain is missing'
    allow_missing=1
    When call run_go_gate "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE FAIL: $go_gate"
    The output should include 'TOOL-MISSING: go'
    The output should not include 'GATE SKIP'
    The output should include 'overall=1'
  End

  It 'resolves go from the fallback directory and runs the whole chain in order'
    stub_toolchain "$go_fallback" fallback
    When call run_go_gate "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The output should include 'overall=0'
    The contents of file "$calls" should equal 'gofmt[fallback] -l .
go[fallback] vet ./...|||
go[fallback] test -exec '"'$workdir/go/../scripts/agent/private-net.sh'"' -race -count=1 -timeout 20m ./...|||
go[fallback] build -o /dev/null ./...|0|freebsd|amd64
go[fallback] build -o /dev/null ./...|0|freebsd|arm64
govulncheck[fallback] -db https://vuln.go.dev ./...|0|freebsd|amd64
govulncheck[fallback] -db https://vuln.go.dev ./...|0|freebsd|arm64'
  End

  # The scan is the gate's last step, for the FreeBSD builds the package ships: a vulnerable call that only the arm64
  # build reaches fails it, a missing scanner fails it too (never a skip), and VULNDB names another database only for
  # the red canary's offline fixture.
  It 'fails when the scan of a FreeBSD build reports a reachable vulnerability'
    stub_toolchain "$go_fallback" fallback '' govulncheck
    When call run_go_gate "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE FAIL: $go_gate"
    The output should include 'overall=1'
    The contents of file "$calls" should include 'go[fallback] build -o /dev/null ./...|0|freebsd|arm64
govulncheck[fallback] -db https://vuln.go.dev ./...|0|freebsd|amd64
govulncheck[fallback] -db https://vuln.go.dev ./...|0|freebsd|arm64'
  End

  It 'fails (never skips) the gate when go resolves but govulncheck is absent'
    stub_toolchain "$go_fallback" fallback
    rm "$go_fallback/govulncheck"
    When call run_go_gate "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include 'TOOL-MISSING: govulncheck'
    The output should include "GATE FAIL: $go_gate"
    The output should not include 'GATE SKIP'
    The output should include 'overall=1'
    Assert [ ! -e "$calls" ]
  End

  It 'scans the database VULNDB names'
    stub_toolchain "$go_fallback" fallback
    run_with_vulndb() { VULNDB=file:///fixture/db run_go_gate "$1"; }
    When call run_with_vulndb "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include 'govulncheck[fallback] -db file:///fixture/db ./...|0|freebsd|amd64'
  End

  It 'prefers go on PATH over the fallback directory'
    stub_toolchain "$workdir/path_bin" path
    stub_toolchain "$go_fallback" fallback
    When call run_go_gate "$bare_path:$workdir/path_bin"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include 'go[path] vet'
    The contents of file "$calls" should not include 'fallback'
  End

  It 'fails when gofmt lists a file, before vet runs'
    stub_toolchain "$go_fallback" fallback acl.go
    When call run_go_gate "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE FAIL: $go_gate"
    The output should include 'overall=1'
    The contents of file "$calls" should equal 'gofmt[fallback] -l .'
  End

  # issue #3513: `test -z "$(gofmt -l .)"` passes on empty stdout, so a missing or failing gofmt
  # would read as "formatted"; the gate has to test gofmt's own exit status.
  It 'fails (never passes vacuously) when go resolves but gofmt is absent'
    stub_toolchain "$go_fallback" fallback
    rm "$go_fallback/gofmt"
    When call run_go_gate "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE FAIL: $go_gate"
    The output should not include 'GATE PASS'
    The output should include 'overall=1'
    Assert [ ! -e "$calls" ]
  End

  It 'fails when go test fails, before the FreeBSD builds run'
    stub_toolchain "$go_fallback" fallback '' test
    When call run_go_gate "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE FAIL: $go_gate"
    The output should include 'overall=1'
    The contents of file "$calls" should equal 'gofmt[fallback] -l .
go[fallback] vet ./...|||
go[fallback] test -exec '"'$workdir/go/../scripts/agent/private-net.sh'"' -race -count=1 -timeout 20m ./...|||'
  End
  # issue #4303: Go's tests write through rename-atomic, synced files; the gate gives them the tmpfs /dev/shm as TMPDIR when it
  # is a writable sticky folder, else keeps the caller's. Not a folder of its own under it: a unix socket path holds 107 bytes,
  # and t.TempDir's folder (a 64-character test name, 10 digits, /001/) plus pfb_upstream.sock leave room for /dev/shm/ alone.
  # stub_tmpdir_toolchain: a gofmt that lists nothing, a go that records each call's TMPDIR and a clean govulncheck.
  stub_tmpdir_toolchain() {
    printf '#!/bin/sh\n' > "$go_fallback/gofmt"
    printf '#!/bin/sh\nprintf "go %%s TMPDIR=%%s GOTMPDIR=%%s\\n" "$1" "$TMPDIR" "$GOTMPDIR" >> "%s"\n' "$calls" > "$go_fallback/go"
    # findmnt reports the tmpfs folder's mount options: an executable mount unless a row says otherwise.
    printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "${1:-rw,nosuid,nodev}" > "$go_fallback/findmnt"
    printf '#!/bin/sh\n' > "$go_fallback/govulncheck"
    chmod +x "$go_fallback/gofmt" "$go_fallback/go" "$go_fallback/findmnt" "$go_fallback/govulncheck"
  }
  run_with_caller_tmp() { TMPDIR=$workdir/caller_tmp run_go_gate "$1"; }

  It 'gives Go tests the tmpfs /dev/shm by default'
    The variable go_shm should equal '/dev/shm'
  End

  It 'exports the tmpfs folder as TMPDIR for the Go gate when it is a writable sticky folder'
    go_shm=$workdir/shm
    mkdir -m 1777 "$go_shm" "$workdir/caller_tmp"
    stub_tmpdir_toolchain
    When call run_with_caller_tmp "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include "go test TMPDIR=$go_shm "
  End

  # Go's own build files (race test binaries, hundreds of MB) stay on the caller's TMPDIR through GOTMPDIR: a small /dev/shm,
  # such as a container's 64 MiB, cannot hold them.
  It 'keeps the Go build files on the caller TMPDIR when it moves the tests to the tmpfs folder'
    go_shm=$workdir/shm
    mkdir -m 1777 "$go_shm" "$workdir/caller_tmp"
    stub_tmpdir_toolchain
    When call run_with_caller_tmp "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include "go test TMPDIR=$go_shm GOTMPDIR=$workdir/caller_tmp
"
  End

  It 'exports the tmpfs folder and keeps the Go build files on /tmp when the caller has no TMPDIR'
    go_shm=$workdir/shm
    mkdir -m 1777 "$go_shm"
    stub_tmpdir_toolchain
    run_without_tmpdir() { unset TMPDIR GOTMPDIR; run_go_gate "$1"; }
    When call run_without_tmpdir "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include "go test TMPDIR=$go_shm GOTMPDIR=/tmp
"
  End

  # A noexec /dev/shm (common on hardened hosts) would break the tests that run a generated script or binary from their
  # temp folder, so the gate keeps the caller's TMPDIR there, and also when findmnt cannot tell.
  It 'keeps the caller TMPDIR for the Go gate when the tmpfs folder is mounted noexec'
    go_shm=$workdir/shm
    mkdir -m 1777 "$go_shm" "$workdir/caller_tmp"
    stub_tmpdir_toolchain 'rw,nosuid,nodev,noexec,relatime'
    When call run_with_caller_tmp "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include "go test TMPDIR=$workdir/caller_tmp "
  End

  It 'keeps the caller TMPDIR for the Go gate when findmnt cannot report the mount options'
    go_shm=$workdir/shm
    mkdir -m 1777 "$go_shm" "$workdir/caller_tmp"
    stub_tmpdir_toolchain
    rm "$go_fallback/findmnt"
    When call run_with_caller_tmp "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include "go test TMPDIR=$workdir/caller_tmp "
  End

  It 'leaves TMPDIR to the caller for every gate but Go'
    When call gate_command 'uv run --locked ruff check .'
    The output should equal 'uv run --locked ruff check .'
  End

  It 'keeps the caller TMPDIR for the Go gate when the tmpfs folder is missing'
    go_shm=$workdir/absent
    mkdir "$workdir/caller_tmp"
    stub_tmpdir_toolchain
    When call run_with_caller_tmp "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include "go test TMPDIR=$workdir/caller_tmp "
  End

  It 'keeps the caller TMPDIR for the Go gate when the tmpfs folder is not sticky'
    go_shm=$workdir/shm
    mkdir -m 0777 "$go_shm" "$workdir/caller_tmp"
    chmod 0777 "$go_shm"
    stub_tmpdir_toolchain
    When call run_with_caller_tmp "$bare_path"
    The stderr should include 'GATE RUN:'
    The output should include "GATE PASS: $go_gate"
    The contents of file "$calls" should include "go test TMPDIR=$workdir/caller_tmp "
  End
End
