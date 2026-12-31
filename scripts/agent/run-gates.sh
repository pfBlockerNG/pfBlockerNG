#!/bin/sh
# run-gates.sh -- run the canonical gates for whatever a diff touches.
# Mechanical runner for the "Canonical gates" table (.agents/policy/delegation.md stays
# the documented source; this script implements it -- change them together).
#
# Gates run against the host toolchain: Python through the locked uv environment
# (`uv sync --locked --group dev`), PHP and the shell tools from the versions
# CONTRIBUTING.md pins. A host is not automatically CI, so those pins are what keeps the
# two answering the same question. A MISSING tool is a gate FAILURE, not a skip -- a
# skipped gate reads greener than a failed one; --allow-missing downgrades that
# deliberately for an incomplete workstation.
# The Go gate (go/**) needs `go` and `govulncheck` on PATH or in /usr/local/go/bin and FAILS
# without either even under --allow-missing: a gate that could skip would let go/** ship unbuilt
# or unscanned.
#
# Usage: run-gates.sh [--worktree PATH] [--diff BASE] [--plan] [--allow-missing] [--gate-timeout SECONDS]
#   --worktree       repo checkout to run in (default: cwd's repo root)
#   --diff BASE      compute touched files: BASE...HEAD merge-base diff UNIONED with
#                     any uncommitted (staged+unstaged+untracked, .gitignore-filtered)
#                     changes vs HEAD (default origin/devel)
#   --plan           print the gate commands that WOULD run, one per line, and exit
#   --allow-missing  a missing tool reports SKIP without failing the run (default: fails).
#                    The Composer vendor checker is exempt: a missing interpreter there
#                    FAILS regardless, so the PHP gates can never silently skip.
#   --gate-timeout   hard deadline per gate in seconds (default: 1800).
#
# Exits 2 without running anything when a changed path holds a literal newline: such a
# path cannot be carried by a line-based file list, and gating a torn fragment would lint
# a path that does not exist while leaving the real file unchecked.
#
# Per-gate lines `GATE PASS|FAIL|SKIP: <cmd>`; a FAILING gate additionally prints its own
# captured stdout+stderr immediately before its `GATE FAIL` line (a passing gate stays
# fully suppressed); final line `GATES: PASS|FAIL`. Exit 0 only when nothing failed (and
# nothing skipped without --allow-missing). A diff touching www/ additionally prints a
# REMINDER that Tier-A ui_render coverage is a judgment gate this script cannot run (test
# mandate #4).
#
# Coverage pairing (fed the exact name-status stream) runs on EVERY diff ahead of the
# file-type mapping: it is a property of the whole tree, not of a touched file type.

worktree='' base='origin/devel' plan=0 allow_missing=0 gate_timeout=1800
overall=0 active_gate=''
go_fallback=/usr/local/go/bin # appended to PATH by gate_command() for the Go gate
go_shm=/dev/shm # the Go gate's TMPDIR when a writable sticky folder on an exec mount (#4303): its tests' synced files go to tmpfs

# Composer refuses to load plugins as root/superuser and aborts before the gate can
# run (issue #3143); the gate runner itself may be invoked by root.
COMPOSER_ALLOW_SUPERUSER=1
export COMPOSER_ALLOW_SUPERUSER

usage() {
	echo "usage: run-gates.sh [--worktree PATH] [--diff BASE] [--plan] [--allow-missing] [--gate-timeout SECONDS]" >&2
	exit 2
}

# Refuse names the line-based lint mapper cannot represent. The status stream
# itself stays byte-exact and NUL-delimited for coverage pairing.
reject_newline_path() {
	if tr -cd '\n' < "$paths_tmp" | grep -q ''; then
		printf 'run-gates.sh: a changed path contains a newline; cannot map it to gates\n' >&2
		return 1
	fi
}

git_paths() {
	git -C "$worktree" "$@" > "$paths_tmp" || return 1
	reject_newline_path || return 1
	tr '\0' '\n' < "$paths_tmp"
}

git_statuses() {
	git -C "$worktree" "$@" > "$paths_tmp" || return 1
	reject_newline_path || return 1
	cat "$paths_tmp" >> "$status_tmp"
}

# Map a touched-file list (stdin, one path per line) to gate commands (stdout, one per
# line). Per-file gates (php -l, sh -n, shellcheck) emit one command per touched file.
# $gone_files (newline list of deleted paths and rename sources) selects suites only.
gates_for() {
	# issue #3175: every grep here pins LC_ALL=C inline (ADR-26) -- under a UTF-8
	# locale GNU grep classifies a list carrying an invalid UTF-8 byte as binary and
	# drops the matching lines, so a byte path would vanish before the unsafe-name
	# guard below instead of being refused.
	files=$(LC_ALL=C grep -v '^legacy/' || true)
	out=''
	# issue #2016: the re-entry-bounds gate belongs to the .php/.inc AND .sh buckets --
	# pfblockerng.sh owns four of the eight sites -- but it is ONE whole-tree scan, so it
	# must be emitted exactly once for a mixed diff.
	reentry_emitted=0
	nl='
'
	# Per-file commands (php -l / sh -n / shellcheck) are re-parsed by run_gate's
	# `sh -c`; a diff filename carrying shell metacharacters would inject there.
	# The guard applies ONLY to those buckets -- aggregate gates (.py/.md suites)
	# and gate-less file types never embed the filename, so an unusual name there
	# must neither fail the run nor drop the aggregate gates.
	unsafe=$(printf '%s\n' "$files" | LC_ALL=C grep -E '\.(php|inc|sh)$' | LC_ALL=C grep '[^A-Za-z0-9._/-]' || true)
	if [ -n "$unsafe" ]; then
		files=$(printf '%s\n' "$files" | LC_ALL=C grep -v '[^A-Za-z0-9._/-]' || true)
		out="${out}printf 'unsafe filename in diff\\n' >&2; false${nl}"
	fi
	# issue #3431: suites read files whose removal breaks them, so bucket conditions see
	# gone paths too; those are never embedded, so the unsafe guard above skips them.
	suite_files=$(printf '%s\n%s\n' "$files" "$gone_files" | LC_ALL=C grep -v '^legacy/' || true)
	if printf '%s\n' "$suite_files" | LC_ALL=C grep -q '\.py$'; then
		out="${out}uv run --locked pytest${nl}uv run --locked ruff check .${nl}uv run --locked ruff format --check .${nl}uv run --locked mypy tests/${nl}"
	# issue #3166: the skip gate READS tests/skip-allowlist.txt, and its checker plus red
	# canary ride the pytest gate, which also carries the two tests that parse the real file.
	# A .txt path matched no bucket, so an allowlist-only diff selected no suite at all.
	# issue #3174: the same gates run their canary against tests/fixtures/skip-allowlist-
	# canary.xml, so a fixture-only diff must select that gate too or nothing re-proves
	# the canary red locally.
	elif printf '%s\n' "$suite_files" | LC_ALL=C grep -qxE 'tests/(skip-allowlist\.txt|fixtures/skip-allowlist-canary\.xml)'; then
		out="${out}uv run --locked pytest${nl}"
	fi
	if printf '%s\n' "$suite_files" | LC_ALL=C grep -Eq '\.(php|inc)$'; then
		out="${out}uv run --locked python scripts/check_composer_vendor.py${nl}"
		# issue #2123: the on/off toggle contract belongs to pfb_cfg_registry(), not to
		# the page. --self-test is the gate's own red canary and runs first.
		out="${out}uv run --locked python scripts/check_toggle_registry.py --self-test && uv run --locked python scripts/check_toggle_registry.py${nl}"
		# issue #2016: a nested pfblockerng.php re-entry must stay bounded at the
		# pfb_reentry_exec()/pfb_reentry() seam. Same red-canary-first shape.
		out="${out}uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py${nl}"
		reentry_emitted=1
		for f in $(printf '%s\n' "$files" | LC_ALL=C grep -E '\.(php|inc)$'); do
			out="${out}php -l $f${nl}"
		done
		out="${out}vendor/bin/phpunit${nl}composer phpstan${nl}composer phpcs -- --standard=phpcs.xml.dist src/${nl}"
	fi
	if printf '%s\n' "$suite_files" | LC_ALL=C grep -q '\.sh$'; then
		if [ "$reentry_emitted" != 1 ]; then
			out="${out}uv run --locked python scripts/check_reentry_bounds.py --self-test && uv run --locked python scripts/check_reentry_bounds.py${nl}"
		fi
		for f in $(printf '%s\n' "$files" | LC_ALL=C grep '\.sh$'); do
			out="${out}sh -n $f${nl}"
			# issue #1210: shellcheck scope mirrors .githooks/pre-commit + test.yml
			# (src, scripts, .claude/hooks); tests/ specs trip SC2034 false-positives.
			case "$f" in
			src/* | scripts/* | .claude/hooks/*) out="${out}shellcheck $f${nl}" ;;
			esac
		done
	fi
	# issue #3513: go/** holds the Go module (one go/go.mod since #4303: pfb-core, which hosts pfB-DNS and the CrowdSec bouncer);
	# gate_command() resolves the toolchain.
	# shortcut: deleting the whole module fails the `cd`; upgrade when a diff may do that.
	# gofmt's own status is tested (a missing gofmt prints nothing); -race needs cgo and a C compiler.
	# private-net.sh keeps other programs off the loopback ports that the tests pick (#4779).
	# govulncheck-scan.sh scans both FreeBSD builds and exits 3 on a vulnerability either reaches.
	if printf '%s\n' "$suite_files" | LC_ALL=C grep -Eq '^(go/|scripts/agent/private-net\.sh$)'; then
		out="${out}cd go && gofmt_out=\$(gofmt -l .) && test -z \"\$gofmt_out\" && go vet ./... && GORACE=atexit_sleep_ms=0 go test -exec \"'\$PWD/../scripts/agent/private-net.sh'\" -race -count=1 -timeout 20m ./... && CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -o /dev/null ./... && CGO_ENABLED=0 GOOS=freebsd GOARCH=arm64 go build -o /dev/null ./... && sh ../scripts/govulncheck-scan.sh${nl}"
	fi
	# The tests of webui/ read the language files and compare its text function with the one in pfblockerng_extra.inc.
	# InterfaceTextsTest reads the calls in webui/src.
	if printf '%s\n' "$suite_files" | LC_ALL=C grep -Eq '^(webui/|src/usr/local/pkg/pfblockerng/(i18n/|pfblockerng_extra\.inc$))'; then
		out="${out}npm --prefix webui ci --no-audit --no-fund && npm --prefix webui run check && npm --prefix webui test && npm --prefix webui run build && vendor/bin/phpunit tests/php/InterfaceTextsTest.php${nl}"
	fi
	# issue #3425: ShellSpec's repository-wide guards scan more than *.sh (truncate_survival:
	# every file under src/ scripts/ tests/; parity_guard: workflow YAML; agent_config_parity:
	# agent configs), so select it for every path CI's shell-tests job runs for (all but
	# Markdown and docs/) plus the Markdown those guards read.
	# ponytail: the Markdown arm mirrors those specs' scan sets by hand; a new Markdown-reading guard adds its paths here.
	if printf '%s\n' "$suite_files" | LC_ALL=C grep -Evq '\.md$|^docs/|^$' ||
		printf '%s\n' "$suite_files" | LC_ALL=C grep -Eq '^((src|scripts|tests)/.*|AGENTS|GROK|CLAUDE|\.github/(copilot-instructions|agents/[^/]+\.agent)|\.(claude|agents)/skills/[^/]+/SKILL|\.agents/(policy/landing|context/[^/]+-adapter))\.md$'; then
		out="${out}shellspec --shell \$(command -v dash || command -v sh)${nl}"
	fi
	# Deleting Markdown cannot add a lint finding, so markdownlint stays live-only.
	if printf '%s\n' "$files" | LC_ALL=C grep -q '\.md$'; then
		out="${out}npx markdownlint-cli2${nl}"
	fi
	printf '%s' "$out"
}

# The Composer vendor guard is fail-closed: a failure there stops the run before any
# Composer-backed PHP gate, which is unsafe against a missing or stale vendor tree. Matched
# by substring so the check keeps recognising it if the invocation around it changes.
is_vendor_gate() {
	case "$1" in
	*'scripts/check_composer_vendor.py'*) return 0 ;;
	esac
	return 1
}

# Add report generation and the shared skip-set gate only to suites this runner
# already selected. The public plan/labels stay the canonical commands.
# shellcheck disable=SC2016 # report vars and $? expand later in run_gate's sh -c
gate_command() {
	case "$1" in
	'uv run --locked pytest')
		printf '%s' 'uv run --locked pytest --junitxml="$PFB_SKIP_REPORT_DIR/pytest.xml" || exit $?; python3 scripts/check_skip_allowlist.py --suite pytest --allowlist tests/skip-allowlist.txt tests/fixtures/skip-allowlist-canary.xml && :; canary_status=$?; [ "$canary_status" -eq 1 ] || { echo "red canary failed: an unlisted skip did not fail the gate (checker exit $canary_status, expected 1)"; exit 1; }; python3 scripts/check_skip_allowlist.py --suite pytest --allowlist tests/skip-allowlist.txt "$PFB_SKIP_REPORT_DIR/pytest.xml"'
		;;
	'vendor/bin/phpunit')
		printf '%s' 'vendor/bin/phpunit --log-junit "$PFB_SKIP_REPORT_DIR/phpunit.xml" || exit $?; python3 scripts/check_skip_allowlist.py --suite phpunit --allowlist tests/skip-allowlist.txt tests/fixtures/skip-allowlist-canary.xml && :; canary_status=$?; [ "$canary_status" -eq 1 ] || { echo "red canary failed: an unlisted skip did not fail the gate (checker exit $canary_status, expected 1)"; exit 1; }; python3 scripts/check_skip_allowlist.py --suite phpunit --allowlist tests/skip-allowlist.txt "$PFB_SKIP_REPORT_DIR/phpunit.xml"'
		;;
	'shellspec --shell $(command -v dash || command -v sh)')
		printf '%s' 'shellspec --shell $(command -v dash || command -v sh) -o junit --reportdir "$PFB_SKIP_REPORT_DIR/shellspec" || exit $?; python3 scripts/check_skip_allowlist.py --suite shellspec --allowlist tests/skip-allowlist.txt tests/fixtures/skip-allowlist-canary.xml && :; canary_status=$?; [ "$canary_status" -eq 1 ] || { echo "red canary failed: an unlisted skip did not fail the gate (checker exit $canary_status, expected 1)"; exit 1; }; python3 scripts/check_skip_allowlist.py --suite shellspec --allowlist tests/skip-allowlist.txt "$PFB_SKIP_REPORT_DIR/shellspec/results_junit.xml"'
		;;
	'cd go && '*)
		# issue #3513: go and govulncheck from PATH, else $go_fallback; a missing one FAILS the gate, even under --allow-missing.
		# issue #4303: not a folder of its own under go_shm: a unix socket path holds 107 bytes, and t.TempDir's folder plus a
		# test's socket name leave room for /dev/shm/ alone. t.TempDir gives each test a folder and removes it. Go's own build
		# files (race test binaries, hundreds of MB) stay on the caller's TMPDIR through GOTMPDIR: a container's /dev/shm is 64 MiB.
		printf '%s' 'PATH="$PATH:'"$go_fallback"'"; command -v go >/dev/null 2>&1 || { echo "TOOL-MISSING: go (not on PATH, not in '"$go_fallback"')"; exit 1; }; command -v govulncheck >/dev/null 2>&1 || { echo "TOOL-MISSING: govulncheck (not on PATH, not in '"$go_fallback"')"; exit 1; }; if [ -d "'"$go_shm"'" ] && [ -k "'"$go_shm"'" ] && [ -w "'"$go_shm"'" ] && go_shm_opts=$(findmnt -no OPTIONS --target "'"$go_shm"'" 2>/dev/null) && case ",$go_shm_opts," in *,noexec,*) false ;; *) true ;; esac; then GOTMPDIR="${GOTMPDIR:-${TMPDIR:-/tmp}}"; TMPDIR="'"$go_shm"'"; export GOTMPDIR TMPDIR; fi; '"$1"
		;;
	*) printf '%s' "$1" ;;
	esac
}


run_gate() {
	# $1 = command line
	label=$1
	printf 'GATE RUN: %s\n' "$label" >&2
	tool=${1%% *}
	if ! (cd "$worktree" && { command -v "$tool" >/dev/null 2>&1 || [ -x "$tool" ]; }); then
		if is_vendor_gate "$1"; then
			printf 'GATE FAIL: %s (TOOL-MISSING: %s)\n' "$label" "$tool"
			overall=1
			return 1
		fi
		printf 'GATE SKIP: %s (TOOL-MISSING: %s)\n' "$label" "$tool"
		[ "$allow_missing" -eq 1 ] || overall=1
		return 0
	fi
	# issue #1194: ordinary gates read </dev/null so a stdin-reading gate cannot
	# consume the command loop. Coverage pairing receives the exact name-status
	# stream assembled by main().
	gate_input=/dev/null
	case "$1" in
	'python3 scripts/check_coverage_pairing.py --name-status-z') gate_input=$status_tmp ;;
	esac
	# issue #3421: run the deadline monitor asynchronously so a signal trap can
	# terminate the active process group instead of waiting forever in dash.
	gate_exec=$(gate_command "$1")
	gate_output_file=$skip_report_dir/gate-output
	rm -f "$gate_output_file"
	# issue #3615: Ubuntu 26.04's timeout(1) is uutils, whose KILL reaches only its direct child and
	# orphans a hung gate's tree. GNU's kills the whole group; GNU ships there as gnutimeout.
	(cd "$worktree" && exec "$(command -v gnutimeout || echo timeout)" -s KILL "$gate_timeout" sh -c "$gate_exec" < "$gate_input") \
		> "$gate_output_file" 2>&1 &
	active_gate=$!
	wait "$active_gate"
	gate_status=$?
	active_gate=''
	gate_output=$(cat "$gate_output_file")
	if [ "$gate_status" -eq 0 ]; then
		printf 'GATE PASS: %s\n' "$label"
		return 0
	fi
	[ -z "$gate_output" ] || printf '%s\n' "$gate_output"
	if [ "$gate_status" -eq 124 ] || [ "$gate_status" -eq 137 ]; then
		printf 'GATE FAIL: %s (TIMEOUT: %ss)\n' "$label" "$gate_timeout"
	else
		printf 'GATE FAIL: %s\n' "$label"
	fi
	overall=1
	is_vendor_gate "$1" && return 1
	return 0
}

main() {
	# shellcheck source=scripts/agent/agent_env.sh
	. "$(dirname "$0")/agent_env.sh"
	scrub_git_env "$0"
	while [ $# -gt 0 ]; do
		case "$1" in
			--worktree) [ $# -ge 2 ] || usage; worktree=$2; shift 2 ;;
			--diff) [ $# -ge 2 ] || usage; base=$2; shift 2 ;;
			--plan) plan=1; shift ;;
			--allow-missing) allow_missing=1; shift ;;
			--gate-timeout)
				[ $# -ge 2 ] || usage
				case "$2" in '' | *[!0-9]* | 0) usage ;; esac
				gate_timeout=$2
				shift 2
				;;
			*) usage ;;
		esac
	done
	require_tool git
	[ -n "$worktree" ] || worktree=$(git rev-parse --show-toplevel) || exit 2

	# The path/status files use builtins (no mktemp -- not POSIX). `set -C` makes
	# their redirects fail instead of following a planted file or symlink; mkdir
	# gives the report directory the same fail-if-present property. The residual
	# swap window is bounded by /tmp's sticky bit. Use `true >`, never `: >`: a
	# redirection error on the special builtin `:` exits dash outright instead of
	# yielding to `||` (issues #1172, #1850).
	paths_tmp="${TMPDIR:-/tmp}/pfb-run-gates-paths.$$"
	status_tmp="${TMPDIR:-/tmp}/pfb-run-gates-status.$$"
	skip_report_dir="${TMPDIR:-/tmp}/pfb-run-gates-skip-reports.$$"
	( set -C; true > "$paths_tmp" ) || exit 2
	( set -C; true > "$status_tmp" ) || {
		rm -f "$paths_tmp"
		exit 2
	}
	mkdir "$skip_report_dir" || {
		rm -f "$paths_tmp" "$status_tmp"
		exit 2
	}
	mkdir "$skip_report_dir/shellspec" || {
		rm -f "$paths_tmp" "$status_tmp"
		rm -rf "$skip_report_dir"
		exit 2
	}
	PFB_SKIP_REPORT_DIR=$skip_report_dir
	export PFB_SKIP_REPORT_DIR
	# shellcheck disable=SC2329 # invoked by the traps below
	cleanup_runner() {
		rm -f "$paths_tmp" "$status_tmp"
		rm -rf "$skip_report_dir"
	}
	# shellcheck disable=SC2329 # invoked by the traps below
	handle_signal() {
		signal=$1 signal_status=$2
		trap '' HUP INT QUIT TERM
		if [ -n "$active_gate" ]; then
			kill "-$signal" "-$active_gate" 2>/dev/null || kill "-$signal" "$active_gate" 2>/dev/null || :
			signal_wait=0
			while kill -0 "-$active_gate" 2>/dev/null; do
				signal_wait=$((signal_wait + 1))
				if [ "$signal_wait" -ge 10 ]; then
					kill -KILL "-$active_gate" 2>/dev/null || :
					break
				fi
				sleep 1
			done
			wait "$active_gate" 2>/dev/null || :
		fi
		cleanup_runner
		trap - EXIT
		exit "$signal_status"
	}
	trap cleanup_runner EXIT
	trap 'handle_signal HUP 129' HUP
	trap 'handle_signal INT 130' INT
	trap 'handle_signal QUIT 131' QUIT
	trap 'handle_signal TERM 143' TERM

	# Coverage pairing consumes status-aware records: deletions and rename sources
	# still trigger production rules, while only live destinations can satisfy tests.
	git_statuses diff --name-status -z --find-renames --diff-filter=ACDMRT "$base...HEAD" || exit 2
	git_statuses diff --name-status -z --find-renames --diff-filter=ACDMRT --cached || exit 2
	git_statuses diff --name-status -z --find-renames --diff-filter=ACDMRT || exit 2
	git -C "$worktree" ls-files -z --others --exclude-standard > "$paths_tmp" || exit 2
	reject_newline_path || exit 2
	tr '\0' '\n' < "$paths_tmp" | while IFS= read -r path; do
		printf 'A\0%s\0' "$path"
	done >> "$status_tmp"

	# Per-file tools get live paths only (deleted ghosts cannot be linted); issue #3431:
	# deletions and rename sources (--no-renames splits R into D+A) still select suites.
	gone_committed=$(git_paths diff --name-only -z --no-renames --diff-filter=D "$base...HEAD") || exit 2
	gone_staged=$(git_paths diff --name-only -z --no-renames --diff-filter=D --cached) || exit 2
	gone_unstaged=$(git_paths diff --name-only -z --no-renames --diff-filter=D) || exit 2
	gone_files=$(printf '%s\n%s\n%s\n' "$gone_committed" "$gone_staged" "$gone_unstaged" | LC_ALL=C sort -u | LC_ALL=C grep -v '^$')
	committed=$(git_paths diff --name-only -z --find-renames --diff-filter=ACMRT "$base...HEAD") || exit 2
	staged=$(git_paths diff --name-only -z --find-renames --diff-filter=ACMRT --cached) || exit 2
	unstaged=$(git_paths diff --name-only -z --find-renames --diff-filter=ACMRT) || exit 2
	untracked=$(git_paths ls-files -z --others --exclude-standard) || exit 2
	# issue #3175: the trailing grep drops the same byte paths as a UTF-8 locale would
	# inside gates_for(), so it pins the locale too (sort already does).
	files=$(printf '%s\n%s\n%s\n%s\n' "$committed" "$staged" "$unstaged" "$untracked" | LC_ALL=C sort -u | LC_ALL=C grep -v '^$')
	cmds=$(printf '%s\n' "$files" | gates_for)
	pairing_cmd='python3 scripts/check_coverage_pairing.py --name-status-z'
	all_cmds="$pairing_cmd
$cmds"

	if [ "$plan" -eq 1 ]; then
		printf '%s' "$all_cmds"
		exit 0
	fi
	command -v gnutimeout >/dev/null 2>&1 || require_tool timeout

	# A redirected loop stays in this shell, so signal traps retain ownership of
	# the active gate process group.
	overall=0
	while IFS= read -r c; do
		[ -n "$c" ] || continue
		if ! run_gate "$c"; then
			is_vendor_gate "$c" && break
		fi
	done <<EOF
$all_cmds
EOF
	overall_status=$overall
	if printf '%s\n' "$files" | grep -q '^src/usr/local/www/'; then
		printf 'REMINDER: www/ touched -- Tier-A ui_render coverage is required and cannot be script-checked (test mandate #4)\n'
	fi
	if [ "$overall_status" = 0 ]; then
		printf 'GATES: PASS\n'
		exit 0
	fi
	printf 'GATES: FAIL\n'
	exit 1
}

case "${AGENT_SOURCE_ONLY:-0}" in
	1) ;;
	*) main "$@" ;;
esac
