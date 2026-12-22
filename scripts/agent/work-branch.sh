#!/bin/sh
# work-branch.sh -- derive the canonical work-item branch name (the CLAUDE.md
# "Branch naming" sanitiser) and optionally cut the worktree for it.
#
# Usage: work-branch.sh <issue|adr> <NN> [TITLE ...] [--worktree] [--claim] [--base REF]
#   Prints the branch name (`issue/NN-slug` / `adr/NN-slug`; empty slug -> bare `type/NN`).
#   --worktree  also `git fetch origin` + cut the worktree through `wt` (falling
#               back to `git worktree add` when wt is absent, fails, or leaves no
#               worktree) at the ABSOLUTE path <repo>/.worktrees/<branch with '/'
#               replaced by '-'>, the folder ignoring itself through a `*` .gitignore.
#               The path follows from the branch, which git reserves atomically, so no
#               two callers share one (#3717). An existing branch or path gets a
#               `-<epoch>` suffix (collision rule). Every created worktree runs
#               init-worktree-tools.sh.
#               Prints `BRANCH<TAB>PATH` instead.
#   --base REF  worktree base (default origin/devel)
#   --claim     with `issue … --worktree`: assign an UNCLAIMED issue to the caller
#               (`gh issue edit NN --add-assignee @me`) before cutting the worktree.
#
# Claim gate (workflow.md "Claim": the assignee IS the claim, set before any work):
# `issue NN --worktree` refuses (exit 3) when the issue is unassigned or assigned
# to someone other than the caller (`gh api user`); someone else's claim is refused
# even with --claim. gh absent/unreachable = loud "claim NOT verified" warning and
# proceed (MCP-only sessions verify the assignee themselves). ADR worktrees and
# bare name derivation never touch gh.
#
# Sanitiser (pinned by tests/shell/agent_work_branch_spec.sh): lowercase; every
# non-[a-z0-9] run collapses to one '-'; trim leading/trailing '-'; truncate to <=30
# chars at a '-' boundary (never a trailing '-').

usage() {
	echo "usage: work-branch.sh <issue|adr> <NN> [TITLE ...] [--worktree] [--claim] [--base REF]" >&2
	exit 2
}

slugify() {
	s=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | LC_ALL=C tr -c 'a-z0-9' '-' \
		| LC_ALL=C sed -e 's/--*/-/g' -e 's/^-//' -e 's/-$//')
	if [ "${#s}" -gt 30 ]; then
		head30=$(printf '%.30s' "$s")
		rest=${s#"$head30"}
		case "$rest" in
			-*) s=$head30 ;;   # the cut lands exactly on a token boundary: keep the prefix
			*)
				case "$head30" in
					*-*) s=${head30%-*} ;;   # drop the straddling token: back to the last '-'
					*) s=$head30 ;;
				esac
				;;
		esac
		s=$(printf '%s' "$s" | LC_ALL=C sed 's/-$//')
	fi
	printf '%s' "$s"
}

# claim_gate NN DO_CLAIM -- refuse (exit 3) on POSITIVE evidence that issue NN is
# not the caller's claim: no assignee, or assigned to someone else (the caller
# is `gh api user`). With DO_CLAIM=1 an unassigned issue is claimed first. When
# gh is absent or cannot answer (MCP-only or offline sessions) the claim is not
# verifiable here: warn loudly and proceed -- the session verifies the assignee
# with its own GitHub tools; the gate must not strand environments without gh.
claim_gate() {
	cg_nn=$1 cg_claim=$2
	cg_unverified() {
		echo "work-branch.sh: WARNING claim NOT verified for issue #$cg_nn ($1) — the assignee IS the claim (workflow.md \"Claim\"); confirm it is assigned to you with your GitHub tools before working" >&2
		return 0
	}
	command -v gh >/dev/null 2>&1 || { cg_unverified "gh not installed"; return 0; }
	cg_me=$(gh api user --jq .login 2>/dev/null) && [ -n "$cg_me" ] ||
		{ cg_unverified "gh api user failed"; return 0; }
	cg_assignees=$(gh issue view "$cg_nn" --json assignees --jq '[.assignees[].login] | join(",")' 2>/dev/null) ||
		{ cg_unverified "gh issue view failed"; return 0; }
	case ",$cg_assignees," in
		*",$cg_me,"*) return 0 ;;
	esac
	if [ -n "$cg_assignees" ]; then
		echo "work-branch.sh: issue #$cg_nn is claimed by $cg_assignees, not $cg_me — one claimed ticket maps to one live session (workflow.md \"Claim\"); coordinate or take over per the staleness rule before cutting a worktree" >&2
		exit 3
	fi
	if [ "$cg_claim" -eq 1 ]; then
		gh issue edit "$cg_nn" --add-assignee @me >/dev/null 2>&1 ||
			{ echo "work-branch.sh: could not claim issue #$cg_nn (gh issue edit --add-assignee @me failed)" >&2; exit 3; }
		return 0
	fi
	echo "work-branch.sh: issue #$cg_nn is not claimed (no assignee) — the assignee IS the claim and is set before any work (workflow.md \"Claim\"); re-run with --claim to assign it to $cg_me, or \`gh issue edit $cg_nn --add-assignee @me\`" >&2
	exit 3
}

# wt renders `worktree-path` as a minijinja TEMPLATE, so a marker anywhere in the
# value makes wt cut somewhere this script never reports. The worktree root is derived
# from the CHECKOUT's own path, so validate it before a branch is reserved. A control
# character breaks the TOML the same way.
reject_wt_template_chars() {
	case "$1" in
		*'{{'* | *'{%'* | *'{#'* | *[[:cntrl:]]*)
			echo "work-branch.sh: the worktree root must not contain control characters or template markers" >&2
			exit 2
			;;
	esac
}

# Cut one worktree for an already-reserved branch. Worktree operations converge
# on `wt` (git.md); plain `git worktree add` is the fallback for wt being absent,
# failing, or reporting success without leaving a worktree behind.
# `--config-set` pins the exact path this script derived instead of trusting the
# caller's `worktree-path` template; TOML basic strings escape \ and " only.
# A worktree checkout always has a `.git` FILE, so that is the success probe: a bare
# directory at the path is not a cut.
cut_worktree() {
	cw_path=$1
	cw_branch=$2
	if command -v wt >/dev/null 2>&1; then
		cw_toml=$(printf '%s' "$cw_path" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')
		if wt --yes --config-set "worktree-path=\"$cw_toml\"" switch "$cw_branch" >&2 &&
		   [ -f "$cw_path/.git" ]; then
			return 0
		fi
		echo "work-branch.sh: wt could not cut '$cw_path'; falling back to git worktree add" >&2
		# wt registers the worktree BEFORE running its pre-start hook and leaves the
		# tree behind when that hook fails. Falling back over the top of it would hit
		# `already exists`, and the reserved branch could then not be deleted because
		# the orphan has it checked out. Reclaim it — that also discards the marker a
		# half-run hook left, so the retry initializes for real. Reclaim ONLY a tree
		# holding the branch this call just reserved: anything else at the path is not
		# this call's to remove.
		if [ -e "$cw_path" ] || [ -L "$cw_path" ]; then
			cw_head=$(git -C "$cw_path" symbolic-ref --quiet HEAD 2>/dev/null) || cw_head=''
			if [ "$cw_head" = "refs/heads/$cw_branch" ]; then
				git worktree remove --force "$cw_path" >/dev/null 2>&1 || :
			fi
		fi
	fi
	git worktree add "$cw_path" "$cw_branch" >/dev/null
}

main() {
	# shellcheck source=scripts/agent/agent_env.sh
	. "$(dirname "$0")/agent_env.sh"
	scrub_git_env "$0"
	kind='' nn='' title='' do_worktree=0 do_claim=0 base='origin/devel'
	case "$1" in issue|adr) kind=$1; shift ;; *) usage ;; esac
	case "$1" in *[!0-9]*|'') usage ;; *) nn=$1; shift ;; esac
	while [ $# -gt 0 ]; do
		case "$1" in
			--worktree) do_worktree=1; shift ;;
			--claim) do_claim=1; shift ;;
			--base) [ $# -ge 2 ] || usage; base=$2; shift 2 ;;
			--*) echo "work-branch.sh: unknown option '$1' (quote a title that contains it; a title cannot start with --)" >&2; usage ;;
			*) title="$title $1"; shift ;;
		esac
	done

	slug=$(slugify "$title")
	branch="$kind/$nn${slug:+-$slug}"

	if [ "$do_worktree" -eq 0 ]; then
		printf '%s\n' "$branch"
		exit 0
	fi

	require_tool git
	[ "$kind" = issue ] && claim_gate "$nn" "$do_claim"
	# Anchor at the PRIMARY checkout: rc-mode/managed sessions run inside a linked
	# session worktree, where --show-toplevel would nest the new worktree in a tree
	# whose lifecycle the harness owns (pinned by agent_work_branch_spec.sh).
	common=$(git rev-parse --git-common-dir) || exit 2
	# CDPATH= : a CDPATH hit would echo the dir and hijack a relative cd.
	root=$(CDPATH='' cd "$common/.." && pwd -P) || exit 2
	if [ ! -d "$root/.git" ]; then
		echo "work-branch.sh: cannot locate the primary checkout from '$common' (unsupported layout, e.g. --separate-git-dir)" >&2
		exit 2
	fi
	has_origin=0
	if git -C "$root" remote get-url origin >/dev/null 2>&1; then
		has_origin=1
		if ! git -C "$root" fetch origin >/dev/null 2>&1; then
			echo "work-branch.sh: git fetch origin failed" >&2
			exit 1
		fi
	fi

	worktree_root="$root/.worktrees"
	reject_wt_template_chars "$worktree_root"
	if [ -L "$worktree_root" ]; then
		echo "work-branch.sh: the worktree root must not be a symlink: '$worktree_root'" >&2
		exit 2
	fi
	mkdir -p "$worktree_root" || exit 1
	ignore_worktrees "$worktree_root" || exit $?
	worktree_root=$(CDPATH='' cd "$worktree_root" && pwd -P) || exit 1

	canonical=$branch
	branch_attempt=0
	branch_epoch=''
	while true; do
		case "$branch_attempt" in
			0) candidate=$canonical ;;
			1)
				branch_epoch=$(date +%s) || exit 1
				candidate="$canonical-$branch_epoch"
				;;
			*) candidate="$canonical-$branch_epoch-$branch_attempt" ;;
		esac
		if [ "$has_origin" -eq 1 ] &&
		   git ls-remote --exit-code --heads origin "$candidate" >/dev/null 2>&1; then
			branch_attempt=$((branch_attempt + 1))
			continue
		fi
		if git branch -- "$candidate" "$base" >/dev/null 2>&1; then
			path="$worktree_root/${kind}-${candidate#*/}"
			if [ -e "$path" ] || [ -L "$path" ]; then
				git branch -D "$candidate" >/dev/null 2>&1 || {
					echo "work-branch.sh: failed to release reserved branch '$candidate'" >&2
					exit 1
				}
				branch_attempt=$((branch_attempt + 1))
				continue
			fi
			branch=$candidate
			break
		fi
		if git rev-parse --verify -q "refs/heads/$candidate" >/dev/null 2>&1; then
			branch_attempt=$((branch_attempt + 1))
			continue
		fi
		echo "work-branch.sh: could not reserve branch '$candidate' at '$base'" >&2
		exit 1
	done

	cut_worktree "$path" "$branch"
	worktree_status=$?
	if [ "$worktree_status" -ne 0 ]; then
		git branch -D "$branch" >/dev/null 2>&1 ||
			echo "work-branch.sh: failed to delete reserved branch '$branch' after worktree creation failure" >&2
		exit "$worktree_status"
	fi
	initializer=${PFB_INIT_WORKTREE_TOOLS:-$(dirname "$0")/init-worktree-tools.sh}
	# A `wt` cut already ran it through `.config/wt.toml`'s pre-start hook; it is idempotent,
	# and the fallback route (or a pre-start that did not run) still needs the direct call.
	sh "$initializer" "$path"
	initializer_status=$?
	if [ "$initializer_status" -ne 0 ]; then
		echo "work-branch.sh: removing worktree and branch after tool initialization failure" >&2
		git worktree remove --force "$path" >/dev/null 2>&1 || {
			echo "work-branch.sh: failed to remove incomplete worktree '$path'" >&2
			exit 1
		}
		git branch -D "$branch" >/dev/null 2>&1 || {
			echo "work-branch.sh: failed to delete incomplete branch '$branch'" >&2
			exit 1
		}
		exit "$initializer_status"
	fi
	printf '%s\t%s\n' "$branch" "$path"
}

case "${AGENT_SOURCE_ONLY:-0}" in
	1) ;;
	*) main "$@" ;;
esac
