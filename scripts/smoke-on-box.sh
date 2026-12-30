#!/bin/sh
# scripts/smoke-on-box.sh — on-box smoke entrypoint (local runs only).
#
# Runs ON the leased LXC box (invoked by local-smoke.sh via select-box.sh -- <cmd>).
# Single-writer per lease; no other smoke runs share this box concurrently.
#
# USAGE (always via select-box.sh -- "... sh /root/pfBlockerNG/scripts/smoke-on-box.sh <flags>"):
#   smoke-on-box.sh [--ref REF] [--abi ABI] [--channel C] [--marker M] [--filter EXPR]
#                   [--ports-repo R] [--ports-ref REF] [--no-two-vm]
#                   [--shard I] [--shard-total N]
#                   [--scheduled-exception allow]
#
# FLAGS:
#   --ref REF        git ref to check out (default: current HEAD)
#   --abi ABI        build ABI string (default: FreeBSD:16:amd64, that of the default image)
#   --channel C      pkg channel to build: stable|testing|edge|nightly (default: nightly,
#                    the port the devel branch pairs with).
#                    The channel selects the port, and the port names the package, so this
#                    decides WHICH artifact the suite installs (issue #2206).
#   --ports-repo R   FreeBSD-ports repo, OWNER/NAME or URL (default: pfBlockerNG/FreeBSD-ports).
#   --ports-ref REF  FreeBSD-ports branch or commit SHA (default: pfblockerng/use-github). Lets
#                    a run build against a ports commit that is not on the default branch yet.
#                    Both are unused for --channel nightly, built from packaging/ (#4322).
#   --pkgversion V   nightly identity YYYYMMDDHHMMSS.<7-sha>. When omitted on
#                    --channel nightly, build-leg.sh derives it with
#                    scripts/nightly-pkgversion.sh from the just-checked-out HEAD (the
#                    commit this script builds, issue #2754). An explicit flag or
#                    PFB_NIGHTLY_PKGVERSION is the documented exception: the
#                    operator may stamp any identity. Ignored on other channels.
#   --marker M       pytest -m marker (default: smoke)
#   --filter EXPR    pytest -k filter expr (default: none)
#   --scheduled-exception allow  only for marker smoke, shard 0/1, and filter
#                    test_core_scheduled_maintenance_applies_and_retries.
#   --no-two-vm      skip civm image pull and set NO_TWO_VM=1
#   --shard I        0-based shard index, forwarded to run-smoke.sh (default: 0;
#                     issue #797)
#   --shard-total N  shard count, forwarded to run-smoke.sh (default: 1). N>1 is
#                     REJECTED when the marker resolves to the UI tier
#                     (tests/smoke/ui) — a local UI run is always one unit.
#
# ENV (set by the select-box.sh lease or inherited):
#   SMOKE_LANE        lane index for port-striding (default 0; always 0 for local runs)
#   PFB_DIAG_DIR      diagnostics dir; defaults to "smoke-diag" relative in REPO_ROOT
#   SMOKE_SSH_KEY     path to pfSense guest SSH key (default /root/smoke-ssh-key)
#   SMOKE_GHCR_TOKEN  optional; used for `oras login ghcr.io` before image pull
#   SMOKE_PFSENSE_REF pfSense image ref (default ghcr.io/pfblockerng/pfsense-ce:2.9, the
#                     oldest pfSense devel supports; issue #6591)
#   SMOKE_PHP_VERSION, SMOKE_PY_FLAVOR  runtime tuple of the image, which picks the matrix
#                     row. Default with the default image: 8.5 and py311. No default with
#                     another image: set them when its FreeBSD major holds several tuples.
#   SMOKE_PFSENSE_VERSION expected guest version; default is the image tag, or `?`
#                         when SMOKE_PFSENSE_REF is digest-only
#   CIVM_REF          civm image ref (default ghcr.io/pfblockerng/civm:v1)
#   PFB_LAN_REGISTRY  issue #2247: when set (box's own /etc/environment), rewrite a
#                     leading ghcr.io/ in PFSENSE_REF/CIVM_REF to
#                     "${PFB_LAN_REGISTRY}/", add --plain-http to every oras call,
#                     and skip the token-based ghcr.io login (anonymous LAN cache).
#   SMOKE_GEOIP_SEED_REF  issue #4649: optional oras ref (default when PFB_LAN_REGISTRY is set:
#                     ${PFB_LAN_REGISTRY}/pfblockerng/geoip-seed:latest, best effort) of the lab GeoIP seed (a tarball rooted at
#                     geoip/). When set it is pulled into out/geoip-seed (same --plain-http
#                     handling as the images) and SMOKE_GEOIP_SEED=<tarball> is exported, so
#                     test_714_c8 extracts it instead of downloading from MaxMind. Unset with no
#                     LAN registry, or the value none, keeps the download. Lab-only under the
#                     MaxMind licence; never committed.
#   PFB_GIT_REMOTE    the remote local-smoke.sh fetched the ref from; build-prev-pkg.sh
#                     fetches the previous-devel commit from it when the clone lacks it
#                     (default origin).
#
# Test-only (env):
#   PFB_ONBOX_REPO_ROOT  override the repo path (default /root/pfBlockerNG). Points the
#                        script at a fixture repo; never set on a box.
#   PFB_ONBOX_PORTS_DIR  override the ports checkout (default /root/FreeBSD-ports); same
#                        purpose, never set on a box.
#   PFB_ONBOX_IMAGES_DIR override the image root (default /root/images); test-only seam,
#                        never set on a box.
#
# RESPONSIBILITIES (in order):
#   1. (the caller resolved the ref before invoking this script)
#   1a. When the source carries go/go.mod, install the pinned Go (scripts/go_toolchain.py)
#      into a private directory and put it on PATH for everything below; removed after the run
#      (issue #3513). A legacy source gets no toolchain and no download.
#   2. Ensure /root/FreeBSD-ports is current on the ports ref (default pfblockerng/use-github).
#      Not for --channel nightly, which builds from the source's packaging/ definition (#4322).
#   3. Pull /root/images/{pfsense,civm} directly via oras into this workload's filesystem.
#   4. Host prep: ip_unprivileged_port_start sysctl + kill the VMs a dead run of this checkout left.
#   5. Build .pkg via build-leg.sh → SMOKE_PKG. For --marker repo also the annotated nightly
#      .pkg → SMOKE_NIGHTLY_PKG (what smoke-single.yml builds for CI).
#   5a. Build the previous-devel .pkg via build-prev-pkg.sh → SMOKE_PREV_PKG (issue
#      #3455); a failed build stops the run here.
#   5a2. Fetch the shipped v3.3.13 .pkg via fetch-legacy-pkg.sh → SMOKE_LEGACY_PKG (issue
#      #3710); a failed fetch stops the run here, a leg with no pinned package (exit 3) carries
#      on without it.
#   6. Sync the locked smoke + dependency-builder environment.
#   7. Build this leg's extra_pkgs (per the CURRENT ref's version matrix) via
#      build-dep-pkg-portable.py → SMOKE_DEP_PKGS (issue #1806 D2; empty when
#      the leg's extra_pkgs is empty, and for --channel nightly, #4322).
#   8. Run: run-smoke.sh with the configured lane/marker/-k.
#
# POSIX sh; shellcheck clean; all expansions quoted.

set -eu
unset SMOKE_SCHEDULED_EXCEPTION
# Only a seed this run pulled may reach pytest; an inherited path is never trusted (issue #4649).
unset SMOKE_GEOIP_SEED

# ── Defaults ──────────────────────────────────────────────────────────────── #
_REF=""        # resolved below (HEAD) if not given
_ABI="FreeBSD:16:amd64"  # version-literal-ok: local-dev default; overridden by --abi
_CHANNEL="nightly"       # the port the devel branch pairs with; overridden by --channel
_PORTS_REPO="pfBlockerNG/FreeBSD-ports"  # OWNER/NAME or URL; overridden by --ports-repo
_PORTS_REF="pfblockerng/use-github"      # branch or commit SHA; overridden by --ports-ref
_PKGVERSION="${PFB_NIGHTLY_PKGVERSION:-}"
_MARKER="smoke"
_FILTER=""
_SCHEDULED_EXCEPTION=""
_NO_TWO_VM=0
_SHARD=0       # 0-based shard index, forwarded to run-smoke.sh (issue #797)
_SHARD_TOTAL=1 # N=1 = no sharding (default)

# Testability seam (mirrors local-smoke.sh's PFB_SELECT_BOX): the box always has the repo at
# the fixed path, but tests/shell/smoke_on_box_spec.sh points this at a fixture repo so the
# arg-parse can be exercised without a box.
REPO_ROOT="${PFB_ONBOX_REPO_ROOT:-/root/pfBlockerNG}"

# ── Scrub inherited GIT_* context (via shared lib — ADR-47 chokepoint) ─── #
# Inherited from the pre-commit hook or the orchestrator's env; scrub once
# before any git operations in this script.
# shellcheck source=scripts/lib/git-env-scrub.sh
. "${REPO_ROOT}/scripts/lib/git-env-scrub.sh"
pfb_scrub_git_env
# Marker → (paths, timeout, browser?) mapping for the ADR-14 UI tiers.
# shellcheck source=scripts/lib/smoke-tier.sh
. "${REPO_ROOT}/scripts/lib/smoke-tier.sh"
# LAN registry ref rewrite and mode detection (issue #2247).
# shellcheck source=scripts/lib/lan-registry.sh
. "${REPO_ROOT}/scripts/lib/lan-registry.sh"
# Seam (test-only, mirroring PFB_ONBOX_REPO_ROOT): lets the spec reach the port-floor
# precondition without writing to /root. Never set on a box.
PORTS_DIR="${PFB_ONBOX_PORTS_DIR:-/root/FreeBSD-ports}"
IMAGES_DIR="${PFB_ONBOX_IMAGES_DIR:-/root/images}"

# The default image, ABI and runtime tuple are those of pfSense CE 2.9, the oldest version
# devel supports (issue #6591). FreeBSD 16 holds more than one tuple, so the default image
# names its own; another image gets no default tuple and the selection below refuses to guess.
if [ -z "${SMOKE_PFSENSE_REF:-}" ]; then
    : "${SMOKE_PHP_VERSION:=8.5}" "${SMOKE_PY_FLAVOR:=py311}"  # version-literal-ok: the tuple of the default image below
    export SMOKE_PHP_VERSION SMOKE_PY_FLAVOR
fi
PFSENSE_REF="${SMOKE_PFSENSE_REF:-ghcr.io/pfblockerng/pfsense-ce:2.9}"  # version-literal-ok: local-dev default image
CIVM_REF="${CIVM_REF:-ghcr.io/pfblockerng/civm:v1}"

# ── LAN registry override (issue #2247) ─────────────────────────────────────── #
# Single choke point: covers this script's own ghcr.io/... defaults above AND a
# caller-injected full ghcr.io/... ref alike (pfb_rewrite_lan_registry only
# touches a LEADING ghcr.io/, so a ref that already points elsewhere is a no-op).
PFSENSE_REF="$(pfb_rewrite_lan_registry "$PFSENSE_REF")"
CIVM_REF="$(pfb_rewrite_lan_registry "$CIVM_REF")"

# Direct oras pulls consume this (default empty -> unquoted expansion is zero words,
# i.e. no flag); set once here rather than repeating the flag at each call site.
PFB_ORAS_FLAGS=""
if pfb_lan_registry_active; then
    PFB_ORAS_FLAGS="--plain-http"
fi
export PFB_ORAS_FLAGS

# ── Arg parsing ───────────────────────────────────────────────────────────── #
while [ "$#" -gt 0 ]; do
    case "$1" in
        --ref)      shift; _REF="$1";    shift ;;
        --abi)      shift; _ABI="$1";    shift ;;
        --channel)  shift; _CHANNEL="$1"; shift ;;
        --ports-repo) shift; _PORTS_REPO="$1"; shift ;;
        --ports-ref)  shift; _PORTS_REF="$1";  shift ;;
        --pkgversion) shift; _PKGVERSION="$1"; shift ;;
        --marker)   shift; _MARKER="$1"; shift ;;
        --filter)   shift; _FILTER="$1";      shift ;;
        --scheduled-exception)
            if [ "${2:-}" != allow ]; then
                printf 'smoke-on-box: --scheduled-exception requires literal allow\n' >&2
                exit 2
            fi
            _SCHEDULED_EXCEPTION=allow; shift 2 ;;
        --no-two-vm) _NO_TWO_VM=1;       shift ;;
        --shard)       shift; _SHARD="$1";       shift ;;
        --shard-total) shift; _SHARD_TOTAL="$1"; shift ;;
        *) printf 'smoke-on-box: unknown argument: %s\n' "$1" >&2; exit 1 ;;
    esac
done
if [ "$_SCHEDULED_EXCEPTION" = allow ] && {
    [ "$_MARKER" != smoke ] || [ "$_SHARD" != 0 ] || [ "$_SHARD_TOTAL" != 1 ] ||
    [ "$_FILTER" != test_core_scheduled_maintenance_applies_and_retries ]
}; then
    printf 'smoke-on-box: --scheduled-exception requires marker smoke, shard 0/1, and the exact maintenance test filter\n' >&2
    exit 2
fi

# ── Step 1: the ref is already resolved ────────────────────────────────────── #
# The caller (local-smoke.sh's bootstrap, via select-box.sh) fetches the requested ref and
# checks out its FETCHED TIP before invoking this script, so there is nothing to resolve
# here. This script used to re-fetch and re-exec itself at the same ref, which duplicated
# the caller's work and moved the choice of WHICH code runs away from the caller.
[ -n "$_REF" ] || _REF="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
printf 'smoke-on-box: running at ref %s\n' "$_REF" >&2

# One preflight for every tool the leg shells out to, before anything expensive. Reported
# as a single list: a box missing three tools should say so once, not fail three runs.
_missing=''
for _tool in git jq curl uv oras python3 ssh qemu-system-x86_64 qemu-img dig iptables zstd tar unzip pgrep; do
	command -v "$_tool" >/dev/null 2>&1 || _missing="${_missing} ${_tool}"
done
if [ -n "$_missing" ]; then
	printf 'smoke-on-box: missing required tools on this box:%s\n' "$_missing" >&2
	printf 'smoke-on-box: see docs/misc/local-smoke-debian.md for what a box carries\n' >&2
	exit 2
fi
# Echo the whole resolved configuration, not just the ref: a flag that silently
# failed to parse otherwise shows up only as a leg that quietly ran the default.
# pfsense_ref/civm_ref are echoed AFTER their LAN-registry rewrite (issue #2247), so
# a wrong rewrite is visible here rather than only three steps later, mid pull.
printf 'smoke-on-box: config abi=%s channel=%s marker=%s filter=%s shard=%s/%s two-vm=%s pfsense_ref=%s civm_ref=%s\n' \
    "$_ABI" "$_CHANNEL" "$_MARKER" "${_FILTER:-<none>}" "$_SHARD" "$_SHARD_TOTAL" \
    "$([ "$_NO_TWO_VM" -eq 1 ] && echo no || echo yes)" "$PFSENSE_REF" "$CIVM_REF" >&2

# Checked FIRST: this is a property of how we were INVOKED, so failing here costs
# nothing, while discovering it after the ports refresh and the image pull wastes minutes
# and reports as a mock-DNS failure rather than as unprepared host state.
# The unprivileged-port floor (so the non-root mock DNS can bind :53) is lowered by the
# caller, which is the side that has the privilege to write it. Fail loudly rather than
# let the mock DNS fail to bind halfway through a run.
# Seam: the spec pins this at a fixture file so the gate fires deterministically. Without
# it the examples depend on the AMBIENT floor, and on a host that already has it lowered
# the run would sail past the gate and reach the real host prep.
_floor_file="${PFB_ONBOX_PORT_FLOOR_FILE:-/proc/sys/net/ipv4/ip_unprivileged_port_start}"
_floor="$(cat "$_floor_file" 2>/dev/null || echo 1024)"
if [ "$_floor" -gt 53 ]; then
    printf 'smoke-on-box: ip_unprivileged_port_start is %s; the caller must run\n' "$_floor" >&2
    printf 'smoke-on-box:   sysctl -w net.ipv4.ip_unprivileged_port_start=53\n' >&2
    exit 1
fi

cd "$REPO_ROOT"

# ── Derive build params from the ABI ─────────────────────────────────────── #
# The exact runtime tuple (freebsd_major, php_version, py_flavor) picks the
# matrix row; the row supplies php_version, py_flavor, and extra_pkgs. NEVER a
# major -> php table (issue #2464): "FreeBSD 15 means php 8.3" was the current
# row set written down as a rule, so a new major silently built the wrong php.
# issue #2926: --print-build is deduped to one row per runtime TUPLE, so
# major-only [0] selection would silently pick the wrong runtime when two
# tuples share a major (e.g. FreeBSD 16 / PHP 8.4 and 8.5). This box's ABI
# carries only the major, so when a major holds more than one tuple this
# launcher CANNOT know which one the image needs — it refuses rather than
# guesses; a leg targeting one of them sets SMOKE_PHP_VERSION (+ optionally
# SMOKE_PY_FLAVOR) to name its tuple, as smoke-single.yml already exports.
_freebsd_major="${_ABI#FreeBSD:}"
_freebsd_major="${_freebsd_major%%:*}"
_BUILD_ROW="$(sh scripts/read-version-matrix.sh --print-build)" \
    || { printf 'smoke-on-box: could not read the version matrix\n' >&2; exit 1; }
_ROW_MATCHES="$(printf '%s' "$_BUILD_ROW" | jq -c --arg maj "$_freebsd_major" --arg php "${SMOKE_PHP_VERSION:-}" --arg py "${SMOKE_PY_FLAVOR:-}" '
    [.[] | select(.freebsd_major == $maj) | select($php == "" or .php_version == $php)
          | select($py == "" or .py_flavor == $py)]' 2>/dev/null)"
_ROW_COUNT="$(printf '%s' "$_ROW_MATCHES" | jq 'length' 2>/dev/null || echo 0)"
if [ -z "$_ROW_MATCHES" ] || [ "$_ROW_COUNT" -eq 0 ]; then
    printf 'smoke-on-box: no matrix row for FreeBSD major %s (ABI %s; selectors php=%s py=%s) — refusing to guess php/py\n' \
        "$_freebsd_major" "$_ABI" "${SMOKE_PHP_VERSION:-unset}" "${SMOKE_PY_FLAVOR:-unset}" >&2
    exit 1
fi
if [ "$_ROW_COUNT" -gt 1 ]; then
    printf 'smoke-on-box: FreeBSD major %s matches more than one BUILD row for runtime tuple selection (ABI %s) — refusing to silently pick one; set SMOKE_PHP_VERSION/SMOKE_PY_FLAVOR, or pass --abi for the image\n' \
        "$_freebsd_major" "$_ABI" >&2
    exit 1
fi
_SELECTED_ROW="$_ROW_MATCHES"
_php_ver="$(printf '%s' "$_SELECTED_ROW" | jq -r '.[0].php_version')"
_py_flavor="$(printf '%s' "$_SELECTED_ROW" | jq -r '.[0].py_flavor')"

# ── Step 1a: the Go compiler for the pfB-DNS payload (issue #3513) ─────────────── #
# build-pfb-dns.py cross-compiles the gateway with Go, which a leased box does not have. The pinned
# toolchain goes into a private directory BEFORE the first build, so an install that fails (a bad
# download, a platform with no pinned archive) stops the run here. It is removed only after the whole
# run, because the smoke module builds its DoQ client with the same compiler.
_GO_PROVIDED=0
_go_cleanup() {
    _go_rc=$?
    trap - EXIT
    if [ "$_GO_PROVIDED" -eq 1 ]; then
        python3 "${REPO_ROOT}/scripts/go_toolchain.py" remove "$PFB_GO_ROOT" >&2 || {
            printf 'smoke-on-box: the Go toolchain in %s was not removed\n' "$PFB_GO_ROOT" >&2
            [ "$_go_rc" -ne 0 ] || _go_rc=1
        }
    fi
    exit "$_go_rc"
}
if [ -f "${REPO_ROOT}/go/go.mod" ]; then
    _go_env="$(python3 "${REPO_ROOT}/scripts/go_toolchain.py" install)" || {
        printf 'smoke-on-box: cannot provide the Go toolchain the pfB-DNS payload is built with\n' >&2
        exit 1
    }
    eval "$_go_env"
    _GO_PROVIDED=1
    trap _go_cleanup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
fi

# ── Step 2: ports tree — bring to the ports ref ────────────────────────────── #
# Nightly builds from the source's packaging/ definition and needs no ports tree (#4322).
if [ "$_CHANNEL" != nightly ]; then
    printf 'smoke-on-box: updating FreeBSD-ports at %s (php=%s %s)\n' \
        "$PORTS_DIR" "$_php_ver" "$_py_flavor" >&2
    case "$_PORTS_REPO" in
        file://*|https://*|http://*) _ports_url="$_PORTS_REPO" ;;
        *) _ports_url="https://github.com/${_PORTS_REPO}" ;;
    esac
    sh scripts/sparse-clone-ports.sh \
        "$_ports_url" \
        "$_PORTS_REF" \
        "$PORTS_DIR" \
        "$_CHANNEL" "$_php_ver" "$_py_flavor" >&2
fi

# ── Step 3: oras images (direct pull into this workload) ───────────────────── #
_oras_login_done=0
# issue #2247: the LAN registry is anonymous read-only, so skip token-based login there.
_oras_login() {
    if [ "$_oras_login_done" -eq 0 ] && [ -n "${SMOKE_GHCR_TOKEN:-}" ]; then
        printf '%s\n' "$SMOKE_GHCR_TOKEN" | \
            oras login ghcr.io --username pfBlockerNG --password-stdin >/dev/null 2>&1 \
            || true
        _oras_login_done=1
    fi
}

_oras_pull() {
    _op_ref="$1"
    _op_dir="$2"
    _op_tag="$3"
    # Empty the target first. tests/smoke/conftest.py requires EXACTLY ONE *.qcow2 per
    # image dir, and the names carry the variant and version (pfSense-CE_2.8.qcow2,
    # pfSense-Plus_26.03.qcow2, civm_v1.qcow2), so a run against a different variant or
    # version would leave two behind and strand the box for every later run -- including
    # ones that would otherwise pass. Re-pulling the same tag overwrites in place, which
    # is why only a switch exposes it.
    rm -rf "$_op_dir"
    mkdir -p "$_op_dir"
    if ! pfb_lan_registry_active; then
        case "$_op_ref" in
            ghcr.io/*) _oras_login ;;
        esac
    fi
    printf 'smoke-on-box: pulling %s image (%s) -> %s\n' \
        "$_op_tag" "$_op_ref" "$_op_dir" >&2
    # Resolve once, then fetch annotations and pull by that immutable digest.
    # This prevents a moving tag from making the log describe different bytes.
    # shellcheck disable=SC2086  # intentional: empty flags expand to zero words
    _op_digest="$(oras resolve ${PFB_ORAS_FLAGS:-} "$_op_ref" 2>/dev/null || true)"
    _op_descriptor=""
    if [ -z "$_op_digest" ]; then
        # shellcheck disable=SC2086  # intentional: empty flags expand to zero words
        _op_descriptor="$(oras manifest fetch ${PFB_ORAS_FLAGS:-} "$_op_ref" --descriptor)"
        _op_digest="$(printf '%s\n' "$_op_descriptor" | jq -r '.digest')"
    fi
    case "$_op_digest" in
        sha256:*) ;;
        *) printf 'smoke-on-box: invalid %s image digest: %s\n' "$_op_tag" "$_op_digest" >&2; exit 1 ;;
    esac
    if [ -z "$_op_descriptor" ]; then
        # shellcheck disable=SC2086  # intentional: empty flags expand to zero words
        _op_descriptor="$(oras manifest fetch ${PFB_ORAS_FLAGS:-} "${_op_ref%@*}@${_op_digest}" --descriptor)"
    fi
    _op_descriptor_digest="$(printf '%s\n' "$_op_descriptor" | jq -r '.digest')"
    [ "$_op_descriptor_digest" = "$_op_digest" ] || {
        printf 'smoke-on-box: %s descriptor digest %s disagrees with resolved digest %s\n' \
            "$_op_tag" "$_op_descriptor_digest" "$_op_digest" >&2
        exit 1
    }
    # Annotations live in the manifest body; digest-addressed descriptors may
    # omit them. Read the body by the exact digest that the pull uses below.
    # shellcheck disable=SC2086  # intentional: empty flags expand to zero words
    _op_manifest="$(oras manifest fetch ${PFB_ORAS_FLAGS:-} "${_op_ref%@*}@${_op_digest}")"
    printf 'smoke-on-box: %s image identity %s\n' "$_op_tag" \
        "$(printf '%s\n' "$_op_manifest" | jq -c --arg digest "$_op_digest" \
            '{digest:$digest, pfsense_version:(.annotations["io.github.pfblockerng.pfsense-version"] // null), image_version:(.annotations["org.opencontainers.image.version"] // null), created:(.annotations["org.opencontainers.image.created"] // null)}')" >&2
    # shellcheck disable=SC2086  # intentional: empty flags expand to zero words
    ( cd "$_op_dir" && oras pull ${PFB_ORAS_FLAGS:-} "${_op_ref%@*}@${_op_digest}" ) >&2
}

_oras_pull "$PFSENSE_REF" "${IMAGES_DIR}/pfsense" "pfSense"
if [ "$_NO_TWO_VM" -eq 0 ]; then
    _oras_pull "$CIVM_REF" "${IMAGES_DIR}/civm" "civm"
fi

# ── Step 3b: the lab GeoIP seed (issue #4649) ──────────────────────────────── #
# Lets test_714_c8 start from the lab's own GeoLite2 data instead of downloading it from MaxMind
# on every run (downloads count against the account's daily limit). The seed is lab-only under
# the MaxMind licence: it is pulled at run time and never committed.
# A box with a LAN registry seeds by default from that registry's geoip-seed:latest, so a run
# needs no per-run setting. That default is best effort (a missing artifact leaves c8 on the
# download path); an explicit SMOKE_GEOIP_SEED_REF must pull or the run stops. The value none,
# or no ref on a box without a LAN registry, keeps the download.
_seed_ref="${SMOKE_GEOIP_SEED_REF:-}"
_seed_explicit=1
if [ "$_seed_ref" = none ]; then
    printf 'smoke-on-box: GeoIP seed off (SMOKE_GEOIP_SEED_REF=none); c8 will download\n' >&2
    _seed_ref=""
elif [ -z "$_seed_ref" ] && pfb_lan_registry_active; then
    _seed_ref="${PFB_LAN_REGISTRY}/pfblockerng/geoip-seed:latest"
    _seed_explicit=0
fi
if [ -n "$_seed_ref" ]; then
    _seed_dir="${REPO_ROOT}/out/geoip-seed"
    rm -rf "$_seed_dir"
    mkdir -p "$_seed_dir"
    printf 'smoke-on-box: pulling GeoIP seed (%s) -> %s\n' "$_seed_ref" "$_seed_dir" >&2
    # shellcheck disable=SC2086  # intentional: empty flags expand to zero words
    if ! ( cd "$_seed_dir" && oras pull ${PFB_ORAS_FLAGS:-} "$_seed_ref" ) >&2; then
        if [ "$_seed_explicit" -eq 1 ]; then
            printf 'smoke-on-box: GeoIP seed pull failed: %s\n' "$_seed_ref" >&2
            exit 1
        fi
        printf 'smoke-on-box: default GeoIP seed unavailable (%s); c8 will download\n' "$_seed_ref" >&2
        rm -rf "$_seed_dir"
        _seed_ref=""
    fi
fi
if [ -n "$_seed_ref" ]; then
    # The artifact carries exactly one tarball; anything else is not the seed this run expects.
    _seed_file="$(find "$_seed_dir" -type f)"
    case "$_seed_file" in
        ''|*'
'*) printf 'smoke-on-box: GeoIP seed %s must carry exactly one file\n' "$_seed_ref" >&2; exit 1 ;;
    esac
    SMOKE_GEOIP_SEED="$_seed_file"
    export SMOKE_GEOIP_SEED
fi

SMOKE_IMAGE_DIR="${IMAGES_DIR}/pfsense"
export SMOKE_IMAGE_DIR
# Give the in-guest identity probe the same resolved expectations this launcher
# used to pull and build. CI already exports both; local pfb-box runs must too.
SMOKE_IMAGE_REF="$PFSENSE_REF"
_pfsense_ref_without_digest="${PFSENSE_REF%@*}"
_pfsense_ref_leaf="${_pfsense_ref_without_digest##*/}"
case "$_pfsense_ref_leaf" in
    *:*) _pfsense_ref_version="${_pfsense_ref_leaf##*:}" ;;
    *) _pfsense_ref_version="?" ;;
esac
SMOKE_PFSENSE_VERSION="${SMOKE_PFSENSE_VERSION:-$_pfsense_ref_version}"
SMOKE_ABI="$_ABI"
export SMOKE_IMAGE_REF SMOKE_PFSENSE_VERSION SMOKE_ABI
if [ "$_NO_TWO_VM" -eq 0 ]; then
    SMOKE_CLIENT_IMAGE_DIR="${IMAGES_DIR}/civm"
    export SMOKE_CLIENT_IMAGE_DIR
    export NO_TWO_VM=0
else
    export NO_TWO_VM=1
fi

# ── Step 4: host prep (this box only — single-writer per lease) ─────────────── #
export SMOKE_STUB_DNS_ADDR="${SMOKE_STUB_DNS_ADDR:-127.0.0.1}"
export SMOKE_STUB_DNS_PORT="${SMOKE_STUB_DNS_PORT:-53}"

# Kill the VMs that a dead run of this checkout left behind, as they hold the ports, and no other: hosts are shared (issue #6598).
# A VM of ours has the overlay disk of tests/smoke/boot_vm.sh and runs in this checkout, which has one run at a time.
for _pid in $(pgrep -f '^[^ ]*qemu-system-x86_64 .*-overlay[.]qcow2' || true); do
    if [ "$(readlink "/proc/${_pid}/cwd" 2>/dev/null || true)" = "$(pwd -P)" ]; then
        kill -9 "$_pid" 2>/dev/null || true
    fi
done

# ── Step 5: build .pkg ─────────────────────────────────────────────────────── #
# Nightly needs a YYYYMMDDHHMMSS.<7-sha> identity. build-leg.sh derives it from --local-src
# (the just-checked-out HEAD, the commit this run builds, issue #2754), so only an explicit
# --pkgversion / PFB_NIGHTLY_PKGVERSION (the operator override) is forwarded.
printf 'smoke-on-box: building .pkg (abi=%s channel=%s php=%s %s)...\n' \
    "$_ABI" "$_CHANNEL" "$_php_ver" "$_py_flavor" >&2
set --
[ "$_CHANNEL" = nightly ] || set -- --ports-repo "$_PORTS_REPO" --ports-ref "$_PORTS_REF" --ports-dir "$PORTS_DIR"
set -- "$@" \
    --channel    "$_CHANNEL" \
    --abi        "$_ABI" \
    --php        "$_php_ver" \
    --py-flavor  "$_py_flavor" \
    --local-src  "$REPO_ROOT"
if [ "$_CHANNEL" = nightly ] && [ -n "$_PKGVERSION" ]; then
    set -- "$@" --pkgversion "$_PKGVERSION"
    printf 'smoke-on-box: nightly pkgversion override %s\n' "$_PKGVERSION" >&2
fi
SMOKE_PKG="$(sh scripts/build-leg.sh "$@")"
export SMOKE_PKG
printf 'smoke-on-box: pkg built: %s\n' "$SMOKE_PKG" >&2

# ── Step 5-nightly: the repo flow's builder-produced nightly .pkg ───────────── #
# The `repo` marker's nightly cases (test_nightly_install.py) install a nightly package that
# carries the source commit as an annotation, and skip without SMOKE_NIGHTLY_PKG. smoke-single.yml
# builds the same package for CI; it goes to its own directory so it never overwrites SMOKE_PKG.
if [ "$_MARKER" = repo ]; then
    printf 'smoke-on-box: building the nightly .pkg for the repo flow...\n' >&2
    set -- \
        --channel    nightly \
        --abi        "$_ABI" \
        --php        "$_php_ver" \
        --py-flavor  "$_py_flavor" \
        --local-src  "$REPO_ROOT" \
        --out-dir    "$(dirname "$SMOKE_PKG")/nightly" \
        --annotate   "commit=$(git -C "$REPO_ROOT" rev-parse HEAD)"
    [ -z "$_PKGVERSION" ] || set -- "$@" --pkgversion "$_PKGVERSION"
    SMOKE_NIGHTLY_PKG="$(sh scripts/build-leg.sh "$@")"
    export SMOKE_NIGHTLY_PKG
    printf 'smoke-on-box: nightly pkg built: %s\n' "$SMOKE_NIGHTLY_PKG" >&2
fi

# ── Step 5a: the previous-devel .pkg (issue #3455) ─────────────────────────── #
# The HA mixed-version rows install it on node B (SMOKE_PREV_PKG). It is built for every
# leg: a native build ignores the variant, and peer_vm skips the Plus legs that cannot use
# it, so there is no CE test here to get wrong. It follows the branch package's channel and
# this leg's runtime tuple; its source commit and ports recipe are pinned in
# build-prev-pkg.sh. A failed build stops the run before pytest starts, so a package the rows need
# never surfaces as a fixture failure an hour in.
printf 'smoke-on-box: building the previous-devel .pkg...\n' >&2
# Named here because a nightly leg builds the dep pkgs below from this package's ports tree,
# which build-prev-pkg.sh checks out at ${PFB_PREV_PKG_WORK}/ports (pinned by build_prev_pkg_spec.sh).
PFB_PREV_PKG_WORK="${PFB_PREV_PKG_WORK:-${TMPDIR:-/tmp}/pfb-prev-pkg}"
export PFB_PREV_PKG_WORK
SMOKE_PREV_PKG="$(sh scripts/build-prev-pkg.sh \
    --like       "$SMOKE_PKG" \
    --abi        "$_ABI" \
    --php        "$_php_ver" \
    --py-flavor  "$_py_flavor")" \
    || { printf 'smoke-on-box: build-prev-pkg failed\n' >&2; exit 1; }
export SMOKE_PREV_PKG
printf 'smoke-on-box: previous pkg built: %s\n' "$SMOKE_PREV_PKG" >&2

# ── Step 5a2: the shipped v3.3.13 .pkg (issue #3710) ───────────────────────── #
# The settings-family lifecycle smoke installs it after the branch build (SMOKE_LEGACY_PKG). It
# is the release asset for this leg's edition and pfSense version, downloaded and checked
# against the hash pinned in fetch-legacy-pkg.sh, never rebuilt. A failed download and a hash
# mismatch stop the run before pytest starts. A leg with no pinned package (exit 3) does
# not: only that one module needs the package, so SMOKE_LEGACY_PKG is left unset, every other
# module still runs, and the module fails at its legacy_pkg fixture rather than skipping.
printf 'smoke-on-box: fetching the shipped legacy .pkg...\n' >&2
_legacy_rc=0
_legacy_out="$(sh scripts/fetch-legacy-pkg.sh \
    --image-ref        "$PFSENSE_REF" \
    --pfsense-version  "$SMOKE_PFSENSE_VERSION")" || _legacy_rc=$?
case "$_legacy_rc" in
    0)
        SMOKE_LEGACY_PKG="$_legacy_out"
        export SMOKE_LEGACY_PKG
        printf 'smoke-on-box: legacy pkg fetched: %s\n' "$SMOKE_LEGACY_PKG" >&2
        ;;
    3)
        unset SMOKE_LEGACY_PKG
        printf 'smoke-on-box: no shipped v3.3.13 package for this leg; continuing without SMOKE_LEGACY_PKG\n' >&2
        ;;
    *)
        printf 'smoke-on-box: fetch-legacy-pkg failed\n' >&2
        exit 1
        ;;
esac

# ── Step 5b: provision the locked smoke + dep-builder venv ─────────────────── #
# Both the extra_pkgs builder below and run-smoke.sh use this exact repo-root
# environment. Idempotent: an already-synced venv is a no-op.
printf 'smoke-on-box: provisioning test venv (.venv)...\n' >&2
_VENV_DIR="${REPO_ROOT}/.venv"
# `uv sync` recreates an unusable environment in place, which would follow a directory
# symlink and erase its target.
if [ -L "$_VENV_DIR" ] || { [ -e "$_VENV_DIR" ] && [ ! -d "$_VENV_DIR" ]; }; then
    printf 'smoke-on-box: refusing unsafe venv path: %s\n' "$_VENV_DIR" >&2
    exit 2
fi
uv sync --locked --group smoke --group dep-pkg-build

# ── Step 5c: this leg's dep pkgs (issue #1806 D2) ──────────────────────────── #
# Read the SELECTED row's extra_pkgs (port origins pfSense's own repo doesn't
# carry) from the CURRENT ref's
# BUILD matrix and build each as a dep .pkg, from the SAME ports tree
# build-leg.sh above just prepared/reused (no second clone). The exact-tuple
# selection above already narrowed _BUILD_ROW to this leg's one row — reuse it
# rather than re-matching by major (issue #2926: major-only [0] would read a
# sibling tuple's extra_pkgs).
# A nightly package needs no extra_pkgs and the leg has no ports tree, but the previous-devel
# package still declares them, so a nightly leg builds them from that package's pinned ports
# tree (#4322).
_EXTRA_PKGS_JSON="$(printf '%s' "$_SELECTED_ROW" | jq -c '.[0].extra_pkgs // []')"
_EXTRA_PKGS_COUNT="$(printf '%s' "$_EXTRA_PKGS_JSON" | jq 'length')"
_dep_ports_dir="$PORTS_DIR"
[ "$_CHANNEL" != nightly ] || _dep_ports_dir="${PFB_PREV_PKG_WORK}/ports"
# The dep .pkgs use the SAME row-derived flavor as the branch .pkg above.
_dep_py_flavor="$_py_flavor"
SMOKE_DEP_PKGS=""
if [ "$_EXTRA_PKGS_COUNT" -gt 0 ]; then
    _DEP_PKG_DIR="${REPO_ROOT}/out/deppkgs"
    mkdir -p "$_DEP_PKG_DIR"
    _dep_ports_sha="$(git -C "$_dep_ports_dir" rev-parse HEAD)"
    _dep_source_epoch="$(git -C "$REPO_ROOT" show -s --format=%ct HEAD)"
    _dep_python="${REPO_ROOT}/.venv/bin/python"
    [ -x "$_dep_python" ] || {
        printf 'smoke-on-box: missing locked dependency toolchain after uv sync\n' >&2
        exit 1
    }
    _i=0
    while [ "$_i" -lt "$_EXTRA_PKGS_COUNT" ]; do
        _origin="$(printf '%s' "$_EXTRA_PKGS_JSON" | jq -r ".[$_i]")"
        # sparse-clone-ports.sh's checkout only includes the pfBlockerNG port's
        # OWN RUN_DEPENDS -- extra_pkgs is a matrix-level concept it doesn't
        # know about, so this origin's dir was never materialized. Add it
        # explicitly (idempotent; cone mode already set by sparse-clone-ports.sh).
        git -C "$_dep_ports_dir" sparse-checkout add "$_origin"
        printf 'smoke-on-box: building dep pkg %s...\n' "$_origin" >&2
        # Capture WITHOUT a pipe first -- a pipe inside `$(...)` would take the
        # PIPELINE's exit status (tail's, always 0) instead of the builder's,
        # masking a real build failure under `set -e`. Then tail -n 1 as
        # belt-and-braces on top of the script's own stdout=path-only contract
        # (take only the LAST line no matter what).
        _dep_pkg_out="$("$_dep_python" scripts/build-dep-pkg-portable.py \
            --ports "$_dep_ports_dir" \
            --ports-sha "$_dep_ports_sha" \
            --port "$_origin" \
            --py-flavor "$_dep_py_flavor" \
            --freebsd-major "$_freebsd_major" \
            --source-date-epoch "$_dep_source_epoch" \
            --out-dir "$_DEP_PKG_DIR")"
        _dep_pkg="$(printf '%s\n' "$_dep_pkg_out" | tail -n 1)"
        SMOKE_DEP_PKGS="${SMOKE_DEP_PKGS:+$SMOKE_DEP_PKGS }${_dep_pkg}"
        _i=$((_i + 1))
    done
    printf 'smoke-on-box: dep pkgs built: %s\n' "$SMOKE_DEP_PKGS" >&2
fi
export SMOKE_DEP_PKGS

# SSH key for the pfSense guest (baked into the image).
export SMOKE_SSH_KEY="${SMOKE_SSH_KEY:-/root/smoke-ssh-key}"
if [ ! -f "$SMOKE_SSH_KEY" ]; then
    printf 'smoke-on-box: SMOKE_SSH_KEY not a file: %s\n' "$SMOKE_SSH_KEY" >&2
    printf 'smoke-on-box: set SMOKE_SSH_KEY or place the key at /root/smoke-ssh-key\n' >&2
    exit 2
fi


# The Tier-B browser marker needs the Chromium BINARY (the playwright wheel ships the
# bindings only). The install order and its apt-failure fallback are
# the testable bit — they live in the lib, pinned by tests/shell/smoke_tier_spec.sh.
if pfb_smoke_tier_needs_browser "$_MARKER"; then
    printf 'smoke-on-box: provisioning headless Chromium (browser tier)...\n' >&2
    pfb_chromium_provision "$(pfb_playwright_cache_root)" "${REPO_ROOT}/.venv/bin/python" -m playwright
fi

# ── Step 7: run smoke ─────────────────────────────────────────────────────── #
# Paths + per-test timeout follow the marker: a UI tier scopes to tests/smoke/ui
# with the 300s ceiling (matching ui-tests.yml); everything else keeps the
# whole-suite tests/smoke + 30s default.
_PATHS="$(pfb_smoke_tier_paths "$_MARKER")"
_TIMEOUT="$(pfb_smoke_tier_timeout "$_MARKER")"

# Sharding is only supported for the default full-suite marker (issue #797):
# a local UI-tier run (ADR-14) is always a single unit (only ui-tests.yml splits
# its functional tier), and a non-smoke marker (repo/reboot/...) selects too few modules for
# a slice to be meaningful — local-smoke.sh enforces the same policy at its own
# entry point; this is the on-box defence-in-depth layer for direct invocations.
if [ "$_SHARD_TOTAL" != "1" ] && { [ "$_PATHS" != "tests/smoke" ] || [ "$_MARKER" != "smoke" ]; }; then
    printf 'smoke-on-box: --shard-total %s is only supported with marker=smoke on tests/smoke (got marker=%s paths=%s)\n' \
        "$_SHARD_TOTAL" "$_MARKER" "$_PATHS" >&2
    exit 1
fi

printf 'smoke-on-box: running smoke (marker=%s paths=%s timeout=%s%s)\n' \
    "$_MARKER" "$_PATHS" "$_TIMEOUT" "${_FILTER:+ filter=$_FILTER}" >&2

set -- --paths "$_PATHS" --marker "$_MARKER" --timeout "$_TIMEOUT"
[ -n "$_FILTER" ] && set -- "$@" --filter "$_FILTER"
[ "$_SHARD" != "0" ] && set -- "$@" --shard "$_SHARD"
[ "$_SHARD_TOTAL" != "1" ] && set -- "$@" --shard-total "$_SHARD_TOTAL"
if [ "$_SCHEDULED_EXCEPTION" = allow ]; then
    export SMOKE_SCHEDULED_EXCEPTION=allow
fi
if [ "$_GO_PROVIDED" -eq 0 ]; then
    exec sh scripts/run-smoke.sh "$@"
fi
# Not exec'd: the EXIT trap removes the Go toolchain once the run is over, whatever its status.
sh scripts/run-smoke.sh "$@"
