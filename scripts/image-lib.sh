# image-lib.sh — shared helpers for image-publish.sh and image-upgrade.sh so the
# two produce BYTE-CONSISTENT GHCR artifacts for a given (type, version). Sourced,
# never executed. Keeping the type table, the tag rule, the `oras push` AND the
# Proxmox/KVM-host SSH plumbing (env defaults, --proxmox target split, the `px`
# remote-or-local runner, GHCR login) in one place is what guarantees an
# upgrade-and-publish equals a manual publish, and that the two scripts' remote
# access never drifts apart.
# shellcheck shell=sh

# log/warn/die are defined by the SOURCING script before it sources this file;
# image_ghcr_login() below calls log(), which is safe because a sourced function
# only runs later, once the caller's shell already has log() defined.

# image_px_defaults — set the Proxmox/KVM-host SSH-coordinate defaults from their
# env-var fallbacks. Call before parsing --proxmox*/--remote-tmpdir options,
# which then override these via plain assignment.
image_px_defaults() {
    PX_HOST="${PROXMOX_SSH_HOST:-}"
    PX_USER="${PROXMOX_SSH_USER:-root}"
    PX_PORT="${PROXMOX_SSH_PORT:-22}"
    PX_KEY="${PROXMOX_SSH_KEY:-}"
    # REMOTE_TMPDIR is consumed by the sourcing script, not here.
    # shellcheck disable=SC2034
    REMOTE_TMPDIR="${PROXMOX_TMPDIR:-/tmp}"
}

# image_px_target_split — if PX_TARGET ("[USER@]HOST", set by a --proxmox
# option) is non-empty, split it into PX_USER/PX_HOST; a no-op otherwise (the
# locally-run case, where PX_HOST stays whatever image_px_defaults left it).
# Call once option parsing is done.
image_px_target_split() {
    if [ -n "${PX_TARGET:-}" ]; then
        case "$PX_TARGET" in
            *@*) PX_USER="${PX_TARGET%@*}"; PX_HOST="${PX_TARGET#*@}" ;;
            *)   PX_HOST="$PX_TARGET" ;;
        esac
    fi
}

# image_px_ssh_opts — derive the ssh(1) option WORDS PX_PORT_OPT/PX_KEY_OPT from
# PX_PORT/PX_KEY. Intentionally unquoted at use (word-split into separate ssh
# args); safe here since port/key never contain spaces. Call after PX_REMOTE is
# known to be set (px() and, in image-upgrade.sh, ssh_guest() both read these).
image_px_ssh_opts() {
    PX_PORT_OPT=""; [ -n "$PX_PORT" ] && PX_PORT_OPT="-p $PX_PORT"
    PX_KEY_OPT="";  [ -n "$PX_KEY" ]  && PX_KEY_OPT="-i $PX_KEY"
    # A shell function's exit status is its last command's; unlike the same
    # "[ -n ... ] && assign" line at top level, under `set -e` a FUNCTION CALL
    # returning non-zero (PX_PORT/PX_KEY empty is the common case) would abort
    # the sourcing script. Force success explicitly.
    return 0
}

# px CMD — run CMD on the Proxmox/KVM host (over SSH, using PX_REMOTE/PX_USER/
# PX_HOST/PX_PORT_OPT/PX_KEY_OPT) or locally when no remote host was given.
# stdin/stdout pass through, so it composes with pipes/redirection (e.g.
# `px "cat file" > local` or `... | px "cat > f"`).
px() {
    if [ "$PX_REMOTE" -eq 1 ]; then
        # shellcheck disable=SC2086
        ssh -o BatchMode=yes -o ConnectTimeout=10 $PX_PORT_OPT $PX_KEY_OPT \
            "${PX_USER}@${PX_HOST}" "$1"
    else
        sh -c "$1"
    fi
}

# image_ghcr_login — non-interactive `oras login ghcr.io`, iff both
# SMOKE_GHCR_TOKEN and SMOKE_GHCR_USER are set; a no-op otherwise (an
# already-authenticated local oras config is left alone).
image_ghcr_login() {
    if [ -n "${SMOKE_GHCR_TOKEN:-}" ] && [ -n "${SMOKE_GHCR_USER:-}" ]; then
        log "logging in to ghcr.io as $SMOKE_GHCR_USER"
        printf '%s' "$SMOKE_GHCR_TOKEN" | oras login ghcr.io -u "$SMOKE_GHCR_USER" --password-stdin
    fi
}

# image_type_fields TYPE — validate TYPE and set, for the caller, the derived
# image-shaped fields. Returns non-zero on an unknown type (caller decides how to
# fail). On success sets:
#   IMG_NAME    GHCR repository name      (pfsense-ce | pfsense-plus | civm)
#   IMG_PRETTY  qcow2 / OCI-title prefix  (pfSense-CE | pfSense-Plus | civm)
#   IMG_DESC    human description prefix  (pfSense CE | pfSense Plus | pfBlockerNG smoke client VM)
#   IMG_ATYPE   OCI artifact-type annotation
#   IMG_VMID    conventional Proxmox VM id (ce 103, plus 104, civm 105)
image_type_fields() {
    # The IMG_* outputs are consumed by the sourcing script, not here.
    # shellcheck disable=SC2034
    case "$1" in
        ce)   IMG_NAME=pfsense-ce;   IMG_PRETTY=pfSense-CE;   IMG_DESC="pfSense CE";                 IMG_ATYPE="application/vnd.netgate.pfsense-ce.disk.v1";       IMG_VMID=103 ;;
        plus) IMG_NAME=pfsense-plus; IMG_PRETTY=pfSense-Plus; IMG_DESC="pfSense Plus";               IMG_ATYPE="application/vnd.netgate.pfsense-plus.disk.v1";     IMG_VMID=104 ;;
        civm) IMG_NAME=civm;         IMG_PRETTY=civm;         IMG_DESC="pfBlockerNG smoke client VM"; IMG_ATYPE="application/vnd.pfblockerng.smoke-client.disk.v1"; IMG_VMID=105 ;;
        *)    return 1 ;;
    esac
    return 0
}

# image_version_tag VERSION — echo the GHCR tag for a raw OS version string: the
# first two dot-separated components (major.minor), after dropping a -RELEASE /
# -RC.N / -p1 style suffix. Both CE and Plus tag by major.minor:
#   2.8.1 -> 2.8   2.9.0-RELEASE -> 2.9   26.05.1 -> 26.05   26.05 -> 26.05
# A version with no dot echoes verbatim (degenerate, should not happen).
image_version_tag() {
    _v=${1%%-*}                 # drop any -RELEASE / -RC.N / -pN suffix
    _maj=${_v%%.*}              # major: before the first dot
    case "$_v" in
        *.*) _rest=${_v#*.}; printf '%s.%s' "$_maj" "${_rest%%.*}" ;;  # major.minor
        *)   printf '%s' "$_v" ;;                                       # no dot (degenerate)
    esac
}

# image_oci_push FILE IMAGE TAG ATYPE DESCRIPTION TITLE [FULL_VERSION] [BUILD] — push the
# local qcow2 FILE to IMAGE:TAG as a qcow2 OCI artifact with the standard
# annotations, stored under the layer title TITLE so a pull always sees a
# predictable *.qcow2 name. A non-empty FULL_VERSION (the image's full pfSense
# /etc/version, e.g. 2.8.1-RELEASE, vs the floating major.minor TAG) is stamped
# as io.github.pfblockerng.pfsense-version — the version-tracker's patch/GA
# detection reads it via `oras manifest fetch` (issue #1820). A non-empty BUILD
# (e.g. 26.10.r.20261229.1131; /etc/version says 26.10-RC for every RC build) is
# stamped as io.github.pfblockerng.pfsense-build, which --if-newer compares (#4491).
# Identical call shape in both scripts => identical artifacts. `oras` runs locally.
image_oci_push() {
    _f=$1; _image=$2; _tag=$3; _atype=$4; _desc=$5; _title=$6; _full=${7:-}; _build=${8:-}
    _dir=$(dirname "$_f")
    _pushname=$_title
    # Ensure an on-disk file whose basename equals TITLE (the stored layer title
    # follows the pushed file's basename). Hardlink when possible, else copy.
    if [ "$(basename "$_f")" != "$_title" ]; then
        ln -f "$_f" "$_dir/$_title" 2>/dev/null || cp -f "$_f" "$_dir/$_title"
    fi
    (
        cd "$_dir" || exit 1
        set -- \
            --artifact-type "$_atype" \
            --annotation "org.opencontainers.image.title=$_pushname" \
            --annotation "org.opencontainers.image.version=$_tag" \
            --annotation "org.opencontainers.image.description=$_desc"
        if [ -n "$_full" ]; then
            set -- "$@" --annotation "io.github.pfblockerng.pfsense-version=$_full"
        fi
        if [ -n "$_build" ]; then
            set -- "$@" --annotation "io.github.pfblockerng.pfsense-build=$_build"
        fi
        oras push "$@" \
            "${_image}:${_tag}" \
            "${_pushname}:application/vnd.qemu.qcow2"
    )
}

# image_published_build REF — echo the pfSense build recorded on the published image;
# nothing when the tag or the record does not exist. Fails when that cannot be read.
image_published_build() {
    if _manifest=$(oras manifest fetch "$1"); then
        printf '%s\n' "$_manifest" | jq -r '.annotations["io.github.pfblockerng.pfsense-build"] // empty'
    else
        _tags=$(oras repo tags "${1%:*}") || return 1
        ! printf '%s\n' "$_tags" | grep -Fqx "${1##*:}"
    fi
}

# image_gather_facts OUTFILE RUNNER — read the LIVE box's version facts through
# RUNNER (a function/command executing its single string argument on the guest,
# e.g. image-upgrade.sh's ssh_guest) and write key=value lines to OUTFILE:
# etc_version, php_version (major.minor), py_flavor (pyXY), freebsd_version,
# freebsd_major. The activation PR after a publish consumes them (issue #1837).
# Guest commands run under /bin/sh -c (stock pfSense root shells are tcsh).
# Best-effort: an absent tool leaves its keys out; returns 1 only when nothing
# at all was gathered.
image_gather_facts() {
    _fo=$1; _run=$2
    # true (regular builtin), never `:` — a redirection error on a special
    # builtin exits ash/dash entirely (issue #1172; guard-enforced).
    true > "$_fo" || return 1
    _v=$($_run "/bin/sh -c 'cat /etc/version'" 2>/dev/null | tr -d '\r')
    # Chokepoint: box values are consumed by CI. Only a single charset-safe
    # token may be written — anything multi-line or metacharacter-bearing is
    # dropped (same discipline as reconcile-plan.py's branch-name gate).
    image_facts_put "$_fo" etc_version "$_v"
    _php=$($_run "/bin/sh -c '/usr/local/bin/php -v'" 2>/dev/null \
        | sed -n '1s/^PHP \([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
    image_facts_put "$_fo" php_version "$_php"
    # Highest minor wins — a mid-upgrade box can carry two interpreters and
    # `ls` order is lexical (python3.11 sorts before python3.9).
    _py=$($_run "/bin/sh -c 'ls /usr/local/bin'" 2>/dev/null \
        | sed -n 's/^python3\.\([0-9][0-9]*\)$/\1/p' | sort -n | tail -1)
    [ -n "$_py" ] && _py="py3${_py}"
    image_facts_put "$_fo" py_flavor "$_py"
    _fb=$($_run "/bin/sh -c '/bin/freebsd-version'" 2>/dev/null | tr -d '\r')
    if image_facts_put "$_fo" freebsd_version "$_fb"; then
        image_facts_put "$_fo" freebsd_major "${_fb%%.*}"
    fi
    [ -s "$_fo" ]
}

# image_facts_put FILE KEY VALUE — append KEY=VALUE iff VALUE is a single
# charset-safe token ([0-9A-Za-z._:@-]); returns non-zero (writing nothing)
# for an empty, multi-line, or metacharacter-bearing value. Guest output is
# untrusted input: consumers parse this file, and a stray line or an embedded
# $(...) must never reach them.
image_facts_put() {
    [ -n "$3" ] || return 1
    case "$3" in
        *[!0-9A-Za-z._:@-]*) return 1 ;;
    esac
    printf '%s=%s\n' "$2" "$3" >> "$1"
}
