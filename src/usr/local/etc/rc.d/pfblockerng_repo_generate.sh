#!/bin/sh
# /usr/local/etc/rc.d/pfblockerng_repo_generate.sh — boot-time repo-conf
# regenerator (ADR-39). Installed by the package and by install.sh.
#
# ONE FILE, TWO SCRIPTS (issue #4586). The package owns this file. Every run of
# it first writes an exact copy of itself to /usr/local/etc/rc.d/
# pfblockerng_repo_restore.sh, which no package owns, and the copy acts on its
# own name. pfSense 26.10's pkgbase migration force-reinstalls every package
# from Netgate's repository: it replaces our package with Netgate's build of the
# same name and deletes every file ours owned, this one included. The copy
# survives that, and at the next boot it brings the box back:
#
#   1. it regenerates the channel conf for the box's current catalogue (below);
#   2. in the background, at most once per boot, it reinstalls our build from
#      that catalogue when the installed package came from another repository
#      or its pfb_build_record names another catalogue (_restore_package()).
#
# Each package version rewrites the copy, so the restore logic stays current.
# Verbs: `start` is the boot (rc.start_packages runs every rc.d *.sh with it);
# there the owned script only refreshes the copy and leaves the conf to it.
# `onestart` is how the package's install step and install.sh run the script,
# inside or ahead of a pkg transaction: it regenerates the conf, never calls
# pkg, and the copy it writes is the only other effect.
#
# THE CONF: for each pfBlockerNG pkg-repo conf file that EXISTS, it detects this
# box's pfSense edition/version and overwrites the conf with the canonical body —
# the fully-resolved catalog URLs for the box's variant (ADR-17 / ADR-20) plus a
# marker comment. It lists two repositories (issue #4836): the catalogue for every
# CPU and the one for this box's. The publisher fills one and leaves the other
# empty, so a package that moves from one to the other is an ordinary upgrade.
# Re-deriving the conf from scratch is strictly simpler — and never wrong — than
# diffing and patching one in place.
#
# The one thing it does NOT re-derive is the catalog BASE. With no environment
# (which is every boot) the base is read back out of the conf's own url, so only
# the <varver> moves; a fork site, a staging prefix and a `file://` guest
# catalogue survive a reboot instead of being redirected to the primary Pages
# site, and a url this hook could not have written is left alone (issue #2459).
#
# WHY AT BOOT: a pfSense OS upgrade can change the box's edition/version, which
# requires a reboot and moves the catalog subtree; regenerating here keeps the
# conf's url aligned with no extra upgrade hook to register.
#
# rc.d ordering does not apply: pfSense's /etc/rc runs no rcorder over
# /usr/local/etc/rc.d. rc.start_packages starts every *.sh there, in the
# background and with networking up, after `pfSense-upgrade -b 3` has finished
# the boot's package work. The conf is therefore only correct for the NEXT pkg
# run after an OS upgrade, which is why the restore step exists (issue #4586).
#
# HARD RULE: every path ends in `exit 0`. This hook MUST NEVER wedge boot.
#
# Detection: unified versions use pfsense; older versions use plus when
# /etc/product_label contains 'Plus', otherwise ce. The version is major.minor
# of /etc/version, with any dash suffix (e.g.
# "-BETA"/"-RC") stripped FIRST. This MIRRORS catalog_name_from_version() in
# scripts/build-repo-portable.py exactly, including that strip: a live box's
# /etc/version can carry a pre-release suffix the matrix's version never does
# (issue #1786), and the producers strip it identically so a pre-release box and
# the publisher agree on one catalog dir (issue #1965). The architecture comes
# from `uname -p`; only the restore step calls `pkg`.
#
# The emitted conf body is BYTE-IDENTICAL to `build-repo.sh --print-conf` and
# `build-repo-portable.py --print-conf` (pinned by tests/test_repo_conf_generators.py).
#
# POSIX sh only; quote all expansions.

# shellcheck shell=sh
#
# FreeBSD rc.d script: rc.subr's run_rc_command dispatches the *_start handler
# via indirect variables, so shellcheck cannot see those call sites — SC2317
# (unreachable command) and SC2034 ($rcvar assigned-but-unused) are false
# positives here.
# shellcheck disable=SC2317,SC2034

# PROVIDE: pfblockerng_repo_generate
# REQUIRE: FILESYSTEMS

# The script acts on its own name: the package-owned hook, or the restore copy.
_pfb_self="$0"
case "${0##*/}" in
    pfblockerng_repo_restore.sh) name="pfblockerng_repo_restore" ;;
    *) name="pfblockerng_repo_generate" ;;
esac
_pfb_verb="${1:-onestart}"

# On-box paths. install.sh hands its own values for these eight to the one run it makes
# before it publishes anything; a run without them has the values below.
#
# One path per channel repository (issue #2148). The four channel repos each own
# a <channel>/<varver>/ catalogue and one per architecture below it, all serving the
# ONE canonical package. A box subscribes to exactly ONE channel — the orphan guard
# in _regen_one() is what keeps regeneration from re-enabling a channel the user
# switched away from. The legacy shared release repo (pfblockerng.conf, pre-#2148)
# is retired by the installers and never regenerated — a leftover is left
# byte-unchanged (issue #2416).
: "${PFB_STABLE_CONF:=/usr/local/etc/pkg/repos/pfblockerng-stable.conf}"
: "${PFB_TESTING_CONF:=/usr/local/etc/pkg/repos/pfblockerng-testing.conf}"
: "${PFB_EDGE_CONF:=/usr/local/etc/pkg/repos/pfblockerng-edge.conf}"
: "${PFB_NIGHTLY_CONF:=/usr/local/etc/pkg/repos/pfblockerng-nightly.conf}"
: "${PFB_FINGERPRINT_DIR:=/usr/local/etc/pkg/fingerprints/pfblockerng}"
: "${PFB_PRODUCT_LABEL:=/etc/product_label}"
: "${PFB_VERSION_FILE:=/etc/version}"
# The restore copy (issue #4586).
: "${PFB_RESTORE_HOOK:=/usr/local/etc/rc.d/pfblockerng_repo_restore.sh}"
# What its repair uses. Nothing hands these over: they are fixed (issue #6237).
PFB_PKG_BIN=/usr/local/sbin/pkg
PFB_TIMEOUT_BIN=/usr/bin/timeout
PFB_REPAIR_MARKER=/var/run/pfblockerng_repo_restore.boot
# Outside /var/log/pfblockerng: the reinstall uninstalls the package it replaces, whose
# uninstall step deletes that folder unless the user keeps pfBlockerNG's settings.
PFB_REPAIR_LOG=/var/log/pfblockerng_repo_restore.log

# The catalog base. NOT defaulted into PFB_BASE_URL: an explicitly exported
# PFB_BASE_URL (install.sh, the smoke guests, a fork bootstrap) must stay
# distinguishable from "nothing in the environment", because at boot the base
# comes from the conf itself — see _base_from_conf() and issue #2459.
#
# The fallback below is reached only by a conf that carries no url line at all —
# today only the off-box test harnesses, since install.sh always supplies a base
# of its own. Deliberately NOT named PFB_DEFAULT_BASE_URL: gen_landing.py injects
# a variable of that name into install.sh, and the published installer carries
# this hook embedded in it.
# The pkg repository domain. Scheme per use site: the catalogue is plain HTTP (pkg's
# CA store is Netgate-pinned on pfSense Plus, so TLS is not a trust anchor we can rely
# on there -- the catalogue signature is, issue #2675).
REPO_HOST='pkg.pfblockerng.com'
PFB_FALLBACK_BASE_URL="http://${REPO_HOST}"

CONF_PRIORITY=100

_is_unified_version() {
    case "$1" in *.*) ;; *) return 1 ;; esac
    _uv_major="${1%%.*}"
    _uv_minor="${1#*.}"
    case "${_uv_major}" in '' | *[!0-9]*) return 1 ;; esac
    case "${_uv_minor}" in '' | *[!0-9]*) return 1 ;; esac
    [ "${_uv_major}" -gt 26 ] 2>/dev/null ||
        { [ "${_uv_major}" = 26 ] && [ "${_uv_minor}" -ge 10 ] 2>/dev/null; }
}

# Detect this box's catalog subtree "<varver>" (e.g. "ce-2.8"). Returns 1 (no
# output) if the version can't be resolved — the caller then leaves the existing
# conf untouched rather than writing a malformed URL.
_detect_catalog() {
    # Version: major.minor of /etc/version, pre-release suffix stripped first
    # (e.g. "2.8.1" -> "2.8"; "26.07-BETA" -> "26.07"; issue #1786: a dash
    # suffix sitting inside the minor field, e.g. "-BETA"/"-RC"/"-RELEASE",
    # must not leak into the catalog varver — cut on '-' before cut on '.').
    _dc_ver=''
    [ -r "${PFB_VERSION_FILE}" ] && IFS= read -r _dc_ver < "${PFB_VERSION_FILE}"
    _dc_mm="$(printf '%s' "${_dc_ver}" | cut -d- -f1 | cut -d. -f1,2)"
    [ -n "${_dc_mm}" ] || return 1
    # Both halves of major.minor must be digits. "26", "2.", ".8" and "BETA"
    # are not a catalogue name; writing one replaces a working conf (issue #4613).
    _dc_major="${_dc_mm%%.*}"
    _dc_minor="${_dc_mm#*.}"
    [ "${_dc_major}" != "${_dc_mm}" ] || return 1
    case "${_dc_major}" in '' | *[!0-9]*) return 1 ;; esac
    case "${_dc_minor}" in '' | *[!0-9]*) return 1 ;; esac
    # From 26.10, the product label may still say Plus during the first boot.
    if _is_unified_version "${_dc_mm}"; then
        _dc_edition='pfsense'
    elif grep -q 'Plus' "${PFB_PRODUCT_LABEL}" 2>/dev/null; then
        _dc_edition='plus'
    else
        _dc_edition='ce'
    fi
    printf '%s-%s' "${_dc_edition}" "${_dc_mm}"
}

# This box's architecture when it has catalogues of its own (#4322), as `uname -p`
# names it; nothing for any other.
_detect_arch() {
    _da_arch="$(/usr/bin/uname -p)"
    case "${_da_arch}" in amd64 | aarch64) printf '%s' "${_da_arch}" ;; esac
}

# Recover the catalog base a conf was last generated from. $1 = conf path,
# $2 = channel word. The conf's first url is "<base>/<channel>/<varver>", with an
# "/<arch>" leaf on a Nightly conf from before issue #4836, so the base is what is
# left after stripping the trailing segments — and the channel segment MUST equal
# this conf's own channel, which is what makes the url recognisably one this hook
# wrote.
#
# WHY (issue #2459): at boot there is no environment, so composing the url from
# a hardcoded default rewrote every conf to the primary Pages site — a fork
# site, a staging prefix and a `file://` guest catalogue all silently became
# https://pkg.pfblockerng.com, redirecting where the box fetches packages
# from. Reading the base back out of the conf keeps the OS-upgrade job the hook
# exists for (move the <varver>) without moving anything else.
#
# Prints the base on success. Returns 1 ONLY when the conf carries no url line at
# all (an install.sh stub pending first generation — the caller falls back to the
# built-in default); 2 whenever a url IS present but is not one this hook could
# have written (the caller leaves the conf alone). The discriminator is the
# presence of the url line, never whether the pattern below matched it:
# unquoted and single-quoted strings are valid UCL an operator can hand-write,
# and an unterminated quote is what a botched hand edit leaves behind — treating
# any of those as a pending stub would rewrite them from the built-in default,
# which is the redirect this whole guard exists to prevent.
_base_from_conf() {
    _bc_conf="$1"
    _bc_channel="$2"
    _bc_url="$(sed -n 's/^[[:space:]]*url:[[:space:]]*"\([^"]*\)".*/\1/p' "${_bc_conf}" 2>/dev/null | head -n 1)"
    if [ -z "${_bc_url}" ]; then
        # -i: a conf spelling the key `URL:` matches neither the extractor above
        # nor a case-sensitive presence check, and taking it for a conf with no
        # url at all would clobber it from the fallback base.
        grep -qi '^[[:space:]]*url[[:space:]]*:' "${_bc_conf}" 2>/dev/null && return 2
        return 1
    fi
    # One trailing slash is still our shape — a conf frozen as foreign over it
    # would sit on a stale varver forever after an OS upgrade.
    _bc_url="${_bc_url%/}"
    if [ "${_bc_channel}" = 'nightly' ]; then
        case "${_bc_url##*/}" in
            amd64 | aarch64) _bc_url="${_bc_url%/*}" ;;
        esac
    fi
    _bc_head="${_bc_url%/*}"
    [ "${_bc_head}" != "${_bc_url}" ] || return 2
    # The trailing segment must be shaped like the varver _detect_catalog()
    # above emits: a product prefix followed by major.minor. Anything
    # looser accepts a directory the operator chose (and would then replace it),
    # or a url carrying a query string or fragment (and would drop credentials
    # they put there while rewriting the path). Deliberately a shape check and
    # not an equality one — the point is to recognise OUR url, including the
    # pre-upgrade varver we are about to move off.
    _bc_varver="${_bc_url##*/}"
    case "${_bc_varver}" in
        ce-[0-9]* | plus-[0-9]*) ;;
        pfsense-*) _is_unified_version "${_bc_varver#pfsense-}" || return 2 ;;
        *) return 2 ;;
    esac
    case "${_bc_varver#*-}" in
        *[!0-9.]*) return 2 ;;
    esac
    [ "${_bc_head##*/}" = "${_bc_channel}" ] || return 2
    _bc_base="${_bc_head%/*}"
    [ "${_bc_base}" != "${_bc_head}" ] || return 2
    # The base must carry a whole scheme separator. Without one it is either a
    # bare scheme — what is left when the channel segment was in fact the host,
    # e.g. "https://nightly/ce-2.7" — or a one-slash scheme, neither of which
    # this hook emits and both of which rebuild into a malformed url.
    case "${_bc_base}" in
        *://*) ;;
        *) return 2 ;;
    esac
    # ONE-WAY MIGRATION, and the only scheme rewrite anywhere: a box bootstrapped
    # before issue #2675 carries an https base in its own conf, and re-emitting that
    # verbatim would pair TLS with `signature_type: fingerprints` -- precisely the
    # combination pkg cannot fetch on pfSense Plus, where its CA store is
    # Netgate-pinned. Only OUR host is moved, and only downward: a fork base, a
    # staging host, a file:// tree all keep exactly what they had. Generators emit
    # the base they are handed; nothing else rewrites a scheme.
    case "${_bc_base}" in
        "https://${REPO_HOST}" | "https://${REPO_HOST}/"*)
            printf 'http://%s' "${_bc_base#https://}"
            return 0
            ;;
    esac
    printf '%s' "${_bc_base}"
}

# The catalogue signing key's public half, as the fingerprint pkg checks: the SHA256 of
# the DER public key exactly as the catalogue embeds it (issue #2675). Shipped as the
# hex rather than the key itself because that is all `signature_type: fingerprints`
# needs on the box -- the key travels inside each signed catalogue.
# What the conf TELLS pkg, and where this hook WRITES, are two different paths and
# must stay so: PFB_FINGERPRINT_DIR is staged by every off-box caller (install.sh
# under ROOT, the specs under their own tmp box), while the emitted conf has to
# name the path that will exist on the running box -- a chroot install whose conf
# pointed at the staging directory would find no trusted key once it booted as /.
CONF_FINGERPRINT_DIR='/usr/local/etc/pkg/fingerprints/pfblockerng'
CONF_FINGERPRINT_NAME="${REPO_HOST}"
CONF_FINGERPRINT_SHA256='081df5476f84d8d20417c400f576c355069a4a9979d170bcaae1c9da32778915'

# Install the trusted fingerprint. Runs BEFORE any conf is rewritten: a box that reached
# a signature-requiring conf without the key that validates it could no longer reach the
# repository that would fix it. Every failure is non-fatal -- this hook must never wedge
# boot -- and a conf rewrite that follows a failed write is still safe, because pkg
# treats an unreadable fingerprint dir as "no trusted key" and refuses the catalogue
# rather than trusting it.
_write_fingerprint() {
    _wf_trusted="${PFB_FINGERPRINT_DIR}/trusted"
    _wf_file="${_wf_trusted}/${CONF_FINGERPRINT_NAME}"
    # $$-suffixed and OUTSIDE trusted/: two hooks racing at boot would otherwise
    # collide on one temp name, and pkg reads every file in trusted/ as a key.
    _wf_tmp="${PFB_FINGERPRINT_DIR}/.${CONF_FINGERPRINT_NAME}.$$"
    mkdir -p "${_wf_trusted}" "${PFB_FINGERPRINT_DIR}/revoked" 2>/dev/null || {
        printf '[%s] WARNING: could not create %s\n' "${name}" "${PFB_FINGERPRINT_DIR}" >&2
        return 1
    }
    if printf 'function: "sha256"\nfingerprint: "%s"\n' "${CONF_FINGERPRINT_SHA256}" >"${_wf_tmp}" 2>/dev/null; then
        if mv "${_wf_tmp}" "${_wf_file}" 2>/dev/null; then
            return 0
        fi
    fi
    rm -f "${_wf_tmp}" 2>/dev/null
    printf '[%s] WARNING: could not write %s\n' "${name}" "${_wf_file}" >&2
    return 1
}

# The URL a conf points at, for a resolved catalogue base. HTTPS is downgraded to plain
# HTTP deliberately: pkg on pfSense Plus runs against a Netgate-pinned CA bundle that
# nothing we ship can widen, so TLS to our host is not a trust anchor we can rely on --
# authenticity comes from the catalogue signature instead, and package payloads are
# checksummed by that signed catalogue. Any other scheme is left alone; a file://
# catalogue has no network in its path at all.
# The one host whose catalogues our signing key signs. The signed shape keys on the
# HOST, never the scheme alone: a fork base serves a catalogue our key never touched,
# so pinning our fingerprint to it would leave that fork unusable -- and downgrading
# someone else's host to plaintext is not ours to do.
_conf_signed_host() {
    case "$1" in
        "https://${REPO_HOST}" | "https://${REPO_HOST}/"* | \
            "http://${REPO_HOST}" | "http://${REPO_HOST}/"*) return 0 ;;
    esac
    return 1
}

# Trust comment + signature fields, keyed on the URL: a file:// catalogue is built
# locally and carries no signature, so requiring one would fail a catalogue that is fine.
_conf_trust_comment() {
    if _conf_signed_host "$1"; then
        printf '%s\n%s\n%s\n' \
            '# Signed catalogue (issue #2675): the trust anchor is our own ECDSA key, whose' \
            "# fingerprint the boot rc.d hook installs; the fetch is plain HTTP because pkg's" \
            '# CA store is Netgate-pinned on pfSense Plus and unreachable from the GUI.'
    else
        printf '%s\n' '# Unsigned catalogue: this base is not the signed project host.'
    fi
}

_conf_signature_lines() {
    if _conf_signed_host "$1"; then
        printf '  signature_type: fingerprints,\n  fingerprints: "%s",' "${CONF_FINGERPRINT_DIR}"
    else
        printf '  signature_type: none,'
    fi
}

# Emit one repository of the conf. $1 = repo name, $2 = url.
_emit_repo() {
    cat <<EOF
$1: {
  url: "$2",
  mirror_type: none,
$(_conf_signature_lines "$2")
  priority: ${CONF_PRIORITY},
  enabled: yes
}
EOF
}

# Emit the canonical conf body. $1 = channel word, $2 = repo name, $3 = url,
# $4 = architecture (empty: no repository for it).
# Kept byte-identical to the *_print_conf generators (drift-pinned by tests).
_emit_conf() {
    _ec_channel="$1"
    _ec_repo="$2"
    _ec_url="$3"
    cat <<EOF
# Generated at boot by pfblockerng_repo_generate (ADR-39) — do not edit; re-run install.sh --channel ${_ec_channel} to change.
# pfBlockerNG (${_ec_channel} channel) — self-hosted pkg repository (ADR-17).
$(_conf_trust_comment "${_ec_url}")
# The catalogue for every CPU and the one for this box's (issue #4836): one holds the
# packages, the other is empty. The URLs are fully resolved for this box's edition/version
# (ADR-39); the boot rc.d hook updates them on a pfSense OS upgrade.
# priority ${CONF_PRIORITY} sits above the base Netgate \`pfSense\` repo so cross-repo
# resolution (pkg install/upgrade, GUI Install) selects the pfBlockerNG build.
EOF
    _emit_repo "${_ec_repo}" "${_ec_url}"
    [ -z "$4" ] || _emit_repo "${_ec_repo}-arch" "${_ec_url}/$4"
}

# Regenerate one conf IF it exists (orphan guard: an absent conf stays absent —
# we never create a channel the user didn't bootstrap).
# $1 = conf path, $2 = channel word (stable|testing|edge|nightly), $3 = repo name.
_regen_one() {
    _ro_conf="$1"
    _ro_channel="$2"
    _ro_repo="$3"
    [ -f "${_ro_conf}" ] || return 0
    # Base: an explicit PFB_BASE_URL wins (install.sh drives the hook with one
    # precisely to MOVE a box onto another base); otherwise it is read back out
    # of the conf, so a boot with no environment preserves it (issue #2459).
    if [ -n "${PFB_BASE_URL:-}" ]; then
        _ro_base="${PFB_BASE_URL%/}"
    else
        _ro_base="$(_base_from_conf "${_ro_conf}" "${_ro_channel}")"
        _ro_rc=$?
        if [ "${_ro_rc}" -eq 1 ]; then
            _ro_base="${PFB_FALLBACK_BASE_URL}"
        elif [ "${_ro_rc}" -ne 0 ]; then
            printf '[%s] WARNING: %s carries a url this hook did not write (expected <base>/%s/<varver>) — leaving it unchanged; re-run install.sh --channel %s to re-point it\n' \
                "${name}" "${_ro_conf}" "${_ro_channel}" "${_ro_channel}" >&2
            return 0
        fi
    fi
    _ro_catalog="$(_detect_catalog)" || {
        printf '[%s] WARNING: variant detection failed — leaving %s unchanged\n' \
            "${name}" "${_ro_conf}" >&2
        return 0
    }
    # No %/ here: a base derived from the conf is already bare, except for the
    # degenerate "file://" (a catalogue rooted at /), whose slash is load-bearing.
    _ro_url="${_ro_base}/${_ro_channel}/${_ro_catalog}"
    # Each writer stages in a file of its own: rc.start_packages can start an older
    # package's hook beside the restore script, and both rewrite this conf (#4586).
    # mktemp's name never ends in .conf, so pkg never reads a staged file. mktemp creates
    # it 0600; chmod =rw, with no who, gives it the mode the umask gives a new file.
    # It already exists, so >| writes into it even with set -C on.
    _ro_tmp="$(mktemp "${_ro_conf}.XXXXXX" 2>/dev/null)" || _ro_tmp=''
    _ro_ready=0
    if [ -n "${_ro_tmp}" ] && _emit_conf "${_ro_channel}" "${_ro_repo}" "${_ro_url}" "$(_detect_arch)" >| "${_ro_tmp}" 2>/dev/null \
        && chmod '=rw' "${_ro_tmp}" 2>/dev/null; then
        _ro_ready=1
        # Read the base again at publish. It can move while this file is staged,
        # and the conf then has to stay as it is (issue #4613).
        if [ -z "${PFB_BASE_URL:-}" ]; then
            _ro_now="$(_base_from_conf "${_ro_conf}" "${_ro_channel}")"
            _ro_now_rc=$?
            if [ "${_ro_now_rc}" -ne "${_ro_rc}" ] || { [ "${_ro_now_rc}" -eq 0 ] && [ "${_ro_now}" != "${_ro_base}" ]; }; then
                rm -f "${_ro_tmp}" 2>/dev/null
                printf '[%s] WARNING: %s base changed while it was rewritten — leaving it unchanged\n' \
                    "${name}" "${_ro_conf}" >&2
                return 0
            fi
        fi
        mv "${_ro_tmp}" "${_ro_conf}" 2>/dev/null || _ro_ready=0
    fi
    if [ "${_ro_ready}" -eq 1 ]; then
        printf '[%s] INFO: regenerated %s -> %s\n' "${name}" "${_ro_conf}" "${_ro_url}" >&2
        _REGEN_CATALOG="${_ro_catalog}"
        _REGEN_CHANNEL="${_ro_channel}"
    else
        [ -z "${_ro_tmp}" ] || rm -f "${_ro_tmp}" 2>/dev/null
        printf '[%s] WARNING: could not rewrite %s\n' "${name}" "${_ro_conf}" >&2
    fi
}

# The catalogue and channel this run regenerated (empty: none was).
_REGEN_CATALOG=''
_REGEN_CHANNEL=''

# Write this script's exact bytes to the restore copy, atomically: the copy may be
# running at that moment (rc.start_packages starts both), and a rename leaves the
# running shell on the file it opened.
_refresh_restore() {
    if cmp -s "${_pfb_self}" "${PFB_RESTORE_HOOK}" 2>/dev/null && [ -x "${PFB_RESTORE_HOOK}" ]; then
        return 0
    fi
    # A directory at the copy's name would take the file inside it (issue #4613).
    if [ -e "${PFB_RESTORE_HOOK}" ] && [ ! -f "${PFB_RESTORE_HOOK}" ]; then
        printf '[%s] WARNING: could not write the restore script %s\n' "${name}" "${PFB_RESTORE_HOOK}" >&2
        return 0
    fi
    _rr_dir="${PFB_RESTORE_HOOK%/*}"
    # Hidden and not ending in .sh, so rc.start_packages' *.sh never starts it.
    _rr_tmp="${_rr_dir}/.${PFB_RESTORE_HOOK##*/}.$$"
    if cp "${_pfb_self}" "${_rr_tmp}" 2>/dev/null \
        && chmod 755 "${_rr_tmp}" 2>/dev/null && mv -f "${_rr_tmp}" "${PFB_RESTORE_HOOK}" 2>/dev/null; then
        printf '[%s] INFO: wrote the restore script %s\n' "${name}" "${PFB_RESTORE_HOOK}" >&2
        return 0
    fi
    rm -f "${_rr_tmp}" 2>/dev/null
    printf '[%s] WARNING: could not write the restore script %s\n' "${name}" "${PFB_RESTORE_HOOK}" >&2
}

_restore_log() {
    printf '%s [%s] %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "${name}" "$*" >>"${PFB_REPAIR_LOG}" 2>/dev/null
}

# Bring the installed package back onto this box's catalogue. $1 = channel,
# $2 = the box's catalogue (<varver>). Runs in the background, so nothing here can
# hold up boot; every outcome is logged and every path returns 0.
RESTORE_PKG='pfSense-pkg-pfBlockerNG'
# One pkg command. _rp_out is stdout; stderr is already the repair log. A
# successful pkg still warns (an OS upgrade, another ABI). "both" keeps stderr
# in _rp_out too: only install reports a failed package script there (issue #4613).
_rp_pkg() {
    _rp_err=''
    _rp_keep=0
    if [ "$1" = 'both' ]; then
        _rp_keep=1
        shift
    fi
    if [ "${_rp_keep}" -eq 1 ]; then
        _rp_out="$("$@" 2>&1)"
        _rp_rc=$?
        _rp_err="${_rp_out}"
    else
        _rp_out="$("$@")"
        _rp_rc=$?
        # Non-zero with no stderr means nothing matched. Run it again to see
        # the message without mixing it into stdout (issue #4613).
        if [ "${_rp_rc}" -ne 0 ]; then
            _rp_err="$( { "$@" >/dev/null; } 2>&1 )"
        fi
    fi
    [ -z "${_rp_out}" ] || printf '%s\n' "${_rp_out}"
    return "${_rp_rc}"
}
_restore_package() {
    _rp_repo="pfblockerng-$1"
    _rp_catalog="$2"
    # The repositories the conf lists (issue #4836). Each gets a pkg call of its own:
    # pkg 1.x uses only the last of several -r.
    _rp_repos="${_rp_repo}"
    [ -z "$(_detect_arch)" ] || _rp_repos="${_rp_repos} ${_rp_repo}-arch"
    _rp_pkg "${PFB_PKG_BIN}" query '%R' "${RESTORE_PKG}"
    if [ "${_rp_rc}" -ne 0 ]; then
        # No stderr is pkg's way of saying nothing matched. A message is the
        # query itself failing, which must not be logged as "not installed".
        if [ -z "${_rp_err}" ]; then
            _restore_log "${RESTORE_PKG} is not installed — nothing to restore"
        else
            _restore_log "pkg query of the installed package failed — not restoring"
        fi
        return 0
    fi
    _rp_from="${_rp_out}"
    # pkg's name for a package added from a file, such as a branch build under test.
    if [ "${_rp_from}" = 'unknown-repository' ]; then
        _restore_log "${RESTORE_PKG} was added from a file, not a repository — leaving it"
        return 0
    fi
    _rp_pkg "${PFB_PKG_BIN}" query '%At %Av' "${RESTORE_PKG}"
    if [ "${_rp_rc}" -ne 0 ]; then
        if [ -n "${_rp_err}" ]; then
            _restore_log "pkg query of the build record failed — not restoring"
            return 0
        fi
        # Nothing matched: there is no build record.
        _rp_out=''
    fi
    _rp_built="$(printf '%s\n' "${_rp_out}" | sed -n 's/^pfb_build_record .*"route"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    # Nightly builds once per runtime tuple and serves that build to every catalogue
    # sharing it (issue #2926), so its route may name another catalogue: there the
    # repository alone decides.
    [ "$1" != 'nightly' ] || _rp_built=''
    # The route is "<channel>/<varver>"; only the catalogue half has to match. A
    # Stable release is copied unchanged into the Testing and Edge catalogues
    # (issue #2251), so its channel half names the slower channel. A build with no
    # record (an older or hand-built one) from our repository is left alone: the
    # repository is the only signal it carries.
    if [ "${_rp_from%-arch}" = "${_rp_repo}" ] && { [ -z "${_rp_built}" ] || [ "${_rp_built#*/}" = "${_rp_catalog}" ]; }; then
        _restore_log "${RESTORE_PKG} is installed from ${_rp_from} for ${_rp_catalog} — nothing to restore"
        return 0
    fi
    _restore_log "${RESTORE_PKG} is installed from ${_rp_from} (route ${_rp_built:-none}); this box's catalogue is ${_rp_catalog} in ${_rp_repo} — restoring"
    for _rp_r in ${_rp_repos}; do
        if ! "${PFB_TIMEOUT_BIN}" -k 10 300 "${PFB_PKG_BIN}" update -r "${_rp_r}"; then
            _restore_log "pkg update -r ${_rp_r} failed — not restoring"
            return 0
        fi
    done
    # Newest by pkg's comparator; catalogue order is not version order (#2393).
    # pkg exits 1 for an empty catalogue, and one of the two is empty by design: an
    # error there is logged, and the other one still counts (issue #4613). A
    # comparison that prints none of < = > does not install.
    _rp_versions=''
    _rp_unread=''
    for _rp_r in ${_rp_repos}; do
        _rp_pkg "${PFB_PKG_BIN}" rquery -r "${_rp_r}" '%v' "${RESTORE_PKG}"
        if [ "${_rp_rc}" -ne 0 ]; then
            if [ -n "${_rp_err}" ]; then
                _restore_log "pkg rquery -r ${_rp_r} failed"
                _rp_unread=1
            fi
            continue
        fi
        _rp_versions="${_rp_versions}
${_rp_out}"
    done
    _rp_offered=''
    for _rp_v in ${_rp_versions}; do
        if [ -z "${_rp_offered}" ]; then
            _rp_offered="${_rp_v}"
            continue
        fi
        _rp_pkg "${PFB_PKG_BIN}" version -t "${_rp_v}" "${_rp_offered}"
        case "${_rp_out}" in
            '<' | '=' | '>') ;;
            *)
                _restore_log "pkg version comparison failed — not restoring"
                return 0
                ;;
        esac
        [ "${_rp_out}" = '>' ] || continue
        _rp_offered="${_rp_v}"
    done
    if [ -z "${_rp_offered}" ]; then
        if [ -n "${_rp_unread}" ]; then
            _restore_log "pkg rquery of ${RESTORE_PKG} failed — not restoring"
        else
            _restore_log "${_rp_repo} offers no ${RESTORE_PKG} — not restoring"
        fi
        return 0
    fi
    # The package can be removed while the catalogue update runs. Look again
    # before installing; a failed look does not install either (issue #4613).
    _rp_pkg "${PFB_PKG_BIN}" query '%R' "${RESTORE_PKG}"
    if [ "${_rp_rc}" -ne 0 ]; then
        if [ -z "${_rp_err}" ]; then
            _restore_log "${RESTORE_PKG} is no longer installed — not restoring"
        else
            _restore_log "pkg query of the installed package failed — not restoring"
        fi
        return 0
    fi
    # The exact version our catalogue offers, and no -r: -r would confine the
    # dependencies to our repository too, where they are not (issue #3484). The
    # re-read below proves which repository the build came from. No timeout(1)
    # either: the post-install step starts pfBlockerNG's daemons, and FreeBSD's
    # timeout reaps and finally kills every descendant. pkg's own fetch timeout
    # still bounds a stalled download.
    # pkg can exit 0 after a package script failed. That line is not success.
    _rp_pkg both "${PFB_PKG_BIN}" install -y -f "${RESTORE_PKG}-${_rp_offered}"
    case "${_rp_out}" in
        *'pkg: '*' script failed'*) _rp_rc=1 ;;
    esac
    if [ "${_rp_rc}" -ne 0 ]; then
        _restore_log "pkg install -f ${RESTORE_PKG}-${_rp_offered} failed — not restored"
        return 0
    fi
    _rp_pkg "${PFB_PKG_BIN}" query '%R' "${RESTORE_PKG}"
    if [ "${_rp_rc}" -ne 0 ]; then
        _rp_now=''
    else
        _rp_now="${_rp_out}"
    fi
    if [ "${_rp_now%-arch}" = "${_rp_repo}" ]; then
        _restore_log "restored ${RESTORE_PKG}-${_rp_offered} from ${_rp_now}"
    else
        _restore_log "installed ${RESTORE_PKG}-${_rp_offered}, but it still reports repository ${_rp_now:-unknown}"
    fi
    return 0
}

# Start the restore in the background, at most once per boot (rc.start_packages
# also runs on later package restarts). Only a box with exactly one channel conf,
# freshly regenerated for this box, is restored: the repair must install from the
# box's own catalogue and from nowhere else.
_restore_spawn() {
    _rs_count=0
    _rs_channel=''
    [ ! -f "${PFB_STABLE_CONF}" ] || { _rs_count=$((_rs_count + 1)); _rs_channel='stable'; }
    [ ! -f "${PFB_TESTING_CONF}" ] || { _rs_count=$((_rs_count + 1)); _rs_channel='testing'; }
    [ ! -f "${PFB_EDGE_CONF}" ] || { _rs_count=$((_rs_count + 1)); _rs_channel='edge'; }
    [ ! -f "${PFB_NIGHTLY_CONF}" ] || { _rs_count=$((_rs_count + 1)); _rs_channel='nightly'; }
    mkdir -p "${PFB_REPAIR_LOG%/*}" 2>/dev/null
    if [ "${_rs_count}" -ne 1 ]; then
        _restore_log "${_rs_count} pfBlockerNG channel confs exist and a box subscribes to one — not restoring"
        return 0
    fi
    if [ -z "${_REGEN_CATALOG}" ] || [ "${_rs_channel}" != "${_REGEN_CHANNEL}" ]; then
        _restore_log "the ${_rs_channel} conf was not regenerated for this box — not restoring from it"
        return 0
    fi
    # Claim this boot only after the log opens. The open is in a subshell: a
    # failed redirection would otherwise end this shell, and boot must not fail.
    # A failed open leaves no marker, so a later start can still repair (issue #4613).
    if ! ( : >>"${PFB_REPAIR_LOG}" ) 2>/dev/null; then
        return 0
    fi
    # pfSense empties /var/run at every boot, so the marker's existence is the boot's
    # record; set -C creates it atomically, so of two runs only one goes on.
    if ! (set -C; true >"${PFB_REPAIR_MARKER}") 2>/dev/null; then
        [ -e "${PFB_REPAIR_MARKER}" ] ||
            _restore_log "could not record this boot in ${PFB_REPAIR_MARKER} — not restoring"
        return 0
    fi
    # exec, not a redirection on the call: the shell would keep saved copies of the
    # caller's descriptors open for the repair's whole run, and a caller reading this
    # script's output would wait for the repair after all.
    (
        exec </dev/null >>"${PFB_REPAIR_LOG}" 2>&1
        _restore_package "${_rs_channel}" "${_REGEN_CATALOG}"
    ) &
    # Tests only: wait for the repair to finish.
    [ "${PFB_REPAIR_WAIT:-0}" != 1 ] || wait
    return 0
}

# Regenerate each channel's conf independently (channel keyed by conf path). Only
# the channel(s) the box actually subscribed to are touched — _regen_one()'s
# orphan guard skips every absent conf, so a box on one channel stays on that one
# channel across a reboot (single-repository subscription, issue #2148).
pfblockerng_repo_generate_start() {
    # The owned hook keeps the restore copy current. At boot the copy, started by
    # rc.start_packages beside this one, owns the conf and the repair; a copy
    # created only now missed rc.start_packages' list, so it is run here instead.
    # With no copy at all, this script regenerates the conf itself, as it did
    # before the copy existed.
    if [ "${name}" = 'pfblockerng_repo_generate' ]; then
        _rs_listed=0
        [ ! -x "${PFB_RESTORE_HOOK}" ] || _rs_listed=1
        _refresh_restore
        if [ "${_pfb_verb}" = 'start' ] && [ -f "${PFB_RESTORE_HOOK}" ]; then
            # Off for the same words as rc.subr checkyesno. Unset stays YES.
            # Regenerate here, and do not start a repair (issue #4613).
            case "${pfblockerng_repo_restore_enable:-YES}" in
                [Nn][Oo] | [Ff][Aa][Ll][Ss][Ee] | [Oo][Ff][Ff] | 0) ;;
                *)
                    [ "${_rs_listed}" -eq 1 ] || sh "${PFB_RESTORE_HOOK}" start
                    return 0
                    ;;
            esac
        fi
    fi
    # The restore copy outlives the package: with no channel conf it touches nothing.
    if [ "${name}" = 'pfblockerng_repo_restore' ] && [ ! -f "${PFB_STABLE_CONF}" ] &&
        [ ! -f "${PFB_TESTING_CONF}" ] && [ ! -f "${PFB_EDGE_CONF}" ] && [ ! -f "${PFB_NIGHTLY_CONF}" ]; then
        return 0
    fi
    # FIRST, and a hard gate: a conf that requires a signature is useless without the
    # key that validates it, and a box that got one could no longer reach the repository
    # that would fix it. If the store cannot be written, every conf is left exactly as
    # it is -- whatever the box had kept working until now.
    if ! _write_fingerprint; then
        printf '[%s] WARNING: no trusted fingerprint installed — leaving every conf unchanged\n' \
            "${name}" >&2
        return 0
    fi
    _regen_one "${PFB_STABLE_CONF}"  'stable'  'pfblockerng-stable'
    _regen_one "${PFB_TESTING_CONF}" 'testing' 'pfblockerng-testing'
    _regen_one "${PFB_EDGE_CONF}"    'edge'    'pfblockerng-edge'
    _regen_one "${PFB_NIGHTLY_CONF}" 'nightly' 'pfblockerng-nightly'
    if [ "${name}" = 'pfblockerng_repo_restore' ] && [ "${_pfb_verb}" = 'start' ]; then
        _restore_spawn
    fi
    return 0
}

# Run as an rc.d service when rc.subr is present (the pfSense box); otherwise run
# the regeneration directly (off-box: install.sh's bootstrap + the shellspec
# suite, where /etc/rc.subr does not exist).
if [ -r /etc/rc.subr ]; then
    . /etc/rc.subr
    rcvar="${name}_enable"
    start_cmd="pfblockerng_repo_generate_start"
    stop_cmd=":"
    load_rc_config "${name}"
    : "${pfblockerng_repo_generate_enable:=YES}"
    : "${pfblockerng_repo_restore_enable:=YES}"
    run_rc_command "${_pfb_verb}"
else
    pfblockerng_repo_generate_start
fi
# Always exit 0 regardless of the above — never wedge boot.
exit 0
