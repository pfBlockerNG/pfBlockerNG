#!/bin/sh
# install-from-repo.sh — install pfBlockerNG onto a FRESH pfSense straight from
# this repo's src/ (no Netgate pkg): sync the files, register the package from
# its GUI XML, and run its real install hooks so it is a functional, registered
# package. The image-refresh post-publish smoke runs it on a fresh overlay; the
# smoke fan-out installs the built .pkg through install-pkg.sh instead.
#
# The package identity is the canonical pfSense-pkg-pfBlockerNG (issue #2148:
# every channel publishes that one name and the channel comes from the installed
# repository, never from a name suffix; the -devel port is retired).
#
# It does NOT add feeds / addresses / whitelists / response modes — that is
# per-case config injection (ADR-04), done later by the test harness.
#
# The pfSense setup wizard is a GUI-only first-run prompt; the baked image is
# already a configured box (config.xml present), so there is nothing to skip
# here — the harness drives everything over SSH/CLI.
#
# Usage:
#   ./scripts/install-from-repo.sh <ssh-target> [options]
#
# Examples:
#   ./scripts/install-from-repo.sh root@127.0.0.1 --port 2222 --ssh-key ~/.ssh/smoke_key
#   ./scripts/install-from-repo.sh root@192.168.1.1
#
# Options:
#   --port N                 SSH port (default: 22; the smoke VM uses 2222)
#   --ssh-key PATH           SSH private key (default: ssh-agent / default keys)
#
# Run from the repository root.

set -e

REPO_ROOT="$(CDPATH='' cd "$(dirname "$0")/.." && pwd)"
PORT=22
SSH_KEY=""
SSH_TARGET=""

while [ $# -gt 0 ]; do
    case "$1" in
        --port)    PORT="${2?--port requires an argument}"; shift 2 ;;
        --ssh-key) SSH_KEY="${2?--ssh-key requires an argument}"; shift 2 ;;
        -*)        echo "Unknown option: $1" >&2; exit 1 ;;
        *)
            if [ -z "$SSH_TARGET" ]; then SSH_TARGET="$1"; else
                echo "Unexpected argument: $1" >&2; exit 1
            fi
            shift ;;
    esac
done

[ -n "$SSH_TARGET" ] || { echo "Usage: $0 <ssh-target> [--port N] [--ssh-key PATH]" >&2; exit 1; }

PKG_NAME="pfBlockerNG"
PORTNAME="pfSense-pkg-${PKG_NAME}"

# Build the remote-shell string (single arg for rsync -e) and an ssh wrapper.
RSH="ssh -p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
[ -n "$SSH_KEY" ] && RSH="$RSH -i $SSH_KEY"
ssh_t() {
    if [ -n "$SSH_KEY" ]; then
        ssh -i "$SSH_KEY" -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$SSH_TARGET" "$@"
    else
        ssh -p "$PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$SSH_TARGET" "$@"
    fi
}

echo "==> Installing pfBlockerNG onto $SSH_TARGET from repo"

# 0a) rsync — needed twice over: it is a pfBlockerNG RUN_DEPENDS (net/rsync, for
#     rsync-format feed lists) AND the transport for the overlay sync below; a
#     fresh pfSense ships none. Check-then-install (pfSense's pkg repo carries it).
#     Needs egress (open during the smoke spike / image build; the test job blocks
#     egress only AFTER install). Fatal if it can't be installed — nothing syncs.
if ! ssh_t 'command -v rsync >/dev/null 2>&1'; then
    echo "==> rsync missing on target — installing via pkg"
    ssh_t 'env ASSUME_ALWAYS_YES=yes pkg install -y rsync' \
        || { echo "Error: failed to install rsync on $SSH_TARGET" >&2; exit 1; }
fi

# 0b) Install the package's other RUN_DEPENDS — what `pkg install
#     pfSense-pkg-pfBlockerNG` pulls per the port Makefile — so the
#     installed package is actually functional (jq/grepcidr/iprange for the IP
#     path, libmaxminddb for GeoIP, lighttpd for the sinkhole webserver; rsync
#     is handled in 0a). Best-effort: a renamed/absent dep shouldn't block the
#     smoke install, so warn not abort.
echo "==> Installing pfBlockerNG runtime dependencies (mirrors port RUN_DEPENDS)"
ssh_t "env ASSUME_ALWAYS_YES=yes pkg install -y libmaxminddb gnugrep grepcidr iprange jq lighttpd" \
    || echo "WARN: some pfBlockerNG runtime deps failed to install (continuing)" >&2

# 1) Sync the package files. src/ mirrors the filesystem root, so src/usr/local/
#    maps to /usr/local/ (NOT src/usr/ -> /usr/local/, which would land under
#    /usr/local/local/). Matches the port's WRKSRC${PREFIX} -> ${PREFIX} install.
rsync -az -e "$RSH" \
    --exclude="*.pyc" --exclude="__pycache__/" \
    "${REPO_ROOT}/src/usr/local/" "${SSH_TARGET}:/usr/local/"
rsync -az -e "$RSH" \
    "${REPO_ROOT}/src/etc/" "${SSH_TARGET}:/etc/"

# info.xml with the package name AND version substituted (the port does both:
# %%PKGNAME%% in post-extract, %%PKGVERSION%% in do-install). %%PKGNAME%% is the
# SHORT name — the port substitutes ${PORTNAME:S/pfSense-pkg-//}, and pfSense
# looks the package up by that prefix-stripped name (get_package_id); the full
# name makes rc.packages abort (tests/smoke/test_install_hook.py). Derive the
# version from git (tags may be absent in a shallow CI checkout -> short hash;
# fall back to a dev marker).
PKGVERSION="$(git -C "$REPO_ROOT" describe --tags --always 2>/dev/null || echo '0.0.0-dev')"
# issue #3279 review: chmod restores mktemp's 0600 to the 0644 rsync -a
# expects; INT/TERM re-raise the conventional exit status instead of
# continuing past cleanup.
INFO_XML_TMP="$(mktemp)"
trap 'rm -f "$INFO_XML_TMP"' EXIT
trap 'rm -f "$INFO_XML_TMP"; trap - EXIT; exit 130' INT
trap 'rm -f "$INFO_XML_TMP"; trap - EXIT; exit 143' TERM
chmod 644 "$INFO_XML_TMP"
sed -e "s|%%PKGNAME%%|${PKG_NAME}|g" -e "s|%%PKGVERSION%%|${PKGVERSION}|g" \
    "${REPO_ROOT}/src/usr/local/share/pfSense-pkg-pfBlockerNG/info.xml" \
    > "${INFO_XML_TMP}"
ssh_t mkdir -p "/usr/local/share/${PORTNAME}"
rsync -az -e "$RSH" "${INFO_XML_TMP}" \
    "${SSH_TARGET}:/usr/local/share/${PORTNAME}/info.xml"

# 2) Run pfSense's package POST-INSTALL — the EXACT step `pkg` runs after
#    extracting files. The FreeBSD port's files/pkg-install.in does:
#        php -f /etc/rc.packages <PORTNAME> POST-INSTALL
#    and rc.packages registers the package from pfblockerng.xml, installs the
#    menu/services, and runs the package's custom_php_install_command, which
#    includes pfblockerng_install.inc. PORTNAME = pfSense-pkg-pfBlockerNG.
echo "==> Running package POST-INSTALL (registration + install hooks)"
ssh_t "/usr/local/bin/php -f /etc/rc.packages ${PORTNAME} POST-INSTALL"

# 3) Restart the services that load the new files (svc restart is a real
#    pfSense built-in; pfBlockerNG itself is driven via the php CLI, not pfSsh).
#    The restarts are async, so WAIT for Unbound to answer again before the
#    caller queries it — otherwise an unbound-control / dig races the reload.
echo "==> Restarting unbound + nginx"
ssh_t "pfSsh.php playback svc restart unbound"
echo "==> Waiting for Unbound to come back up"
i=0
until ssh_t '/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf status >/dev/null 2>&1'; do
    i=$((i + 1))
    if [ "$i" -ge 30 ]; then
        echo "Error: Unbound did not come back up after restart" >&2
        exit 1
    fi
    sleep 2
done
ssh_t "pfSsh.php playback svc restart nginx"

echo "==> Done. pfBlockerNG installed on $SSH_TARGET"
echo "    Next (harness, per case): inject feeds/addresses/whitelist via the"
echo "    config API, then: /usr/local/bin/php /usr/local/www/pfblockerng/pfblockerng.php update"
