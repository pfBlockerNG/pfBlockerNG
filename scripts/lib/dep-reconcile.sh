#!/bin/sh
# scripts/lib/dep-reconcile.sh — post-upgrade dependency reconcile decision
# logic (issue #1806 final step).
#
# Sourced by scripts/image-upgrade.sh once the box reports the NEW version, so a
# baked dependency the upgrade lost is reinstalled before the health
# gate/publish instead of shipping a broken image. Pure functions only — no ssh,
# no pkg(8), no side effects — so the plan is unit-testable without a live box;
# the actual `pkg install`/`pkg info -e` execution lives in image-upgrade.sh
# itself (live-proof-only).
#
# The image's needed/install/verify set is the port's RUN_DEPENDS (docs/misc/
# pfSense_versions.md "pfBlockerNG runtime dependencies"). None of them tracks
# the base Python any more (issue #4307), so the set is the same on every row.
#
# Packages the port no longer depends on (py<flavor>-sqlite3,
# py<flavor>-maxminddb, py<flavor>-charset-normalizer, issue #4307) are left
# installed: nothing here or in an upgrade removes them, because another
# installed package may still depend on one, and `pkg autoremove` already
# removes the ones nothing needs.
#
# POSIX sh; shellcheck clean; no bashisms.

# pfb_dep_core_pkgs — echo the RUN_DEPENDS package names, one per line, in the
# docs/misc/pfSense_versions.md table's order. This IS the image's full
# needed/install/verify set.
pfb_dep_core_pkgs() {
    printf '%s\n' \
        libmaxminddb \
        lighttpd \
        jq \
        rsync \
        grepcidr \
        iprange \
        gnugrep
}

# pfb_dep_missing INSTALLED — echo each pfb_dep_core_pkgs package that
# INSTALLED (newline-separated package names, e.g. `pkg query '%n'`) lacks.
pfb_dep_missing() {
    pfb_dep_core_pkgs | while IFS= read -r _dm_pkg; do
        printf '%s\n' "$1" | grep -qxF "$_dm_pkg" || printf '%s\n' "$_dm_pkg"
    done
}
