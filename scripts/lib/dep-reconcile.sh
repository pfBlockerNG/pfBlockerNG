#!/bin/sh
# scripts/lib/dep-reconcile.sh — which packages a smoke image needs (issue #1806
# final step, issue #5370).
#
# Sourced by scripts/image-upgrade.sh once the box reports the NEW version, so a
# dependency the upgrade lost, or one the new version names differently (its PHP or
# Python moved), is installed before the health gate/publish instead of shipping a
# broken image. No ssh and no pkg(8) here: image-upgrade.sh runs those.
#
# No list is kept by hand. An image needs everything declared by every pfBlockerNG
# package still built for its pfSense version, resolved with that version's own PHP
# and Python from the version matrix, minus what that version's own row says
# pfBlockerNG ships itself (`extra_pkgs`: its pkg repository does not carry it).
#
# Extra installed packages are left alone: another package may still depend on one.
#
# Needs SCRIPT_DIR (the scripts/ directory), jq, git and python3.
# POSIX sh; shellcheck clean; no bashisms.

# _pfb_dep_row IMAGE_NAME FAMILY [LINE] — echo the matrix row of that image of
# pfSense FAMILY (a row without a name gets the default of image-refresh.yml);
# nothing when there is none, or when LINE no longer supports the version.
_pfb_dep_row() {
    # The reader looks for the matrix in the git checkout it is called from.
    _dr_matrix="$(cd "$SCRIPT_DIR" && sh ./read-version-matrix.sh ${3:+--line "$3"} --print-route)" || return 1
    printf '%s' "$_dr_matrix" | jq -c --arg image "$1" --arg family "$2" \
        '.[] | select(.pfsense_version == $family and
            (.image_name // (if .channel == "Plus" then "pfsense-plus" else "pfsense-ce" end)) == $image)'
}

# _pfb_dep_channel CHANNEL IMAGE_NAME FAMILY PORTS_DIR PHP PY — echo the `name origin`
# lines CHANNEL's package declares; nothing when its release line dropped FAMILY.
_pfb_dep_channel() {
    if [ "$1" = nightly ]; then
        _dc_line=devel
        _dc_source=--local-src
        _dc_dir="$SCRIPT_DIR/.."
    else
        _dc_source=--ports
        _dc_dir=$4
        # The recipe's version names the release line it is built from (3.3.x: release/3.3).
        sh "$SCRIPT_DIR/sparse-clone-ports.sh" https://github.com/pfBlockerNG/FreeBSD-ports \
            pfblockerng/use-github "$4" "$1" "$5" "$6" >&2 || return 1
        _dc_origin="$(python3 "$SCRIPT_DIR/build-pkg-portable.py" --print-port-origin --channel "$1")" || return 1
        _dc_line="$(sed -n 's/^PORTVERSION=[[:space:]]*\([0-9]*\.[0-9]*\)\..*/release\/\1/p' \
            "$4/$_dc_origin/Makefile")" || return 1
        [ -n "$_dc_line" ] || return 1
    fi
    _dc_row="$(_pfb_dep_row "$2" "$3" "$_dc_line")" || return 1
    [ -n "$_dc_row" ] || return 0
    python3 "$SCRIPT_DIR/build-pkg-portable.py" --print-deps --channel "$1" "$_dc_source" "$_dc_dir" \
        --php "$5" --py-flavor "$6"
}

# pfb_dep_needed IMAGE_NAME FAMILY PORTS_DIR — echo, sorted, the names of the packages that
# image (pfsense-ce, pfsense-plus) of pfSense FAMILY needs. PORTS_DIR: where to clone
# the ports recipes.
# Fails with nothing on stdout when any part of the answer cannot be read.
pfb_dep_needed() {
    _dn_row="$(_pfb_dep_row "$1" "$2")" || return 1
    [ -n "$_dn_row" ] || {
        printf 'no matrix row for the %s image of pfSense %s\n' "$1" "$2" >&2
        return 1
    }
    _dn_php="$(printf '%s' "$_dn_row" | jq -r .php_version)"
    _dn_py="$(printf '%s' "$_dn_row" | jq -r .py_flavor)"
    _dn_all=''
    for _dn_channel in stable testing edge nightly; do
        _dn_deps="$(_pfb_dep_channel "$_dn_channel" "$1" "$2" "$3" "$_dn_php" "$_dn_py")" || {
            printf 'cannot read the dependencies of the %s package\n' "$_dn_channel" >&2
            return 1
        }
        _dn_all="$_dn_all$_dn_deps
"
    done
    _dn_names="$(printf '%s' "$_dn_all" | jq -rRs --argjson row "$_dn_row" '
        split("\n")[] | select(. != "") | . as $line | split(" ")
        | if length == 2 then . else error("not a name and an origin: " + $line) end
        | select(.[1] | IN($row.extra_pkgs[]?) | not) | .[0]')" || return 1
    [ -n "$_dn_names" ] || {
        printf 'no package declares a dependency for pfSense %s (PHP %s, %s)\n' "$2" "$_dn_php" "$_dn_py" >&2
        return 1
    }
    printf '%s\n' "$_dn_names" | LC_ALL=C sort -u
}

# pfb_dep_missing NEEDED INSTALLED — echo each package name of NEEDED that INSTALLED
# lacks (both newline-separated names, e.g. `pkg query '%n'`).
pfb_dep_missing() {
    printf '%s\n' "$1" | while IFS= read -r _dm_pkg; do
        printf '%s\n' "$2" | grep -qxF -- "$_dm_pkg" || printf '%s\n' "$_dm_pkg"
    done
}
