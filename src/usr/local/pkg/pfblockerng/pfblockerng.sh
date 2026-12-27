#!/bin/sh
# pfBlockerNG Shell Function Script - By BBcan177@gmail.com - 04-12-14
# Copyright (c) 2015-2023 BBcan177@gmail.com
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License Version 2 as
# published by the Free Software Foundation.  You may not use, modify or
# distribute this program under any other version of the GNU General
# Public License.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.


# Create a private per-run temp directory and define the temp file paths beneath
# it. Using mktemp(1) instead of a low-entropy PRNG (jot) closes the predictable
# /tmp-path TOCTOU/symlink hole for this root-run script (issue #30). exitnow()
# removes the whole directory on exit.
pfb_make_tmpdir() {
	tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/pfb.XXXXXXXX")" || exit 1
	tempfile="${tmpdir}/pfbtemp1"
	tempfile2="${tmpdir}/pfbtemp2"
	dupfile="${tmpdir}/pfbtemp3"
	dedupfile="${tmpdir}/pfbtemp4"
	addfile="${tmpdir}/pfbtemp5"
	matchfile="${tmpdir}/pfbtemp7"
	tempmatchfile="${tmpdir}/pfbtemp8"
	# XLSX extraction scratch dir (issue #714) -- was a fixed /tmp/xlsx/ path
	# (mkdir guarded only by "[ ! -d ]", which follows symlinks): a predictable
	# world-writable location TOCTOU/symlink-attackable by another local user
	# against this root-run script. Folding it under the private 0700 mktemp
	# dir closes that hole the same way issue #30 closed it for the other temp
	# files above.
	tmpxlsx="${tmpdir}/xlsx/"
}

# issue #3167: mktemp only for verbs that use tempfile/tmpdir.
pfb_ensure_tmpdir() {
	[ -n "${pfb_tmpdir_ready:-}" ] && return 0
	pfb_make_tmpdir
	# The archive time limit ends a stalled run with SIGTERM, which would
	# otherwise skip exitnow() and leave the directory and its extraction behind. A
	# KILL after the limit's grace cannot be caught.
	trap 'exitnow 129' HUP
	trap 'exitnow 130' INT
	trap 'exitnow 143' TERM
	mkdir "${tmpxlsx}"
	pfb_tmpdir_ready=1
}

# issue #3167/#3144: config.xml grep + df only for aliastables().
pfb_ensure_mfs() {
	[ -n "${pfb_mfs_ready:-}" ] && return 0
	case "${PFB_USE_MFS_TMPVAR:-}" in
	0|1) USE_MFS_TMPVAR="${PFB_USE_MFS_TMPVAR}" ;;
	'') USE_MFS_TMPVAR="$(/usr/bin/grep -c use_mfs_tmpvar /cf/conf/config.xml)" ;;
	*) USE_MFS_TMPVAR=0 ;;
	esac
	DISK_NAME="$(/bin/df /var/db/rrd | /usr/bin/tail -1 | /usr/bin/awk '{print $1;}')"
	DISK_TYPE="$(/usr/bin/basename "${DISK_NAME}" | /usr/bin/cut -c1-2)"
	pfb_mfs_ready=1
}

# issue #2851: normalize a STORED nested-pass timeout into the seconds the re-entry seam
# may use. Accepts whole seconds inside the same 60..7200 window pfblockerng.inc's
# pfb_reentry_timeout() accepts, and resolves everything else -- absent, empty,
# non-numeric, signed, padded, zero, negative, out-of-range, 64-bit-overflowing -- to the
# same finite 1800-second default, so a stored value can neither weaken the bound nor
# leave timeout(1) an empty duration (issue #2488's degradation class). Defined above the
# init block on purpose: sh executes top to bottom, and the init block below calls this.
# `test -ge/-le` compares DECIMAL (POSIX), so a hand-edited '0060' is sixty seconds here
# exactly as in PHP; arithmetic expansion would have read it as octal forty-eight.
pfb_reentry_timeout() {
	_pfbrt=1800
	case "${1:-}" in
	''|*[!0-9]*) : ;;
	*)	if [ "${1}" -ge 60 ] 2>/dev/null && [ "${1}" -le 7200 ] 2>/dev/null; then
			_pfbrt="${1}"
		fi
		;;
	esac
	printf '%s\n' "${_pfbrt}"
}

# read_xml_tag.sh's xmllint --xpath appends one separator newline. Keep all reader bytes
# visible, strip that one terminator, and preserve embedded or additional newlines so the
# strict resolver still rejects them.
pfb_reentry_timeout_from_reader() {
	_pfbrt_raw="$("$@"; printf x)"
	_pfbrt_raw="${_pfbrt_raw%x}"
	case "${_pfbrt_raw}" in
	*'
')	_pfbrt_raw="${_pfbrt_raw%?}" ;;
	esac
	pfb_reentry_timeout "${_pfbrt_raw}"
	unset _pfbrt_raw
}

# Top-level initialisation. Guarded so the script can be sourced for unit tests
# (PFB_SOURCED=1) to exercise the functions below in isolation without running
# any of this; the executable path runs it because PFB_SOURCED is unset. The
# function definitions further down are always defined on source.
if [ -z "${PFB_SOURCED:-}" ]; then
	now=$(/bin/date +%Y-%m-%d' '%T)	# ISO-8601 (unambiguous; matches the PHP pfb_logger timestamps)

	# Application Locations
	pathgrepcidr="/usr/local/bin/grepcidr"
	pathaggregate="/usr/local/bin/iprange"
	pathgeoip="/usr/local/bin/mmdblookup"
	pathhost=/usr/bin/host
	pathtimeout=/usr/bin/timeout
	pathtar=/usr/bin/tar
	pathpfctl=/sbin/pfctl
	pathphp=/usr/local/bin/php
	# issue #2016: the nested re-entry target and its budget (seconds). pfb_reentry()
	# floors an empty/non-numeric/zero value to its own default, so a degraded value can
	# never restore an unbounded wait.
	pathpfbphp=/usr/local/www/pfblockerng/pfblockerng.php
	# issue #2851: the operator's budget (General -> Advanced, 'Database download timeout'),
	# normalized to the accepted window here -- the boundary where the stored value enters
	# this process -- exactly as pfb_reentry_budget() normalizes it in PHP.
	# issue #3140: PHP exports PFB_REENTRY_TIMEOUT per sync pass; prefer it and pay the
	# read_xml_tag.sh exec only when unset (boot-time and hand-run invocations).
	pfbreentrytimeout="$(pfb_reentry_timeout "${PFB_REENTRY_TIMEOUT:-$(pfb_reentry_timeout_from_reader /usr/local/sbin/read_xml_tag.sh string installedpackages/pfblockerng/config/pfb_reentry_timeout)}")"

	# Script Arguments
	alias="${2}"
	max="${3}"
	dedup="${4}"
	cc="$(echo "${5}" | sed 's/,/, /g')"
	ccwhite="$(echo "${6}" | tr '[:upper:]' '[:lower:]')"
	ccblack="$(echo "${7}" | tr '[:upper:]' '[:lower:]')"
	etblock="$(echo "${8}" | sed 's/,/, /g')"
	etmatch="$(echo "${9}" | sed 's/,/, /g')"
	etscope="${10:-shared}"

	# File Locations
	# #468: extension-less BASES -- pfb_archive_{compress,extract} append .zst; extract
	# also reads the .old a failed save leaves and the .bz2 of an older version.
	aliasarchive="/usr/local/etc/aliastables.tar"
	# DNSBL python-integration cache (#468). SEPARATE base from the IP aliastables
	# archive above -- different lifecycle (DNSBL changes, not IP-rule changes).
	dnsblarchive="/usr/local/etc/pfb_dnsbl_cache.tar"
	pathgeoipdat="/usr/local/share/GeoIP/GeoLite2-Country.mmdb"
	pathasndat="/usr/local/share/GeoIP/asn.mmdb"
	# issue #5634: the last first-use IPinfo download try; iptoasn() tries at most once an hour.
	pathasnretry="/var/db/pfblockerng/asn.retry"
	pathasncsv="/usr/local/share/GeoIP/asn.csv"
	pathasntable="/usr/local/www/pfblockerng/pfblockerng_asn.txt"
	pfbsuppression=/var/db/pfblockerng/pfbsuppression.txt
	# ADR-06: pfbdnsblsuppression / pfbalexa (legacy TOP1M whitelist) removed
	# (only used by the dropped dnsbl_scrub build-time whitelist/TOP1M removal;
	# now applied at query time).
	masterfile=/var/db/pfblockerng/masterfile
	mastercat=/var/db/pfblockerng/mastercat
	# The Deny Custom Lists, one name per line, "<name> resolved" for one with Enable Domain/AS (written
	# by each update). pMAX/dMAX give a /24 to a feed, else to a resolved list, else to a typed one, and
	# the rows of the later kinds stay in their list: Suppression never takes a typed row out of a typed one.
	# De-Duplication never drops a row of a list named here.
	pfbcustomlists=/var/db/pfblockerng/pfb_recompute_custom.lists
	# Member lists of the two families. reputation_pmax and closingprocess read each list's scope from them.
	# A missing file, or a line with no scope, is both. pfb_recompute uses its own member-list argument.
	pfbmemberlists="/var/db/pfblockerng/pfb_recompute_v4.members /var/db/pfblockerng/pfb_recompute_v6.members"
	# issue #1084: pristine post-preprocessing feed snapshots (recompute memberlist inputs).
	pfbsnap=/var/db/pfblockerng/snapshot/
	geoiplog=/var/log/pfblockerng/geoip.log
	errorlog=/var/log/pfblockerng/error.log
	extraslog=/var/log/pfblockerng/extras.log

	# Folder Locations
	etdir=/var/db/pfblockerng/ET
	pfbdb=/var/db/pfblockerng/
	pfbdeny=/var/db/pfblockerng/deny/
	pfborig=/var/db/pfblockerng/original/
	pfbmatch=/var/db/pfblockerng/match/
	# issue #1250: machine-generated match artifacts, kept out of pfbmatch so a
	# user-chosen Match-list header can never collide with them.
	pfbmatchgen=/var/db/pfblockerng/match/generated/
	pfbpermit=/var/db/pfblockerng/permit/
	pfbnative=/var/db/pfblockerng/native/
	pfsensealias=/var/db/aliastables/
	pfbdomain=/var/db/pfblockerng/dnsbl/
	pfbdomainorig=/var/db/pfblockerng/dnsblorig/

	# issue #1250: repeat offenders in the selected/exempt (ccwhite=match)
	# countries, consolidated into one file
	matchexemptfile=pfB_Match_Exempt_v4.txt

	# ADR-06: domainmaster / dnsbl_tld_remove / dnsbl_python_{data,zone,count} removed
	# along with dnsbl_scrub + domaintldpy (the dropped build-time DNSBL passes).

	# issue #3140: prefer the placeholder PHP exports per sync pass; the reader stays
	# the fallback when the environment is unset.
	ip_placeholder="${PFB_IP_PLACEHOLDER:-$(/usr/local/sbin/read_xml_tag.sh string installedpackages/pfblockerngipsettings/config/ip_placeholder)}"
	if [ -z "${ip_placeholder}" ]; then
		ip_placeholder=127.1.7.7
	fi
	ip_placeholder2="$(echo "${ip_placeholder}" | sed 's/\./\\\./g')"
	ip_placeholder3="$(echo "${ip_placeholder}" | cut -d '.' -f 1-3)"


	if [ ! -d "${pfbdb}" ]; then mkdir "${pfbdb}"; fi
	if [ ! -d "${pfsensealias}" ]; then mkdir "${pfsensealias}"; fi
	if [ ! -d "${pfbmatch}" ]; then mkdir "${pfbmatch}"; fi
	if [ ! -d "${pfbmatchgen}" ]; then mkdir "${pfbmatchgen}"; fi
	if [ ! -d "${pfbsnap}" ]; then mkdir "${pfbsnap}"; fi
	if [ ! -d "${etdir}" ]; then mkdir "${etdir}"; fi

	if [ ! -f "${masterfile}" ]; then touch "${masterfile}"; fi
	if [ ! -f "${mastercat}" ]; then touch "${mastercat}"; fi
fi


# Remove the private per-run temp directory before exiting (issue #30).
exitnow() {
	rc="${1:-0}"
	if [ -n "${tmpdir:-}" ]; then
		rm -rf "${tmpdir}"
	fi
	exit "${rc}"
}


# Token-shape guards for feed-derived list data spliced into `grep` patterns (anchored
# octet-prefix matches like `^10\.0\.0\.`). Previously only the literal dot was escaped, so
# any other regex metacharacter stayed live -- yielding an over-broad/incorrect match or an
# expensive pattern. Each guard passes only when the token is built solely from its allowed
# characters (digits, dots, and -- for CIDR -- a slash); a failing token is dropped by its
# caller (`continue`), never matched. Reject '' explicitly: `case ''` would match
# `*[!set]*`'s negation as "no disallowed char present" and pass.

# An octet prefix: one or more dot-separated decimal octets, digits and dots
# only (e.g. '10' or '10.0.0'). No anchors, no slash.
pfb_is_octet_prefix() {
	case "${1}" in
		''|*[!0-9.]*) return 1 ;;
		*) return 0 ;;
	esac
}

# A CIDR token: digits/dots, then EXACTLY one '/', then a non-empty numeric mask
# (e.g. '10.0.0.1/32'). suppress() (ADR-53) uses this to pre-filter the
# suppression list -- always mask-annotated (pfblockerng_ip.php's validation)
# -- before it reaches iprange: a bare IP, an empty mask ('10.0.0.1/'), or a
# double slash ('10.0.0.1//32') is rejected here and skipped.
pfb_is_cidr_token() {
	case "${1}" in
		''|*[!0-9./]*|*/*/*|/*|*/) return 1 ;;
	esac
	[ "${1#*/}" = "${1}" ] && return 1   # must contain a slash
	case "${1##*/}" in
		''|*[!0-9]*) return 1 ;;          # mask must be non-empty digits
	esac
	return 0
}

# An IPv4 host-OR-CIDR token: either a bare host (digits/dots only, e.g.
# '203.0.113.5') or a CIDR (digits/dots, EXACTLY one '/', non-empty numeric
# mask, e.g. '10.9.8.0/24'). Unlike pfb_is_cidr_token (which REQUIRES the
# mask), member/deny-list lines are a mix of bare hosts and CIDRs. suppress()
# (ADR-53) uses this to pre-filter the deny member file before it reaches
# iprange: iprange treats anything of the wrong shape as a HOSTNAME and
# DNS-resolves it (rc=0, no opt-out flag) rather than rejecting it.
pfb_is_ip_or_cidr_token() {
	case "${1}" in
		''|*[!0-9./]*|*/*/*|/*|*/) return 1 ;;
	esac
	case "${1}" in
		*/*)
			case "${1##*/}" in
				''|*[!0-9]*) return 1 ;;  # mask must be non-empty digits
			esac
			;;
	esac
	return 0
}

# Escape every '.' in $1 for use as a literal in a grep BRE, and emit the result
# anchored at line start ('^'). The caller MUST validate the token shape first
# (pfb_is_octet_prefix) so only digits/dots reach here; this then yields an exact
# '^10\.0\.0\.'-style prefix pattern with no live regex metacharacter.
pfb_anchor_octet_pattern() {
	printf '^%s' "${1}" | sed 's/\./\\./g'
}

# Pass only the rows of stdin that lie inside the /24 they are written under: a host or a /24../32.
# A wider row ('10.20.0.0/16') only starts there: a /24 step counts it toward its limit but never
# replaces it. The mask is the field after the row's first '/'.
pfb_slash24_members() {
	awk -F '/' 'NF < 2 || $2 + 0 >= 24'
}

# List the '*.orig' files in directory $1 oldest-first, one line per file:
# "<YYYY-MM-DD> <HH:MM><TAB><name>" (path stripped, '.orig' removed). ISO-8601 date
# (unambiguous, sorts lexically) replacing the old locale-dependent "<Mon> <Day>" form.
# mtime comes from stat(1) and is formatted by date(1); both flag-differ between BSD and
# GNU, so detect once via `stat --version` (GNU-only) and branch.
pfb_list_orig_by_mtime() {
	if stat --version >/dev/null 2>&1; then _gnu=1; else _gnu=0; fi
	for _f in "${1}"*.orig; do
		[ -e "${_f}" ] || continue
		if [ "${_gnu}" -eq 1 ]; then
			_m="$(stat -c '%Y' "${_f}" 2>/dev/null)"
		else
			_m="$(stat -f '%m' "${_f}" 2>/dev/null)"
		fi
		[ -n "${_m}" ] || continue
		printf '%s\t%s\n' "${_m}" "${_f}"
	done | LC_ALL=C sort -n | while IFS="$(printf '\t')" read -r _m _f; do
		_name="$(printf '%s' "${_f}" | sed -e 's#.*/##' -e 's/\.orig$//')"
		if [ "${_gnu:-0}" -eq 1 ]; then
			_ts="$(LC_ALL=C date -d "@${_m}" '+%Y-%m-%d %H:%M' 2>/dev/null)"
		else
			_ts="$(LC_ALL=C date -r "${_m}" '+%Y-%m-%d %H:%M' 2>/dev/null)"
		fi
		printf '%s\t%s\n' "${_ts}" "${_name}"
	done
}


# --- Shared MFS-restore archive helpers (#468) --------------------------------
# Both the IP aliastables archive and the DNSBL cache archive are zstd-compressed
# (.tar.zst). zstd ships OOTB on pfSense-CE, decompresses far faster than bzip2,
# and bsdtar (-P) auto-detects the format on extract, so a legacy .tar.bz2 from a
# prior install still restores. Single source of truth for compress/extract so the
# two callers stay identical.

# The last good archive stays for a restore (issue #4949), but under a name that says it is out of
# date: the next pass and the rc stop save again only while there is no .zst and no .bz2.
# Args: <base>.
pfb_archive_retire() {
	for _last in "$1.bz2" "$1.zst"; do
		[ ! -f "${_last}" ] || mv -f "${_last}" "$1.old"
	done
}

# Compress <files...> into "<base>.zst".
# The helper owns the extension + compressor; callers pass the extension-less <base>.
# On a verified write, retire the older "<base>.bz2" and "<base>.old".
# Args: <base> <files...>. Returns non-zero on failure, with the last good archive kept as "<base>.old".
pfb_archive_compress() {
	_base="$1"
	shift
	# tar compresses, so its exit status covers the whole archive (a `tar | zstd` pipe hides it, issue
	# #713 bug 7) and no uncompressed copy needs room on the disk. The temp file is next to "${_base}"
	# so that the "mv" is atomic.
	if _tmp="$(mktemp "${_base}.XXXXXX")" \
		&& "${pathtar}" -Pcf "${_tmp}" --zstd "$@" \
		&& zstd -tq "${_tmp}" 2>/dev/null \
		&& mv -f "${_tmp}" "${_base}.zst"; then
		rm -f "${_base}.bz2" "${_base}.old"
		return 0
	fi
	[ -z "${_tmp}" ] || rm -f "${_tmp}"
	pfb_archive_retire "${_base}"
	return 1
}

# Extract the newest archive of <base>: ".zst", an older version's ".bz2", or the ".old" a failed save left. No reload.
# Args: <base>.
pfb_archive_extract() {
	_base="$1"
	# bsdtar -P auto-detects the compression (zstd or bzip2); no zstd binary needed.
	for _ext in zst bz2 old; do
		[ -f "${_base}.${_ext}" ] || continue
		cd / && "${pathtar}" -Pxf "${_base}.${_ext}"
		return
	done
}


# Function to restore IP aliastables and DNSBL database from archive on reboot. ( Ramdisk installations only )
aliastables() {
	pfb_ensure_mfs
	if [ "${USE_MFS_TMPVAR}" -gt 0 ] || [ "${DISK_TYPE}" = 'md' ]; then
		# With DNSBL and pfB-DNS off this is the only step that prepares the folder at boot.
		dnsbl_cache own
		pfb_archive_extract "${aliasarchive}"
	fi
}


# DNSBL python-integration cache (#468). On a RAM-disk /var (use_mfs_tmpvar) the chroot is
# wiped on reboot, so DNSBL comes up dead; this keeps it alive across reboot with file ops
# only, kept separate from the IP aliastables flow above (different lifecycles). The folder
# is root:unbound mode 1775. The two hooks and an empty _include.inc stay root's.
# The files PHP writes for the module are root's too, group unbound.
# own = the folder, then the two hooks (a RAM-disk boot; teardown does this before it removes
# the rest); stage = own, then the SHIPPED set from /usr/local (the DNSBL pass and restore,
# never save); teardown = own, then remove the other shipped files (DNSBL and pfB-DNS off);
# remove = every shipped file (the package goes), and _include.inc stays;
# mounts = the folder, and in it the folders the mounts go on (only right before PHP mounts; stage makes the missing ones);
# save = archive the GENERATED set plus exact TOP1M detector sidecars, with the caller holding
# the publication lock; restore = boot earlyshellcmd, untar the cached files THEN stage.
# Naming contract: a new generated file MUST keep the
# pfb_unbound*/pfb_py_* prefix; a new shipped file goes in PFB_PY_SHIPPED (the port's plist
# is GENERATED from the stagedir, so packaging needs nothing) -- dnsbl_psl rides
# PFB_PY_SHIPPED with the same source/chroot basename like every other entry; no
# NAME-MAPPED shipped file (source basename != chroot basename) remains (issue #1541
# retired the last one, dnsbl_tld). Order matters: a module goes
# BEFORE the file that imports it, so a
# load racing the staging loop never sees the importer without its dependency.
dnsbl_cache() {
	# Overridable for unit tests; default to the live locations.
	pfbchroot="${pfbchroot:-/var/unbound}"
	pfbpkgdir="${pfbpkgdir:-/usr/local/pkg/pfblockerng}"
	pfbdb="${pfbdb:-/var/db/pfblockerng}"
	dnsblarchive="${dnsblarchive:-/usr/local/etc/pfb_dnsbl_cache.tar}"
	pathtar="${pathtar:-/usr/bin/tar}"
	errorlog="${errorlog:-/var/log/pfblockerng/error.log}"

	# The shipped (static) DNSBL Python files + their launcher -- the ONE definition of the set.
	PFB_PY_SHIPPED='dnsbl_psl pfb_dnsbl_regex_rules.py pfb_unbound.py pfb_unbound_include.inc pfb_py_hsts.txt pfb_python.sh pfb_upstream_observer.py pfb_upstream_observer_include.inc'
	# Names that stay while DNSBL and pfB-DNS are off: pfSense loads the hook of the script the Resolver names.
	PFB_PY_HOOKS='pfb_unbound_include.inc pfb_upstream_observer_include.inc'
	# The files PHP writes for the module.
	PFB_PY_DATA='pfb_unbound.ini pfb_py_whitelist.txt pfb_py_vip pfb_py_sources.json pfb_py_ss.txt pfb_py_top1m.txt pfb_py_reload pfb_py_control'

	# FreeBSD's mv -h does not follow a link to a folder. GNU's -T (the tests) does not either.
	if stat --version >/dev/null 2>&1; then
		_mvopt=-fT
	else
		_mvopt=-fh
	fi
	# FreeBSD's rm -x does not go into a mount, and fails when it meets one. GNU's has no -x.
	_rmopt=-rf
	if rm -fx 2>/dev/null; then
		_rmopt=-rfx
	fi
	# FreeBSD's stat takes a format with -f, GNU's with -c. GNU's -f fails here.
	_statopt=-c
	if stat -f %d . >/dev/null 2>&1; then
		_statopt=-f
	fi

	# Whether something is mounted at $1: its device is not the one of the folder it is in. 2: stat cannot tell.
	dnsbl_cache_mounted() {
		_dev="$(stat "${_statopt}" %d "${1}" 2>/dev/null)"
		_in="$(stat "${_statopt}" %d "${1%/*}/." 2>/dev/null)"
		if [ -z "${_dev}" ] || [ -z "${_in}" ]; then
			return 2
		fi
		[ "${_dev}" != "${_in}" ]
	}

	# Remove $1 with all that is in it, but nothing through a mount. rm -x would go into one at $1 itself.
	dnsbl_cache_remove() {
		if dnsbl_cache_mounted "${1}"; then
			dnsbl_cache_log "${1} was not removed, because something is mounted there"
			return 1
		fi
		rm "${_rmopt}" "${1}"
	}

	# Rename the file $1, a name mktemp made, to $2. FreeBSD's mv puts it into a folder at $2, also with -h, and reports
	# success. It is moved back then, and this fails.
	dnsbl_cache_move() {
		mv "${_mvopt}" "${1}" "${2}" || return 1
		if [ ! -f "${2}" ] || [ -L "${2}" ]; then
			mv "${_mvopt}" "${2}/${1##*/}" "${1}" || rm -f "${2}/${1##*/}"
			return 1
		fi
	}

	# Put a copy of $1 at $2, written as a whole: root's file, mode 0644, or 0755 when $1 is executable.
	# When $3 is data the copy is group unbound, mode 0640, before it is renamed. A failure removes the copy.
	# A folder at $2 is moved aside, and back when the copy does not get the name.
	# A leading dot keeps a leftover out of a pfb_unbound* or pfb_py_* save.
	dnsbl_cache_put() {
		_new="$(mktemp "${2%/*}/.${2##*/}.XXXXXX")" || return
		_mode=0644
		if [ -x "${1}" ]; then
			_mode=0755
		fi
		if [ "${3:-}" = data ]; then
			_mode=0640
		fi
		if cat "${1}" > "${_new}" && chmod "${_mode}" "${_new}" && { [ "${3:-}" != data ] || chgrp unbound "${_new}"; }; then
			_aside=''
			if [ -d "${2}" ] && [ ! -L "${2}" ]; then
				_aside="$(mktemp -d "${2%/*}/.${2##*/}.XXXXXX")" && mv "${2}" "${_aside}/${_aside##*/}"
			fi
			if dnsbl_cache_move "${_new}" "${2}"; then
				[ -z "${_aside}" ] || dnsbl_cache_remove "${_aside}"
				return 0
			fi
			if [ -n "${_aside}" ]; then
				mv "${_mvopt}" "${_aside}/${_aside##*/}" "${2}"
				rmdir "${_aside}"
			fi
		fi
		rm -f "${_new}"
		return 1
	}

	# Whether $1 is a regular file of root's, under that one name.
	dnsbl_cache_roots() {
		[ -n "$(find "${1}" -prune -type f -links 1 -user "${pfbowner:-0}" 2>/dev/null)" ]
	}

	# A regular file of this user with one name stays. Any other regular file with one name is copied to a new one.
	# It is moved to a new folder first and checked there. The rest is dropped, and pfSense writes it again.
	dnsbl_cache_regular() {
		if { [ ! -e "$1" ] && [ ! -L "$1" ]; } || dnsbl_cache_roots "$1"; then
			return 0
		fi
		_hold="$(mktemp -d "${pfbchroot}/.XXXXXX")" || return 1
		_base="${_hold##*/}"
		if ! mv "$1" "${_hold}/${_base}"; then
			dnsbl_cache_remove "${_hold}"
			return 1
		fi
		if [ -n "$(find "${_hold}/${_base}" -prune -type f -links 1 2>/dev/null)" ]; then
			if ! chmod a-x "${_hold}/${_base}" || ! dnsbl_cache_put "${_hold}/${_base}" "$1"; then
				if ! dnsbl_cache_move "${_hold}/${_base}" "$1"; then
					return 1
				fi
				dnsbl_cache_remove "${_hold}"
				return 1
			fi
		else
			_drop=1
		fi
		dnsbl_cache_remove "${_hold}"
	}

	# A file of root's with one name stays. A file of unbound's, or of root's that others or the group can read, is copied.
	# The name stays in use while it is copied. Anything else at the name is removed.
	dnsbl_cache_data() {
		if { [ ! -e "$1" ] && [ ! -L "$1" ]; } || dnsbl_cache_roots "$1"; then
			return 0
		fi
		_hold="$(mktemp -d "${pfbchroot}/.XXXXXX")" || return 1
		_base="${1##*/}"
		_status=0
		if ! ln -P "$1" "${_hold}/${_base}"; then
			if [ -d "$1" ] && [ ! -L "$1" ]; then
				dnsbl_cache_remove "$1" || _status=1
			else
				_status=1
			fi
		else
			_kept="$(find "${_hold}/${_base}" -prune -type f -user "${pfbunbound:-unbound}" 2>/dev/null)" || _kept=''
			if [ -z "${_kept}" ]; then
				_kept="$(find "${_hold}/${_base}" -prune -type f -user "${pfbowner:-0}" \( -perm -0004 -o \( -group "${pfbgroup:-unbound}" -perm -0040 \) \) 2>/dev/null)" || _kept=''
			fi
			if [ -n "${_kept}" ]; then
				dnsbl_cache_put "${_hold}/${_base}" "$1" data || _status=1
			else
				dnsbl_cache_remove "$1" || _status=1
			fi
		fi
		dnsbl_cache_remove "${_hold}" || _status=1
		return "${_status}"
	}

	# The folder is root:unbound mode 1775.
	dnsbl_cache_root() {
		_rc=0
		mkdir -p "${pfbchroot}" || _rc=1
		chown -f root:unbound "${pfbchroot}" || true
		chmod 1775 "${pfbchroot}" || _rc=1
		return "${_rc}"
	}

	# unbound.conf, its includes and an empty _include.inc stay root's.
	# A missing include other than dhcpleases_entries.conf, a dropped file, or a missing or empty unbound.conf leaves
	# the file pfSense writes again. Includes are made empty after that, the four only when it worked. leases/ is 0755 for this user.
	dnsbl_cache_own() {
		_failed=0
		_drop=''
		dnsbl_cache_root || _failed=1
		for _n in unbound.conf access_lists.conf host_entries.conf dhcpleases_entries.conf domainoverrides.conf remotecontrol.conf; do
			dnsbl_cache_regular "${pfbchroot}/${_n}" || _failed=1
		done
		for _n in access_lists.conf host_entries.conf domainoverrides.conf remotecontrol.conf; do
			[ -e "${pfbchroot}/${_n}" ] || [ -L "${pfbchroot}/${_n}" ] || _drop=1
		done
		_f="${pfbchroot}/unbound.conf"
		_ok=1
		if [ -n "${_drop}" ] || [ ! -s "${_f}" ]; then
			if _src="$(mktemp "${pfbchroot}/.unbound.conf.XXXXXX")" &&
				printf '%s\n' '# pfSense writes this file. Unbound does not start with it until then.' \
					"include: ${pfbpkgdir}/unbound.conf.not-written" > "${_src}" &&
				dnsbl_cache_put "${_src}" "${_f}"; then
				rm -f "${_src}"
			else
				_failed=1
				_ok=0
				[ -z "${_src}" ] || rm -f "${_src}"
			fi
		fi
		for _n in access_lists.conf host_entries.conf dhcpleases_entries.conf domainoverrides.conf remotecontrol.conf; do
			_f="${pfbchroot}/${_n}"
			if [ ! -e "${_f}" ] && [ ! -L "${_f}" ] && { [ "${_ok}" = 1 ] || [ "${_n}" = dhcpleases_entries.conf ]; }; then
				dnsbl_cache_put /dev/null "${_f}" || _failed=1
			fi
		done
		# pfSense runs this when the Resolver names no script. It is root's, and empty.
		_f="${pfbchroot}/_include.inc"
		if ! dnsbl_cache_roots "${_f}" || [ -s "${_f}" ]; then
			dnsbl_cache_put /dev/null "${_f}" || _failed=1
		fi
		_f="${pfbchroot}/leases"
		if [ -z "$(find "${_f}" -prune -type d -user "${pfbowner:-0}" 2>/dev/null)" ]; then
			dnsbl_cache_remove "${_f}"
			if ! mkdir "${_f}"; then
				_failed=1
				_f=''
			fi
		fi
		if [ -n "${_f}" ] && ! dnsbl_cache_mounted "${_f}"; then
			chown -hf root:unbound "${_f}" || true
			chmod 0755 "${_f}" || _failed=1
		fi
		for _n in ${PFB_PY_DATA}; do
			dnsbl_cache_data "${pfbchroot}/${_n}" || _failed=1
		done
		return "${_failed}"
	}

	# Copy the named shipped files from /usr/local. One that is not in the package directory is the DNS proxy's
	# (dns_proxy/): it lands flat in the chroot. A file of root's that already matches is left in place.
	dnsbl_cache_stage_files() {
		_sf=0
		for _f in "$@"; do
			_src="${pfbpkgdir}/${_f}"
			[ -f "${_src}" ] || _src="${pfbpkgdir}/dns_proxy/${_f}"
			if [ -f "${_src}" ] && ! { dnsbl_cache_roots "${pfbchroot}/${_f}" && cmp -s "${_src}" "${pfbchroot}/${_f}"; }; then
				dnsbl_cache_put "${_src}" "${pfbchroot}/${_f}" || _sf=1
			fi
		done
		return "${_sf}"
	}

	# Whether $1 is a real folder of root's that nobody else can write to.
	dnsbl_cache_closed() {
		[ -n "$(find "${1}" -prune -type d -user "${pfbowner:-0}" ! -perm -0020 ! -perm -0002 2>/dev/null)" ]
	}

	# Make $1, a path in the folder, a real folder of root's. A folder is taken over where it is, never moved or removed:
	# a mount can be below it. A mounted one is the host's, with all that is in it. Anything else gives way to a new folder.
	dnsbl_cache_folder() {
		_p="${pfbchroot}/${1}"
		if [ -d "${_p}" ] && [ ! -L "${_p}" ]; then
			if dnsbl_cache_mounted "${_p}"; then
				_not="${1}"
				return 0
			elif [ "$?" != 1 ]; then
				return 1
			fi
			if dnsbl_cache_closed "${_p}"; then
				return 0
			fi
			_real="$(cd "${pfbchroot}" && pwd -P)/${1}"
			# From inside the folder, so that nothing else gets the owner or the mode.
			( cd "${_p}" && [ "$(pwd -P)" = "${_real}" ] && chown "${pfbowner:-0}" . && chmod 0755 . ) && dnsbl_cache_closed "${_p}"
			return
		fi
		if [ ! -e "${_p}" ] && [ ! -L "${_p}" ]; then
			mkdir -m 0755 "${_p}"
			return
		fi
		_hold="$(mktemp -d "${pfbchroot}/.XXXXXX")" || return 1
		if mv "${_p}" "${_hold}/old"; then
			if mkdir -m 0755 "${_p}"; then
				rm -f "${_hold}/old"
				rmdir "${_hold}"
				dnsbl_cache_log "${_p} was no folder and is one now. The DNS Resolver uses it from its next start"
				return 0
			fi
			mv "${_mvopt}" "${_hold}/old" "${_p}"
		fi
		rmdir "${_hold}"
		return 1
	}

	# The folders the nullfs and devfs mounts go on, parents first. Nothing is done below one that is mounted or that failed.
	# With $1 = stage a link or a file stays at the names the Resolver does not start without: it may use a mount behind it, and
	# only an Update that mounts right after "mounts" can replace it.
	dnsbl_cache_mounts() {
		_status=0
		_not=''
		for _n in usr usr/local usr/local/bin usr/local/lib usr/local/share usr/local/share/GeoIP var var/log var/log/pfblockerng lib dev; do
			case "${_n}" in "${_not:-/}"/*) continue ;; esac
			case "${1:-}:${_n}" in
				stage:usr|stage:usr/local|stage:usr/local/bin|stage:usr/local/lib|stage:lib)
					_p="${pfbchroot}/${_n}"
					if [ -L "${_p}" ] || { [ -e "${_p}" ] && [ ! -d "${_p}" ]; }; then
						_status=1
						_not="${_n}"
						dnsbl_cache_log "${_p} is no folder. It stays until an Update mounts the folders of the DNS Resolver again"
						continue
					fi
					;;
			esac
			if ! dnsbl_cache_folder "${_n}"; then
				_status=1
				dnsbl_cache_log "${_p} could not be made a folder of root's for the mounts of the DNS Resolver"
				_not="${_n}"
			fi
		done
		return "${_status}"
	}

	dnsbl_cache_stage() {
		dnsbl_cache_own
		_failed="$?"
		dnsbl_cache_mounts stage || _failed=1
		# Basename list, split on spaces the same way the teardown loop is.
		# shellcheck disable=SC2086
		dnsbl_cache_stage_files ${PFB_PY_SHIPPED} || _failed=1
		return "${_failed}"
	}

	# The folder, then the two hooks. own stops here; teardown removes every other shipped file after.
	dnsbl_cache_own_hooks() {
		dnsbl_cache_own
		_failed="$?"
		# Basename list, split on spaces the same way the teardown loop is.
		# shellcheck disable=SC2086
		dnsbl_cache_stage_files ${PFB_PY_HOOKS} || _failed=1
		return "${_failed}"
	}

	# Whether the archive takes $1: a regular file with one name, or a folder of root's with what is in it.
	dnsbl_cache_saves() {
		[ -n "$(find "${1}" -prune \( -type f -links 1 -o -type d -user "${pfbowner:-0}" \) 2>/dev/null)" ]
	}

	# At the boot of a RAM disk nothing has made the log folder yet. This is the one pfb_log_folder_reset() accepts.
	dnsbl_cache_log() {
		_logs="${errorlog%/*}"
		if [ ! -e "${_logs}" ] && [ ! -L "${_logs}" ]; then
			mkdir -m 0755 "${_logs}"
		fi
		echo "${1}" | tee -a "${errorlog}"
	}

	# $1 is in use and cannot be saved: no new archive, and the next pass tries again.
	dnsbl_cache_unsaved() {
		pfb_archive_retire "${dnsblarchive}"
		dnsbl_cache_log "The DNSBL archive for the RAM disk was not written: ${1} is in use and cannot be saved"
	}

	# Whether the manifest names something in the folder $1.
	dnsbl_cache_used() {
		case "${1}" in *[!A-Za-z0-9._-]*) return 1 ;; esac
		grep -qF -e "\"${1}/" -e "\"${1}\\/" "${pfbchroot}/pfb_py_sources.json" 2>/dev/null
	}

	# $1.. names to keep. The loop is the one removal of the shipped set.
	dnsbl_cache_teardown() {
		for _f in ${PFB_PY_SHIPPED}; do
			_keep=''
			for _k in "$@"; do
				if [ "${_f}" = "${_k}" ]; then
					_keep=1
					break
				fi
			done
			if [ -z "${_keep}" ]; then
				rm -f "${pfbchroot}/${_f}"
			fi
		done
	}

	case "${1}" in
		stage)
			dnsbl_cache_stage
			;;
		mounts)
			_failed=0
			dnsbl_cache_root || _failed=1
			dnsbl_cache_mounts || _failed=1
			return "${_failed}"
			;;
		own)
			dnsbl_cache_own_hooks
			;;
		teardown)
			dnsbl_cache_own_hooks
			_rc="$?"
			# Basename list, split on spaces the same way the teardown loop is.
			# shellcheck disable=SC2086
			dnsbl_cache_teardown ${PFB_PY_HOOKS}
			return "${_rc}"
			;;
		remove)
			dnsbl_cache_teardown
			;;
		save)
			# Archive the generated chroot set plus exact TOP1M detector sidecars,
			# EXCLUDING shipped files (PFB_PY_SHIPPED) -- those are re-staged from
			# /usr/local on restore, so archiving them would reinstate stale code (e.g.
			# pfb_py_hsts.txt matches the pfb_py_* glob but is shipped, not generated).
			# The module loads no list when one the manifest names is missing. So without something in use there
			# is no new archive: the last one stays as .old, and the status is 1. Anything else that is no plain file is left out.
			for _n in ${PFB_PY_DATA}; do
				_g="${pfbchroot}/${_n}"
				[ -e "${_g}" ] || [ -L "${_g}" ] || continue
				dnsbl_cache_data "${_g}"
				if ! dnsbl_cache_saves "${_g}"; then
					dnsbl_cache_unsaved "${_g}"
					return 1
				fi
			done
			set --
			for _g in "${pfbchroot}"/pfb_unbound* "${pfbchroot}"/pfb_py_*; do
				[ -e "${_g}" ] || [ -L "${_g}" ] || continue
				_skip=''
				case "${_g}" in
					"${pfbchroot}"/pfb_py_raw.stage.*|"${pfbchroot}"/pfb_py_sources.lock) _skip=1 ;;
				esac
				for _s in ${PFB_PY_SHIPPED}; do
					[ "${_g}" = "${pfbchroot}/${_s}" ] && _skip=1 && break
				done
				[ -z "${_skip}" ] || continue
				if dnsbl_cache_saves "${_g}"; then
					set -- "$@" "${_g}"
				elif dnsbl_cache_used "${_g##*/}"; then
					dnsbl_cache_unsaved "${_g}"
					return 1
				fi
			done
			# issue #1542: preserve only the TOP1M detector baseline sidecars;
			# transient and unrelated /var/db/pfblockerng files stay out.
			_top1m_base="${pfbdb%/}/top-1m.csv.zip"
			for _s in orig xxhash128 md5 source orig.etag orig.lastmod; do
				_f="${_top1m_base}.${_s}"
				[ -f "${_f}" ] && dnsbl_cache_saves "${_f}" && set -- "$@" "${_f}"
			done
			if [ "$#" -gt 0 ]; then
				# The helper appends .zst to the base.
				pfb_archive_compress "${dnsblarchive}" "$@"
			fi
			;;
		restore)
			_restored=0
			pfb_archive_extract "${dnsblarchive}" || _restored=1
			# A count of this user is removed, also with a second name. The module writes a new one.
			if [ -n "$(find "${pfbchroot}/pfb_py_count" -prune -user "${pfbowner:-0}" 2>/dev/null)" ]; then
				rm -f "${pfbchroot}/pfb_py_count"
			fi
			dnsbl_cache_stage || _restored=1
			if [ "${_restored}" != 0 ]; then
				dnsbl_cache_log 'Not all DNSBL files could be restored to the RAM disk'
			fi
			return "${_restored}"
			;;
	esac
}


# Function to write IP Placeholder IP to 'empty' final blocklist files.
emptyfiles() {
	# find hands each name to the writer as one argument: a deny file name holding spaces or
	# glob characters is never split or expanded. -type f skips links, so nothing is written
	# through one.
	find "${pfbdeny%/}" -maxdepth 1 -type f -name '*.txt' ! -name '.*' -size 0 \
		-exec sh -c 'p="$1"; shift; for f; do printf "%s\n" "${p}" > "${f}"; done' sh "${ip_placeholder}" {} + 2>/dev/null
	return 0
}


# True when $1 holds the placeholder emptyfiles() writes, and nothing else.
pfb_holds_placeholder() { # $1 file
	printf '%s\n' "${ip_placeholder}" | cmp -s - "$1"
}


# Function to remove lists from masterfiles and delete associated files.
remove() {
	echo; echo

	# Self-defence: a path separator or traversal sequence in the alias must
	# never reach the "rm -f ...${header}*" globs below. Reject it at entry so
	# the script does not rely solely on the PHP caller having sanitised it.
	case "${alias}" in
		*/*|*..*)
			echo "Invalid alias [ ${alias} ], *aborting remove*"
			return 1
			;;
	esac

	for i in ${cc}; do
		header="${i%*,}"

		# Same guard for each per-entry header before it builds an rm glob.
		case "${header}" in
			*/*|*..*)
				echo "Invalid header [ ${header} ], *skipping*"
				continue
				;;
		esac

		if [ -n "${header}" ]; then
			# Make sure that alias exists in masterfile before removal.
			query="${header} "
			masterchk="$(grep -m1 "${query}" "${masterfile}")"

			if [ -n "${masterchk}" ]; then
				# Grep header with a trailing space character. Anchored (^) so a
				# shorter alias that is a SUFFIX of another (e.g. "Ads_v4" inside
				# "BadAds_v4") doesn't over-match and strip a sibling's masterfile
				# row -- masterfile rows always start with the alias at column 0.
				grep "^${header}[[:space:]]" "${masterfile}" > "${tempfile}"
				# #713: gate the publish on awk's own exit status (awk has no "empty
				# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
				# can't truncate masterfile via an unconditional mv.
				awk 'FNR==NR{a[$0];next}!($0 in a)' "${tempfile}" "${masterfile}" > "${tempfile2}" && mv -f "${tempfile2}" "${masterfile}"
			fi

			rm -f "${pfborig}${header}"*; rm -f "${pfbdeny}${header}"*; rm -f "${pfbmatch}${header}"*
			rm -f "${pfbpermit}${header}"*; rm -f "${pfbnative}${header}"*
			echo "The Following List has been REMOVED [ ${header} ]"
		fi
	done
	cut -d ' ' -f2 "${masterfile}" > "${mastercat}"

	# Delete masterfiles if they are empty
	if [ ! -s "${masterfile}" ]; then
		rm -f "${masterfile}"; rm -f "${mastercat}"
	fi
}


# Function to remove IPs if exists over 253 IPs in a range and replace with a single /24 block. (excl. '0' & '255')
process255() {
	# issue #1172: rc-checked truncate-create (see pfb_recompute()'s 'true >'
	# rationale) -- abort before the #713 publish gate instead of falling through.
	if ! true > "${dedupfile}"; then
		log="process255 [ ${alias} ]: cannot create [ ${dedupfile} ]; aborting."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	data255="$(cut -d '.' -f 1-3 "${pfbdeny}${alias}.txt" | awk '{a[$0]++}END{for(i in a){if(a[i] > 253){print i}}}')"

	if [ -n "${data255}" ]; then
		cp "${pfbdeny}${alias}.txt" "${tempfile}"

		# Iterate the octet prefixes safely (no IFS re-splitting) and validate each
		# to digits/dots before building the anchored '^10\.0\.0\.' grep pattern, so
		# a malformed token cannot reach grep as a live regex.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			ii="$(pfb_anchor_octet_pattern "${ip}.")"
			grep "${ii}" "${tempfile}" | pfb_slash24_members >> "${dedupfile}"
		done <<EOF
${data255}
EOF

		# #713: gate the publish on awk's own exit status (awk has no "empty
		# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
		# can't truncate the live deny list via a direct redirect; write to a
		# sibling temp and publish only on success.
		# An empty ${dedupfile} (wider rows only) must not empty the list: FNR==NR would hold for every row.
		[ ! -s "${dedupfile}" ] ||
			{ awk 'FNR==NR{a[$0];next}!($0 in a)' "${dedupfile}" "${tempfile}" > "${pfbdeny}${alias}.txt.tmp" && mv -f "${pfbdeny}${alias}.txt.tmp" "${pfbdeny}${alias}.txt"; }
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			echo "${ip}.0/24" >> "${pfbdeny}${alias}.txt"
		done <<EOF
${data255}
EOF
	fi
}

# Write what a command prints to a file: pfb_write_whole <file> <command> [argument ...]. Returns the command's status, or
# 74 when the output could not be written in full. The output goes through cat, which reports that: iprange ends with 0.
pfb_write_whole() {
	pww_file="${1}"; shift
	pww_rc="$({ { "$@"; echo "$?" >&3; } | cat > "${pww_file}" || echo 74 >&3; } 3>&1)"
	pww_rc="${pww_rc##*
}"
	pww_rc="${pww_rc:-74}"
	if [ "${pww_rc}" -eq 74 ]; then
		log="[ ${pww_file} ] could not be written in full. Is the disk full?"
		echo "${log}" | tee -a "${errorlog}"
	fi
	return "${pww_rc}"
}

# Process to remove suppressed entries. Set-subtracts every suppression entry
# from the deny member file via `iprange --except` (ADR-53): a single call
# performs exact CIDR set subtraction and publishes the minimal covering-CIDR
# remainder, so a suppressed host is carved out of ANY containing entry (not
# just the exact /24 the old grep -F explode required) -- with no per-hole
# dedup bookkeeping, since iprange subtracts every hole in one pass.
# $1 'typed': a typed Custom List. Its rows (${pfbsnap}<alias>.typed) stay in it whole, so only the rest of a
# /24 made of them is suppressed (issue #5746), and a suppressed one that went into another list's /24 comes back.
suppress() {
	suppresstyped=''
	if [ "${1:-}" = 'typed' ]; then
		suppresstyped="${pfbsnap}${alias}.typed"
		# A list an earlier version parsed has no .typed yet: its snapshot stands in, though a /24 of Max or
		# process255() in it then counts as typed. An empty .typed is a list whose rows were resolved, not typed.
		[ -e "${suppresstyped}" ] || suppresstyped="${pfbsnap}${alias}.snap"
		[ -e "${suppresstyped}" ] || return 0
	fi
	if [ ! -x "${pathaggregate}" ]; then
		log="Application [ iprange ] Not found. Cannot proceed."
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi

	if [ -e "${pfbsuppression}" ] && [ -s "${pfbsuppression}" ]; then
		data="$(LC_ALL=C sort -u "${pfbsuppression}")"

		if [ -n "${data}" ] && [ -n "${alias}" ]; then
			if [ "${alias}" = 'suppressheader' ]; then
				echo; echo '===[ Suppression Stats ]==================================='; echo
				printf "%-20s %-10s %-10s %-10s\n" 'List' 'Pre' 'Suppress' 'Master'
				echo '-----------------------------------------------------------'
				return
			fi

			pfbfolder="${max}/"

			if [ -n "${alias}" ]; then
				countg="$(grep -c ^ "${pfbfolder}${alias}.txt")"

				# Strict-shape pre-filter on EVERY input before it reaches iprange
				# (ADR-53 §1.2): a malformed token is NOT rejected by iprange -- it is
				# silently treated as a HOSTNAME and DNS-resolved (rc=0, no opt-out
				# flag), so anything not a bare IPv4 host or IPv4 CIDR must never
				# reach it. The suppression list is user free-text; the member file
				# is already-sanitised feed data, filtered again here as
				# defense-in-depth, not because it is expected to need it.
				if ! true > "${dupfile}"; then
					log=" Suppression ${alias}: cannot create [ ${dupfile} ]; aborting suppression pass, keeping unsuppressed list."
					echo "${log}" | tee -a "${errorlog}"
					return 1
				fi
				while IFS= read -r ip; do
					if pfb_is_cidr_token "${ip}"; then
						if ! echo "${ip}" >> "${dupfile}"; then
							log=" Suppression ${alias}: cannot write [ ${dupfile} ]; keeping previous list"
							echo "${log}" | tee -a "${errorlog}"
							return 1
						fi
					elif [ -n "${ip}" ]; then
						log=" Suppression ${alias}: dropping malformed suppression entry [ ${ip} ]"
						echo "${log}" | tee -a "${errorlog}"
					fi
				done <<EOF
${data}
EOF

				# Member-file pre-filter: ONE grep -E pass, not a pure-shell
				# `while read` loop over the whole deny member file -- measured
				# ~10s at 200k lines for the loop vs ~0.04s for grep (~250x), and
				# a single grep is also immune to the classic "last line dropped
				# when the file lacks a trailing newline" while-read trap. The
				# ERE reproduces pfb_is_ip_or_cidr_token() EXACTLY: digits/dots
				# only, at most one '/', a non-empty digits-only mask when
				# present, never a leading or trailing '/' -- do not tighten this
				# to a stricter dotted-quad pattern, the function itself is lax.
				pfb_write_whole "${dedupfile}" grep -E '^[0-9.]+(/[0-9]+)?$' "${pfbfolder}${alias}.txt"
				if [ "$?" -eq 74 ]; then
					log=" Suppression ${alias}: keeping previous list"
					echo "${log}" | tee -a "${errorlog}"
					return 1
				fi
				countd="$(grep -c ^ "${dedupfile}")"
				# The placeholder of an empty list is not a row beside the typed addresses it gets back.
				if [ -n "${suppresstyped}" ] && pfb_holds_placeholder "${dedupfile}"; then true > "${dedupfile}"; fi
				if [ "${countd}" -lt "${countg}" ]; then
					log=" Suppression ${alias}: dropped $((countg - countd)) malformed member-file line(s) before iprange"
					echo "${log}" | tee -a "${errorlog}"
				fi

				# iprange --except merges the files before it (ipset A, here the
				# member file) and removes every IP found in the files after it
				# (here the suppression file), printing the minimal covering-CIDR
				# remainder. rc=0 is success -- INCLUDING a legitimately-empty
				# result (everything suppressed; iprange has no grepcidr-style
				# "rc=1 = empty" quirk to special-case). Any other rc is a real
				# error (e.g. a missing/unloadable file): keep the previous list
				# intact and log, mirroring the #713 fail-safe pattern.
				pfb_write_whole "${tempfile2}" "${pathaggregate}" "${dedupfile}" --except "${dupfile}"
				irc=$?
				if [ "${irc}" -eq 0 ] && [ -n "${suppresstyped}" ]; then
					# The same filter for the typed rows. grep ends with 1 when it finds none, with 2 when it fails.
					{ pfb_write_whole "${tempfile}" grep -E '^[0-9.]+(/[0-9]+)?$' "${suppresstyped}" || [ "$?" -eq 1 ]; } &&
						pfb_write_whole "${tempfile}.back" "${pathaggregate}" "${tempfile}" --common "${dupfile}" &&
						pfb_write_whole "${tempfile}" "${pathaggregate}" "${tempfile2}" "${tempfile}.back" && mv -f "${tempfile}" "${tempfile2}"
					irc=$?
					# Nothing to take out or give back: the list keeps its file as it is, not regrouped.
					if [ "${irc}" -eq 0 ] && "${pathaggregate}" "${dedupfile}" | cmp -s - "${tempfile2}"; then
						cp -f "${pfbfolder}${alias}.txt" "${tempfile2}" || irc=1
					fi
				fi
				# issue #3158: identical remainder must not move mtime.
				# The temp folder may be on another disk, where mv removes the old list and then copies: copy first, then rename.
				if [ "${irc}" -eq 0 ] && ! cmp -s "${tempfile2}" "${pfbfolder}${alias}.txt"; then
					pfb_write_whole "${pfbfolder}${alias}.txt.tmp" cat "${tempfile2}" && mv -f "${pfbfolder}${alias}.txt.tmp" "${pfbfolder}${alias}.txt"
					irc=$?
				fi
				rm -f "${tempfile2}"
				if [ "${irc}" -ne 0 ]; then
					rm -f "${pfbfolder}${alias}.txt.tmp"
					log="iprange error (rc=${irc}) suppressing [ ${alias} ]; keeping previous list"
					echo "${log}" | tee -a "${errorlog}"
					return 1
				fi

				# Update masterfiles. Don't execute if duplication process is disabled
				if [ "${dedup}" = 'on' ]; then
					# Don't execute if alias doesn't exist in masterfile (a typed Custom List may get its first row here)
					lcheck="$(grep -m1 "${alias}" "${masterfile}")"

					if [ -n "${lcheck}" ] || [ -n "${suppresstyped}" ]; then
						# Replace masterfile with changes to list. The whole name is compared:
						# see remove()'s sibling grep for the suffix-over-match
						# rationale (issue #714).
						# #713: gate the publish on awk's own exit status (awk has no "empty
						# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
						# can't truncate masterfile via an unconditional mv.
						awk -v a="${alias}" '$1 "" != a ""' "${masterfile}" > "${tempfile2}" && mv -f "${tempfile2}" "${masterfile}"
						sed -e 's/^/'"$alias"' /' "${pfbfolder}${alias}.txt" >> "${masterfile}"
						cut -d ' ' -f2 "${masterfile}" > "${mastercat}"
					fi
				fi

				countk="$(grep -c ^ "${masterfile}")"
				countx="$(grep -c ^ "${pfbfolder}${alias}.txt")"
				printf "%-20s %-10s %-10s %-10s\n" "${alias}" "${countg}" "${countx}" "${countk}"
			fi
		fi
	fi
}


# Function to optimise CIDRs
cidr_aggregate() {
	if [ ! -x "${pathaggregate}" ]; then
		log="Application [ iprange ] Not found. Cannot proceed."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	if [ "${agg_folder}" = true ]; then
		# Use $3 folder path
		pfbfolder="${max}/"
	else
		pfbfolder="${pfbdeny}"
	fi

	counto="$(grep -c ^ "${pfbfolder}${alias}.txt")"
	# Written next to the list, so that the move is a rename whatever disk the temp folder is on.
	pfb_write_whole "${pfbfolder}${alias}.txt.tmp" "${pathaggregate}" "${pfbfolder}${alias}.txt" && mv -f "${pfbfolder}${alias}.txt.tmp" "${pfbfolder}${alias}.txt"
	irc=$?
	if [ "${irc}" -ne 0 ]; then
		rm -f "${pfbfolder}${alias}.txt.tmp"
		log="CIDR Aggregation [ ${alias} ]: iprange error (rc=${irc}); keeping previous list"
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	countf="$(grep -c ^ "${pfbfolder}${alias}.txt")"
	if [ "${counto}" != "${countf}" ]; then
		echo; echo '  Aggregation Stats:'
		echo '  ------------------'
		printf "%-10s %-10s \n" '  Original' 'Final'
		echo '  ------------------'
		printf "%-10s %-10s \n" "  ${counto}" "${countf}"
		echo '  ------------------'
	fi
}


# ADR-11: Union a set of already-effective member files into ONE deduped + CIDR-aggregated
# alias file, plus a never-empty '-f' consumer file. Type-AGNOSTIC (handed a plain list of
# member-file paths; per-type membership is decided in PHP by pfb_aggregate_member_list).
# Reuses the existing aggregation primitive (${pathaggregate} = iprange, set-exact: minimal
# CIDR cover equal to the union, never adds an address) -- NO new aggregation algorithm.
# Args: $2 family ('v4'|'v6', informational), $3 memberlist (member-file-list path), $4
# aggout (aggregate alias output), $5 consumerout (never-empty '-f' consumer output).
# mtime-gate: rebuild only when a listed member file is newer than the existing aggregate
# output; the consumer file must also already exist and be non-empty, else always rebuild.
pfb_aggregate() {
	agg_family="${2}"
	agg_memberlist="${3}"
	agg_out="${4}"
	agg_consumer="${5}"
	# CIDR Aggregation (the global enable_agg setting) state, passed by the PHP caller as
	# 'on'/'off'. When 'on', every member feed already ran through cidr_aggregate during
	# processing, so the members are individually CIDR-collapsed -- the union then needs only a
	# sort -u (the union's iprange would do marginal cross-member merges only). See the build
	# branch below.
	agg_collapsed="${6:-off}"

	# v4 aggregation CIDR-collapses the union through iprange (below) ONLY when CIDR Aggregation
	# is off (raw members); v6 never uses iprange (IPv4-only), and v4 with CIDR Aggregation on
	# skips it too -- so require iprange only for the v4 + agg-off case.
	if [ "${agg_family}" != 'v6' ] && [ "${agg_collapsed}" != 'on' ] && [ ! -x "${pathaggregate}" ]; then
		log="Application [ iprange ] Not found. Cannot proceed."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	if [ -z "${agg_memberlist}" ] || [ -z "${agg_out}" ] || [ -z "${agg_consumer}" ]; then
		log="aggregate [ ${agg_family} ]: missing memberlist/output path argument."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	if [ ! -f "${agg_memberlist}" ]; then
		log="aggregate [ ${agg_family} ]: member list [ ${agg_memberlist} ] not found."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	# Snapshot (beside the aggregate) of the member SET that produced the current ${agg_out}.
	# The gate must rebuild not only when a member is NEWER but also when the member set
	# CHANGED -- a feed removed/added, or the union emptied -- else a shrink would leave stale
	# content forever. PHP rewrites ${agg_memberlist} every pass (so its mtime is useless), so
	# we compare its CONTENT (the sorted member paths) against this snapshot.
	agg_setsnap="${agg_out}.members"

	# Skip the rebuild only when the aggregate + consumer already exist, the member set is
	# UNCHANGED since the last build, AND no listed member is newer than the aggregate output.
	if [ -f "${agg_out}" ] && [ -s "${agg_consumer}" ] && [ -f "${agg_setsnap}" ] && \
	   cmp -s "${agg_memberlist}" "${agg_setsnap}"; then
		agg_stale=''
		while IFS= read -r agg_member; do
			[ -z "${agg_member}" ] && continue
			# POSIX sh has no '-nt'; `find <member> -newer <out>` prints the member iff its
			# mtime is strictly newer than the aggregate output's.
			if [ -n "$(find "${agg_member}" -newer "${agg_out}" 2>/dev/null)" ]; then
				agg_stale=1
				break
			fi
		done < "${agg_memberlist}"
		if [ -z "${agg_stale}" ]; then
			echo "aggregate [ ${agg_family} ]: member set unchanged, no member newer than [ ${agg_out} ], skipping rebuild."
			return
		fi
	fi

	# Concatenate every existing member file, then dedup (sort -u) into the temp file.
	if ! true > "${tempfile}"; then
		log="aggregate [ ${agg_family} ]: cannot create [ ${tempfile} ]; failed; keeping existing."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	agg_rc=0
	while IFS= read -r agg_member; do
		[ -z "${agg_member}" ] && continue
		# issue #1263: awk 1 supplies a record terminator cat doesn't -- an
		# unterminated member no longer welds onto the next member's first line.
		[ ! -f "${agg_member}" ] || awk 1 "${agg_member}" >> "${tempfile}" || agg_rc=1
	done < "${agg_memberlist}"
	if [ "${agg_rc}" -ne 0 ] || ! LC_ALL=C sort -u "${tempfile}" > "${dedupfile}"; then
		log="aggregate [ ${agg_family} ]: union sort of [ ${tempfile} ] failed; keeping existing. Is the disk full?"
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	# CIDR-collapse the deduped union into a temp, then mv into place only on success -- so a
	# failure in ANY branch (iprange error, or a write/copy failure) cannot clobber a previously
	# valid aggregate (a direct '>' redirect would truncate ${agg_out} before the producer ran).
	# iprange is IPv4-ONLY: given IPv6 it truncates each address at the first ':' and reads the
	# leading hextet as a decimal, emitting bogus 0.0.x.y entries -- so ONLY v4 is passed through
	# it (mirroring the per-alias path, which gates cidr_aggregate to _v4 in pfblockerng.inc). For
	# v6 the deduped sort -u union IS the result: set-correct, just not minimal-CIDR-collapsed --
	# exactly how every individual v6 alias is already kept.
	#
	# v4 ALSO takes that sort -u path when CIDR Aggregation is on (agg_collapsed='on'): every
	# member already ran through cidr_aggregate, so the union's iprange would only do marginal
	# cross-member merges -- not worth a redundant pass over the whole (possibly huge) union. The
	# sort -u union is set-correct (the same addresses), just not cross-feed minimal-collapsed. With
	# CIDR Aggregation off the members are raw, so v4 still collapses the union through iprange.
	# An empty union writes an empty aggregate (the never-empty consumer placeholder is below).
	agg_tmp="${agg_out}.tmp"
	if [ ! -s "${dedupfile}" ]; then
		true > "${agg_tmp}"
	elif [ "${agg_family}" = 'v6' ] || [ "${agg_collapsed}" = 'on' ]; then
		cp -f "${dedupfile}" "${agg_tmp}"
	else
		pfb_write_whole "${agg_tmp}" "${pathaggregate}" "${dedupfile}"
	fi
	agg_rc="$?"
	if [ "${agg_rc}" -ne 0 ] || ! mv -f "${agg_tmp}" "${agg_out}"; then
		rm -f "${agg_tmp}"
		log="aggregate [ ${agg_family} ]: build of [ ${agg_out} ] failed; keeping existing."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	# Never-empty '-f' consumer file: mirror the aggregate, but substitute a single
	# '#'-comment placeholder line when the union is empty so a downstream '-f'
	# consumer (ADR-12) never trips empty-file validation.
	if [ -s "${agg_out}" ]; then
		cp -f "${agg_out}" "${agg_consumer}.tmp"
	else
		echo '#' > "${agg_consumer}.tmp"
	fi
	agg_rc="$?"
	if [ "${agg_rc}" -ne 0 ] || ! mv -f "${agg_consumer}.tmp" "${agg_consumer}"; then
		# Without the recorded member set the next pass builds both files again.
		rm -f "${agg_consumer}.tmp" "${agg_setsnap}"
		log="aggregate [ ${agg_family} ]: [ ${agg_consumer} ] could not be written in full. Is the disk full?"
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	# Record the member set that produced this aggregate so the NEXT pass's gate can detect a
	# membership change (shrink/grow/empty), not just a newer member. Only reached on a real
	# (re)build -- a skipped pass returns above, an iprange failure returns without touching it.
	cp -f "${agg_memberlist}" "${agg_setsnap}"

	aggin="$(grep -c ^ "${dedupfile}" 2>/dev/null)"
	aggfinal="$(grep -c ^ "${agg_out}" 2>/dev/null)"
	echo "aggregate [ ${agg_family} ]: union ${aggin} -> ${aggfinal} CIDRs -> ${agg_out}"
}


# issue #3606: grepcidr 2.0 ignores a row's /prefix, so only a fully covering row may prune it
# $1 patternfile  $2 inputfile  $3 outputfile; returns 0, else >=2 and no $3
pfb_cidr_dedup() {
	cdd_dir="${3}.cidr"
	rm -rf "${cdd_dir}"
	# no row wider than a host: the plain call already prunes only full containment
	if LC_ALL=C awk 'match($0, /\/[0-9]+/) && substr($0, RSTART + 1, RLENGTH - 1) + 0 < (index($0, ":") ? 128 : 32) { exit 1 }' "$2" \
		&& LC_ALL=C grep -q '[^[:space:]]' "$1"; then
		"${pathgrepcidr}" -vf "$1" "$2" > "$3"
		cdd_rc=$?
		[ "${cdd_rc}" -lt 2 ] && return 0
		rm -f "$3"
		return "${cdd_rc}"
	fi
	if ! mkdir "${cdd_dir}" || ! LC_ALL=C awk -v d="${cdd_dir}" '
		function fmax(s) { return index(s, ":") ? 128 : 32 }
		function bits(s, m,   b) {
			if (!match(s, /\/[0-9]+/)) return m
			b = substr(s, RSTART + 1, RLENGTH - 1) + 0
			return b < m ? b : m
		}
		FILENAME == ARGV[1] {
			sub(/\r$/, "")
			if (!NF) next
			m = fmax($0); q = bits($0, m)
			npat++; ntot[m]++; nq[m, q]++
			# a host-width bucket is never read: the host-width group always takes "all"
			if (q < m) print > (d "/p" m "_" q)
			next
		}
		{ m = fmax($0); g = m "_" bits($0, m); grp[g] = m; print > (d "/g" g) }
		END {
			for (g in grp) {
				m = grp[g]; p = substr(g, index(g, "_") + 1) + 0; use = 0; qs = ""
				for (q = 0; q <= p; q++) if ((m, q) in nq) { use += nq[m, q]; qs = qs " p" m "_" q }
				if (use == ntot[m] && npat) print g, "all"
				else if (!use) print g, "keep"
				else print g, "some" qs
			}
		}' "$1" "$2" > "${cdd_dir}/plan"; then
		rm -rf "${cdd_dir}" "$3"
		return 2
	fi
	cdd_rc=0
	while [ "${cdd_rc}" -lt 2 ] && read -r cdd_g cdd_mode cdd_qs; do
		case "${cdd_mode}" in
			keep) cat "${cdd_dir}/g${cdd_g}" || cdd_rc=2; continue ;;
			all) cdd_pat="$1" ;;
			*)
				cdd_pat="${cdd_dir}/u${cdd_g}"
				# shellcheck disable=SC2086 # bucket names (no spaces) split on purpose
				(cd "${cdd_dir}" && exec cat ${cdd_qs}) > "${cdd_pat}" || { cdd_rc=2; continue; }
				;;
		esac
		"${pathgrepcidr}" -vf "${cdd_pat}" "${cdd_dir}/g${cdd_g}"
		cdd_rc=$?
	done < "${cdd_dir}/plan" > "${cdd_dir}/kept"
	# grepcidr keeps an unterminated last line as it is; FNR > n marks that line
	if [ "${cdd_rc}" -lt 2 ]; then
		LC_ALL=C awk -v n="$(wc -l < "$2")" '
			FILENAME == ARGV[1] { k[$0]; next }
			$0 in k { printf "%s%s", $0, (FNR > n ? "" : "\n") }
		' "${cdd_dir}/kept" "$2" > "$3" || cdd_rc=2
	fi
	rm -rf "${cdd_dir}"
	[ "${cdd_rc}" -lt 2 ] && return 0
	rm -f "$3"
	return "${cdd_rc}"
}

# True when the member lists name more than one scope. A line with no second field is both.
# A missing file is read with getline and is not an error.
pfb_scopes_differ() {
	# shellcheck disable=SC2016
	awk -v files="$*" '
		BEGIN {
			n = split(files, a, " ")
			for (i = 1; i <= n; i++) {
				if (a[i] == "") continue
				while ((getline line < a[i]) > 0) {
					split(line, f, " ")
					sc = (f[2] == "") ? "both" : f[2]
					if (!(sc in seen)) { seen[sc] = 1; ns++ }
				}
				close(a[i])
			}
			exit (ns > 1 ? 0 : 1)
		}'
}

# covers(), load_scopes(), scope(), load_kinds()/kind(), and share24().
# Callers fill nm/kd/sc[1..n]. share24 writes dec[] (keep, drop, get) and stand[] (who a drop gives its rows to).
# One getter array: an earlier kind is a getter whose kind is lower.
# shellcheck disable=SC2016
pfb_scope_awk='
function covers(e, l) { return e == l || (e == "both" && (l == "in" || l == "out")) }
function scope(h) { return (h in scope_of && scope_of[h] != "") ? scope_of[h] : "both" }
function kind(h) { return (h in kind_of) ? kind_of[h] : 0 }
function load_scopes(files,    n, i, line, b, f) {
	n = split(files, _ls, " ")
	for (i = 1; i <= n; i++) {
		if (_ls[i] == "") continue
		while ((getline line < _ls[i]) > 0) {
			split(line, f, " ")
			b = f[1]
			sub(/.*\//, "", b)
			sub(/\..*/, "", b)
			if (b != "") scope_of[b] = (f[2] == "") ? "both" : f[2]
		}
		close(_ls[i])
	}
}
function load_kinds(file,    line, f) {
	if (file == "") return
	while ((getline line < file) > 0) {
		split(line, f, " ")
		if (f[1] != "") kind_of[f[1]] = (f[2] == "resolved") ? 1 : 2
	}
	close(file)
}
function share24(n,    i, k, g, ng, earlier, first, p) {
	ng = 0
	for (k = 0; k <= 2; k++) {
		for (i = 1; i <= n; i++) {
			if (kd[i] != k) continue
			earlier = 0
			first = ""
			for (g = 1; g <= ng; g++) {
				split(getter[g], p, SUBSEP)
				if (p[3] + 0 < k && covers(p[2], sc[i])) earlier = 1
				if (first == "" && covers(p[2], sc[i])) first = p[1]
			}
			if (earlier) { dec[i] = "keep"; continue }
			if (first == "") { dec[i] = "get"; getter[++ng] = nm[i] SUBSEP sc[i] SUBSEP k }
			else { dec[i] = "drop"; stand[i] = first }
		}
	}
}
'

# issue #1084: single-pass batch recompute -- cross-feed v4/v6-Deny dedup +
# v4 dMax/pMax reputation, replacing duplicate()/reputation_dmax()'s masterfile
# surgery and dmax/pmax's incremental per-file mutation for the CALLERS the
# .inc matrix (pfb_ip_recompute_matrix()) routes through it.
#
# Args (mirrors pfb_aggregate's memberlist-file convention):
#   $2 family      'v4' | 'v6' -- gates the reputation stage (v4-only) and
#                  selects which masterfile rows this pass owns (alias suffix
#                  "_${family}", e.g. "_v4"/"_v6").
#   $3 memberlist  Path to a file listing PRISTINE per-feed snapshot paths,
#                  one per line, in PRIORITY order (highest priority first).
#                  CONTRACT: a snapshot is whatever a per-feed file looked
#                  like right after preprocessing (post _255/_agg/_rep) --
#                  recompute never reads its own prior output. The alias is
#                  derived from the snapshot basename exactly as existing
#                  code derives a header from a file name: strip the
#                  directory, then strip from the first '.' onward (e.g.
#                  ".../FeedA_v4.orig" ->
#                  "FeedA_v4"). The memberlist MUST list every currently
#                  configured snapshot for THIS family -- an alias absent
#                  from the list is treated as removed: its masterfile rows
#                  and deny file are not carried forward by this pass (a
#                  feed removal or priority reorder is simply "recompute
#                  with the updated memberlist").
#   $4 countsfile  Output path for the per-alias row-count artifact ("alias
#                  count" lines, one per memberlist alias including 0),
#                  rendered at pass end by pfb_recompute_render_stats() as
#                  the per-feed update-log stats table (issue #1174).
#   $5 dedup       'on' | 'off'. 'on' runs the cumulative grepcidr
#                  containment prune (Stage A) and emits masterfile/
#                  mastercat; 'off' plain-copies every snapshot (overlaps
#                  across feeds are retained -- matches today's dedup-off
#                  double-counting in dMax/pMax) and skips masterfile.
#   $6 repmode     'off' | 'dmax' | 'pmax' -- v4-only; ignored for v6.
#   $7 max         dMax/pMax member-per-/24 threshold (repmode != 'off').
#   $8 cc          dMax only: comma-separated country-code list, matched
#                  against each offender /24's GeoIP country (below, $rec_cc).
#   $9 ccwhite     dMax only: 'match' | anything else.
#  $10 ccblack     dMax only: 'block' | 'match' | anything else.
#  $11 followup    the pMax value of the pMax follow-up that runs after this
#                  pass, '0' when none runs (pfb_ip_recompute_followup()).
#
# Pipeline (sequential, temp files, no pipes; LC_ALL=C inline per ADR-26):
#   A cumulative dedup -- for each snapshot in priority order: plain copy
#     when dedup=off OR that scope's pattern set is still empty; else
#     `pfb_cidr_dedup` against the set of its own scope (full containment
#     only, issue #3606; the #713 rc gate: rc>=2 aborts the WHOLE pass,
#     prior artifacts untouched). The set of scope S holds the kept rows of
#     lists that cover S (the same scope, or both covering in or out). A row
#     leaves a list only when one earlier list that covers it keeps the row.
#     Ownership follows loop order (memberlist priority). A Custom List (${pfbcustomlists})
#     keeps its whole snapshot; its de-duplicated rows go to
#     "${pfbsnap}<alias>.counted" (swapped in with the deny files), which the
#     pMAX/dMAX counts read for it (#5292).
#   B reputation decision (v4 + dmax/pmax only) -- a hashmap awk counts rows
#     per /24 prefix straight over the owned files (placeholder excluded);
#     offender prefixes are classified into an actionmap (dMax: today's
#     GeoIP loop verbatim, over just the offenders; a missing mmdblookup/db
#     bails like reputation_depends. pMax: every offender is block, no
#     GeoIP). An EMPTY actionmap -- repmode=off, every v6 pass, no
#     offenders, or GeoIP unavailable -- makes reputation a no-op.
#   C emit. Actionmap EMPTY (the common case): each owned file is
#     blank-filtered and sorted straight into its "<denydir><alias>.txt.new"
#     sibling -- no class-wide sort of any kind. Actionmap non-empty:
#     the hosts and /24-/32 rows of an offender /24 are diverted out of each
#     owned file into one tagged side set (a wider row stays in the keep file), ONE small sort makes it prefix-contiguous, and a windowed
#     awk drops block-mode offenders' member rows and emits a collapsed
#     "x.y.z.0/24" for each list that gets that /24 (highest priority of the
#     earliest kind that no earlier getter covers; a covered later kind keeps
#     its rows) -- of the feeds if one is there, else of the resolved
#     Custom Lists, else of the typed ones (${pfbcustomlists}); match-mode offenders pass their rows through and
#     additionally emit pfB_Match_Rep_<alias>.txt (ccblack=match) / the single
#     pfB_Match_Exempt_v4.txt file (ccwhite=match, cc-list hits only -- mirrors today's
#     asymmetric gate). Survivors/collapsed rows are reinjected into their
#     owners' keep sets, then the per-alias emit runs identically to the
#     direct path -- reputation cost scales with offender rows, not class
#     size. Either path appends masterfile.new rows (dedup=on only --
#     pre-seeded with the LIVE masterfile minus every row whose alias
#     carries this pass's family suffix, so a second family's rows survive
#     a family-scoped recompute untouched) and the per-alias counts lines;
#     mastercat.new is cut from the completed masterfile.new.
#   swap -- every artifact above is written as a ".new" sibling of its live
#     path. Every mv is rc-checked, in sequence: a stage BEFORE the swap
#     failing logs, cleans up whatever ".new" siblings this pass already
#     wrote, and returns non-zero WITHOUT starting the swap; a mv WITHIN the
#     swap failing logs the artifact and returns non-zero WITHOUT rollback --
#     earlier moves in that same sequence may already be live, so the family
#     can stay mixed until the next successful pass.
#
# Callers (pfblockerng.inc's pfb_ip_recompute_matrix()): invoke once per
# family after per-feed preprocessing. recompute does not refill an empty
# deny file with the placeholder -- an alias with zero surviving rows still
# gets an empty ".txt.new" so the closing verb's emptyfiles() call can find
# and refill it.
pfb_recompute() {
	rec_family="${2}"
	rec_memberlist="${3}"
	rec_countsfile="${4}"
	rec_dedup="${5:-off}"
	rec_repmode="${6:-off}"
	rec_max="${7:-0}"
	rec_cc="${8:-}"
	# The legacy verbs' top-level init case-folds ccwhite/ccblack (never cc
	# itself) -- match it, or a capitalized config value silently disables
	# the dMax match/exempt branches below (both compare against 'match').
	rec_ccwhite="$(echo "${9:-off}" | tr '[:upper:]' '[:lower:]')"
	rec_ccblack="$(echo "${10:-off}" | tr '[:upper:]' '[:lower:]')"
	# The pMax value of the follow-up reputation_pmax() pass, 0 when there is none: part of every stamp.
	rec_followup="${11:-0}"

	if [ -z "${rec_family}" ] || [ -z "${rec_memberlist}" ] || [ -z "${rec_countsfile}" ]; then
		log="recompute: missing family/memberlist/countsfile argument."
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi
	if [ ! -f "${rec_memberlist}" ]; then
		log="recompute [ ${rec_family} ]: member list [ ${rec_memberlist} ] not found."
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi
	if [ "${rec_dedup}" = 'on' ] && [ ! -x "${pathgrepcidr}" ]; then
		log="Application [ grepcidr ] Not found. Cannot proceed."
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi

	rec_scratch="${tmpdir}/pfb_recompute_${rec_family}"
	rm -rf "${rec_scratch}"
	mkdir -p "${rec_scratch}/owned"
	if [ ! -d "${rec_scratch}/owned" ]; then
		log="recompute [ ${rec_family} ]: could not create scratch dir [ ${rec_scratch} ]."
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi

	rec_priority="${rec_scratch}/priority"
	rec_matchexemptfile="${matchexemptfile:-pfB_Match_Exempt_v4.txt}"
	true > "${rec_priority}"
	# Scopes this family names, each wrapped in blanks. A line with no second field is both.
	rec_scopes=" $(awk '{ split($0, f, " "); print (f[2] == "" ? "both" : f[2]) }' "${rec_memberlist}" | LC_ALL=C sort -u | tr '\n' ' ')"

	# Stage A: cumulative containment-aware dedup (or plain copy when
	# dedup=off), in memberlist/priority order. Ownership = loop order.
	rec_prio=0
	while IFS=' ' read -r rec_snap rec_scope; do
		rec_scope="${rec_scope:-both}"
		rec_cumulative="${rec_scratch}/cumulative.${rec_scope}"
		[ -z "${rec_snap}" ] && continue
		rec_alias="${rec_snap##*/}"; rec_alias="${rec_alias%%.*}"
		if [ ! -f "${rec_snap}" ]; then
			# issue #1084: a dangling memberlist entry must never silently drop this
			# alias's masterfile rows while its live deny file keeps serving them --
			# self-heal from the live file (seed-snapshot's own upgrade fallback).
			rec_livefallback="${pfbdeny}${rec_alias}.txt"
			if [ -f "${rec_livefallback}" ]; then
				log="recompute [ ${rec_family} ]: snapshot missing for [ ${rec_alias} ]; falling back to the live deny file"
				echo "${log}" | tee -a "${errorlog}"
				rec_snap="${rec_livefallback}"
			else
				log="recompute [ ${rec_family} ]: snapshot missing for [ ${rec_alias} ] and no live deny file to fall back to; skipping"
				echo "${log}" | tee -a "${errorlog}"
				continue
			fi
		fi
		rec_prio=$((rec_prio + 1))
		echo "${rec_alias} ${rec_prio}" >> "${rec_priority}"
		rec_ownedfile="${rec_scratch}/owned/${rec_alias}.txt"
		rec_countedfile="${pfbsnap}${rec_alias}.counted.new"
		rm -f "${rec_countedfile}"

		if [ "${rec_dedup}" != 'on' ] || [ ! -s "${rec_cumulative}" ]; then
			if ! cp -f "${rec_snap}" "${rec_ownedfile}"; then
				log="recompute [ ${rec_family} ]: could not copy snapshot for [ ${rec_alias} ]; aborting pass, cleaning up partial artifacts"
				echo "${log}" | tee -a "${errorlog}"
				pfb_recompute_clean_new
				return 1
			fi
		else
			pfb_cidr_dedup "${rec_cumulative}" "${rec_snap}" "${rec_ownedfile}"
			rec_grc=$?
			if [ "${rec_grc}" -ge 2 ]; then
				log="recompute [ ${rec_family} ]: grepcidr error (rc=${rec_grc}) de-duplicating [ ${rec_alias} ]; aborting pass, keeping previous artifacts"
				echo "${log}" | tee -a "${errorlog}"
				pfb_recompute_clean_counted_new
				return 1
			fi
			# A Custom List keeps every row (Suppression may carve the earlier row that covers it), and all
			# of them join the cumulative stream; pMAX/dMAX count only the rows kept above (.counted, swapped in
			# with the deny files).
			if pfb_recompute_is_custom "${rec_alias}"; then
				if ! mv -f "${rec_ownedfile}" "${rec_countedfile}" || ! cp -f "${rec_snap}" "${rec_ownedfile}"; then
					log="recompute [ ${rec_family} ]: could not keep the rows of Custom List [ ${rec_alias} ]; aborting pass, cleaning up partial artifacts"
					echo "${log}" | tee -a "${errorlog}"
					pfb_recompute_clean_new
					return 1
				fi
			fi
		fi

		if [ "${rec_dedup}" = 'on' ]; then
			# issue #1084/#1279: blank/whitespace-filtered -- an unfiltered blank
			# OR whitespace-only line still gives the cumulative nonzero size (the
			# `-s` guard above no longer sees it as empty), so a later alias hits
			# grepcidr with a pattern-free file, which prints NOTHING for -vf (not
			# "keep everything"): it would wipe every row of every lower-priority
			# feed sharing this pass.
			# issue #1929: a total-range row (0.0.0.0/0, ::/0) as a -vf pattern
			# MATCHES everything -- the same silent wipe -- so keep it out of the
			# cumulative stream; it still ships in this alias's own deny file.
			# Own set, and for both also in and out when this family names them.
			rec_targets="${rec_cumulative}"
			if [ "${rec_scope}" = both ]; then
				case "${rec_scopes}" in *" in "*) rec_targets="${rec_targets} ${rec_scratch}/cumulative.in" ;; esac
				case "${rec_scopes}" in *" out "*) rec_targets="${rec_targets} ${rec_scratch}/cumulative.out" ;; esac
			fi
			if ! LC_ALL=C awk -v allnetflag="${rec_scratch}/allnet" -v targets="${rec_targets}" '
				BEGIN { nt = split(targets, tf, " ") }
				{ sub(/\r$/, "") }
				!NF { next }
				$1 == "0.0.0.0/0" || $1 == "::/0" { print > allnetflag; next }
				{ for (i = 1; i <= nt; i++) print >> tf[i] }
			' "${rec_ownedfile}"; then
				log="recompute [ ${rec_family} ]: could not extend cumulative dedup stream for [ ${rec_alias} ]; aborting pass, cleaning up partial artifacts"
				echo "${log}" | tee -a "${errorlog}"
				pfb_recompute_clean_new
				return 1
			fi
			if [ -s "${rec_scratch}/allnet" ]; then
				log="recompute [ ${rec_family} ]: dropped total-range row(s) from [ ${rec_alias} ] before cumulative dedup (a 0.0.0.0/0 or ::/0 pattern would empty every lower-priority alias)"
				echo "${log}" | tee -a "${errorlog}"
				rm -f "${rec_scratch}/allnet"
			fi
		fi
	done < "${rec_memberlist}"

	# masterfile.new is pre-seeded with the live masterfile minus this
	# family's own rows (a sibling family's rows, from a separate per-family
	# recompute call, survive untouched) -- only when dedup=on.
	rec_masterfile_new="${masterfile}.new"
	rec_mastercat_new="${mastercat}.new"
	if [ "${rec_dedup}" = 'on' ]; then
		if [ -f "${masterfile}" ]; then
			awk -v suf="_${rec_family}" '{
				al = $1
				if (length(al) >= length(suf) && substr(al, length(al) - length(suf) + 1) == suf) next
				print
			}' "${masterfile}" > "${rec_masterfile_new}"
		else
			true > "${rec_masterfile_new}"
		fi
		rec_rc=$?
		if [ "${rec_rc}" -ne 0 ]; then
			log="recompute [ ${rec_family} ]: masterfile strip pass failed; aborting pass, cleaning up partial artifacts"
			echo "${log}" | tee -a "${errorlog}"
			pfb_recompute_clean_new
			return 1
		fi
	fi

	# 'true >' (a regular built-in), never ': >': a redirection error on a
	# special built-in exits non-interactive ash/dash entirely (POSIX XCU
	# 2.8.1), skipping the cleanup path below.
	rec_countsfile_new="${rec_countsfile}.new"
	while IFS=' ' read -r rec_alias _; do
		if ! true > "${pfbdeny}${rec_alias}.txt.new"; then
			log="recompute [ ${rec_family} ]: cannot create [ ${rec_alias}.txt.new ]; aborting pass, cleaning up partial artifacts"
			echo "${log}" | tee -a "${errorlog}"
			pfb_recompute_clean_new
			return 1
		fi
	done < "${rec_priority}"

	if ! true > "${rec_countsfile_new}"; then
		log="recompute [ ${rec_family} ]: cannot create countsfile staging; aborting pass, cleaning up partial artifacts"
		echo "${log}" | tee -a "${errorlog}"
		pfb_recompute_clean_new
		return 1
	fi

	# issue #1084 review: clear stale match-reputation ".new" debris (a CRASHED
	# prior pass, or a window-awk failure mid-write) BEFORE this pass runs -- else
	# it can survive to be wrongly promoted by a LATER pass that never actually
	# recomputed reputation for that alias.
	pfb_recompute_clean_rep_new
	rm -f "${pfbmatchgen}${rec_matchexemptfile}.new"

	rec_do_rep=0
	if [ "${rec_family}" = 'v4' ]; then
		case "${rec_repmode}" in
			dmax|pmax) rec_do_rep=1 ;;
		esac
	fi

	# Reputation decision first: offender detect + GeoIP classify need only
	# the owned files (a hashmap count -- never a sorted stream). An EMPTY
	# actionmap (no offenders, or GeoIP unavailable) makes reputation a
	# no-op, so that pass takes the same direct path as repmode=off.
	rec_actionmap="${rec_scratch}/actionmap"
	true > "${rec_actionmap}"
	if [ "${rec_do_rep}" -eq 1 ]; then
		if ! pfb_recompute_rep_actionmap; then
			pfb_recompute_clean_new
			return 1
		fi
	fi

	if [ -s "${rec_actionmap}" ]; then
		# Offenders exist: rows in offender /24s are diverted, windowed and
		# reinjected; every other row still rides the direct path.
		if ! pfb_recompute_rep_subset; then
			pfb_recompute_clean_new
			return 1
		fi
	else
		# The owned files already ARE the final per-alias partition -- emit
		# each directly (blank-filter + per-alias sort into the .txt.new
		# sibling); no class-wide sort of any kind.
		while IFS=' ' read -r rec_alias _; do
			rec_ownedfile="${rec_scratch}/owned/${rec_alias}.txt"
			if [ -f "${rec_ownedfile}" ]; then
				LC_ALL=C awk '{ sub(/\r$/, "") } NF' "${rec_ownedfile}" > "${rec_scratch}/direct"
				rec_rc=$?
				if [ "${rec_rc}" -eq 0 ]; then
					pfb_recompute_emit_alias "${rec_alias}" "${rec_scratch}/direct"
					rec_rc=$?
				fi
			else
				echo "${rec_alias} 0" >> "${rec_countsfile_new}"
				rec_rc=0
			fi
			if [ "${rec_rc}" -ne 0 ]; then
				log="recompute [ ${rec_family} ]: direct emit failed for [ ${rec_alias} ]; aborting pass, cleaning up partial artifacts"
				echo "${log}" | tee -a "${errorlog}"
				pfb_recompute_clean_new
				return 1
			fi
		done < "${rec_priority}"
	fi

	pfb_recompute_finish
	rec_rc=$?
	[ "${rec_rc}" -eq 0 ] && pfb_recompute_render_stats
	return "${rec_rc}"
}

# True when $1 is a Deny Custom List, typed or resolved (${pfbcustomlists}, read as the /24 window reads it).
pfb_recompute_is_custom() { # $1 alias
	[ -f "${pfbcustomlists:-}" ] && LC_ALL=C awk -v a="$1" '$1 == a { f = 1; exit } END { exit !f }' "${pfbcustomlists}"
}

# True when $1 is a typed Deny Custom List of IPv4, the kind `suppress typed` handles.
pfb_recompute_is_typed() { # $1 alias
	[ "${rec_family}" = 'v4' ] && [ -f "${pfbcustomlists:-}" ] &&
		LC_ALL=C awk -v a="$1" '$1 "" == a "" { f = ($2 != "resolved"); exit } END { exit !f }' "${pfbcustomlists}"
}

# One alias's final emit: per-alias sort into the .txt.new sibling, masterfile
# row append (dedup=on), and the counts line. grep -c ^ counts an unterminated
# final line (wc -l undercounts; grepcidr/cp both preserve one).
pfb_recompute_emit_alias() { # $1 alias  $2 blank-free source file
	# issue #1084 review: -u -- a within-feed repeat (never pruned by the cross-feed
	# grepcidr containment, which only strips rows already owned by an EARLIER feed)
	# must still collapse to one row here, exactly like the retired duplicate()'s own
	# per-feed `sort -u`.
	LC_ALL=C sort -u "$2" > "${pfbdeny}$1.txt.new" || return 1
	if [ "${rec_dedup}" = 'on' ]; then
		awk -v a="$1" '{ print a " " $0 }' "${pfbdeny}$1.txt.new" >> "${rec_masterfile_new}" || return 1
	fi
	echo "$1 $(grep -c ^ "${pfbdeny}$1.txt.new")" >> "${rec_countsfile_new}"
}

# The recompute .new-sibling cleanup after a mid-emit failure: every artifact
# this pass may already have written, so an abort leaves the live files whole.
pfb_recompute_clean_new() {
	while IFS=' ' read -r rec_alias _; do
		rm -f "${pfbdeny}${rec_alias}.txt.new"
	done < "${rec_priority}"
	rm -f "${rec_masterfile_new}" "${rec_mastercat_new}" "${rec_countsfile_new}"
	pfb_recompute_clean_rep_new
	pfb_recompute_clean_counted_new
}

pfb_recompute_clean_counted_new() {
	while IFS=' ' read -r rec_alias _; do
		rm -f "${pfbsnap}${rec_alias}.counted.new"
	done < "${rec_priority}"
}

# Same cleanup for the per-alias reputation artifacts' .new siblings (dMax emits
# them into matchgendir); the consolidated exempt file's .new stays caller-owned.
pfb_recompute_clean_rep_new() {
	[ -n "${pfbmatchgen:-}" ] || return 0
	while IFS=' ' read -r rec_alias _; do
		rm -f "${pfbmatchgen}pfB_Match_Rep_${rec_alias}.txt.new"
	done < "${rec_priority}"
}

# Offender detect + classify into rec_actionmap ("<prefix> <action>" rows).
# Detection is a hashmap count straight over the owned files -- no stream, no
# sort. Placeholder prefix excluded, same as reputation_pmax()'s class-wide scan.
pfb_recompute_rep_actionmap() {
	set --
	while IFS=' ' read -r rec_alias _; do
		# issue #1084 review: Continent/Uber (pfB_*) aliases never contribute to the
		# offender count -- legacy duplicate()/pmax excluded them the same way
		# (`find ! -name 'pfB*.txt'`).
		case "${rec_alias}" in pfB*) continue ;; esac
		rec_ownedfile="${pfbsnap}${rec_alias}.counted.new"
		[ -f "${rec_ownedfile}" ] || rec_ownedfile="${rec_scratch}/owned/${rec_alias}.txt"
		[ -f "${rec_ownedfile}" ] && set -- "$@" "${rec_ownedfile}"
	done < "${rec_priority}"

	rec_offenders="${rec_scratch}/offenders"
	true > "${rec_offenders}"
	# once: De-Duplication on and more than one scope. A row whose first holder is another file is skipped.
	rec_once=0
	if [ "${rec_dedup}" = 'on' ] && pfb_scopes_differ "${rec_memberlist}"; then
		rec_once=1
	fi
	if [ "$#" -gt 0 ]; then
		awk -v max="${rec_max}" -v ph="${ip_placeholder3}" -v once="${rec_once}" '
			FNR == 1 { once && gen++ }
			once && ($1 in seen) && seen[$1] < gen { next }
			{
				n = split($1, o, ".")
				if (n < 3) next
				pfx = o[1] "." o[2] "." o[3]
				if (pfx == ph) next
				cnt[pfx]++
			}
			once && !($1 in seen) { seen[$1] = gen }
			END { for (p in cnt) if (cnt[p] > max) print p }
		' "$@" > "${rec_offenders}"
		rec_rc=$?
		if [ "${rec_rc}" -ne 0 ]; then
			log="recompute [ ${rec_family} ]: offender-detect pass failed; aborting pass"
			echo "${log}" | tee -a "${errorlog}"
			return 1
		fi
	fi

	{
		# C2 classify: dMax reuses reputation_max()'s GeoIP-classify loop shape
		# verbatim over just the offenders; a missing mmdblookup/db bails like
		# reputation_depends -- the actionmap stays empty and the pass rides
		# the direct path. pMax is unconditionally block-only.
		rec_geoip_ok=1
		if [ "${rec_repmode}" = 'dmax' ] && [ -s "${rec_offenders}" ]; then
			if [ ! -x "${pathgeoip}" ] || [ ! -f "${pathgeoipdat}" ]; then
				reputation_depends
			fi
			if [ ! -x "${pathgeoip}" ] || [ ! -f "${pathgeoipdat}" ]; then
				rec_geoip_ok=0
			fi
		fi

		if [ -s "${rec_offenders}" ]; then
			if [ "${rec_repmode}" = 'pmax' ]; then
				while IFS= read -r rec_pfx; do
					pfb_is_octet_prefix "${rec_pfx}" || continue
					echo "${rec_pfx} block" >> "${rec_actionmap}"
				done < "${rec_offenders}"
			elif [ "${rec_geoip_ok}" -eq 1 ]; then
				while IFS= read -r rec_pfx; do
					pfb_is_octet_prefix "${rec_pfx}" || continue
					rec_ccheck="$(${pathgeoip} -f "${pathgeoipdat}" -i "${rec_pfx}.1" country iso_code 2>&1 | grep -v 'Could\|Got\|^$' | cut -d '"' -f2)"
					if [ -z "${rec_ccheck}" ]; then
						if [ "${rec_ccblack}" = 'block' ]; then
							echo "${rec_pfx} block" >> "${rec_actionmap}"
						elif [ "${rec_ccblack}" = 'match' ]; then
							echo "${rec_pfx} matchdup" >> "${rec_actionmap}"
						fi
						continue
					fi
					case "${rec_cc}" in
						*"${rec_ccheck}"*)
							if [ "${rec_ccwhite}" = 'match' ] || [ "${rec_ccblack}" = 'match' ]; then
								echo "${rec_pfx} matchexempt" >> "${rec_actionmap}"
							fi
							;;
						*)
							if [ "${rec_ccblack}" = 'block' ]; then
								echo "${rec_pfx} block" >> "${rec_actionmap}"
							elif [ "${rec_ccblack}" = 'match' ]; then
								echo "${rec_pfx} matchdup" >> "${rec_actionmap}"
							fi
							;;
					esac
				done < "${rec_offenders}"
			fi
		fi
	}
	return 0
}

# The offender-subset reputation path: divert offender-/24 rows out of each
# owned file, window ONLY that (small) subset with the priority-attribution
# awk, reinject the survivors/collapsed rows, then emit per alias exactly
# like the direct path. Cost scales with offender rows, not class size.
pfb_recompute_rep_subset() {
	rec_matchexemptcidr="${rec_scratch}/matchexempt_cidr"
	rec_matchexemptmembers="${rec_scratch}/matchexempt_members"
	true > "${rec_matchexemptcidr}"
	true > "${rec_matchexemptmembers}"

	# Divert: blank-free keep file per alias; offender-prefix rows go to the
	# tagged side set instead.
	rec_side="${rec_scratch}/side"
	true > "${rec_side}"
	mkdir -p "${rec_scratch}/keep"
	while IFS=' ' read -r rec_alias _; do
		rec_ownedfile="${rec_scratch}/owned/${rec_alias}.txt"
		[ -f "${rec_ownedfile}" ] || continue
		# issue #1084 review: a Continent/Uber (pfB_*) alias rides reputation
		# untouched -- never diverted/windowed, same class exclusion as detection.
		case "${rec_alias}" in
			pfB*)
				LC_ALL=C awk '{ sub(/\r$/, "") } NF' "${rec_ownedfile}" > "${rec_scratch}/keep/${rec_alias}.keep"
				continue
				;;
		esac
		LC_ALL=C awk -v a="${rec_alias}" -v actionfile="${rec_actionmap}" -v side="${rec_side}" '
			BEGIN {
				while ((getline line < actionfile) > 0) {
					split(line, f, " "); act[f[1]] = 1
				}
				close(actionfile)
			}
			{ sub(/\r$/, "") }
			NF == 0 { next }
			{
				n = split($1, o, ".")
				pfx = (n >= 3) ? o[1] "." o[2] "." o[3] : ""
				# A row wider than /24 stays in its list (pfb_slash24_members).
				if ((pfx in act) && (split($1, m, "/") < 2 || m[2] + 0 >= 24)) { print $0 " " a >> side; next }
				print
			}
		' "${rec_ownedfile}" > "${rec_scratch}/keep/${rec_alias}.keep"
		rec_rc=$?
		if [ "${rec_rc}" -ne 0 ]; then
			log="recompute [ ${rec_family} ]: offender divert failed for [ ${rec_alias} ]; aborting pass"
			echo "${log}" | tee -a "${errorlog}"
			return 1
		fi
	done < "${rec_priority}"

	# The window awk needs prefix-contiguous input: one small sort over the
	# diverted rows only.
	rec_side_sorted="${rec_scratch}/side_sorted"
	LC_ALL=C sort -t ' ' -k1,1 "${rec_side}" > "${rec_side_sorted}"
	rec_rc=$?
	if [ "${rec_rc}" -ne 0 ]; then
		log="recompute [ ${rec_family} ]: offender-subset sort failed; aborting pass"
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi

	# pfB_Match_Rep_<alias>.txt is a dMax-owned artifact; start every candidate
	# fresh so the window awk's append-only writes never carry stale content.
	if [ "${rec_repmode}" = 'dmax' ]; then
		pfb_recompute_clean_rep_new
	fi

	# Window pass over the diverted subset: block-mode /24s go where share24() says,
	# in priority order. Match modes emit their files and pass the rows through.
	rec_new_stream="${rec_scratch}/new_stream"
	true > "${rec_new_stream}"
	awk -v actionfile="${rec_actionmap}" -v priofile="${rec_priority}" \
			-v newstream="${rec_new_stream}" -v matchgendir="${pfbmatchgen}" \
			-v mexcidr="${rec_matchexemptcidr}" -v mexmem="${rec_matchexemptmembers}" \
			-v lists="${rec_memberlist}" -v customfile="${pfbcustomlists:-}" "${pfb_scope_awk}"'
			BEGIN {
				load_scopes(lists)
				load_kinds(customfile)
				while ((getline line < actionfile) > 0) {
					split(line, f, " "); act[f[1]] = f[2]
				}
				close(actionfile)
				while ((getline line < priofile) > 0) {
					split(line, f, " "); prio[f[1]] = f[2]
				}
				close(priofile)
				curpfx = ""
				wincount = 0
			}
			function flush(   a, i, curact, mfile, n, j, tn, tk, ts, tp) {
				if (curpfx == "") return
				curact = act[curpfx]
				if (curact == "block") {
					n = 0
					for (a in winaliases) {
						n++
						nm[n] = a
						kd[n] = kind(a)
						sc[n] = scope(a)
						pr[n] = (a in prio) ? prio[a] + 0 : 2000000000
					}
					for (i = 2; i <= n; i++) {
						tn = nm[i]; tk = kd[i]; ts = sc[i]; tp = pr[i]; j = i - 1
						while (j >= 1 && pr[j] > tp) {
							nm[j + 1] = nm[j]; kd[j + 1] = kd[j]; sc[j + 1] = sc[j]; pr[j + 1] = pr[j]
							j--
						}
						nm[j + 1] = tn; kd[j + 1] = tk; sc[j + 1] = ts; pr[j + 1] = tp
					}
					share24(n)
					for (i = 1; i <= n; i++) decision[nm[i]] = dec[i]
					for (i = 1; i <= wincount; i++) if (decision[winalias[i]] == "keep") print winrows[i] >> newstream
					for (i = 1; i <= n; i++) if (dec[i] == "get") print curpfx ".0/24 " nm[i] >> newstream
				} else {
					for (i = 1; i <= wincount; i++) print winrows[i] >> newstream
					if (curact == "matchdup") {
						for (a in winaliases) {
							mfile = matchgendir "pfB_Match_Rep_" a ".txt.new"
							print curpfx ".0/24" >> mfile
							for (i = 1; i <= wincount; i++) {
								if (winalias[i] == a) print "!" winip[i] >> mfile
							}
							close(mfile)
						}
					} else if (curact == "matchexempt") {
						print curpfx ".0/24" >> mexcidr
						for (i = 1; i <= wincount; i++) print "!" winip[i] >> mexmem
					}
				}
				wincount = 0
				delete winaliases; delete winrows; delete winip; delete winalias
			}
			{
				if ($0 == "") next
				n = split($1, o, ".")
				pfx = (n >= 3) ? o[1] "." o[2] "." o[3] : ""
				if (pfx != curpfx) { flush(); curpfx = pfx }
				wincount++
				winrows[wincount] = $0
				winip[wincount] = $1
				winalias[wincount] = $2
				winaliases[$2] = 1
			}
			END { flush() }
		' "${rec_side_sorted}"
	rec_rc=$?
	if [ "${rec_rc}" -ne 0 ]; then
		log="recompute [ ${rec_family} ]: reputation-apply pass failed; aborting pass"
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi

	# Reinject the window's survivors/collapsed rows into their owners' keep
	# files (alias-sorted first, so close() discipline caps open handles).
	rec_reinject="${rec_scratch}/reinject"
	LC_ALL=C sort -t ' ' -k2,2 -s "${rec_new_stream}" > "${rec_reinject}"
	rec_rc=$?
	if [ "${rec_rc}" -ne 0 ]; then
		log="recompute [ ${rec_family} ]: reinject sort failed; aborting pass"
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi
	awk -v keepdir="${rec_scratch}/keep" '
		{
			f = keepdir "/" $2 ".keep"
			if (f != cur) { if (cur != "") close(cur); cur = f }
			print $1 >> f
		}
	' "${rec_reinject}"
	rec_rc=$?
	if [ "${rec_rc}" -ne 0 ]; then
		log="recompute [ ${rec_family} ]: reinject pass failed; aborting pass, cleaning up partial artifacts"
		echo "${log}" | tee -a "${errorlog}"
		pfb_recompute_clean_new
		return 1
	fi

	# Final emit per alias from the keep files -- identical to the direct path.
	while IFS=' ' read -r rec_alias _; do
		rec_keep="${rec_scratch}/keep/${rec_alias}.keep"
		if [ -f "${rec_keep}" ]; then
			pfb_recompute_emit_alias "${rec_alias}" "${rec_keep}"
			rec_rc=$?
		else
			echo "${rec_alias} 0" >> "${rec_countsfile_new}"
			rec_rc=0
		fi
		if [ "${rec_rc}" -ne 0 ]; then
			log="recompute [ ${rec_family} ]: emit pass failed for [ ${rec_alias} ]; aborting pass, cleaning up partial artifacts"
			echo "${log}" | tee -a "${errorlog}"
			pfb_recompute_clean_new
			return 1
		fi
	done < "${rec_priority}"
	return 0
}

# The .rec stamp of the recompute result on stdin: '2', the pMax follow-up value and its SHA-256 (sha256(1) on
# FreeBSD, sha256sum elsewhere), so a stamp of an earlier format or another follow-up value never matches. Empty
# when neither runs; an empty stamp never authorizes a skip.
pfb_recompute_stamp() {
	if command -v sha256 >/dev/null 2>&1; then rs_sha="$(sha256 -q)"; else rs_sha="$(sha256sum | cut -d ' ' -f 1)"; fi
	[ -z "${rs_sha}" ] || printf '2 %s %s\n' "${rec_followup:-0}" "${rs_sha}"
}

# One rc-checked swap move: a mid-swap failure cannot be rolled back (earlier
# moves in the same pass may already be live), so this only logs the
# offending artifact and lets the caller abort further swapping.
pfb_recompute_swap_mv() { # $1 src  $2 dst  $3 artifact label for the log
	if ! mv -f "$1" "$2"; then
		log="recompute [ ${rec_family} ]: swap failed moving [ $3 ] into place -- family may be partially swapped until the next successful pass"
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi
}

# Drops pmax.applied, so the next pMax pass rebuilds every list from its result. A record that stays (a read-only
# or full disk) would leave lists uncollapsed or short of rows, so that fails the caller. pmax.held stays: only a
# finished IPv4 recompute with no pMax removes it (issue #5775).
pfb_recompute_forget_groups() {
	rm -f "${pfbsnap}pmax.applied"
	[ -f "${pfbsnap}pmax.applied" ] || return 0
	echo "recompute: cannot remove [ ${pfbsnap}pmax.applied ]; aborting, keeping existing lists." | tee -a "${errorlog}"
	return 1
}

# The record names a list that is about to serve its result again. Delete it, or leave it with no 'end' line
# (written beside it and moved into place; a direct write if the move fails). A record that still ends with
# 'end' fails: pfb_ip_recompute_mark_ran() ignores this exit, and a finished record would not be rebuilt.
pfb_recompute_unfinish_groups() {
	ua_file="${pfbsnap}pmax.applied"
	rm -f "${ua_file}"
	[ -f "${ua_file}" ] || return 0
	ua_rc=0
	grep -v '^end$' "${ua_file}" > "${ua_file}.new" || ua_rc=$?
	if [ "${ua_rc}" -eq 0 ] || [ "${ua_rc}" -eq 1 ]; then
		if mv -f "${ua_file}.new" "${ua_file}" && [ "$(tail -n 1 "${ua_file}")" != 'end' ]; then
			return 0
		fi
		# The move did not unfinish it. Overwrite in place when the file is still writable.
		if [ -f "${ua_file}.new" ] && cat "${ua_file}.new" > "${ua_file}" && [ "$(tail -n 1 "${ua_file}")" != 'end' ]; then
			rm -f "${ua_file}.new"
			echo "recompute: cannot remove [ ${ua_file} ] or replace it." | tee -a "${errorlog}"
			return 0
		fi
	fi
	rm -f "${ua_file}.new"
	echo "recompute: cannot remove [ ${ua_file} ] or replace it; aborting, keeping existing lists." | tee -a "${errorlog}"
	return 1
}

# recompute_<family>.state: "dedup " and "dmax " for this pass, then end. hold (before the first
# publish) is the union with the file. A file that is not "end" and does not end in " end" counts
# as "dedup dmax end". A failed write is logged; the hold caller cleans up.
pfb_recompute_record() {
	rec_state_file="${pfbsnap}recompute_${rec_family}.state"
	rec_state_now=''
	case "${rec_dedup}" in on) rec_state_now='dedup ' ;; esac
	case "${rec_do_rep}:${rec_repmode}" in 1:dmax) rec_state_now="${rec_state_now}dmax " ;; esac
	rec_state_old=$(cat "${rec_state_file}" 2>/dev/null) || rec_state_old=''
	rec_state_live="${rec_state_old}"
	if [ "$1" = 'hold' ]; then
		case "${rec_state_old}" in end|*' end') ;; *) rec_state_old='dedup dmax end' ;; esac
		rec_state_both=" ${rec_state_now}${rec_state_old} "
		rec_state_now=''
		case "${rec_state_both}" in *' dedup '*) rec_state_now='dedup ' ;; esac
		case "${rec_state_both}" in *' dmax '*) rec_state_now="${rec_state_now}dmax " ;; esac
	fi
	rec_state_line="${rec_state_now}end"
	if [ "${rec_state_live}" = "${rec_state_line}" ]; then
		return 0
	fi
	if ! printf '%s\n' "${rec_state_line}" > "${rec_state_file}"; then
		echo "recompute: cannot record [ ${rec_state_file} ]; aborting, the next pass repeats." | tee -a "${errorlog}"
		return 1
	fi
}

# The shared recompute artifact tail: mastercat derivation + the rc-checked
# per-file ".new" swap sequence, used by both the direct and offender-subset
# paths.
pfb_recompute_finish() {
	# mastercat derives from the COMPLETED masterfile.new (today's exact
	# derivation, both families' rows) -- masterfile.new always exists when
	# dedup=on, so the swap below can never hit a missing .new sibling.
	if [ "${rec_dedup}" = 'on' ]; then
		cut -d ' ' -f2 "${rec_masterfile_new}" > "${rec_mastercat_new}"
		rec_rc=$?
		if [ "${rec_rc}" -ne 0 ]; then
			log="recompute [ ${rec_family} ]: mastercat derivation failed; aborting pass, cleaning up partial artifacts"
			echo "${log}" | tee -a "${errorlog}"
			pfb_recompute_clean_new
			return 1
		fi
	fi

	# The consolidated exempt-country match file: gated on ccwhite='match'
	# ALONE (mirrors reputation_max()'s own asymmetric gate), even though a
	# 'matchexempt' action can also be reached via ccblack='match'.
	if [ "${rec_repmode}" = 'dmax' ] && [ "${rec_ccwhite}" = 'match' ] && [ -s "${rec_matchexemptcidr}" ]; then
		rec_matchexemptfile_new="${pfbmatchgen}${rec_matchexemptfile}.new"
		cat "${rec_matchexemptcidr}" > "${rec_matchexemptfile_new}"
		cat "${rec_matchexemptmembers}" >> "${rec_matchexemptfile_new}"
	fi

	# Swap: each artifact's ".new" sibling is moved into place in sequence,
	# rc-checked -- a failure here cannot be rolled back (earlier moves in
	# this loop may already be live), so it only logs the failing artifact
	# and aborts; the family may be mixed until the next successful pass.
	# A stamp may preserve suppressed output, but not raw parse output (#3221).
	# Snapshots are copies of that raw live file; a missing/unreadable snapshot
	# cannot authorize a stamp-only skip. Stamps stay outside filterlog's denydir.
	# Nor may a stamp preserve what Suppression left of a typed Custom List (issue #5746): the pMAX pass would count
	# its remainder as rows, and an address typed in another list, whose Suppression entry is gone, would stay out of the
	# /24. Suppression runs after every recompute. Only the placeholder of a list whose result is still empty is kept.
	# The pMax follow-up rebuilds a list from a copy of its result (.res). A copy that cannot be written turns the
	# stamp skip off for this pass, so every list publishes its result, and the old pMax path runs.
	rec_skip=1
	while IFS=' ' read -r rec_alias _; do
		rm -f "${pfbsnap}${rec_alias}.res.new"
		if [ "${rec_followup:-0}" = '0' ] || [ "${rec_alias#pfB}" != "${rec_alias}" ]; then
			rm -f "${pfbsnap}${rec_alias}.res"
		elif ! cp "${pfbdeny}${rec_alias}.txt.new" "${pfbsnap}${rec_alias}.res.new"; then
			rm -f "${pfbsnap}${rec_alias}.res.new" "${pfbsnap}${rec_alias}.res"
			rec_skip=0
		fi
	done < "${rec_priority}"
	# pmax.applied describes the IPv4 lists only. IPv6 leaves it. With no follow-up it is removed after this
	# publish, so a pass that stops is repeated (issue #5775). rec_named: lists that must not serve their result
	# while a follow-up record stands.
	rec_named=''
	if [ "${rec_family}" = 'v4' ] && [ "${rec_followup:-0}" != '0' ] && [ -f "${pfbsnap}pmax.applied" ]; then
		rec_named=" $(awk '$1 != "end" { for (i = 2; i <= NF; i++) printf "%s ", $i }' "${pfbsnap}pmax.applied") "
	fi
	# issue #5775: before any list is published with a pMax /24. A failed write stops the pass here.
	if [ "${rec_family}" = 'v4' ] && { [ "${rec_repmode}" = 'pmax' ] || [ "${rec_followup:-0}" != '0' ]; }; then
		if ! printf 'end\n' > "${pfbsnap}pmax.held"; then
			echo "recompute: cannot record [ ${pfbsnap}pmax.held ]; aborting, the next pass repeats." | tee -a "${errorlog}"
			return 1
		fi
	fi
	# issue #6007: name these settings before any list is published. The pass's own line is written
	# only after every later step has finished, so a pass that stops is repeated.
	if ! pfb_recompute_record hold; then
		pfb_recompute_clean_new
		while IFS=' ' read -r rec_alias _; do
			rm -f "${pfbsnap}${rec_alias}.res.new"
		done < "${rec_priority}"
		return 1
	fi
	rec_kept=''
	while IFS=' ' read -r rec_alias _; do
		rec_new="${pfbdeny}${rec_alias}.txt.new"
		rec_live="${pfbdeny}${rec_alias}.txt"
		rec_stamp="${pfbsnap}${rec_alias}.rec"
		rec_sum=$(pfb_recompute_stamp < "${rec_new}")
		if [ -f "${pfbsnap}${rec_alias}.res.new" ]; then
			# The copy moves before the list. Blank a stamp of a different result first, so a publish that does not
			# finish cannot leave that stamp beside the new copy.
			if [ -f "${rec_stamp}" ] && [ "$(cat "${rec_stamp}")" != "${rec_sum}" ]; then
				true > "${rec_stamp}"
			fi
			pfb_recompute_swap_mv "${pfbsnap}${rec_alias}.res.new" "${pfbsnap}${rec_alias}.res" "${rec_alias}.res.new" || return 1
		fi
		rec_keep=0
		if [ -f "${rec_live}" ] && [ -n "${rec_sum}" ] && [ "${rec_skip}" -eq 1 ] && [ -f "${rec_stamp}" ] &&
			[ "$(cat "${rec_stamp}")" = "${rec_sum}" ] && ! cmp -s "${rec_new}" "${rec_live}"; then
			cmp -s "${rec_live}" "${pfbsnap}${rec_alias}.snap"
			[ "$?" -ne 1 ] || rec_keep=1
		fi
		# issue #5746: a typed list keeps that stamp only for the placeholder of an empty result.
		if [ "${rec_keep}" -eq 1 ] && pfb_recompute_is_typed "${rec_alias}" &&
			{ [ -s "${rec_new}" ] || ! pfb_holds_placeholder "${rec_live}"; }; then
			rec_keep=0
		fi
		# A list the record names that serves its result (the download wrote it, or it is published now) lost
		# its collapse: the record is removed or left without its end line, so this pMax pass rebuilds every list.
		if [ "${rec_keep}" -eq 0 ]; then
			case "${rec_named}" in *" ${rec_alias} "*) pfb_recompute_unfinish_groups || return 1; rec_named='' ;; esac
		fi
		if [ "${rec_keep}" -eq 1 ] || { [ -f "${rec_live}" ] && cmp -s "${rec_new}" "${rec_live}"; }; then
			[ "${rec_keep}" -eq 0 ] || rec_kept="${rec_kept} ${rec_alias}"
			printf '%s\n' "${rec_sum}" > "${rec_stamp}"
			rm -f "${rec_new}"
		else
			pfb_recompute_swap_mv "${rec_new}" "${rec_live}" "${rec_alias}.txt.new" || return 1
			printf '%s\n' "${rec_sum}" > "${rec_stamp}"
		fi
		if [ -f "${pfbsnap}${rec_alias}.counted.new" ]; then
			pfb_recompute_swap_mv "${pfbsnap}${rec_alias}.counted.new" "${pfbsnap}${rec_alias}.counted" "${rec_alias}.counted.new" || return 1
		else
			rm -f "${pfbsnap}${rec_alias}.counted"
		fi
	done < "${rec_priority}"

	if [ "${rec_dedup}" = 'on' ]; then
		# A list the stamp kept serves its live rows (pMax and Suppression applied): its masterfile rows follow them,
		# but for the placeholder an emptied list holds, which is no row of its result.
		if [ -n "${rec_kept}" ]; then
			rec_keptfiles=''
			for rec_alias in ${rec_kept}; do rec_keptfiles="${rec_keptfiles} ${pfbdeny}${rec_alias}.txt"; done
			# shellcheck disable=SC2086  # one file per word; the aliases carry no blanks
			if ! awk -v kept="${rec_kept}" -v ph="${ip_placeholder}" '
				BEGIN { n = split(kept, a, " "); for (i = 1; i <= n; i++) k[a[i]] }
				FILENAME == ARGV[1] { if (!($1 in k)) print; else if ($2 == ph) inres[$1]; next }
				{ h = FILENAME; sub(/.*\//, "", h); sub(/\.txt$/, "", h); if ($0 != ph || (h in inres)) print h " " $0 }' \
				"${rec_masterfile_new}" ${rec_keptfiles} > "${rec_masterfile_new}.kept" ||
				! mv -f "${rec_masterfile_new}.kept" "${rec_masterfile_new}" ||
				! cut -d ' ' -f2 "${rec_masterfile_new}" > "${rec_mastercat_new}"; then
				log="recompute [ ${rec_family} ]: masterfile update for the kept lists failed -- family may be partially swapped until the next successful pass"
				echo "${log}" | tee -a "${errorlog}"
				return 1
			fi
		fi
		pfb_recompute_swap_mv "${rec_masterfile_new}" "${masterfile}" 'masterfile.new' || return 1
		pfb_recompute_swap_mv "${rec_mastercat_new}" "${mastercat}" 'mastercat.new' || return 1
	fi

	pfb_recompute_swap_mv "${rec_countsfile_new}" "${rec_countsfile}" 'countsfile.new' || return 1

	if [ "${rec_do_rep}" -eq 1 ] && [ "${rec_repmode}" = 'dmax' ]; then
		if [ "${rec_geoip_ok:-1}" -eq 1 ]; then
			# GeoIP ran (or there were no offenders to classify) -- a missing ".new"
			# genuinely means "no reputation match for this alias this pass", so
			# reconciling away a stale live file here is correct, not destructive.
			while IFS=' ' read -r rec_alias _; do
				if [ -f "${pfbmatchgen}pfB_Match_Rep_${rec_alias}.txt.new" ]; then
					pfb_recompute_swap_mv "${pfbmatchgen}pfB_Match_Rep_${rec_alias}.txt.new" "${pfbmatchgen}pfB_Match_Rep_${rec_alias}.txt" "pfB_Match_Rep_${rec_alias}.txt.new" || return 1
				else
					rm -f "${pfbmatchgen}pfB_Match_Rep_${rec_alias}.txt"
				fi
			done < "${rec_priority}"
			if [ -f "${pfbmatchgen}${rec_matchexemptfile}.new" ]; then
				pfb_recompute_swap_mv "${pfbmatchgen}${rec_matchexemptfile}.new" "${pfbmatchgen}${rec_matchexemptfile}" "${rec_matchexemptfile}.new" || return 1
			elif [ "${rec_ccwhite}" = 'match' ]; then
				rm -f "${pfbmatchgen}${rec_matchexemptfile}"
			fi
		else
			log="recompute [ ${rec_family} ]: GeoIP unavailable this pass -- keeping previous reputation match artifacts"
			echo "${log}" | tee -a "${errorlog}"
		fi
	fi

	# issue #5775: a finished IPv4 recompute with no pMax drops the marker. pMax drops only the group record.
	if [ "${rec_family}" = 'v4' ] && [ "${rec_followup:-0}" = '0' ]; then
		if [ "${rec_repmode}" = 'pmax' ]; then
			rm -f "${pfbsnap}pmax.applied"
			if [ -f "${pfbsnap}pmax.applied" ]; then
				echo "recompute: cannot remove [ ${pfbsnap}pmax.applied ]; aborting, keeping existing lists." | tee -a "${errorlog}"
				return 1
			fi
		else
			pfb_recompute_forget_groups || return 1
			rm -f "${pfbsnap}pmax.held"
			if [ -f "${pfbsnap}pmax.held" ]; then
				echo "recompute: cannot remove [ ${pfbsnap}pmax.held ]; aborting, keeping existing lists." | tee -a "${errorlog}"
				return 1
			fi
		fi
	fi

	pfb_recompute_record 'done' || return
	echo "recompute [ ${rec_family} ]: ${rec_prio} feed(s) processed."
}

# issue #1174: renders the .counts artifact as a per-feed Original/Final table
# on stdout (pre-suppression, like the retired duplicate() table) -- the PHP
# caller already pipes recompute's stdout into the update log.
pfb_recompute_render_stats() {
	[ -f "${rec_countsfile}" ] || return 0

	echo
	echo "===[ Recompute Stats [ ${rec_family} ] ]====================="
	echo '  ------------------------------------------------------'
	printf '%-36s %-10s %-10s\n' '  Alias' 'Original' 'Final'
	echo '  ------------------------------------------------------'
	while IFS=' ' read -r rec_alias rec_countf; do
		[ -z "${rec_alias}" ] && continue
		if [ -f "${pfborig}${rec_alias}.aggcount" ]; then
			rec_orig="$(cat "${pfborig}${rec_alias}.aggcount")"
		elif [ -f "${pfborig}${rec_alias}.orig" ]; then
			rec_orig="$(grep -cv '^#\|^$' "${pfborig}${rec_alias}.orig")"
		else
			rec_orig='?'
		fi
		printf '%-36s %-10s %-10s\n' "  ${rec_alias}" "${rec_orig}" "${rec_countf}"
	done < "${rec_countsfile}"
	echo '  ------------------------------------------------------'
	return 0
}

# Line-count table for the closing report, wc -l shaped (right-aligned count, path, and
# wc's 'total' row iff more than one argument, sorted descending) but counted with grep -c ^
# so an unterminated final line is counted. /dev/null forces grep's 'path:' prefix; record 1.
pfb_count_table() {
	grep -c ^ /dev/null "$@" 2>/dev/null | LC_ALL=C awk -F: -v argc="$#" '
		NR == 1 { next }
		{ n = $NF; sub(/:[0-9]+$/, ""); printf "%8d %s\n", n, $0; t += n }
		END { if (argc > 1) printf "%8d total\n", t }' | sort -n -r
}


# ADR-06: dnsbl_scrub (build-time within/cross-feed De-Duplication + user-
# whitelist removal + TOP1M removal) and domaintldpy (sort -u dedup + subdomain
# COLLAPSE via ggrep -vF dnsbl_tld_remove + pfb_py_count write) have been REMOVED.
# They were build-time list optimisations the Python plugin no longer needs: the
# dict load dedups keys for free, a redundant sub-domain is matched by its parent
# zone, and the user whitelist + TOP1M are applied at QUERY TIME via the whiteDB.
# The Python build (pfb_unbound.py) owns this and emits pfb_py_count itself; PHP
# hands it the per-feed raw via pfblockerng.inc pfb_unbound_python_sources().


# Function to compare previous and current DNSBL Unbound conf file, and create Add/Remove files for unbound-control cmds


# issue #2016: the ONE seam every blocking nested pfblockerng.php re-entry goes through.
pfb_reentry() {
	# issue #2488: start AT the default and take the configured value only once it is
	# proven positive-integral, so no input can produce an empty or non-numeric duration
	# (which is how an AND-list bound degrades into an unbounded wait).
	_pfbre_tmo=1800
	case "${pfbreentrytimeout:-}" in
	''|*[!0-9]*) : ;;
	*) [ "${pfbreentrytimeout}" -gt 0 ] 2>/dev/null && _pfbre_tmo="${pfbreentrytimeout}" ;;
	esac
	# Default (reaper) mode -- a hung download pass must die as a whole tree; --foreground
	# would orphan a blocked fetch (docs/misc/external-process-waits.md).
	"${pathtimeout}" -s TERM -k 5 "${_pfbre_tmo}" "${pathphp}" "${pathpfbphp}" "$@"
	_pfbre_rc=$?
	if [ "${_pfbre_rc}" -eq 124 ]; then
		echo "Nested pfblockerng.php [ ${1} ] TIMED OUT after ${_pfbre_tmo}s and was killed" \
			| tee -a "${errorlog}"
	fi
	return "${_pfbre_rc}"
}


# Function to convert Domains/ASs to its respective IP addresses
whoisconvert() {

	vtype="${max}"
	# The DNSBL VIP of this list's family, as host(1) prints it; empty when DNSBL is off.
	_whois_vip="${1:-}"
	# One entry per line so the loop below can iterate via a here-doc + `read`
	# instead of an unquoted `for` over the value (which would re-split each
	# entry on IFS).
	custom_list="$(echo "${dedup}" | tr ',' '\n')"

	if [ "${vtype}" = '_v4' ]; then
		_type=A
	else
		_type=AAAA
	fi
	# issue #2877: bound the TOTAL elapsed time of one batch. Issue #2015 bounded
	# each Domain lookup at 30 seconds, but the batch itself iterates every
	# configured entry, so the two synchronous PHP launch sites could wait an
	# unbounded 30s x Domain rows (plus the first-use ASN re-entry). The deadline
	# is checked BEFORE each entry and the per-entry timeout is clipped to the
	# time left, so the batch ends within the budget plus one lookup's kill
	# grace; no Domain/AS ordering can bypass it. The nested ASN re-entry keeps
	# pfb_reentry()'s own #2016 bound -- nothing is routed around that seam.
	# Same degradation discipline as pfb_reentry(): start AT the default and
	# take an override only once it is proven positive-integral, so no input can
	# produce an empty or non-numeric duration (issue #2488's degradation class).
	_whoisbatch_budget=1800
	case "${whoisbatchtimeout:-}" in
	''|*[!0-9]*) : ;;
	*)
		_whoisbatch_n=${whoisbatchtimeout}
		while [ "${_whoisbatch_n}" != "${_whoisbatch_n#0}" ] && [ "${#_whoisbatch_n}" -gt 1 ]; do
			_whoisbatch_n=${_whoisbatch_n#0}
		done
		[ "${_whoisbatch_n}" -gt 0 ] 2>/dev/null && _whoisbatch_budget=${_whoisbatch_n}
		;;
	esac

	_whoisbatch_start="$(date +%s)"
	_whoisbatch_expired=false

	# Backup previous orig file
	if [ -e "${pfborig}${alias}.orig" ]; then
		mv "${pfborig}${alias}.orig" "${pfborig}${alias}.bk"
	fi

	echo
	# ${found} ACCUMULATES across the loop: it is initialised false here and only
	# ever set true on a successful entry, NEVER reset false inside the loop. So
	# after the loop found=true iff AT LEAST ONE entry resolved (keep the data
	# collected from the successful entries) and false iff nothing did (restore
	# the .bk). Resetting it per-iteration would make it reflect only the LAST
	# entry, discarding good data from earlier entries when the last one fails
	# (issue #714).
	found=false

	# Iterate via a here-doc so the loop body stays in THIS shell (it sets the
	# ${found} flag the restore logic below reads); skip blank entries.
	while IFS= read -r host; do
		[ -z "${host}" ] && continue
		# issue #2877: whole-batch deadline, checked before each entry so no
		# Domain/AS ordering can bypass the total budget.
		_whoisbatch_left=$(( _whoisbatch_budget - $(date +%s) + _whoisbatch_start ))
		if [ "${_whoisbatch_left}" -le 0 ]; then
			_whoisbatch_expired=true
			break
		fi
		# Determine if host is a Domain or an AS: a domain contains a dot.
		case "${host}" in
		*.*)
			printf '  Collecting host IP: %s' "${host}"
			# Capture the lookup output + its OWN exit code first (a pipe's $?
			# would reflect sed's status, not host's, hiding a failed lookup) --
			# then keep only the "has (IPv6) address" lines so a failure message
			# (e.g. "Host x not found: 3(NXDOMAIN)") can never be captured as
			# data (issue #714). Mirrors the ASN branch below.
			# issue #2877: clip this lookup to the batch deadline (the deadline
			# check above guarantees at least 1 second is left), else #2015's 30s.
			_whoisbatch_tmo=30
			if [ "${_whoisbatch_left}" -lt 30 ]; then
				_whoisbatch_tmo="${_whoisbatch_left}"
			fi
			hostout="$("${pathtimeout}" -s TERM -k 5 "${_whoisbatch_tmo}" "${pathhost}" -t "${_type}" "${host}")"
			hostrc=$?
			if [ "${hostrc}" -eq 0 ]; then
				hostips="$(echo "${hostout}" | grep -E 'has( IPv6)? address' | sed 's/^.* //')"
			else
				hostips=''
			fi
			# issue #5227: the firewall's own resolver answers a name DNSBL lists with the
			# DNSBL VIP (${_whois_vip}), or 0.0.0.0 / :: under Null Blocking. That is not the name's
			# address: drop it, and an answer that held nothing else is a failed lookup.
			hostdnsbl=false
			if [ -n "${hostips}" ]; then
				hostips="$(echo "${hostips}" | grep -vxF -e '0.0.0.0' -e '::' -e "${_whois_vip:-0.0.0.0}")"
				if [ -z "${hostips}" ]; then
					hostdnsbl=true
				fi
			fi

			if [ -n "${hostips}" ]; then
				found=true
				echo "### Domain: ${host} ###" >> "${pfborig}${alias}.orig"
				echo "${hostips}" >> "${pfborig}${alias}.orig"
				echo "... completed"
			elif [ "${hostdnsbl}" = true ]; then
				printf "... Failed to resolve host [ %s ]: it resolves to the DNSBL address" "${host}"
				touch "${pfborig}${alias}.fail"
			else
				printf "... Failed to resolve host [ %s ]" "${host}"
				touch "${pfborig}${alias}.fail"
			fi
			;;
		*)
			asnok=false
			# Download IPinfo asn databases on first use, at most once an hour, as in iptoasn()
			# (issue #5691): no try when the marker cannot be written. A mark left only by
			# the daemon's deferred try does not count: this Update holds the lock.
			if [ ! -f "${pathasncsv}" ]; then
				_asn_now="$(date +%s)"
				if asn_retry_due "${_asn_now}" update && asn_retry_mark "${_asn_now}"; then
					printf 'Downloading [ IPinfo databases ] [ %s ]' "${now}"
					pfb_reentry asn_shell scheduled
					printf "... completed"
				fi
			fi

			# Exit if asn.csv is not found
			if [ ! -f "${pathasncsv}" ]; then
				log="Database ASN [ asn.csv ] not found. Register for IPinfo Token."
				echo "${log}" | tee -a "${errorlog}"
			else
				asn="$(echo "${host}" | tr -d 'AaSs')"
				printf '  Collecting ASN: AS%s' "${asn}"
				# An AS number is digits only; drop anything else so the value
				# handed to awk below holds no escape sequence or stray text.
				case "${asn}" in
					''|*[!0-9]*)
						printf "... Invalid ASN [ %s ]" "${host}"
						touch "${pfborig}${alias}.fail"
						continue
						;;
				esac
				# Match the asn column only, on lines that start a record: a quoted field may span lines. A quote opens
				# a field only at its start and closes it only before a comma or the line end; "" is text. A field still
				# open at the end of the file may hide rows: take none, so the entry fails.
				LC_ALL=C awk -v as="AS${asn}" '
					{ rec = !open }
					index($0, "\"") {
						s = "," $0; sub(/\r$/, "", s)
						while ((q = index(s, open ? "\"" : ",\"")) > 0) {
							if (!open) { open = 1; s = substr(s, q + 2); continue }
							c = substr(s, q + 1, 1)
							s = substr(s, q + 1 + (c == "\""))
							if (c == "" || c == ",") open = 0
						}
					}
					rec && index($0, "," as ",") && split($0, f, ",") > 3 && f[3] == as { row[++n] = f[1] "-" f[2] }
					END { if (!open) for (i = 1; i <= n; i++) print row[i] }
				' "${pathasncsv}" > "${pfborig}${alias}.wk"

				# Collect only IPv4 or IPv6 for THIS entry, appending like the
				# domain branch (issue #1075: a `>` here truncated .orig, so each
				# ASN entry clobbered everything collected before it). grep exits
				# 0 iff it appended at least one line.
				if [ "${vtype}" = '_v4' ]; then
					grep -v ':' "${pfborig}${alias}.wk" >> "${pfborig}${alias}.orig" && asnok=true
				else
					grep -v '\.' "${pfborig}${alias}.wk" >> "${pfborig}${alias}.orig" && asnok=true
				fi
			fi

			if [ "${asnok}" = true ]; then
				found=true
			else
				printf "... Failed to collect ASN"
				touch "${pfborig}${alias}.fail"
			fi
			rm -f "${pfborig}${alias}.wk"
			;;
		esac
	done <<EOF
${custom_list}
EOF

	# issue #2877: explicit partial-state policy. Entries that resolved before
	# the deadline are KEPT (the ${found} append semantics above); the skipped
	# remainder is a visible failure named for the operator -- never a silent
	# publish of a partial list or a silent erase of the collected prefix.
	if [ "${_whoisbatch_expired}" = true ]; then
		log="WHOIS batch [ ${alias} ] TIMED OUT after ${_whoisbatch_budget}s total; remaining Domain/AS entries skipped"
		echo "${log}" | tee -a "${errorlog}"
		touch "${pfborig}${alias}.fail"
	fi

	# Restore previous orig file
	if [ "${found}" = false ]; then
		if [ -e "${pfborig}${alias}.bk" ]; then
			echo "... Restoring previous data"
			# issue #5227: data from an earlier update can hold a DNSBL answer; drop it as above.
			grep -vxF -e '0.0.0.0' -e '::' -e "${_whois_vip:-0.0.0.0}" "${pfborig}${alias}.bk" > "${pfborig}${alias}.orig"
			rm -f "${pfborig}${alias}.bk"
		else
			echo "... Creating empty file"
			echo > "${pfborig}${alias}.orig"
		fi
	else
		if [ -e "${pfborig}${alias}.bk" ]; then
			rm -f "${pfborig}${alias}.bk"
		fi
	fi
}


# issue #5634: true when the last real try, the epoch second in ${pathasnretry}, is
# 3600 s or more before $1 or after it, or the marker holds no number. A deferred
# try is "d" plus that second: due after 300 s, or at once when it lies ahead or $2 is update.
asn_retry_due() {
	_asn_last=''
	if [ -f "${pathasnretry}" ]; then
		read -r _asn_last 2>/dev/null < "${pathasnretry}" || :
	fi
	case "${_asn_last}" in
	d*)
		_asn_last="${_asn_last#d}"
		case "${_asn_last}" in
		''|0*|*[!0-9]*|?????????????*) return 0 ;;
		esac
		if [ "${2:-}" = update ]; then
			return 0
		fi
		[ "${_asn_last}" -gt "$1" ] || [ "$(( $1 - _asn_last ))" -ge 300 ]
		return
		;;
	''|0*|*[!0-9]*|?????????????*) return 0 ;;
	esac
	[ "${_asn_last}" -gt "$1" ] || [ "$(( $1 - _asn_last ))" -ge 3600 ]
}


# issue #5634: write the epoch second $1 to ${pathasnretry}; false when it cannot be written.
asn_retry_mark() {
	{ printf '%s\n' "$1" > "${pathasnretry}"; } 2>/dev/null
}


# issue #5800: the first-use IPinfo download that iptoasn() starts in the background at epoch second $1.
# The hour until the next try starts here; a try a feed pass deferred (exit 1) is marked d<epoch>
# and tried again after 5 minutes.
asn_first_download() {
	asn_retry_mark "$1"
	echo "Downloading [ IPinfo databases ] in the background [ ${now} ]" >> "${extraslog}"
	pfb_reentry asn
	_asn_rc=$?
	if [ "${_asn_rc}" -eq 1 ]; then
		asn_retry_mark "d${1}"
		_asn_end='deferred by a running update, next try in 5 minutes'
	elif [ -f "${pathasndat}" ]; then
		_asn_end='done'
	else
		_asn_end="failed (exit ${_asn_rc}), next try in an hour"
	fi
	echo "Download of [ IPinfo databases ] ended: ${_asn_end} [ $(date +'%Y-%m-%d %T') ]" >> "${extraslog}"
}


# Function to convert IP to ASN
iptoasn() {

	if [ ! -x "${pathgeoip}" ]; then
		log="Application [ mmdblookup ] Not found, cannot proceed. [ ${now} ]"
		echo "${log}" | tee -a "${errorlog}"
		echo ""
		return
	fi

	# Download IPinfo asn databases on first use, at most once an hour (issue #5634): no try when
	# the marker cannot be written. The filter-log daemon waits for this script, so the download runs
	# in the background and holds none of its files (issue #5800). The marker first gives a retry after
	# 5 minutes, for a start that fails; the shell then ends with its message in the error log.
	if [ ! -f "${pathasndat}" ]; then
		_asn_now="$(date +%s)"
		if asn_retry_due "${_asn_now}" && asn_retry_mark "$((_asn_now - 3300))"; then
			# exec, not a redirection on the call: for that the shell keeps a copy of the daemon's pipe open.
			# 3 to 9 are files of the daemon this script got from it, its copy of the log input among them;
			# the shell cannot name a higher one.
			exec 2>> "${errorlog}"
			{ exec < /dev/null > /dev/null 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; asn_first_download "${_asn_now}"; } &
		fi
	fi

	# Exit if asn.mmdb is not found
	if [ ! -f "${pathasndat}" ]; then
		log="Database ASN [ asn.mmdb ] not found. Register for IPinfo Token."
		echo "${log}" | tee -a "${errorlog}"
		echo ""
		return
	fi 
	
	ip="${alias}"
	# Every IP log row carries this line: keep 16 lines (8 fields), each value at most 255 bytes
	# (a line is " value "); a cut line also loses its last multibyte character, which the cut may split.
	# issue #6000: "|" and ":" in a value become blanks, and its lines join into one.
	asn="$(${pathgeoip} -f "${pathasndat}" -i "${ip}" 2>&1 \
		| LC_ALL=C awk '
			open == 0 && key && /^[[:space:]]*"/ { open = 1; key = 0 }
			open == 0 && /^[[:space:]]*"[^"]*":[[:space:]]*$/ { print; key = 1; next }
			open == 0 { key = 0; print; next }
			{
				gsub(/[|:]/, " ")
				printf "%s%s", $0, ($0 ~ /" <utf8_string>$/ ? "\n" : " ")
				if ($0 ~ /" <utf8_string>$/) open = 0
			}
		' \
		| tr -d '"{},' | grep -v '^[[:space:]]*$' | cut -d '<' -f1 | tr -s ' ' \
		| LC_ALL=C awk 'NR > 16 { exit } length($0) > 257 { $0 = substr($0, 1, 256); sub(/[\300-\377][\200-\277]*$/, "") } { print }' \
		| tr '\n' '|' | sed -e 's/: |/: /g' -e 's/asn:/ ASN:/g')"

	# $asn is the lookup result string, not a filename: test its contents with
	# -n, not the file-exists test -s (issue #28).
	if [ -n "${asn}" ]; then
		echo "${asn}"
	else
		echo ""
	fi
}


# Function to convert IPinfo ASN.csv to pfblockerng_asn.txt ASN Lookup Table
asn_table() {

	if [ -f "${pathasncsv}" ]; then
		# Read the asn and name columns as CSV fields: a quoted name may hold a comma or run over lines
		# (joined with a space). A quote opens a field only at its start; inside it, "" is a quote and a
		# quote before a comma or the line end closes it. Any other quote inside it, or a field still open
		# at the end of the file, means a bad file, and so is one with no rows: keep the previous table
		# and say so.
		asntmp="${pathasntable}.tmp.$$"
		if awk '
			NR == 1 { next }
			{ sub(/\r$/, "") }
			!open && index($0, "\"") == 0 { split($0, f, ","); if (f[3] != "") print substr(f[3], 3) "," f[4]; next }
			{
				if (!open) { split("", f); k = 1; v = ""; st = 1 } else { v = v " " }
				for (i = 1; i <= length($0); i++) {
					c = substr($0, i, 1); d = substr($0, i + 1, 1); was = st; st = 0
					if (open && c == "\"" && d == "\"") { v = v c; i++ }
					else if (open && c == "\"" && (d == "," || i == length($0))) open = 0
					else if (open && c == "\"") bad = 1
					else if (!open && c == ",") { f[k++] = v; v = ""; st = 1 }
					else if (!open && c == "\"" && was) open = 1
					else v = v c
				}
				if (!open) { f[k] = v; if (f[3] != "") print substr(f[3], 3) "," f[4] }
			}
			END { exit (open || bad ? 1 : 0) }' "${pathasncsv}" > "${asntmp}" && [ -s "${asntmp}" ] &&
			LC_ALL=C sort -nu "${asntmp}" > "${asntmp}.sorted" && tr -d '"' < "${asntmp}.sorted" > "${asntmp}.plain" &&
			sed -e 's/,/ [ /' -e 's/$/ ]/' -e 's/^/AS/' "${asntmp}.plain" > "${asntmp}.out"; then
			mv -f "${asntmp}.out" "${pathasntable}"
			echo "ASN Lookup Table has been updated [ ${now} ]" >> "${extraslog}"
			rm -f "${asntmp}" "${asntmp}.sorted" "${asntmp}.plain"
		else
			rm -f "${asntmp}" "${asntmp}.sorted" "${asntmp}.plain" "${asntmp}.out"
			echo "ASN Lookup Table not updated, ${pathasncsv} could not be read as CSV [ ${now} ]" | tee -a "${errorlog}"
			return 1
		fi
	fi
}


# Function to check for Reputation application dependencies.
reputation_depends() {
	if [ ! -x "${pathgeoip}" ]; then
		log="Application [ mmdblookup ] Not found, cannot proceed. [ ${now} ]"
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	# Download MaxMind GeoLite2-Country.mmdb on first install.
	if [ ! -f "${pathgeoipdat}" ]; then
		echo "Downloading [ MaxMind GeoLite2-Country.mmdb ] [ ${now} ]" >> "${geoiplog}"
		pfb_reentry bu scheduled
	fi

	# Exit if GeoLite2-Country.mmdb is not found
	if [ ! -f "${pathgeoipdat}" ]; then
		log="Database GeoIP [ GeoLite2-Country.mmdb ] not found. Reputation function terminated."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi

	# Clear variables and tempfiles
	count=0; countb=0; countm=0; counts=0; countr=0
}


# Reputation function to condense an IP range if a 'Max' amount of IP addresses are found in a /24 range per individual list.
reputation_max() {
	LC_ALL=C sort -u "${pfbdeny}${alias}.txt" > "${tempfile}"
	data="$(cut -d '.' -f 1-3 "${tempfile}" | awk -v max="${max}" '{a[$0]++}END{for(i in a){if(a[i] > max){print i}}}')" 

	# Classify repeat offenders by Country code
	if [ -n "${data}" ]; then
		# Iterate the octet prefixes via a here-doc (no IFS re-splitting) so the
		# loop body stays in THIS shell -- it accumulates ${count}/${countr} and
		# appends to ${dupfile}/${matchfile}. Validate each to digits/dots and
		# skip a malformed token.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			ccheck="$(${pathgeoip} -f "${pathgeoipdat}" -i "${ip}.1" country iso_code 2>&1 | grep -v 'Could\|Got\|^$' | cut -d '"' -f2)"
			# A failed GeoIP lookup yields an empty ${ccheck}; an unquoted *${ccheck}*
			# case pattern would collapse to '**' and match every ${cc}, wrongly
			# classifying the IP as a country match. Treat unknown as not-in-${cc}
			# (the block path, mirroring the default branch below).
			if [ -z "${ccheck}" ]; then
				count="$((count + 1))"
				echo "${ip}." >> "${dupfile}"
				continue
			fi
			case "${cc}" in
				*"${ccheck}"*)
					countr="$((countr + 1))"
					if [ "${ccwhite}" = 'match' ] || [ "${ccblack}" = 'match' ]; then
						echo "${ip}." >> "${matchfile}"
					fi
					;;
				*)
					count="$((count + 1))"
					echo "${ip}." >> "${dupfile}"
					;;
			esac
		done <<EOF
${data}
EOF
	else
		countr=0; count=0
	fi

	# Collect match file details
	if [ -s "${matchfile}" ] && [ "${dedup}" != 'on' ] && [ "${ccwhite}" = 'match' ]; then
		# Each matchfile line is a '10.0.0.'-style octet prefix. Read them
		# directly (no sed pre-escape, no IFS re-split), validate to digits/dots,
		# and build the anchored '^10\.0\.0\.' pattern via the shared helper so
		# only a literal prefix reaches grep.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			grep "$(pfb_anchor_octet_pattern "${ip}")" "${tempfile}" | pfb_slash24_members >> "${tempfile2}"
		done < "${matchfile}"
		counts="$(grep -c ^ "${tempfile2}")"
		if [ "${ccwhite}" = 'match' ]; then
			sed 's/$/0\/24/' "${matchfile}" >> "${tempmatchfile}"
			sed 's/^/\!/' "${tempfile2}" >> "${tempmatchfile}"
		fi
	fi

	# If no matches found remove previous matchoutfile if exists.
	# Derive header from $alias (mirrors reputation_pmax()); operate on the
	# absolute ${pfbmatchgen} path, not a relative one (issue #27).
	header="${alias##*/}"; header="${header%%.*}"
	matchoutfile="pfB_Match_Rep_${header}.txt"
	if [ ! -s "${tempmatchfile}" ] && [ -f "${pfbmatchgen}${matchoutfile}" ]; then rm -f "${pfbmatchgen}${matchoutfile}"; fi
	# Move match file to the match folder by individual blocklist name
	if [ -s "${tempmatchfile}" ]; then mv -f "${tempmatchfile}" "${pfbmatchgen}${matchoutfile}"; fi

	# Find repeat offenders in each individual blocklist outfile
	if [ -s "${dupfile}" ]; then
		if ! true > "${tempfile2}"; then
			log="reputation_max [ ${alias} ]: cannot create [ ${tempfile2} ]; aborting, keeping existing list."
			echo "${log}" | tee -a "${errorlog}"
			return
		fi
		# Each dupfile line is a '10.0.0.'-style octet prefix. Read them directly
		# (no sed pre-escape, no IFS re-split), validate to digits/dots, and build
		# the anchored '^10\.0\.0\.' pattern via the shared helper so only a
		# literal prefix reaches grep.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			grep "$(pfb_anchor_octet_pattern "${ip}")" "${tempfile}" | pfb_slash24_members >> "${tempfile2}"
		done < "${dupfile}"
		countb="$(grep -c ^ "${tempfile2}")"

		if [ "${ccblack}" = 'block' ]; then
			# #713: gate the publish on awk's own exit status (awk has no "empty
			# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
			# can't truncate the live deny list via a direct redirect; write to a
			# sibling temp and publish only on success.
			# An empty ${tempfile2} (wider rows only) must not empty the list: FNR==NR would hold for every row.
			[ ! -s "${tempfile2}" ] ||
				{ awk 'FNR==NR{a[$0];next}!($0 in a)' "${tempfile2}" "${tempfile}" > "${pfbdeny}${alias}.txt.tmp" && mv -f "${pfbdeny}${alias}.txt.tmp" "${pfbdeny}${alias}.txt"; }
			sed 's/$/0\/24/' "${dupfile}" >> "${pfbdeny}${alias}.txt"
		elif [ "${ccblack}" = 'match' ]; then
			sed 's/$/0\/24/' "${dupfile}" >> "${tempmatchfile}"
			sed 's/^/\!/' "${tempfile2}" >> "${tempmatchfile}"
		fi
	fi

	if [ "${count}" -gt 0 ]; then
		echo; echo "  Reputation (Max=${max}) - Range(s)"
		tr '\n' '|' < "${dupfile}"; echo
		LC_ALL=C sort -u "${pfbdeny}${alias}.txt" > "${tempfile}"; mv -f "${tempfile}" "${pfbdeny}${alias}.txt"
	fi

	if [ "${count}" -gt 0 ] || [ "${countr}" -gt 0 ]; then
		echo; echo '  Reputation -Max Stats'
		echo '  ------------------------------'
		printf "%-17s %-10s\n" '  Blacklisted' 'Match'
		printf "%-8s %-8s %-8s %-8s\n" '  Ranges' 'IPs' 'Ranges' 'IPs'
		echo '  ------------------------------'
		printf "%-8s %-8s %-8s %-8s\n" "  ${count}" "${countb}" "${countr}" "${counts}"
		echo
	fi
}


# "<1|0> <file>" for each list that gives its rows up, in the order given. 1 gets the /24.
pfb_pmax_owner_files() {
	awk -v customfile="${pfbcustomlists:-}" -v lists="${pfbmemberlists:-}" "${pfb_scope_awk}"'
		BEGIN { load_scopes(lists); load_kinds(customfile) }
		{
			h = $0; sub(/.*\//, "", h); sub(/\..*/, "", h)
			file[NR] = $0
			nm[NR] = h
			kd[NR] = kind(h)
			sc[NR] = scope(h)
		}
		END {
			if (NR < 1) exit
			share24(NR)
			for (i = 1; i <= NR; i++) if (dec[i] == "get" || dec[i] == "drop") print (dec[i] == "get" ? 1 : 0) " " file[i]
		}'
}


# reputation_pmax() with a result copy (.res) for every list in "$@"; ${data} holds the /24 prefixes over the
# limit. "<prefix> <getter> <list> ...": the getter gets the /24, and it and every listed list lose their rows.
# pmax.applied holds the groups of the last pass that
# finished, closed by an 'end' line. When it is there and no group changed, every list keeps its file, with its
# /24s and its Suppression (the recompute drops the record when a list it names serves its result again).
# Otherwise every list is rebuilt from its result. The record loses its 'end' line before the first list changes
# and gets the new groups and 'end' once every list is done: a pass that stops rebuilds every list next time.
pfb_pmax_groups() {
	pg="${tmpdir}/pfb_pmax_groups"; pga="${pfbsnap}pmax.applied"
	rm -rf "${pg}"; mkdir -p "${pg}" || { echo "reputation_pmax: cannot create [ ${pg} ]; aborting." | tee -a "${errorlog}"; return; }
	for pfbfile do
		case "${pfbfile##*/}" in pfB*.txt|*_v6.txt) continue ;; esac
		pfbname="${pfbfile##*/}"; echo "${pfbsnap}${pfbname%.txt}.res"
	done > "${pg}/res"
	printf '%s\n' "${data}" > "${pg}/over"
	# One line per list that gets the /24; several lines may have the same prefix. Glob order, then sorted with the record.
	if ! awk -v customfile="${pfbcustomlists:-}" -v resfile="${pg}/res" -v lists="${pfbmemberlists:-}" "${pfb_scope_awk}"'
		BEGIN {
			load_scopes(lists)
			load_kinds(customfile)
			while ((getline line < ARGV[1]) > 0) if (line != "") over[line]
			close(ARGV[1])
			while ((getline file < resfile) > 0) {
				if (file == "") continue
				h = file; sub(/.*\//, "", h); sub(/\..*/, "", h)
				while ((rc = (getline line < file)) > 0) {
					n = split(line, r, "/")
					if (n > 1 && r[2] + 0 < 24) continue
					p = r[1]
					if (!sub(/\.[0-9]+$/, "", p) || !(p in over) || (p, h) in seen) continue
					seen[p, h]
					seq[p]++
					at[p, seq[p]] = h
				}
				if (rc < 0) exit 1
				close(file)
			}
			for (p in seq) {
				n = seq[p]
				for (i = 1; i <= n; i++) {
					nm[i] = at[p, i]
					kd[i] = kind(nm[i])
					sc[i] = scope(nm[i])
				}
				share24(n)
				for (i = 1; i <= n; i++) if (dec[i] == "get") {
					lineout = p " " nm[i]
					for (j = 1; j <= n; j++) if (dec[j] == "drop" && stand[j] == nm[i]) lineout = lineout " " nm[j]
					print lineout
				}
			}
			exit
		}' "${pg}/over" > "${pg}/G.raw" || ! LC_ALL=C sort "${pg}/G.raw" > "${pg}/G" ||
		! { [ ! -f "${pga}" ] || [ "$(tail -n 1 "${pga}")" != 'end' ] || grep -v '^end$' "${pga}" | LC_ALL=C sort; } > "${pg}/O" ||
		! LC_ALL=C comm -3 "${pg}/O" "${pg}/G" > "${pg}/changed"; then
		echo 'reputation_pmax: group scan failed; aborting, the next pass does it again.' | tee -a "${errorlog}"
		return
	fi
	# A finished record with the same groups: the lists are as the groups make them. Otherwise (no record, no
	# 'end' line, or a group changed) every list is rebuilt from its result.
	if [ -f "${pga}" ] && [ "$(tail -n 1 "${pga}")" = 'end' ] && [ ! -s "${pg}/changed" ]; then
		echo "  Ranges [ $(awk '!s[$1]++ { n++ } END { print n + 0 }' "${pg}/G") ], unchanged"
		emptyfiles
		return
	fi
	if ! sed -e 's#.*/##' -e 's#\.res$##' "${pg}/res" > "${pg}/touched"; then
		echo 'reputation_pmax: list scan failed; aborting, the next pass does it again.' | tee -a "${errorlog}"
		return
	fi
	# The record loses its 'end' line before any list changes. One that already has none is unfinished, and the
	# lists are rebuilt either way: a pass that stops here rebuilds every list next time.
	if [ -f "${pga}" ] && [ "$(tail -n 1 "${pga}")" = 'end' ] && { ! grep -v '^end$' "${pga}" > "${pga}.new" || ! mv -f "${pga}.new" "${pga}"; }; then
		rm -f "${pga}" "${pga}.new"
		[ ! -f "${pga}" ] || { echo 'reputation_pmax: cannot update pmax.applied; aborting, keeping existing lists.' | tee -a "${errorlog}"; return; }
	fi
	count=0
	while IFS= read -r h; do
		[ -f "${pfbsnap}${h}.res" ] && [ -f "${pfbdeny}${h}.txt" ] || continue
		if ! awk -v h="${h}" '
			FILENAME == ARGV[1] { for (i = 2; i <= NF; i++) if ($i == h) lose[$1]; if ($2 == h) add = add $1 ".0/24\n"; next }
			{ n = split($0, r, "/"); p = r[1]; if ((n < 2 || r[2] + 0 >= 24) && sub(/\.[0-9]+$/, "", p) && (p in lose)) next; print }
			END { printf "%s", add }' "${pg}/G" "${pfbsnap}${h}.res" > "${pg}/list" || ! mv -f "${pg}/list" "${pfbdeny}${h}.txt"; then
			echo "reputation_pmax: cannot rebuild [ ${h} ]; aborting, the next pass rebuilds it." | tee -a "${errorlog}"
			return
		fi
		count=$((count + 1))
	done < "${pg}/touched"
	if [ "${dedup}" = 'on' ] && [ "${count}" -gt 0 ]; then
		if ! ( awk 'FNR==NR{t[$0];next}!($1 in t)' "${pg}/touched" "${masterfile}" &&
			while IFS= read -r h; do [ ! -f "${pfbdeny}${h}.txt" ] || awk -v a="${h}" '{print a " " $0}' "${pfbdeny}${h}.txt" || exit 1; done < "${pg}/touched"
		) > "${pg}/master" || ! mv -f "${pg}/master" "${masterfile}" || ! cut -d ' ' -f2 "${masterfile}" > "${mastercat}"; then
			echo 'reputation_pmax: masterfile update failed; aborting, the next pass rebuilds it.' | tee -a "${errorlog}"
			return
		fi
	fi
	if ! { cat "${pg}/G" && echo 'end'; } > "${pga}.new" || ! mv -f "${pga}.new" "${pga}"; then
		echo 'reputation_pmax: cannot record the groups; the next pass rebuilds their lists.' | tee -a "${errorlog}"
		return
	fi
	echo "  Ranges [ $(awk '!s[$1]++ { n++ } END { print n + 0 }' "${pg}/G") ], changed [ $(grep -c ^ "${pg}/changed") ], lists rebuilt [ ${count} ]"
	emptyfiles
}


# Reputation function 'pMax'. (No Country code exclusions)
reputation_pmax(){
	echo; echo; echo '===[ Reputation - pMax ]======================================'
	echo; echo "  Querying for repeat offenders ( pMax=${max} ) [ ${now} ]"
	set -- "${pfbdeny}"*.txt
	case "${1}" in "${pfbdeny}"\*.txt) set -- /dev/null ;; esac
	if ! true > "${tempfile}"; then
		log="reputation_pmax: cannot create [ ${tempfile} ]; aborting, keeping existing lists."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	# Every list has a copy of its recompute result (.res) while the follow-up is on. pmax.applied keeps the
	# groups; a missing or unfinished record, or any changed group, rebuilds every list (pfb_pmax_groups()).
	pfbres=1
	# once: De-Duplication on and more than one scope. A row counts for its first file only.
	pfb_once=0
	if [ "${dedup}" = 'on' ] && pfb_scopes_differ "${pfbmemberlists:-}"; then
		pfb_once=1
	fi
	pfb_src=''
	for pfbfile do
		case "${pfbfile##*/}" in pfB*.txt|*_v6.txt) continue ;; esac
		# A Custom List's rows that an earlier list covers count once (pfb_recompute()'s .counted); every other
		# list counts its recompute result, never the rows Suppression left.
		pfbcounted="${pfbfile##*/}"; pfbcounted="${pfbsnap}${pfbcounted%.txt}"
		[ -f "${pfbcounted}.res" ] || pfbres=0
		# A .txt.new still beside the list means this recompute died before the swap: the old path runs.
		[ -f "${pfbfile}.new" ] && pfbres=0
		if [ -f "${pfbcounted}.counted" ]; then pfbcounted="${pfbcounted}.counted"
		elif [ -f "${pfbcounted}.res" ]; then pfbcounted="${pfbcounted}.res"
		else pfbcounted="${pfbfile}"; fi
		if [ "${pfb_once}" -eq 1 ]; then
			pfb_src="${pfb_src} ${pfbcounted}"
		elif ! cut -d '.' -f 1-3 "${pfbcounted}" >> "${tempfile}"; then
			log='reputation_pmax: deny-folder source scan failed; aborting, keeping existing lists.'
			echo "${log}" | tee -a "${errorlog}"
			return
		fi
	done
	if [ "${pfb_once}" -eq 1 ] && { ! awk -v files="${pfb_src}" '
		BEGIN {
			n = split(files, a, " ")
			for (i = 1; i <= n; i++) if (a[i] != "") {
				gen++
				while ((rc = (getline row < a[i])) > 0) {
					if ((row in seen) && seen[row] < gen) continue
					print row
					if (!(row in seen)) seen[row] = gen
				}
				if (rc < 0) exit 1
				close(a[i])
			}
		}' > "${tempfile2}" || ! cut -d '.' -f 1-3 "${tempfile2}" > "${tempfile}"; }; then
		log='reputation_pmax: deny-folder source scan failed; aborting, keeping existing lists.'
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	if ! data="$(awk -v max="${max}" -v placeholder="${ip_placeholder3}" '{a[$0]++}END{for(i in a){if(a[i] > max && i != placeholder){print i}}}' "${tempfile}")"; then
		log='reputation_pmax: deny-folder source scan failed; aborting, keeping existing lists.'
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	# issue #5775: before either path publishes a /24. The old path then drops pmax.applied and leaves this.
	if ! printf 'end\n' > "${pfbsnap}pmax.held"; then
		log="reputation_pmax: cannot record [ ${pfbsnap}pmax.held ]; aborting, keeping existing lists."
		echo "${log}" | tee -a "${errorlog}"
		return
	fi
	if [ "${pfbres}" -eq 1 ]; then
		pfb_pmax_groups "$@"
		return
	fi
	# The old path collapses lists that no record names: the next pass with every copy rebuilds every list.
	pfb_recompute_forget_groups || return

	if [ -n "${data}" ]; then
		# Find repeat offenders in each individual blocklist outfile
		echo '  Processing [ Block ] IPs'
		count=0
		# Create the lists of added ranges and taken rows up front, so the reads below always find them.
		for pfbnew in "${addfile}" "${dedupfile}"; do
			if ! true > "${pfbnew}"; then
				log="reputation_pmax: cannot create [ ${pfbnew} ]; aborting, keeping existing lists."
				echo "${log}" | tee -a "${errorlog}"
				return
			fi
		done

		# Iterate the octet prefixes via a here-doc (no IFS re-splitting) so the
		# loop body stays in THIS shell -- it accumulates ${count} and appends to
		# ${dedupfile}/${addfile}. Validate each to digits/dots, then build the
		# anchored '^10\.0\.0\.' pattern via the shared helper so only a literal
		# prefix reaches grep.
		while IFS= read -r ip; do
			pfb_is_octet_prefix "${ip}" || continue
			count="$((count + 1))"
			ii="$(pfb_anchor_octet_pattern "${ip}.")"
			if ! true > "${tempfile2}"; then
				log="reputation_pmax: cannot create [ ${tempfile2} ]; aborting, keeping existing lists."
				echo "${log}" | tee -a "${errorlog}"
				return
			fi
			for pfbfile do
				case "${pfbfile##*/}" in pfB*.txt|*_v6.txt) continue ;; esac
				grep -al "${ii}" "${pfbfile}" >> "${tempfile2}"
				grep_rc=$?
				if [ "${grep_rc}" -gt 1 ]; then
					log='reputation_pmax: deny-folder match scan failed; aborting, keeping existing lists.'
					echo "${log}" | tee -a "${errorlog}"
					return
				fi
			done
			if ! list="$(cat "${tempfile2}")"; then
				log='reputation_pmax: deny-folder match scan failed; aborting, keeping existing lists.'
				echo "${log}" | tee -a "${errorlog}"
				return
			fi
			# A file whose only row in the /24 is wider than it loses nothing, so it is not a candidate.
			# The rows of the other files stay where they are.
			list="$(printf '%s\n' "${list}" | while IFS= read -r blfile; do
				[ -n "${blfile}" ] && grep "${ii}" "${blfile}" | pfb_slash24_members | grep -q . && echo "${blfile}"
			done | pfb_pmax_owner_files)"

			# Iterate the matched blocklist files via a here-doc (no IFS re-split)
			# so the inner body's file accumulation stays in THIS shell.
			while IFS=' ' read -r blget blfile; do
				[ -z "${blfile}" ] && continue
				header="${blfile##*/}"; header="${header%%.*}"
				grep "${ii}" "${blfile}" | pfb_slash24_members > "${tempfile}"
				# Only a wider row of this list is in the /24: the list loses nothing and gets no /24.
				[ -s "${tempfile}" ] || continue
				# #713: gate the publish on awk's own exit status (awk has no "empty
				# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
				# can't truncate this blocklist via an unconditional mv.
				awk 'FNR==NR{a[$0];next}!($0 in a)' "${tempfile}" "${blfile}" > "${tempfile2}" && mv -f "${tempfile2}" "${blfile}"

				if [ "${blget}" -eq 1 ]; then
					echo "${ip}.0/24" >> "${blfile}"
					echo "${header}" "${ip}." >> "${dedupfile}"
					echo "${header}" "${ip}.0/24" >> "${addfile}"
				else
					echo "${header}" "${ip}." >> "${dedupfile}"
				fi
			done <<EOF
${list}
EOF
		done <<EOF
${data}
EOF

		# Remove repeat offenders in masterfile
		echo '  Removing   [ Block ] IPs'
		if ! true > "${tempfile}"; then
			log="reputation_pmax: cannot create [ ${tempfile} ]; aborting, keeping existing masterfile."
			echo "${log}" | tee -a "${errorlog}"
			return
		fi
		# Each dedupfile line is '<alias> 10.0.0.'. Anchor it at column 0 and escape
		# the prefix's dots (via pfb_anchor_octet_pattern; the alias field is \w-only,
		# so escaping the dots is sufficient) so the removal grep matches ONLY this
		# alias's own rows in that /24. An unanchored grep -F over-matched a SIBLING
		# alias whose name ends with this one's (e.g. row 'XMYLIST 1.2.3.9' contains
		# the substring 'MYLIST 1.2.3.'), silently dropping its masterfile entry (#730).
		while IFS= read -r ips; do
			[ -z "${ips}" ] && continue
			grep "$(pfb_anchor_octet_pattern "${ips}")" "${masterfile}" | pfb_slash24_members >> "${tempfile}"
		done < "${dedupfile}"
		countb="$(grep -c ^ "${tempfile}")"
		# #713: gate the publish on awk's own exit status (awk has no "empty
		# result = rc 1" quirk -- non-zero is a real error) so a failed dedup
		# can't truncate masterfile via an unconditional mv. An empty ${tempfile} (no list lost a row) must
		# not empty it either: FNR==NR would hold for every row.
		[ ! -s "${tempfile}" ] ||
			{ awk 'FNR==NR{a[$0];next}!($0 in a)' "${tempfile}" "${masterfile}" > "${tempfile2}" && mv -f "${tempfile2}" "${masterfile}"; }
		# issue #1263: awk 1 guarantees masterfile stays newline-terminated --
		# cat would silently inherit addfile's bare tail if it lacked one.
		awk 1 "${addfile}" >> "${masterfile}"
		cut -d ' ' -f2 "${masterfile}" > "${mastercat}"

		echo; echo '  Removed the following IP ranges:'
		sed -e 's/^.* //' -e 's/0\/24//' "${addfile}" | tr '\n' '|'; echo

		echo; echo '  Reputation - pMax Stats'
		echo '  ----------------'
		printf "%-8s %-8s\n" '  Ranges' 'IPs'
		echo '  ----------------'
		printf "%-8s %-8s\n" "  ${count}" "${countb}"

		emptyfiles # Call emptyfiles function
	else
		echo '  Reputation -pMax ( None )'
	fi
}


# One failure exit for every writing step of an ET pass: $1 names the step, so an
# operator reads which one failed rather than a bare status. $2 is that status.
pfb_et_abort() {
	rm -rf "${etstage}"
	echo 'ET processing failed'
	echo " [ ${alias} ] ET processing failed at ${1}, exit ${2}; aborting ET processing [ ${now} ]" >> "${errorlog}"
}


# Function to split ET Pro IPREP into category files and compile selected blocked categories into outfile.
#
# issue #2683: the exit contract pfb_download() gates on. A failing status is
# returned verbatim rather than collapsed to 1, so a child killed at issue
# #2658's extraction ceiling reaches the caller as the 153 that names it.
#
# issue #5403: with etscope 'feed' the category files and the ET Match list belong to another
# feed: only this feed's own list is written.
processet() {
	[ "${etscope}" = 'feed' ] && etmatch='x'
	if [ -s "${pfborig}${alias}.orig" ]; then
		if ! true > "${tempfile}" || ! true > "${tempfile2}"; then
			log="processet [ ${alias} ]: cannot create ET scratch file(s); aborting ET processing."
			echo "${log}" | tee -a "${errorlog}"
			return 1
		fi

		# ET CSV format (IP, Category, Score)
		echo; echo; echo 'Compiling ET IPREP IQRisk based upon user selected categories'

		etcat='ET_Cnc ET_Bot ET_Spam ET_Drop ET_Spywarecnc ET_Onlinegaming ET_Drivebysrc ET_Cat8 ET_Chatserver ET_Tornode
			ET_Cat11 ET_Cat12 ET_Compromised ET_Cat14 ET_P2Pnode ET_Proxy ET_Ipcheck ET_Cat18 ET_Utility ET_DDostarget
			ET_Scanner ET_Cat22 ET_Brute ET_Fakeav ET_Dyndns ET_Undesireable ET_Abusedtld ET_Selfsignedssl ET_Blackhole ET_RAS
			ET_P2Pcnc ET_Cat32 ET_Parking ET_VPN ET_Exesource ET_Cat36 ET_Mobilecnc ET_Mobilespyware ET_Skypenode
			ET_Bitcoin ET_DDosattacker'

		# Written beside the files in service and moved over them at the end of the pass.
		etstage="${etdir}/.split"
		rm -rf "${etstage}"
		mkdir "${etstage}" || { etrc=$?; pfb_et_abort 'the split folder' "${etrc}"; return "${etrc}"; }

		# The names go through the environment: FreeBSD's awk refuses the line breaks of
		# ${etcat} in a -v value. An FE or FF byte is never UTF-8, and at the head of a
		# published list FF FE or FE FF reads as a UTF-16 mark (issue #5366).
		ET_NAMES="${etcat}" ET_STAGE="${etstage}" LC_ALL=C awk -F, '
			BEGIN {
				n = split(ENVIRON["ET_NAMES"], name, " ")
				for (c = 1; c <= n; c++) {
					# Some ET categories are not in use (For future use)
					if (index(" 8 11 12 14 18 22 32 36 ", " " c " ")) continue
					file[c] = ENVIRON["ET_STAGE"] "/" name[c] ".txt"
					printf "" > file[c]
				}
			}
			NF < 3 || !($2 in file) || index($1, "\376") || index($1, "\377") { next }
			{ print $1 > file[$2] }
		' "${pfborig}${alias}.orig" || { etrc=$?; pfb_et_abort 'the category split' "${etrc}"; return "${etrc}"; }

		# issue #5384: no row named a category, so nothing is published and the lists in service stay.
		etany=
		for etfile in "${etstage}/"*.txt; do
			if [ -s "${etfile}" ]; then
				etany=1
			fi
		done
		if [ -z "${etany}" ]; then
			rm -rf "${etstage}"
			echo " [ ${alias} ] no row names an ET category; the lists in service are kept [ ${now} ]" | tee -a "${errorlog}"
			return 1
		fi

		data="$(ls "${etstage}" | sed 's/\.txt//')"
		printf "%-10s %-25s\n" '  Action' 'Category'
		echo '-------------------------------------------'

		for list in ${data}; do
			# etblock/etmatch are ", "-separated token lists (see the sed transform
			# above); pad both sides with the delimiter and anchor on it so a token
			# only matches its OWN whole entry -- a bare "*$list*" substring glob
			# would let e.g. a selected name that extends ET_P2Pnode also match it (issue #713
			# bug 6). The padded 'x' sentinel (no selection) still matches nothing
			# real, since no category is literally named 'x'.
			case ", ${etblock}, " in
				*", ${list}, "*)
					printf "%-10s %-25s\n" '  Block: ' "${list}"
					# issue #1263: awk 1 supplies a record terminator cat doesn't --
					# a category file no longer welds onto the next one accumulated.
					# Both accumulations stay on ONE line: pfblockerng_cat_weld_more_spec.sh
					# extracts each statement by line number and evals it.
					awk 1 "${etstage}/${list}.txt" >> "${tempfile}" || { etrc=$?; pfb_et_abort "the ${list} block accumulation" "${etrc}"; return "${etrc}"; }
					;;
			esac
			case ", ${etmatch}, " in
				*", ${list}, "*)
					printf "%-10s %-25s\n" '  Match: ' "${list}"
					awk 1 "${etstage}/${list}.txt" >> "${tempfile2}" || { etrc=$?; pfb_et_abort "the ${list} match accumulation" "${etrc}"; return "${etrc}"; }
					;;
			esac
		done
		echo '-------------------------------------------'

		if [ -f "${tempfile}" ]; then
			mv -f "${tempfile}" "${pfborig}${alias}.orig" || { etrc=$?; pfb_et_abort 'the block publish' "${etrc}"; return "${etrc}"; }
		fi
		if [ "${etmatch}" != 'x' ]; then
			mv -f "${tempfile2}" "${pfbmatchgen}pfB_Match_ET_v4.txt" || { etrc=$?; pfb_et_abort 'the match publish' "${etrc}"; return "${etrc}"; }
		fi
		if [ "${etscope}" = 'feed' ]; then
			rm -rf "${etstage}"
			countf="$(grep -cv "^${ip_placeholder2}$" "${pfborig}${alias}.orig")"
			echo; echo "Category files and Match list left to the feed that owns them  Final count [ ${countf} ]"
			return 0
		fi
		mv -f "${etstage}/ET_"* "${etdir}/" || { etrc=$?; pfb_et_abort 'the category publish' "${etrc}"; return "${etrc}"; }
		rm -rf "${etstage}"
		# Files of a category name that is no longer used.
		for file in "${etdir}/ET_"*; do
			list="${file##*/}"
			echo "${data}" | grep -qxF "${list%.txt}" || rm -rf "${file}"
		done

		# issue #1263: awk 1 supplies a record terminator cat doesn't -- an
		# unterminated ET_* file no longer welds its last row onto the next file's first.
		counto="$(awk 1 "${etdir}"/ET_* | grep -cv '^#\|^$')"; countf="$(grep -cv "^${ip_placeholder2}$" "${pfborig}${alias}.orig")"
		echo; echo "All ET Folder count [ ${counto} ]  Final count [ ${countf} ]"
		return 0
	else
		echo; echo 'No ET .orig File Found!'
		echo " [ ${alias} ] No ET .orig file found; aborting ET processing [ ${now} ]" >> "${errorlog}"
		return 1
	fi
}


# Function to extract IP addresses from XLSX files.
#
# issue #2666: the exit contract pfb_download() gates on. A failing status is
# returned verbatim rather than collapsed to 1, so a child killed at issue
# #2658's extraction ceiling reaches the caller as the 153 that names it.
#
# issue #2682: an extraction that parses but yields no address is part of that
# contract -- it refuses the refresh instead of publishing an empty feed.
#
# issue #2684: the shared-strings part is streamed, not written to a file. It is
# XML, so it expands by two orders of magnitude past the workbook carrying it --
# 4,181,827 bytes from a 20,897-byte workbook on the fixture in
# tests/shell/pfblockerng_processxlsx_stream_spec.sh, and 10,083,388 from 49,160
# on a real ZIP-in-ZIP workbook -- while ${tmpdir} is a RAM disk on a default
# use_mfs_tmpvar install.
processxlsx() {
	# issue #5424: dnsbl reads ${pfbdomainorig}; any other argument keeps ${pfborig}.
	if [ "${1:-}" = 'dnsbl' ]; then
		xlsxorig="${pfbdomainorig}"
	else
		xlsxorig="${pfborig}"
	fi

	if [ ! -x "${pathtar}" ]; then
		log='Application [ TAR ] Not found, cannot proceed.'
		echo "${log}" | tee -a "${errorlog}"
		return 1
	fi

	if [ ! -s "${xlsxorig}${alias}.raw" ]; then
		echo 'XLSX download file missing'
		echo " [ ${alias} ] XLSX download file missing [ ${now} ]" >> "${errorlog}"
		return 1
	fi

	# A SIBLING of the extraction target, never a file inside it: the container is
	# untrusted, and a member landing on this path would hand a remote feed the
	# status the publish gate below reads. ${tmpxlsx} is "${tmpdir}/xlsx/", so this
	# is "${tmpdir}/xlsx.rc" -- still inside the run's own 0700 mktemp directory.
	xlsxtarrc="${tmpxlsx%/}.rc"
	xlsxstage="${xlsxorig}${alias}.orig.tmp"

	# Only ONE status may be lost to the pipe, and neither of the two that decide
	# the feed is expendable: POSIX sh has no `pipefail` (and `set -o pipefail` is
	# not an option here -- `set` is a special builtin, so an option a base system
	# does not support aborts the whole script rather than failing one command).
	# So `grep` is the pipeline's LAST stage, which keeps its no-match exit 1
	# (issue #2682) as the pipeline's own status, and tar's status is stashed to a
	# file. Nothing can pre-seed that stash: it is not a path any container member
	# can reach, and ${tmpdir} is a fresh 0700 mktemp directory every run.
	# `set --` names ONE workbook: the glob splats into tar's argument list, where
	# every match after the first is a member selector, not a second archive.
	# The container is untrusted: only top-level workbook members are extracted (a
	# nested one is never read), with none of the archive's owners, modes, attributes
	# or file flags restored (the flags PHP passes as PFB_TAR_EXTRACT_FLAGS), and a
	# workbook that is not a plain file is refused before it is read. The part reaches
	# `grep` through a pipe, which the per-file ceiling never bounds, so its line length
	# is bounded here: `tr` cuts at every ASCII byte that is neither a word character nor
	# a dot (tags included), which is already a word boundary to `grep -w`, so the matches
	# are unchanged; bytes above ASCII stay, as a letter they spell is part of a word.
	# A run longer than that is DROPPED, never split: a split is a line end inside the
	# run, which `grep -w` would read as a word boundary the cell never had (4095 letters
	# glued to 192.0.2.10 published 92.0.2.10). `fold` cuts every run into pieces of at
	# most 4096 bytes, far beyond an address, so `awk` never holds more than one piece;
	# `awk` then drops each full piece and the piece after it, the run's tail. A run of
	# exactly 4096 bytes (or a multiple) looks like a full piece, so the line after it is
	# dropped as well: fail-closed, an address lost but never one the cell did not hold.
	# In a workbook that line is the cell's closing tag. All three run on bytes
	# (LC_ALL=C), whatever the caller's locale.
	"${pathtar}" -xf "${xlsxorig}${alias}.raw" --no-same-owner --no-same-permissions --numeric-owner \
		--no-xattrs --no-acls --no-fflags --include='*.[xX][lL][sS][xX]' --exclude='*/*' -C "${tmpxlsx}" &&
		set -- "${tmpxlsx}"*.[xX][lL][sS][xX] &&
		[ -f "$1" ] && [ ! -L "$1" ] &&
		{ "${pathtar}" -xOf "$1" "xl/sharedStrings.xml" || echo "$?" > "${xlsxtarrc}"; } |
			LC_ALL=C tr -c 'A-Za-z0-9_.\n\200-\377' '\n' | LC_ALL=C fold -b -w 4096 |
			LC_ALL=C awk 'length($0) >= 4096 { long = 1; next } long { long = 0; next } { print }' |
			grep -aoEw "(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)" > "${xlsxstage}"
	xlsxrc=$?
	# issue #5372: the pass above lists every address. This one takes each entry of a cell that is
	# exactly one network or one range, and marks the addresses it was read from ("address -"), one
	# listed occurrence each, so the entry takes their place. An entry ends at the cell's edge, a
	# blank, a comma, a semicolon or a line break. A semicolon can also end an escaped character: the
	# text after one is no entry, unless it is an escaped blank or line break. Nothing is taken next
	# to a cut at 4096 bytes, or from a cell whose text is stored in parts (more than one <t>), as
	# the entry may go on there. A cell holds at most 32767 characters, so never 4096 entries.
	# A no-break space, raw or escaped, also ends an entry (issue #5402).
	# An address stays listed where the list parser may not load it from the entry. It reads a range
	# as networks and may drop all but the first address of each (CIDR Limit, reserved blocks), so
	# the last one stays, unless it is even and thus a network of its own. It rewrites a /24 to end
	# in .0, so any other address of one stays. It refuses a range with leading zeros.
	if [ "${xlsxrc}" -eq 0 ] && [ ! -s "${xlsxtarrc}" ]; then
		{ "${pathtar}" -xOf "$1" "xl/sharedStrings.xml" || echo "$?" > "${xlsxtarrc}"; } |
			LC_ALL=C tr ' \t\r,;>' '[\n*]' | LC_ALL=C fold -b -w 4096 |
			LC_ALL=C awk '
				BEGIN {
					padded = "(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
					octet = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
					network = padded "\\." padded "\\." padded "\\." padded "/0*([12]?[0-9]|3[0-2])"
					address = octet "\\." octet "\\." octet "\\." octet
					entry = "^(" network "|" address "-" address ")$"
				}
				function number(ip,   o) { split(ip, o, "."); return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
				function take(e,   ends, low, high) {
					print e
					if (split(e, ends, "/") == 2) {
						if (ends[2] + 0 != 24 || number(ends[1]) % 256 == 0) print ends[1] " -"
						return
					}
					split(e, ends, "-")
					low = ends[1]; high = ends[2]
					if (number(low) > number(high)) { low = ends[2]; high = ends[1] }
					print low " -"
					if (high == low || number(high) % 2 == 0) print high " -"
				}
				{
					doubt = cut || length($0) >= 4096
					cut = length($0) >= 4096
					at = index($0, "<")
					text = at ? substr($0, 1, at - 1) : $0
					if (!doubt) sub(/&#(0*(9|10|13|32|160)|x0*(9|[aAdD]|20|[aA]0))$/, "", text)
					n = split(text, piece, "\302\240")
					for (k = 1; k <= n; k++) if (open && !doubt && (k > 1 || !glued) && piece[k] ~ entry && found < 4096) taken[++found] = piece[k]
					glued = doubt || text ~ /&[^&]*$/
				}
				at {
					tag = substr($0, at + 1)
					sub(/[A-Za-z0-9_]+:/, "", tag)
					open = glued = 0
					if (tag ~ /^t\/?$/) { parts++; open = 1 }
					if (tag ~ /^!/) parts++ # a comment or CDATA section: the text goes on behind it
					if (tag ~ /^\/(si|is)$/ && parts == 1 && found < 4096) for (i = 1; i <= found; i++) take(taken[i])
					if (tag ~ /^\/?(si|is)$/) parts = found = 0
				}' >> "${xlsxstage}"
		xlsxrc=$?
	fi
	if [ "${xlsxrc}" -eq 0 ] && [ ! -s "${xlsxtarrc}" ]; then
		LC_ALL=C sort -o "${xlsxstage}" "${xlsxstage}" &&
			LC_ALL=C awk '
				$1 != last { if (count > 0) print last; last = $1; count = 0 }
				{ count += (NF > 1) ? -1 : 1 }
				END { if (count > 0) print last }' "${xlsxstage}" > "${xlsxstage}.new" &&
			mv -f "${xlsxstage}.new" "${xlsxstage}"
		xlsxrc=$?
	fi
	# tar's stashed status is read only when `grep` ran to completion -- exit 0 or
	# its no-match 1 -- and BEFORE the publish: a partial read still emits an
	# address for `grep` to match, so publishing would be issue #2666's defect
	# again, a truncated feed reported as a success. Above 1 the pipeline's own
	# status stands, because tar cannot be the cause: its only output is the pipe,
	# and RLIMIT_FSIZE does not bound a pipe write, so issue #2658's ceiling can
	# only kill the stage that writes a FILE. tar merely dies of EPIPE behind it,
	# and reading that over the 153 would cost pfb_extract_cap_note() the one
	# value it keys on to tell the operator "too large".
	if [ "${xlsxrc}" -le 1 ] && [ -s "${xlsxtarrc}" ]; then
		xlsxrc="$(cat "${xlsxtarrc}")"
	fi
	# `chmod` before the rename because published feeds have unprivileged readers
	# and a rename would hand the file the run's umask (as pfb_stage_publish()).
	# (POSIX permits sort -o's file among its inputs.)
	if [ "${xlsxrc}" -eq 0 ]; then
		LC_ALL=C sort -u -o "${xlsxstage}" "${xlsxstage}" &&
			chmod 644 "${xlsxstage}" &&
			mv -f "${xlsxstage}" "${xlsxorig}${alias}.orig"
		xlsxrc=$?
	fi
	rm -rf "${tmpxlsx}"* "${xlsxtarrc}"

	if [ "${xlsxrc}" -ne 0 ]; then
		# -rf, not -f: crash-leftover DIRECTORY debris here would otherwise survive
		# every later run and keep refusing the feed.
		rm -rf "${xlsxstage}" "${xlsxstage}.new"
		echo 'XLSX processing failed'
		echo " [ ${alias} ] XLSX processing failed, exit ${xlsxrc}; keeping existing [ ${now} ]" >> "${errorlog}"
		return "${xlsxrc}"
	fi

	countf="$(grep -cv "^${ip_placeholder2}$" "${xlsxorig}${alias}.orig")"
	echo; echo "Final count [ ${countf} ]"
	return 0
}


# Concatenate globbed files record-by-record so producer failures are observable.
pfb_concat_records() {
	_pfb_concat_output="$1"; shift
	if ! true > "${_pfb_concat_output}"; then
		return 1
	fi
	for _pfb_concat_file do
		if ! awk 1 "${_pfb_concat_file}" >> "${_pfb_concat_output}"; then
			return 1
		fi
	done
}

# Function to report final pfBlockerNG statistics.
closingprocess() {
	counto=0
	echo; echo '===[ FINAL Processing ]====================================='; echo
	if [ -d "${pfborig}" ] && [ "$(ls -A "${pfborig}")" ]; then
		# Sum each globbed file as a separate awk input so missing record terminators
		# cannot weld adjacent files, and a producer failure remains observable.
		set -- "${pfborig}"*_v4.aggcount
		case "${1}" in "${pfborig}"\*_v4.aggcount) set -- /dev/null ;; esac
		if pfb_concat_records "${tempfile}" "$@" &&
			counto="$(awk '{s += $1} END {print s + 0}' "${tempfile}")"; then
			:
		else
			counto='incomplete'
			log='closing: original count producer failed; count unreliable.'
			echo "${log}" | tee -a "${errorlog}"
		fi
		if [ "${counto}" = 0 ]; then
			set -- "${pfborig}"*_v4.orig
			case "${1}" in "${pfborig}"\*_v4.orig) set -- /dev/null ;; esac
			if pfb_concat_records "${tempfile}" "$@" &&
				counto="$(awk '!/^#|^$/{n++} END {print n + 0}' "${tempfile}")"; then
				:
			else
				counto='incomplete'
				log='closing: original count fallback producer failed; count unreliable.'
				echo "${log}" | tee -a "${errorlog}"
			fi
		fi
	fi

	# Execute when 'de-duplication' is enabled
	if [ "${alias}" = 'on' ]; then
		LC_ALL=C sort -o "${masterfile}" "${masterfile}"
		# issue #3154: byte order, in place -- no consumer computes on the old octet ordering
		# (the Masterfiles log view is its only reader) and s3 re-sorted it anyway.
		LC_ALL=C sort -o "${mastercat}" "${mastercat}"

		echo "   [ Original IP count   ]  [ ${counto} ]"
		countm="$(grep -c ^ "${masterfile}")"
		echo; echo "   [ Final IP Count  ]  [ ${countm} ]"; echo

		# issue #1084: mastercat (s1/s3) carries BOTH families, so the deny concat (s2/s4) must.
		# issue #1263: awk 1 supplies a missing record terminator -- no weld into the neighbour.
		# issue #3154/#3165: one producer, one in-place sort, both behind a checked status -- a
		# failed stage or a short write (skewing the count either way) must refuse the verdict.
		set -- "${pfbdeny}"*.txt
		# Only an unmatched glob leaves the pattern itself in $1; a real path awk cannot open
		# has to reach awk, so the count refuses instead of reading zero.
		case "${1}" in "${pfbdeny}*.txt") [ -e "${1}" ] || set -- /dev/null ;; esac
		# A Custom List keeps its rows, so its repeats are not duplicates.
		customset=/dev/null
		if [ -f "${pfbcustomlists:-}" ]; then
			customset="${pfbcustomlists}"
		fi
		if awk 1 "$@" > "${tempfile}" && LC_ALL=C sort -o "${tempfile}" "${tempfile}"; then
			s2="$(grep -cv "^${ip_placeholder2}$" "${tempfile}")"
			# A repeat is two lists of one scope. One scope counts the same as a row.
			if [ -s "${customset}" ] || pfb_scopes_differ "${pfbmemberlists:-}"; then
				# The sorted concatenation names the candidates in order; the deny files
				# that are not Custom Lists then count them, with no second sort.
				s4="$(LC_ALL=C awk -v lists="${pfbmemberlists:-}" "${pfb_scope_awk}"'
					BEGIN { load_scopes(lists) }
					FILENAME == ARGV[1] { c[$1]; next }
					FILENAME == ARGV[2] { k = $0 ""; if (FNR > 1 && k == p && !(k in w)) { w[k] = 0; d[++n] = k }; p = k; next }
					n == 0 { exit }
					{ b = FILENAME; sub(/.*\//, "", b); sub(/\.txt$/, "", b); if (!(b in c) && ($0 in w)) { s = scope(b); if (++cnt[$0, s] == 2) show[$0] = 1 } }
					END { for (i = 1; i <= n; i++) if (show[d[i]]) print d[i] }
				' "${customset}" "${tempfile}" "$@" | tail -30 | grep -v "^${ip_placeholder2}$")"
			else
				s4="$(LC_ALL=C uniq -d "${tempfile}" | tail -30 | grep -v "^${ip_placeholder2}$")"
			fi
		else
			s2='incomplete'
			s4='incomplete'
			log="closing: deny folder concatenation into [ ${tempfile} ] failed; sanity counts unreliable."
			echo "${log}" | tee -a "${errorlog}"
		fi
		s1="$(grep -cv "^${ip_placeholder2}$" "${mastercat}")"
		if [ -s "${customset}" ] || pfb_scopes_differ "${pfbmemberlists:-}"; then
			# The same count over the masterfile rows, with the sorted mastercat as candidates.
			s3="$(LC_ALL=C awk -v lists="${pfbmemberlists:-}" "${pfb_scope_awk}"'
				BEGIN { load_scopes(lists) }
				FILENAME == ARGV[1] { c[$1]; next }
				FILENAME == ARGV[2] { k = $0 ""; if (FNR > 1 && k == p && !(k in w)) { w[k] = 0; d[++n] = k }; p = k; next }
				n == 0 { exit }
				!($1 in c) && ($2 in w) { s = scope($1); if (++cnt[$2, s] == 2) show[$2] = 1 }
				END { for (i = 1; i <= n; i++) if (show[d[i]]) print d[i] }
			' "${customset}" "${mastercat}" "${masterfile}" | tail -30)"
		else
			s3="$(LC_ALL=C uniq -d "${mastercat}" | tail -30)"
		fi
	else
		echo "   [ Original IP count   ]  [ ${counto} ]"
	fi

	if [ -d "${pfbpermit}" ] && [ "$(ls -A "${pfbpermit}")" ]; then
		echo; echo '===[ Permit List IP Counts ]========================='; echo
		pfb_count_table "${pfbpermit}"*.txt
	fi
	# issue #1250: key on the .txt files themselves -- `ls -A "${pfbmatch}"` is now always
	# non-empty (the generated/ subdir always exists), so the section guard must test the
	# .txt files. The generated artifacts still belong in this count.
	if [ -n "$(ls -A "${pfbmatch}"*.txt "${pfbmatchgen}"*.txt 2>/dev/null)" ]; then
		echo; echo '===[ Match List IP Counts ]=========================='; echo
		pfb_count_table "${pfbmatch}"*.txt "${pfbmatchgen}"*.txt
	fi
	if [ -d "${pfbdeny}" ] && [ "$(ls -A "${pfbdeny}")" ]; then
		echo; echo '===[ Deny List IP Counts ]==========================='; echo
		pfb_count_table "${pfbdeny}"*.txt
	fi
	if [ -d "${pfbnative}" ] && [ "$(ls -A "${pfbnative}")" ]; then
		echo; echo '===[ Native List IP Counts ] ==================================='; echo
		pfb_count_table "${pfbnative}"*.txt
	fi
	if [ -d "${pfbdeny}" ] && [ "$(ls -A "${pfbdeny}")" ]; then
		# grep only prefixes matches with "path:" when given >=2 file args; a deny glob that
		# resolves to exactly one file then returns the bare match (the placeholder IP) and
		# `cut -d ':' -f1` picks that up instead of the filename. The appended /dev/null forces
		# a second (never-matching) file arg so the prefix -- and the filename -- always shows,
		# same idiom as issue #833's PHP-side fix (#842). See issue #844.
		emptylists="$(grep "^${ip_placeholder2}$" "${pfbdeny}"*.txt /dev/null | cut -d ':' -f1 | sed -e 's/^.*[a-zA-Z]\///')"
		if [ -n "${emptylists}" ]; then
			echo; echo "====================[ Empty Lists w/${ip_placeholder} ]=================="; echo
			printf '%s\n' "${emptylists}"
		fi
	fi
	if [ -d "${pfbdomain}" ] && [ "$(ls -A "${pfbdomain}")" ]; then
		echo; echo '===[ DNSBL Domain/IP Counts ] ==================================='; echo
		pfb_count_table "${pfbdomain}"*
	fi
	if [ -d "${pfborig}" ] && [ "$(ls -A "${pfborig}")" ]; then
		echo; echo '====================[ IPv4/6 Last Updated List Summary ]=============='; echo
		pfb_list_orig_by_mtime "${pfborig}"
	fi
	if [ -d "${pfbdomainorig}" ] && [ "$(ls -A "${pfbdomainorig}")" ]; then
		echo; echo '====================[ DNSBL Last Updated List Summary ]=============='; echo
		pfb_list_orig_by_mtime "${pfbdomainorig}"
	fi

	# Execute when 'de-duplication' is enabled
	if [ "${alias}" = 'on' ]; then
		echo '==============================================================='; echo
		if [ "${s1}" = "${s2}" ]; then
			echo 'Database Sanity check [  PASSED  ]'
		else
			echo 'Database Sanity check [  FAILED  ] ** These two counts should match! **'
			echo '------------'
			echo "Masterfile Count    [ ${s1} ]"
			echo "Deny folder Count   [ ${s2} ]"; echo
			echo 'Duplication sanity check (Pass=No IPs reported)'
		fi
		echo '------------------------'
		echo 'Masterfile/Deny folder uniq check'
		if [ -n "${s3}" ]; then echo "${s3}"; fi
		echo 'Deny folder/Masterfile uniq check'
		if [ -n "${s4}" ]; then echo "${s4}"; fi
		echo; echo 'Sync check (Pass=No IPs reported)'
		echo '----------'
	fi

	echo; echo 'Alias table IP Counts'; echo '-----------------------------'
	pfb_count_table "${pfsensealias}"pfB_*.txt

	echo; echo 'pfSense Table Stats'; echo '-------------------'
	"${pathpfctl}" -s memory | grep 'table-entries'
	pfctlcount="$(${pathpfctl} -vvsTables | awk '/Addresses/ {s+=$2}; END {print s}')"
	echo "Table Usage Count         ${pfctlcount}"
}

# When sourced for unit testing (PFB_SOURCED=1) stop here: only the function
# definitions above are wanted, not the init/dispatch below. `return` is valid at
# the top level of a sourced script and is never reached on direct execution
# (PFB_SOURCED is unset, so the && short-circuits).
[ -n "${PFB_SOURCED:-}" ] && return 0 2>/dev/null

# Call appropriate processes using script argument $1.
case "${1}" in
	_*)
		pfb_ensure_tmpdir
		case "${1}" in *_255*) process255 ;; esac
		case "${1}" in *_agg*) cidr_aggregate ;; esac
		case "${1}" in *_rep*) reputation_depends; reputation_max ;; esac
		;;
	cidr_aggregate)
		pfb_ensure_tmpdir
		agg_folder=true
		cidr_aggregate
		;;
	aggregate)
		# ADR-11: pfblockerng.sh aggregate <family> <memberlist> <aggout> <consumerout>
		pfb_ensure_tmpdir
		pfb_aggregate "$@"
		;;
	recompute)
		# issue #1084: pfblockerng.sh recompute <family> <memberlist> <countsfile>
		#              <dedup> <repmode> <max> <cc> <ccwhite> <ccblack> <followup>
		pfb_ensure_tmpdir
		pfb_recompute "$@"
		exitnow "$?"
		;;
	whoisconvert)
		# pfblockerng.sh whoisconvert <alias> <_v4|_v6> <entries> [DNSBL VIP]
		whoisconvert "${5:-}"
		;;
	iptoasn)
		iptoasn
		;;
	asn_table)
		asn_table
		;;
	suppress)
		# pfblockerng.sh suppress <header> <folder> <on|off> [typed]
		# The tail's bare exitnow defaults to 0, so a failed suppression has to leave here.
		pfb_ensure_tmpdir
		suppress "${5:-}"
		exitnow "$?"
		;;
	pmax)
		pfb_ensure_tmpdir
		reputation_depends
		reputation_pmax
		;;
	et)
		# issue #2683: same wiring as the `xlsx` arm below.
		pfb_ensure_tmpdir
		processet
		exitnow "$?"
		;;
	xlsx)
		# issue #2666: the tail's bare `exitnow` defaults to 0, so the status has to
		# be threaded through here (as `recompute` does).
		# pfblockerng.sh xlsx <alias> [dnsbl]
		pfb_ensure_tmpdir
		processxlsx "${3:-}"
		exitnow "$?"
		;;
	remove)
		pfb_ensure_tmpdir
		remove
		;;
	aliastables)
		aliastables
		;;
	dnsbl_cache)
		# #468: DNSBL python-integration cache. $2 = stage | mounts | own | teardown | save | restore | remove.
		dnsbl_cache "${2}"
		_rc="$?"
		case "${2}" in
			stage|mounts|own|teardown|save|restore)
				exitnow "${_rc}"
				;;
		esac
		;;
	pfb_compress)
		# #468: single-sourced archive compression for callers (e.g. PHP
		# pfb_aliastables). Args after the action: <base> <files...> (the helper
		# appends .zst).
		shift
		pfb_archive_compress "$@"
		;;
	dnsbl-control)
		# PFBL-03: root-only DNSBL-control CLI. Forwards the operator's command to the
		# PHP writer, which validates it and writes it to the local privileged command
		# channel consumed by pfb_unbound.py. The arguments ride as their own positional
		# parameters (no URL/shell interpolation); the writer re-validates each.
		# Usage: pfblockerng dnsbl-control disable [sec] | enable |
		#        addbypass <ip> [sec] | removebypass <ip>
		shift
		pfb_reentry dnsbl-control "$@"
		exitnow "$?"
		;;
	closing)
		pfb_ensure_tmpdir
		emptyfiles
		closingprocess
		;;
	*)
		;;
esac
exitnow
