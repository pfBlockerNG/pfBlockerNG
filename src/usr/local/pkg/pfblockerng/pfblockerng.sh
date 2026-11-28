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
	dedupfile="${tmpdir}/pfbtemp4"
}

# issue #3167: mktemp only for verbs that use tempfile/tmpdir.
pfb_ensure_tmpdir() {
	[ -n "${pfb_tmpdir_ready:-}" ] && return 0
	pfb_make_tmpdir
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
	pathaggregate="/usr/local/bin/iprange"
	pathgeoip="/usr/local/bin/mmdblookup"
	pathtimeout=/usr/bin/timeout
	pathtar=/usr/bin/tar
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

	# File Locations
	# #468: extension-less BASES -- pfb_archive_{compress,extract} append .zst (zstd)
	# or .bz2 (bzip2 fallback / pre-#468 legacy) and pick the codec by availability.
	aliasarchive="/usr/local/etc/aliastables.tar"
	# DNSBL python-integration cache (#468). SEPARATE base from the IP aliastables
	# archive above -- different lifecycle (DNSBL changes, not IP-rule changes).
	dnsblarchive="/usr/local/etc/pfb_dnsbl_cache.tar"
	pathasndat="/usr/local/share/GeoIP/asn.mmdb"
	# ADR-06: pfbdnsblsuppression / pfbalexa (legacy TOP1M whitelist) removed
	# (only used by the dropped dnsbl_scrub build-time whitelist/TOP1M removal;
	# now applied at query time).
	masterfile=/var/db/pfblockerng/masterfile
	mastercat=/var/db/pfblockerng/mastercat
	# issue #1084: pristine post-preprocessing feed snapshots (recompute memberlist inputs).
	pfbsnap=/var/db/pfblockerng/snapshot/
	errorlog=/var/log/pfblockerng/error.log
	extraslog=/var/log/pfblockerng/extras.log

	# Folder Locations
	etdir=/var/db/pfblockerng/ET
	pfbdb=/var/db/pfblockerng/
	pfbmatch=/var/db/pfblockerng/match/
	# issue #1250: machine-generated match artifacts, kept out of pfbmatch so a
	# user-chosen Match-list header can never collide with them.
	pfbmatchgen=/var/db/pfblockerng/match/generated/
	pfsensealias=/var/db/aliastables/

	# ADR-06: domainmaster / dnsbl_tld_remove / dnsbl_python_{data,zone,count} removed
	# along with dnsbl_scrub + domaintldpy (the dropped build-time DNSBL passes).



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


# --- Shared MFS-restore archive helpers (#468) --------------------------------
# Both the IP aliastables archive and the DNSBL cache archive are zstd-compressed
# (.tar.zst). zstd ships OOTB on pfSense-CE, decompresses far faster than bzip2,
# and bsdtar (-P) auto-detects the format on extract, so a legacy .tar.bz2 from a
# prior install still restores. Single source of truth for compress/extract so the
# two callers stay identical.

# Worker thread count for zstd: ncpu-1, floored at 1, capped at 4 (leave a core
# free; never oversubscribe). Non-numeric ncpu -> 1.
pfb_zstd_threads() {
	_n="$(/sbin/sysctl -n hw.ncpu 2>/dev/null)"
	case "${_n}" in
		''|*[!0-9]*) _n=1 ;;
	esac
	_t=$((_n - 1))
	[ "${_t}" -lt 1 ] && _t=1
	[ "${_t}" -gt 4 ] && _t=4
	echo "${_t}"
}

# Compress <files...> into an archive, choosing the format by what is available:
# zstd present -> "<base>.zst" (zstd, multi-thread); else -> "<base>.bz2" (bzip2).
# The helper owns the extension + compressor; callers pass the extension-less <base>.
# On a verified zstd write, retire a stale "<base>.bz2" (e.g. a pre-upgrade install).
# Args: <base> <files...>. Returns non-zero (leaving any .bz2 intact) on zstd failure.
pfb_archive_compress() {
	_base="$1"
	shift
	# Tar to a private temp file FIRST and check tar's own exit status directly.
	# POSIX sh has no pipefail, so a `tar -Pcf - ... | zstd ...` pipe silently
	# discards tar's exit code (only zstd's mattered) -- and "zstd -tq" verifies
	# only the zstd FRAMING, not tar completeness, so a truncated tar stream still
	# compressed into a small but VALID .zst: the old check passed on a corrupt
	# archive AND deleted the still-good .bz2 (issue #713 bug 7). Both temp files
	# live alongside "${_base}" so the publish "mv" below is same-filesystem and
	# atomic; on ANY failure below, the pre-existing .bz2 is never touched (only
	# retired after a verified .zst is published), so the bzip2 fallback always
	# has a good backup to fall back to.
	_tartmp="$(mktemp "${_base}.XXXXXX")" || return 1
	_ztmp="$(mktemp "${_base}.XXXXXX")" || { rm -f "${_tartmp}"; return 1; }
	if "${pathtar}" -Pcf "${_tartmp}" "$@" \
		&& zstd -q -f -T"$(pfb_zstd_threads)" -o "${_ztmp}" "${_tartmp}" 2>/dev/null \
		&& zstd -tq "${_ztmp}" 2>/dev/null \
		&& mv -f "${_ztmp}" "${_base}.zst"; then
		rm -f "${_tartmp}" "${_base}.bz2"
		return 0
	fi
	# tar, zstd compression, zstd verification or the publish failed: drop the temp/partial
	# output (never the pre-existing .bz2 -- it was never touched above) and fall
	# back to bzip2 ("who knows what the future holds").
	rm -f "${_tartmp}" "${_ztmp}" "${_base}.zst"
	_btmp="$(mktemp "${_base}.XXXXXX")" || return 1
	if "${pathtar}" -Pjcf "${_btmp}" "$@" && mv -f "${_btmp}" "${_base}.bz2"; then
		return 0
	else
		_status=$?
	fi
	rm -f "${_btmp}"
	return "${_status}"
}

# Extract "<base>.zst" (zstd) or "<base>.bz2" (bzip2) -- whichever exists. No reload.
# Args: <base>.
pfb_archive_extract() {
	_base="$1"
	# bsdtar -P auto-detects the compression (zstd or bzip2); no zstd binary needed.
	if [ -f "${_base}.zst" ]; then
		cd / && "${pathtar}" -Pxf "${_base}.zst"
	elif [ -f "${_base}.bz2" ]; then
		cd / && "${pathtar}" -Pxf "${_base}.bz2"
	fi
}


# Function to restore IP aliastables and DNSBL database from archive on reboot. ( Ramdisk installations only )
aliastables() {
	pfb_ensure_mfs
	if [ "${USE_MFS_TMPVAR}" -gt 0 ] || [ "${DISK_TYPE}" = 'md' ]; then
		if [ ! -d '/var/unbound' ]; then
			mkdir '/var/unbound'
			chown -f unbound:unbound /var/unbound
			chgrp -f unbound /var/unbound
		fi
		pfb_archive_extract "${aliasarchive}"
	fi
}


# DNSBL python-integration cache (#468). On a RAM-disk /var (use_mfs_tmpvar) the chroot is
# wiped on reboot, so DNSBL comes up dead; this keeps it alive across reboot with PURE FILE
# OPS (no reload/restart), kept SEPARATE from the IP aliastables flow above (different
# lifecycles).
#   stage    = copy the SHIPPED set (PFB_PY_SHIPPED) from /usr/local into the chroot and drop the
#              RETIRED set (PFB_PY_RETIRED: files an older package staged that nothing reads any more)
#              and __pycache__, keeping the module and its mount hook while unbound.conf still names it
#              (dnsbl_cache_keeps, which restages the hook from /usr/local); runs during the DNSBL pass and on
#              restore, never during save
#   teardown = remove both sets, keeping the module and its mount hook the same way
#   retire   = drop the RETIRED set as stage does (with the chroot mounts of the dropped mount hook, #3917), nothing else;
#              the DNSBL pass runs it once Unbound has started from the conf the pass wrote (or the one a failed start
#              rolled back to), so the module leaves on that pass (#3896)
#   save     = archive the GENERATED set plus exact TOP1M detector sidecars; the shipped and retired
#              sets stay out
#   restore  = boot earlyshellcmd: untar the cached files THEN stage
# Naming contract: a new generated file MUST keep the pfb_unbound*/pfb_py_* prefix, unless it lives in the Core input's
# cache folder pfb_dns/, which is archived whole (issue #4251); a new shipped
# file goes in PFB_PY_SHIPPED (the port's plist is GENERATED from the stagedir, so packaging needs
# nothing) -- dnsbl_psl rides PFB_PY_SHIPPED with the same source/chroot basename like every other
# entry; no NAME-MAPPED shipped file (source basename != chroot basename) remains (issue #1541
# retired the last one, dnsbl_tld). A file that stops being read from the chroot moves to
# PFB_PY_RETIRED, so the next stage clears the copy an upgraded box still holds (the module and its
# mount hook only once unbound.conf stops naming the module).
dnsbl_cache() {
	# Overridable for unit tests; default to the live locations.
	pfbchroot="${pfbchroot:-/var/unbound}"
	pfbpkgdir="${pfbpkgdir:-/usr/local/pkg/pfblockerng}"
	pfbdb="${pfbdb:-/var/db/pfblockerng}"
	dnsblarchive="${dnsblarchive:-/usr/local/etc/pfb_dnsbl_cache.tar}"
	pathtar="${pathtar:-/usr/bin/tar}"
	pfbmount="${pfbmount:-/sbin/mount}"
	pfbumount="${pfbumount:-/sbin/umount}"

	# The shipped (static) files the chroot reads: the PSL authority, the observer and its boot hook.
	PFB_PY_SHIPPED='dnsbl_psl pfb_upstream_observer.py pfb_upstream_observer_include.inc'
	# Files an older package staged into the chroot that nothing reads any more (#3791): the module, its mount hook
	# (pfb_unbound_include.inc, #3795), its code fingerprint (pfb_py_module.applied, which the pfb_py_* archive glob
	# would restore on every RAM-disk reboot), and the regex rules and launcher that only the module used from there
	# (the save-time probe and every other consumer run the /usr/local copies), and the HSTS list (#4053).
	PFB_PY_RETIRED='pfb_unbound.py pfb_unbound_include.inc pfb_py_module.applied pfb_dnsbl_regex_rules.py pfb_python.sh pfb_py_hsts.txt'

	# Whether a retired file stays: the module, its mount hook and the rules it imports, while the chroot's unbound.conf
	# still names pfb_unbound.py (an upgrade whose removal of Unbound's python settings config.xml refused).
	# pfBlockerNG restarts Unbound from that conf, and a python-script that is missing fails the start, so DNS is down
	# (#3838); pfSense runs the mount hook before it starts Unbound, and without it the module cannot load (#3795).
	# Asked for each file at the point of deletion.
	dnsbl_cache_keeps() {
		case "${1}" in
			pfb_unbound.py|pfb_unbound_include.inc|pfb_dnsbl_regex_rules.py) ;;
			*) return 1 ;;
		esac
		grep -qs 'python-script:[[:space:]]*pfb_unbound\.py' "${pfbchroot}/unbound.conf" || return 1
		echo "dnsbl_cache: keeping ${1}: Unbound loads pfb_unbound.py and unbound.conf still names it" >&2
		return 0 # kept whether or not the reason could be written
	}

	# The deleted mount hook's nullfs mounts outlive it until reboot (an upgraded box, #3917): they go with it.
	# A busy mount fails its umount and stays.
	dnsbl_cache_unmount_hook() {
		for _d in lib var/log/pfblockerng usr/local/share/GeoIP; do
			while "${pfbmount}" -t nullfs 2>/dev/null | grep -qF " on ${pfbchroot}/${_d} (" &&
				"${pfbumount}" -t nullfs "${pfbchroot}/${_d}" 2>/dev/null; do :; done
		done
	}

	# The retired files, each kept by dnsbl_cache_keeps.
	dnsbl_cache_retire() {
		for _f in ${PFB_PY_RETIRED}; do
			if dnsbl_cache_keeps "${_f}"; then
				# The package still ships the mount hook: restage its current copy for the kept module.
				if [ "${_f}" = 'pfb_unbound_include.inc' ] && [ -f "${pfbpkgdir}/${_f}" ]; then
					cp -f "${pfbpkgdir}/${_f}" "${pfbchroot}/${_f}"
					chown -f unbound:unbound "${pfbchroot}/${_f}"
				fi
				continue
			fi
			rm -f "${pfbchroot}/${_f}"
			if [ "${_f}" = 'pfb_unbound_include.inc' ]; then dnsbl_cache_unmount_hook; fi
		done
	}

	dnsbl_cache_stage() {
		mkdir -p "${pfbchroot}"
		chown -f unbound:unbound "${pfbchroot}"
		# The nullfs/devfs mount-point dirs pfb_python_mount expects (fresh-MFS safety).
		for _d in lib dev var/log/pfblockerng usr/local/share/GeoIP; do
			mkdir -p "${pfbchroot}/${_d}"
		done
		dnsbl_cache_retire
		# Python's bytecode cache of the retired modules; nothing in the chroot imports any more.
		rm -rf "${pfbchroot}/__pycache__"
		# Copy the shipped files from /usr/local into the chroot (current code). A file that is not in the package
		# directory itself is the DNS proxy's (dns_proxy/, e.g. pfb_upstream_observer.py): it lands flat in the chroot.
		for _f in ${PFB_PY_SHIPPED}; do
			_src="${pfbpkgdir}/${_f}"
			[ -f "${_src}" ] || _src="${pfbpkgdir}/dns_proxy/${_f}"
			if [ -f "${_src}" ]; then
				cp -f "${_src}" "${pfbchroot}/${_f}"
				chown -f unbound:unbound "${pfbchroot}/${_f}"
			fi
		done
	}
	dnsbl_cache_teardown() {
		for _f in ${PFB_PY_SHIPPED} ${PFB_PY_RETIRED}; do
			dnsbl_cache_keeps "${_f}" && continue
			rm -f "${pfbchroot}/${_f}"
			if [ "${_f}" = 'pfb_unbound_include.inc' ]; then dnsbl_cache_unmount_hook; fi
		done
	}

	case "${1}" in
		stage)
			dnsbl_cache_stage
			;;
		teardown)
			dnsbl_cache_teardown
			;;
		retire)
			dnsbl_cache_retire
			;;
		save)
			# Archive the generated chroot set plus exact TOP1M detector sidecars,
			# EXCLUDING shipped and retired files (PFB_PY_SHIPPED, PFB_PY_RETIRED) -- those are re-staged from
			# /usr/local on restore, so archiving them would reinstate stale code (e.g.
			# pfb_py_hsts.txt matches the pfb_py_* glob but is retired, not generated).
			set --
			for _g in "${pfbchroot}"/pfb_unbound* "${pfbchroot}"/pfb_py_*; do
				[ -e "${_g}" ] || continue
				_skip=''
				case "${_g}" in
					"${pfbchroot}"/pfb_py_raw.stage.*|"${pfbchroot}"/pfb_py_sources.lock) _skip=1 ;;
				esac
				for _s in ${PFB_PY_SHIPPED} ${PFB_PY_RETIRED}; do
					[ "${_g}" = "${pfbchroot}/${_s}" ] && _skip=1 && break
				done
				[ -z "${_skip}" ] && set -- "$@" "${_g}"
			done
			# issue #4251: the Core input's cache folder (pfB-DNS's settings, manifest, feed bodies, TOP1M, SafeSearch and
			# Core's PSL), whole: its names need no prefix, and its dnsbl_psl is Core's, never the shipped one
			[ -d "${pfbchroot}/pfb_dns" ] && set -- "$@" "${pfbchroot}/pfb_dns"
			# issue #1542: preserve only the TOP1M detector baseline sidecars;
			# transient and unrelated /var/db/pfblockerng files stay out.
			_top1m_base="${pfbdb%/}/top-1m.csv.zip"
			for _s in orig xxhash128 md5 source orig.etag orig.lastmod; do
				_f="${_top1m_base}.${_s}"
				[ -f "${_f}" ] && set -- "$@" "${_f}"
			done
			if [ "$#" -gt 0 ]; then
				# The helper appends .zst/.bz2 to the base and picks the codec.
				pfb_archive_compress "${dnsblarchive}" "$@"
			fi
			;;
		restore)
			pfb_archive_extract "${dnsblarchive}"
			dnsbl_cache_stage
			;;
	esac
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
	while IFS= read -r agg_member; do
		[ -z "${agg_member}" ] && continue
		# issue #1263: awk 1 supplies a record terminator cat doesn't -- an
		# unterminated member no longer welds onto the next member's first line.
		[ -f "${agg_member}" ] && awk 1 "${agg_member}" >> "${tempfile}"
	done < "${agg_memberlist}"
	if ! LC_ALL=C sort -u "${tempfile}" > "${dedupfile}"; then
		log="aggregate [ ${agg_family} ]: union sort of [ ${tempfile} ] failed; keeping existing."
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
		"${pathaggregate}" "${dedupfile}" > "${agg_tmp}"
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
		cp -f "${agg_out}" "${agg_consumer}"
	else
		echo '#' > "${agg_consumer}"
	fi

	# Record the member set that produced this aggregate so the NEXT pass's gate can detect a
	# membership change (shrink/grow/empty), not just a newer member. Only reached on a real
	# (re)build -- a skipped pass returns above, an iprange failure returns without touching it.
	cp -f "${agg_memberlist}" "${agg_setsnap}"

	aggin="$(grep -c ^ "${dedupfile}" 2>/dev/null)"
	aggfinal="$(grep -c ^ "${agg_out}" 2>/dev/null)"
	echo "aggregate [ ${agg_family} ]: union ${aggin} -> ${aggfinal} CIDRs -> ${agg_out}"
}




# ADR-06: dnsbl_scrub (build-time within/cross-feed De-Duplication + user-
# whitelist removal + TOP1M removal) and domaintldpy (sort -u dedup + subdomain
# COLLAPSE via ggrep -vF dnsbl_tld_remove + pfb_py_count write) have been REMOVED.
# They were build-time list optimisations the gateway's decider no longer needs: the
# dict load dedups keys for free, a redundant sub-domain is matched by its parent
# zone, and the user whitelist + TOP1M are applied at QUERY TIME via the whiteDB.
# The pfB-DNS gateway's DNSBL build owns this and emits pfb_py_count itself; it
# takes the per-feed raw from pfBlockerNG Core (#3977).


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



# Function to convert IP to ASN
iptoasn() {

	if [ ! -x "${pathgeoip}" ]; then
		log="Application [ mmdblookup ] Not found, cannot proceed. [ ${now} ]"
		echo "${log}" | tee -a "${errorlog}"
		echo ""
		return
	fi

        # Download IPinfo asn databases on first use.
        if [ ! -f "${pathasndat}" ]; then
                echo "Downloading [ IPinfo databases ] [ ${now} ]" >> "${extraslog}" 
                pfb_reentry asn
        fi

	# Exit if asn.mmdb is not found
	if [ ! -f "${pathasndat}" ]; then
		log="Database ASN [ asn.mmdb ] not found. Register for IPinfo Token."
		echo "${log}" | tee -a "${errorlog}"
		echo ""
		return
	fi 
	
	ip="${alias}"
	asn="$(${pathgeoip} -f "${pathasndat}" -i "${ip}" 2>&1 | tr -d '"{},' | grep -v '^[[:space:]]*$' | cut -d '<' -f1 | tr -s ' ' | tr '\n' '|' | sed -e 's/: |/: /g' -e 's/asn:/ ASN:/g')"

	# $asn is the lookup result string, not a filename: test its contents with
	# -n, not the file-exists test -s (issue #28).
	if [ -n "${asn}" ]; then
		echo "${asn}"
	else
		echo ""
	fi
}









# When sourced for unit testing (PFB_SOURCED=1) stop here: only the function
# definitions above are wanted, not the init/dispatch below. `return` is valid at
# the top level of a sourced script and is never reached on direct execution
# (PFB_SOURCED is unset, so the && short-circuits).
[ -n "${PFB_SOURCED:-}" ] && return 0 2>/dev/null

# Call appropriate processes using script argument $1.
case "${1}" in
	aggregate)
		# ADR-11: pfblockerng.sh aggregate <family> <memberlist> <aggout> <consumerout>
		pfb_ensure_tmpdir
		pfb_aggregate "$@"
		;;
	iptoasn)
		iptoasn
		;;
	aliastables)
		aliastables
		;;
	dnsbl_cache)
		# #468: DNSBL python-integration cache. $2 = stage | teardown | retire | save | restore.
		# issue #4259: the save's status is the script's, which the pfB-DNS stop reports
		dnsbl_cache "${2}" || exitnow 1
		;;
	pfb_compress)
		# #468: single-sourced archive compression for callers (e.g. PHP
		# pfb_aliastables). Args after the action: <base> <files...> (the helper
		# appends .zst/.bz2 and picks the codec).
		shift
		pfb_archive_compress "$@"
		;;
	dnsbl-control)
		# PFBL-03: root-only DNSBL-control CLI. Forwards the operator's command to the
		# PHP writer, which validates it and writes it to the local privileged command
		# channel consumed by the pfB-DNS gateway. The arguments ride as their own positional
		# parameters (no URL/shell interpolation); the writer re-validates each.
		# Usage: pfblockerng dnsbl-control disable [sec] | enable |
		#        addbypass <ip> [sec] | removebypass <ip>
		shift
		pfb_reentry dnsbl-control "$@"
		exitnow "$?"
		;;
	*)
		;;
esac
exitnow
