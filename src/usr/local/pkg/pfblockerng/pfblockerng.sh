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
	# Application Locations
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

	# File Locations
	# #468: extension-less BASES -- pfb_archive_{compress,extract} append .zst; extract
	# also reads the .old a failed save leaves and the .bz2 of an older version.
	aliasarchive="/usr/local/etc/aliastables.tar"
	# DNSBL python-integration cache (#468). SEPARATE base from the IP aliastables
	# archive above -- different lifecycle (DNSBL changes, not IP-rule changes).
	dnsblarchive="/usr/local/etc/pfb_dnsbl_cache.tar"
	errorlog=/var/log/pfblockerng/error.log

	# ADR-06: domainmaster / dnsbl_tld_remove / dnsbl_python_{data,zone,count} removed
	# along with dnsbl_scrub + domaintldpy (the dropped build-time DNSBL passes).

fi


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
	# The last good archive stays for a restore (issue #4949), but under a name that says it is out of
	# date: the next pass and the rc stop save again only while there is no .zst and no .bz2.
	for _last in "${_base}.bz2" "${_base}.zst"; do
		[ ! -f "${_last}" ] || mv -f "${_last}" "${_base}.old"
	done
	return 1
}

# Extract the newest archive of <base>: ".zst", an older version's ".bz2", or the ".old" a failed save left. No reload.
# Args: <base> [tar option...] (e.g. --exclude PATTERN).
pfb_archive_extract() {
	_base="$1"
	shift
	# bsdtar -P auto-detects the compression (zstd or bzip2); no zstd binary needed.
	for _ext in zst bz2 old; do
		[ -f "${_base}.${_ext}" ] || continue
		cd / && "${pathtar}" -Pxf "${_base}.${_ext}" "$@"
		return
	done
}


# Function to restore IP aliastables and DNSBL database from archive on reboot. ( Ramdisk installations only )
aliastables() {
	pfb_ensure_mfs
	if [ "${USE_MFS_TMPVAR}" -gt 0 ] || [ "${DISK_TYPE}" = 'md' ]; then
		# With pfB-DNS off no other boot command takes Unbound's folder over
		dnsbl_cache stage
		# issue #4450: an archive an older package wrote holds the due ledger in 4.0's database folder, root's now with Core's
		# subfolder in it; root writes no member under either (overridable for tests)
		pfb_archive_extract "${aliasarchive}" --exclude "${pfbcoretree:-/var/db/pfblockerng/}*"
	fi
}


# DNSBL python-integration cache (#468). On a RAM-disk /var (use_mfs_tmpvar) the chroot is
# wiped on reboot, so DNSBL comes up dead; this keeps it alive across reboot with PURE FILE
# OPS (no reload/restart), kept SEPARATE from the IP aliastables flow above (different
# lifecycles).
#   stage    = create the chroot's mount-point dirs, put the Resolver hook there and drop the RETIRED set (PFB_PY_RETIRED: files an older package
#              staged that nothing reads any more) and __pycache__, keeping the module and its mount hook while unbound.conf still names it
#              (dnsbl_cache_keeps, which restages the hook from /usr/local); runs during the DNSBL pass and on
#              restore, never during save
#   teardown = take the chroot over as stage does and remove the RETIRED set, keeping the module and its mount hook the same way; the Resolver hook stays
#              until the package goes (pfb_dns_proxy_deinstall())
#   retire   = drop the RETIRED set as stage does (with the chroot mounts of the dropped mount hook, #3917), nothing else;
#              the DNSBL pass runs it once Unbound has started from the conf the pass wrote (or the one a failed start
#              rolled back to), so the module leaves on that pass (#3896)
#   restore  = boot earlyshellcmd: stage, and drop the archive an earlier version wrote (nothing is archived since Core
#              keeps the DNSBL snapshot outside /var, #4303)
# Only the Resolver hook is staged into the chroot (#4672: pfSense loads it there in rc.bootup): Core reads the package's own files
# (#4449). A file that stops being read from
# the chroot goes in PFB_PY_RETIRED, so the next stage clears the copy an upgraded box still holds (the module and its
# mount hook only once unbound.conf stops naming the module).
dnsbl_cache() {
	# Overridable for unit tests; default to the live locations.
	pfbchroot="${pfbchroot:-/var/unbound}"
	pfbpkgdir="${pfbpkgdir:-/usr/local/pkg/pfblockerng}"
	dnsblarchive="${dnsblarchive:-/usr/local/etc/pfb_dnsbl_cache.tar}"
	pfbmount="${pfbmount:-/sbin/mount}"
	pfbumount="${pfbumount:-/sbin/umount}"

	# Files an older package staged into the chroot that nothing reads any more (#3791): the module, its mount hook
	# (pfb_unbound_include.inc, #3795), its code fingerprint (pfb_py_module.applied, which the pfb_py_* archive glob
	# would restore on every RAM-disk reboot), and the regex rules and launcher that only the module used from there
	# (the save-time probe and every other consumer run the /usr/local copies), the HSTS list (#4053), and the upstream
	# observer with its boot hook (#4303: Unbound loads no pfBlockerNG python script), and the decider's files Core builds
	# its snapshot without (#4449: the PSL, SafeSearch and TOP1M copies and the old zone and data files). The module's other files go too (#4619): its reload
	# trigger and fingerprint, its ini, its allowlist, its manifest and its lock, the corrupt-cache copy of its cache database,
	# the pfb-dns decider fingerprint and the SafeSearch staging file.
	# The DNS statistics databases stay: Core moves them into its folder at start.
	PFB_PY_RETIRED='pfb_unbound.py pfb_unbound_include.inc pfb_py_module.applied pfb_dnsbl_regex_rules.py pfb_python.sh pfb_py_hsts.txt pfb_upstream_observer.py pfb_upstream_observer_include.inc dnsbl_psl pfb_py_ss.txt pfb_py_top1m.txt pfb_py_data.txt pfb_py_zone.txt pfb_py_data.txt.raw pfb_py_zone.txt.raw pfb_py_reload pfb_py_reload.applied pfb_unbound.ini pfb_py_whitelist.txt pfb_py_sources.lock pfb_py_cache.sqlite.invalid pfb_py_sources.json pfb_dns_decider.applied pfb_py_ss.raw'

	# Whether a retired file stays: the module, its mount hook and the rules it imports while the chroot's unbound.conf
	# still names pfb_unbound.py, and the observer and its hook while it names pfb_upstream_observer.py (an upgrade whose
	# removal of Unbound's python settings config.xml refused).
	# pfBlockerNG restarts Unbound from that conf, and a python-script that is missing fails the start, so DNS is down
	# (#3838); pfSense runs the mount hook before it starts Unbound, and without it the module cannot load (#3795).
	# Asked for each file at the point of deletion.
	dnsbl_cache_keeps() {
		case "${1}" in
			pfb_unbound.py|pfb_unbound_include.inc|pfb_dnsbl_regex_rules.py) _script='pfb_unbound' ;;
			pfb_upstream_observer.py|pfb_upstream_observer_include.inc) _script='pfb_upstream_observer' ;;
			*) return 1 ;;
		esac
		grep -qs "python-script:[[:space:]]*${_script}\\.py" "${pfbchroot}/unbound.conf" || return 1
		echo "dnsbl_cache: keeping ${1}: Unbound loads ${_script}.py and unbound.conf still names it" >&2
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

	# Put a copy of file $1 at $2: a new file of root's, renamed into place, so nothing reads half of it and nothing Unbound's
	# user linked there or holds open is written.
	dnsbl_cache_put() {
		_new="$(mktemp "${2}.XXXXXX")" || return
		if cat "${1}" > "${_new}" && chmod 0644 "${_new}"; then
			# mv would move the file into a folder, or a link to one, of that name
			if [ -L "${2}" ] || [ -d "${2}" ]; then rm -rf "${2}"; fi
			mv -f "${_new}" "${2}" && return
		fi
		rm -f "${_new}"
		return 1
	}

	# Whether $1 is a regular file of root's.
	dnsbl_cache_roots() {
		[ -n "$(find "${1}" -prune -type f -user "${pfbowner:-0}" 2>/dev/null)" ]
	}

	# pfSense and Unbound's start read files of the chroot as root, and Unbound's user writes there too (root.key): the folder
	# is root's with the sticky bit, so that user makes files and replaces its own, never root's. A name root trusts must
	# therefore always be taken, by root. pfSense makes the folder that user's, and an earlier version unbound.conf.
	dnsbl_cache_own() {
		mkdir -p "${pfbchroot}"
		chown -f root:unbound "${pfbchroot}"
		chmod 1775 "${pfbchroot}"
		# The moved Resolver's access lists (pfb_core_include.inc): only root writes here. chown -h follows no link
		_d="${pfbchroot}/pfb"
		chown -hf root:unbound "${_d}"
		if [ -d "${_d}" ] && [ ! -L "${_d}" ]; then
			chmod 0755 "${_d}"
		else
			rm -f "${_d}"
			mkdir -m 0755 "${_d}"
		fi
		# root renames, copies and reads these three there: nothing Unbound's user left at their names stays
		for _f in unbound.tmp unbound.bk pfb_dnsbl.reload; do
			dnsbl_cache_roots "${_d}/${_f}" || rm -rf "${_d:?}/${_f}"
		done
		# pfSense's kea2unbound writes the DHCP leases here as root, through any link it finds, and unbound.conf includes them
		_d="${pfbchroot}/leases"
		if [ -z "$(find "${_d}" -prune -type d -user "${pfbowner:-0}" 2>/dev/null)" ]; then
			rm -rf "${_d}"
			# a folder Unbound's user made in between stays that user's, and the next stage replaces it
			mkdir -m 0750 "${_d}" && chown -hf root:unbound "${_d}"
		fi
		_f="${pfbchroot}/unbound.conf"
		if [ -L "${_f}" ] || { [ -e "${_f}" ] && [ ! -f "${_f}" ]; }; then
			rm -rf "${_f}" # a pipe would hold up root's read of it
		elif [ -f "${_f}" ] && ! dnsbl_cache_roots "${_f}"; then
			dnsbl_cache_put "${_f}" "${_f}"
		fi
		# pfSense runs <python_script>_include.inc as root, also when the Resolver names no script: an empty one holds that name
		_f="${pfbchroot}/_include.inc"
		dnsbl_cache_roots "${_f}" || dnsbl_cache_put /dev/null "${_f}"
	}

	# The retired files, each kept by dnsbl_cache_keeps.
	dnsbl_cache_retire() {
		for _f in ${PFB_PY_RETIRED}; do
			if dnsbl_cache_keeps "${_f}"; then
				# The package still ships the mount hook: restage its current copy for the kept module.
				if [ "${_f}" = 'pfb_unbound_include.inc' ] && [ -f "${pfbpkgdir}/${_f}" ]; then
					dnsbl_cache_put "${pfbpkgdir}/${_f}" "${pfbchroot}/${_f}"
				fi
				continue
			fi
			rm -f "${pfbchroot}/${_f}"
			if [ "${_f}" = 'pfb_unbound_include.inc' ]; then dnsbl_cache_unmount_hook; fi
		done
	}

	dnsbl_cache_stage() {
		dnsbl_cache_own
		# The nullfs/devfs mount-point dirs pfb_python_mount expects (fresh-MFS safety).
		for _d in lib dev var/log/pfblockerng usr/local/share/GeoIP; do
			mkdir -p "${pfbchroot}/${_d}"
		done
		_hook='pfb_core_include.inc'
		if [ -f "${pfbpkgdir}/${_hook}" ] &&
			! { dnsbl_cache_roots "${pfbchroot}/${_hook}" && cmp -s "${pfbpkgdir}/${_hook}" "${pfbchroot}/${_hook}"; }; then
			dnsbl_cache_put "${pfbpkgdir}/${_hook}" "${pfbchroot}/${_hook}"
		fi
		dnsbl_cache_retire
		# Python's bytecode cache of the retired modules; nothing in the chroot imports any more.
		rm -rf "${pfbchroot}/__pycache__"
	}
	dnsbl_cache_teardown() {
		dnsbl_cache_own
		for _f in ${PFB_PY_RETIRED}; do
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
		restore)
			rm -f "${dnsblarchive}" "${dnsblarchive}.zst" "${dnsblarchive}.bz2" "${dnsblarchive}.old"
			dnsbl_cache_stage
			;;
	esac
}


# ADR-06: dnsbl_scrub (build-time within/cross-feed De-Duplication + user-
# whitelist removal + TOP1M removal) and domaintldpy (sort -u dedup + subdomain
# COLLAPSE against dnsbl_tld_remove + loaded-count write) have been REMOVED.
# They were build-time list optimisations the gateway's decider no longer needs: the
# dict load dedups keys for free, a redundant sub-domain is matched by its parent
# zone, and the user whitelist + TOP1M are applied at QUERY TIME via the whiteDB.
# The pfB-DNS gateway's DNSBL build owns this, and Core reports its loaded count
# (GetDNSStatus, #4459); it takes the per-feed raw from pfBlockerNG Core (#3977).


# Function to compare previous and current DNSBL Unbound conf file, and create Add/Remove files for unbound-control cmds


# issue #4619: the package install removes what earlier layouts left at the top of root's database folder, and nothing that
# current code reads or writes there: the settings snapshots (settings-*.xml) the released packages restore, the files and
# folders Core moves into its subfolder core/ at start (moveCoreDB, #4450), and an admin's own files stay.
#   PFB_PKGDB_RETIRED = files nothing writes there any more: what the removed PHP update pass, the Unbound Python module
#                       and the driver before #4530 wrote (#4327, #4303, #4449, #4534), the 3.x files, and the DNS statistics
#                       of the nightlies that kept Core's database there (#4498 to #4545; owner: not carried over);
#   PFB_PKGDB_ADOPTED = the driver files 4.0 kept there (PFB_OUTPOST_ADOPTED), each only once /var/db/pfb_outpost holds a
#                       copy of it (a regular file, not a link): one the install could not copy stays;
#   a twin in core/    = a folder core/ holds too, or one of Core's own files (moveCoreDB's names) that core/ holds: Core
#                       never moves it (a downgrade made it again) and reads only its own copy. A folder holding anything
#                       not $pfbowner's stays whole.
# Only a regular file or a real folder of $pfbowner (root) goes; rm -rf removes a link inside a folder as a link. A link is
# never followed, nor is the database folder or core/ when one is a link, and core/ is never entered.
pkgdb_retire() {
	# Overridable for unit tests; default to the live locations.
	pfbpkgdb="${pfbpkgdb:-/var/db/pfblockerng}"
	pfboutpostdir="${pfboutpostdir:-/var/db/pfb_outpost}"
	pfbowner="${pfbowner:-0}"

	PFB_PKGDB_RETIRED='ALL_4.txt ALL_6.txt top-1m.csv.zip.raw geoip.txt DNSBLIP_v4.txt.fp DNSBLIP_v6.txt.fp
		pfbdnsblsuppression.txt pfbsuppression.txt pfbsuppression_v6.txt ip_lists.xxhash128
		asn_cache.sqlite asn_cache.sqlite-wal asn_cache.sqlite-shm asn_cache.sqlite.invalid
		ip_cache.sqlite ip_cache.sqlite-wal ip_cache.sqlite-shm ip_cache.sqlite.invalid
		pfb_py_dnsbl.sqlite pfb_py_dnsbl.sqlite-wal pfb_py_dnsbl.sqlite-shm
		pfb_py_resolver.sqlite pfb_py_resolver.sqlite-wal pfb_py_resolver.sqlite-shm
		pfB_Deny_Aggregated_v4.lst pfB_Deny_Aggregated_v6.lst pfB_Permit_Aggregated_v4.lst pfB_Permit_Aggregated_v6.lst
		pfB_Match_Aggregated_v4.lst pfB_Match_Aggregated_v6.lst pfB_Native_Aggregated_v4.lst pfB_Native_Aggregated_v6.lst
		pfb_recompute_v4.members pfb_recompute_v4.counts pfb_recompute_v6.members pfb_recompute_v6.counts
		pfb_apply_cursors.json pfb_apply_reconcile.lock pfb_feed_pass.lock pfb_geo_catalog.jsonl pfb_outpost_issues.json
		pfb_ss_refresh.lock pfb_resync_lifecycle.json core_settings_failed core_revision.key core_revision.key.lock
		crowdsec_rules.on pfb_due_ledger.json.lock pfb_sync_status.json.lock pfb_sync_findings.json.lock
		pfb_sync_send.json.lock pfb_sync_receive.json.lock pfb_sync_copied.json.lock'
	# Core's own files (moveCoreDB's coreDBFile): a top copy of one core/ holds is dead
	PFB_PKGDB_CORE_FILES='masterfile mastercat DNSBLIP_v4.txt DNSBLIP_v6.txt pfbalexawhitelist.txt asn.update geoip.update top-1m.update top-1m.csv top-1m.csv.zip top-1m.csv.zip.orig top-1m.csv.zip.orig.etag top-1m.csv.zip.orig.lastmod top-1m.csv.zip.xxhash128 top-1m.csv.zip.md5 top-1m.csv.zip.source ut1.tar ut1.tar.gz shallalist.tar shallalist.tar.gz'
	PFB_PKGDB_ADOPTED='pfb_due_ledger.json pfb_sync_status.json pfb_sync_findings.json pfb_sync_send.json
		pfb_sync_receive.json pfb_sync_copied.json .pfb_cron_disable .pfb_software_panel software_update.json'

	# find(1) never follows a link it is named: a link is no folder and no file below
	[ -d "${pfbpkgdb}" ] && [ ! -L "${pfbpkgdb}" ] || return 0
	for _f in ${PFB_PKGDB_RETIRED}; do
		find "${pfbpkgdb}/${_f}" -maxdepth 0 -type f -user "${pfbowner}" -delete 2>/dev/null
	done
	for _f in ${PFB_PKGDB_ADOPTED}; do
		[ -f "${pfboutpostdir}/${_f}" ] && [ ! -L "${pfboutpostdir}/${_f}" ] || continue
		find "${pfbpkgdb}/${_f}" -maxdepth 0 -type f -user "${pfbowner}" -delete 2>/dev/null
	done

	_core="${pfbpkgdb}/core"
	[ -d "${_core}" ] && [ ! -L "${_core}" ] || return 0
	for _e in "${pfbpkgdb}"/* "${pfbpkgdb}"/.[!.]* "${pfbpkgdb}"/..?*; do
		_n="${_e##*/}"
		[ "${_n}" != 'core' ] && [ ! -L "${_core}/${_n}" ] || continue
		if [ -d "${_core}/${_n}" ]; then
			[ -z "$(find "${_e}" ! -user "${pfbowner}" 2>/dev/null | head -n 1)" ] || continue
			_t=d
		elif [ -f "${_core}/${_n}" ]; then
			case " ${PFB_PKGDB_CORE_FILES} " in
				*" ${_n} "*) _t=f ;;
				*) continue ;;
			esac
		else
			continue
		fi
		find "${_e}" -maxdepth 0 -type "${_t}" -user "${pfbowner}" -exec rm -rf {} + 2>/dev/null
	done
	return 0
}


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


# When sourced for unit testing (PFB_SOURCED=1) stop here: only the function
# definitions above are wanted, not the init/dispatch below. `return` is valid at
# the top level of a sourced script and is never reached on direct execution
# (PFB_SOURCED is unset, so the && short-circuits).
[ -n "${PFB_SOURCED:-}" ] && return 0 2>/dev/null

# Call appropriate processes using script argument $1.
case "${1}" in
	aliastables)
		aliastables
		;;
	dnsbl_cache)
		# #468: DNSBL python-integration cache. $2 = stage | teardown | retire | save | restore.
		# issue #4259: the save's status is the script's, which the pfB-DNS stop reports
		dnsbl_cache "${2}" || exit 1
		;;
	pkgdb_retire)
		# issue #4619: the package install removes what earlier layouts left in /var/db/pfblockerng
		pkgdb_retire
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
		# channel consumed by the pfB-DNS gateway. The arguments ride as their own positional
		# parameters (no URL/shell interpolation); the writer re-validates each.
		# Usage: pfblockerng dnsbl-control disable [sec] | enable |
		#        addbypass <ip> [sec] | removebypass <ip>
		shift
		pfb_reentry dnsbl-control "$@"
		exit "$?"
		;;
	*)
		;;
esac
exit 0
