#!/bin/sh
# aws_region_prefixes.sh - shared implementation for the per-region AWS IP-prefix
# pre-scripts (ip_pre_AWS_*.sh). Each region script is a thin wrapper that calls
# this with its jq region filter, so the parse/check logic lives in ONE place
# (fix it once, not 25 times). Copyright (c) 2015-2024 BBcan177@gmail.com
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
#
# Args:
#   $1  alias  - the downloaded AWS ip-ranges.json; OVERWRITTEN in place with the
#                extracted prefixes (only on success).
#   $2  prefix - '_v4' or '_v6': lines that are not a prefix of that family are
#                dropped, then the rest are sorted and de-duplicated.
#   $3  region - region-prefix filter for jq startswith() (e.g. 'af-'); empty = all.
#
# The list is NOT aggregated here: a prefix that covers the others (a wide one in a
# bad document) would absorb them before they are checked. The list is checked first;
# the IP setting "Enable aggregation" then applies to it as to every other list (IPv4
# lists outside advanced mode only).

alias="${1}"
prefix="${2}"
region="${3}"

# issue #714: resolve privileged binaries to absolute paths (override-with-default,
# matching pfblockerng.sh's naming) instead of bare-name PATH lookup.
pathjq="${pathjq:-/usr/local/bin/jq}"

if [ -z "${alias}" ] || [ ! -f "${alias}" ]; then
	echo "AWS pre-script: input file not found: ${alias}"
	exit 1
fi

if [ ! -x "${pathjq}" ]; then
	echo "AWS pre-script: jq not found or not executable: ${pathjq}"
	exit 1
fi

rawfile="$(mktemp "${TMPDIR:-/tmp}/pfbtemp0.XXXXXXXX")" || exit 1
tempfile="$(mktemp "${TMPDIR:-/tmp}/pfbtemp1.XXXXXXXX")" || { rm -f "${rawfile}"; exit 1; }
# No temporary file outlives the run, however it ends; a stop signal ends it through exit.
trap 'rm -f "${rawfile}" "${tempfile}"' EXIT
trap 'exit 1' HUP INT TERM

# Select the v4/v6 JSON array and field, and the check that keeps only lines that
# are a prefix of the family: decimal numbers without leading zeros (IPv4 octets
# 0-255 and a mask 0-32), or IPv6 groups of 1 to 4 hex digits with at most one '::'
# (eight groups without it, at most seven with it) and a mask 0-128.
# shellcheck disable=SC2016  # the awk programs hold awk variables, not shell ones
if [ "${prefix}" = '_v4' ]; then
	jqarray='prefixes'
	jqfield='ip_prefix'
	family='IPv4'
	sep='[./]'
	check='/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ {
		ok = 1
		for (i = 1; i <= 5; i++) if ($i !~ /^(0|[1-9][0-9]*)$/) ok = 0
		if (ok && $1 <= 255 && $2 <= 255 && $3 <= 255 && $4 <= 255 && $5 <= 32) print
	}'
else
	jqarray='ipv6_prefixes'
	jqfield='ipv6_prefix'
	family='IPv6'
	sep='/'
	check='function groups(part,    g, n, i) {
		n = split(part, g, ":")
		for (i = 1; i <= n; i++) if (g[i] !~ /^[0-9A-Fa-f][0-9A-Fa-f]?[0-9A-Fa-f]?[0-9A-Fa-f]?$/) return 99
		return n
	}
	NF == 2 && $2 ~ /^(0|[1-9][0-9]*)$/ && $2 <= 128 {
		halves = split($1, h, "::")
		if (halves == 1 && groups(h[1]) == 8) print
		else if (halves == 2 && groups(h[1]) + groups(h[2]) <= 7) print
	}'
fi

# Read the document as a stream and rebuild one array entry at a time from the two
# fields the script uses, so memory does not grow with the size of the document or of
# an entry; a value nested under either field is read past. An entry that is not an
# object fails the parse, and the last good list stays. An entry whose region is not
# a string, or whose prefix holds a line break or another control character, yields an
# empty line, so the check below drops and counts it. The array,
# field and region names are passed as jq variables, never spliced into the program.
# jq's exit status is checked before anything is published.
# shellcheck disable=SC2016  # $array, $field and $region are jq variables, not shell ones
if ! "${pathjq}" -nr --stream --arg array "${jqarray}" --arg field "${jqfield}" --arg region "${region}" '
	fromstream(2 | truncate_stream(inputs
		| select(.[0][0] == $array)
		| if (length == 2 and (.[0] | length) == 2 and (.[1] | type) != "object")
			or ((.[0] | length) >= 3 and (.[0][2] | type) != "string")
		  then error("entry of " + $array + " is not an object") else . end
		| select(length == 1 or (.[0] | length) == 2
			or ((.[0] | length) == 3 and (.[0][2] == "region" or .[0][2] == $field)))))
	| if (.region | type) != "string" then ""
	  elif $region == "" or (.region | startswith($region)) then .[$field]
	    | if type == "string" and (explode | any(. < 32 or . == 127)) then "" else . end
	  else empty end' "${alias}" > "${rawfile}"; then
	echo "AWS pre-script: jq failed to parse ${alias}"
	exit 1
fi

# A line that is not a prefix must not reach the alias; report how many were dropped,
# and when none is left the alias keeps its last feed.
if ! LC_ALL=C awk -F"${sep}" "${check}" "${rawfile}" > "${tempfile}"; then
	echo "AWS pre-script: prefix check failed"
	exit 1
fi
dropped=$(( $(wc -l < "${rawfile}") - $(wc -l < "${tempfile}") ))
if [ "${dropped}" -gt 0 ]; then
	echo "AWS pre-script: dropped ${dropped} line(s) that are not an ${family} prefix or have no region"
fi

# issue #1079: raw jq output repeats a prefix listed for several services; dedup
# (ADR-26: LC_ALL=C byte order).
if ! LC_ALL=C sort -u -o "${tempfile}" "${tempfile}"; then
	echo "AWS pre-script: dedup failed"
	exit 1
fi

if [ -s "${tempfile}" ]; then
	mv -f "${tempfile}" "${alias}"
else
	# No prefixes matched: leave the original file untouched (as before), but
	# report failure via the exit code (the old script exited 0 on this path).
	echo "AWS pre-script: no prefixes matched (region='${region:-ALL}', proto='${prefix}')"
	exit 1
fi
