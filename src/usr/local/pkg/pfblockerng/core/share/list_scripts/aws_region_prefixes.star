# aws_region_prefixes.star - shared implementation of the per-region AWS IP-prefix
# pre-scripts (ip_pre_pfB_AWS_*.star), which pfb-core runs in a child process of its own.
# Copyright (c) 2015-2024 BBcan177@gmail.com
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

def _number(text, longest):
    """True for a decimal number of 1 to longest digits written without a leading zero."""
    if len(text) == 0 or len(text) > longest or not all([c in "0123456789" for c in text.elems()]):
        return False
    return text == "0" or not text.startswith("0")

def _ipv4_prefix(row):
    """True for a.b.c.d/n: decimal octets 0-255 and a mask 0-32, without leading zeros, nothing else."""
    if type(row) != "string":
        return False
    parts = row.split("/")
    if len(parts) != 2 or not _number(parts[1], 2) or int(parts[1], 10) > 32:
        return False
    octets = parts[0].split(".")
    if len(octets) != 4:
        return False
    for octet in octets:
        if not _number(octet, 3) or int(octet, 10) > 255:
            return False
    return True

def _hex_groups(part):
    """The number of ':'-separated groups of 1 to 4 hex digits in part: 0 for "",
    99 when a group is not one."""
    if part == "":
        return 0
    groups = part.split(":")
    for group in groups:
        if len(group) == 0 or len(group) > 4:
            return 99
        if not all([c in "0123456789abcdefABCDEF" for c in group.elems()]):
            return 99
    return len(groups)

def _ipv6_prefix(row):
    """True for an IPv6 prefix: hex groups of 1 to 4 digits with at most one '::' for the groups left out
    (eight groups without it, at most seven with it), and a mask 0-128 without a leading zero."""
    if type(row) != "string":
        return False
    parts = row.split("/")
    if len(parts) != 2 or not _number(parts[1], 3) or int(parts[1], 10) > 128:
        return False
    halves = parts[0].split("::")
    if len(halves) == 1:
        return _hex_groups(halves[0]) == 8
    return len(halves) == 2 and _hex_groups(halves[0]) + _hex_groups(halves[1]) <= 7

def is_prefix(row, family):
    """True for a prefix of the family: "_v4" is IPv4, any other IPv6."""
    return _ipv4_prefix(row) if family == "_v4" else _ipv6_prefix(row)

def region_prefixes(text, family, region):
    """The prefixes of AWS ip-ranges.json (text) in the regions starting with region ("" = all).

    family "_v4" takes "prefixes", any other family "ipv6_prefixes". An entry whose region is
    not a string, and a row that is not a prefix of the family, is dropped and counted; then
    each prefix is kept once, in byte order (AWS lists a prefix once per service).
    The rows are not merged: a prefix that covers the others would absorb them before they were
    checked. No match fails, keeping the list's last feed.
    """
    if family == "_v4":
        array, field, valid, kind = "prefixes", "ip_prefix", _ipv4_prefix, "an IPv4 prefix"
    else:
        array, field, valid, kind = "ipv6_prefixes", "ipv6_prefix", _ipv6_prefix, "an IPv6 prefix"
    rows, regionless, dropped = [], 0, 0
    for entry in json.decode(text)[array]:
        name = entry.get("region")
        if type(name) != "string":
            regionless += 1
        elif name.startswith(region):
            row = entry.get(field)
            if valid(row):
                rows.append(row)
            else:
                dropped += 1
    if regionless:
        print("AWS pre-script: dropped %d entries without a string region" % regionless)
    if dropped:
        print("AWS pre-script: dropped %d row(s) that are not %s" % (dropped, kind))
    rows = sorted({row: None for row in rows})
    if not rows:
        fail("no prefixes matched (region='%s', proto='%s')" % (region or "ALL", family))
    return rows
