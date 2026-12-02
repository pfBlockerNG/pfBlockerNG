# aws_region_prefixes.star - shared implementation of the per-region AWS IP-prefix
# pre-scripts (ip_pre_AWS_*.star), which pfb-core runs in a child process of its own.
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

def region_prefixes(text, family, region):
    """The prefixes of AWS ip-ranges.json (text) in the regions starting with region ("" = all).

    family "_v4" takes "prefixes", aggregated; any other family takes "ipv6_prefixes", each once
    and sorted (AWS lists a prefix once per service). No match fails, keeping the list's last feed.
    """
    if family == "_v4":
        array, field = "prefixes", "ip_prefix"
    else:
        array, field = "ipv6_prefixes", "ipv6_prefix"
    rows = [p[field] for p in json.decode(text)[array] if p["region"].startswith(region)]
    if family == "_v4":
        rows = cidr_aggregate(rows)
    else:
        rows = sorted({row: None for row in rows})
    if not rows:
        fail("no prefixes matched (region='%s', proto='%s')" % (region or "ALL", family))
    return rows
