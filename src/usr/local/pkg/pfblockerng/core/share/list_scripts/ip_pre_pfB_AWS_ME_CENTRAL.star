# ip_pre_pfB_AWS_ME_CENTRAL.star - Amazon AWS Region (Middle East - Central)
# Copyright (c) 2015-2024 BBcan177@gmail.com, GPL-2.0 (see aws_region_prefixes.star).

load("aws_region_prefixes.star", "region_prefixes")

def transform(text, family):
    return region_prefixes(text, family, "me-central-")
