# ip_pre_pfB_ProjectHoneyPot.star - the addresses of a Project Honey Pot feed (list_of_ips.php?rss=1), for pfb-core.
# A group's script runs on each of its feeds, so any other text but a web page goes through unchanged.

load("aws_region_prefixes.star", "is_prefix")

def _address(item):
    """What follows ip_ in the link of an item, or "" when the item or its link is cut short."""
    item, end, _ = item.partition("</item>")
    link, closed, _ = item.partition("<link>")[2].partition("</link>")
    return link.partition("://www.projecthoneypot.org/ip_")[2].strip() if end and closed else ""

def transform(text, family):
    head = text[:1024].lstrip().lower()
    if head.startswith(("<!doctype html", "<html")):
        fail("the download is a web page, not a list")
    if not head.startswith("<") or "<rss" not in head or "projecthoneypot.org/" not in head:
        return [text.removesuffix("\n")]  # one string, however many lines: it costs no more than the text
    rows, dropped = {}, 0
    for item in text.split("<item>")[1:]:
        address = _address(item)
        if is_prefix(address + "/32", "_v4"):
            kind = "_v4"
        elif is_prefix(address + "/128", "_v6"):
            kind = "_v6"
        else:
            dropped += 1
            continue
        if kind == family:
            rows[address] = None
    if dropped:
        print("Project Honey Pot pre-script: dropped %d items without a valid address" % dropped)
    if not rows:
        fail("the feed has no address for this list (proto='%s')" % family)
    return list(rows)
