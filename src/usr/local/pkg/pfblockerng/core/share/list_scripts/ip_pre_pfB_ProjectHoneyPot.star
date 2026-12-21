# ip_pre_pfB_ProjectHoneyPot.star - the addresses of a Project Honey Pot feed (list_of_ips.php?rss=1), for pfb-core.
# A group's script runs on each of its feeds, so text that opens with no tag goes through unchanged but for its final line end.

load("aws_region_prefixes.star", "is_prefix")

def _address(item):
    """What follows ip_ in the link of an item, or "" when it leads to another site or has no end."""
    link, closed, _ = item.partition("</item>")[0].partition("<link>")[2].partition("</link>")
    scheme, _, address = link.strip().partition("://www.projecthoneypot.org/ip_")
    return address if closed and scheme in ("http", "https") else ""

def transform(text, family):
    head = text.lstrip().removeprefix("\ufeff").lstrip()[:1024].lower()
    if not head.startswith("<"):
        return [text.removesuffix("\n")]  # one string, however many lines: it costs no more than the text
    if "<rss" not in head or "projecthoneypot.org/" not in head:
        fail("the download is a web page or another document, neither a list nor a feed of Project Honey Pot")
    if not text.rstrip().endswith("</rss>") or text.count("<item>") != text.count("</item>"):
        fail("the feed is cut short")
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
