"""Names and fixture text shared by the DNS gateway tests."""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SHIPPED_DIR = REPO_ROOT / "src" / "usr" / "local" / "pkg" / "pfblockerng"
PROTO_DIR = SHIPPED_DIR / "dns_proxy"

NULL_IPV4 = "0.0.0.0"
BLOCKED = "blocked.example."
ALLOWED = "allowed.example."

# python_blocking/python_cname on: blocks get the null answer and CNAME chains are validated.
INI = """[MAIN]
python_enable = true
python_blocking = true
python_reply = true
python_cname = true
python_control = true
python_control_legacy = true

[noAAAA]
row1 = noaaaa.example,0
"""

# The SafeSearch CNAME redirects: domain,cname,target.
SAFESEARCH_CSV = """duck.example,cname,safe.duck.example
www.duck.example,cname,safe.duck.example
big.example,cname,big-target.example
""" + "".join(
    f"{case}-{transport}.example,cname,{case}-{transport}-target.example\n"
    for case in ("nodata", "nxdomain", "servfail")
    for transport in ("udp", "tcp")
)

# Group Policy bypass: a client on [GP_Bypass_List] is never DNSBL-blocked.
BYPASSED_CLIENT = "127.0.0.5"
FILTERED_CLIENT = "127.0.0.6"
GP_BYPASS_INI = f"""
[GP_Bypass_List]
row1 = {BYPASSED_CLIENT}
"""


def write_module_dir(root: Path, *, forwarding: bool = False) -> None:
    """Shape `root` like /var/unbound: ini, manifest and raw feed. With `forwarding` the ini says the Resolver forwards,
    the only mode in which upstream blocks are detected."""
    (root / "pfb_py_raw").mkdir()
    (root / "pfb_py_raw" / "feed.txt").write_text("blocked.example\n", encoding="utf-8")
    feed = {"raw": "pfb_py_raw/feed.txt", "feed": "TestFeed", "group": "TestGroup", "log_flag": "1"}
    (root / "pfb_py_sources.json").write_text(
        json.dumps({"version": 1, "config": {}, "feeds": [feed]}), encoding="utf-8"
    )
    ini = INI.replace("[MAIN]\n", "[MAIN]\nforwarding = true\n", 1) if forwarding else INI
    (root / "pfb_unbound.ini").write_text(ini, encoding="utf-8")
