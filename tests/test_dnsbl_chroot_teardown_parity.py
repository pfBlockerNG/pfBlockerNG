"""DNSBL chroot teardown stays wired to the shell's single source of truth.

Both PHP consumers must invoke `dnsbl_cache teardown`, which owns the retired chroot set
``PFB_PY_RETIRED``. No PHP teardown block may duplicate those basenames.
"""

from __future__ import annotations

import re
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent.parent / "src/usr/local/pkg/pfblockerng"
SHELL = PKG_DIR / "pfblockerng.sh"
INC = PKG_DIR / "pfblockerng.inc"


def test_both_chroot_teardown_consumers_call_the_derived_shell_operation() -> None:
    source = INC.read_text()
    teardown_call = "exec('/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache teardown >/dev/null 2>&1');"
    assert source.count(teardown_call) == 2
    assert not re.search(
        r"""unlink_if_exists\("\{\$g\['unbound_chroot_path'\]\}/pfb_[^"]+"\)""",
        source,
    )


RETIRED_CHROOT_FILES = [
    "pfb_unbound.py",
    "pfb_unbound_include.inc",
    "pfb_py_module.applied",
    "pfb_dnsbl_regex_rules.py",
    "pfb_python.sh",
    "pfb_py_hsts.txt",
    "pfb_upstream_observer.py",
    "pfb_upstream_observer_include.inc",
    "dnsbl_psl",
    "pfb_py_ss.txt",
    "pfb_py_top1m.txt",
    "pfb_py_data.txt",
    "pfb_py_zone.txt",
    "pfb_py_data.txt.raw",
    "pfb_py_zone.txt.raw",
    # #4619: the module's trigger, fingerprint, ini, allowlist, manifest lock, corrupt-cache copy, manifest, the decider
    # fingerprint and the SafeSearch staging file, which no current code writes
    "pfb_py_reload",
    "pfb_py_reload.applied",
    "pfb_unbound.ini",
    "pfb_py_whitelist.txt",
    "pfb_py_sources.lock",
    "pfb_py_cache.sqlite.invalid",
    "pfb_py_sources.json",
    "pfb_dns_decider.applied",
    "pfb_py_ss.raw",
]


def test_the_retired_chroot_files_are_cleaned_and_no_longer_staged() -> None:
    """#3791: `pfb_unbound.py` left the package and took with it its only chroot consumers' reasons to exist:
    its code fingerprint (`pfb_py_module.applied`), the regex rules it imported and the wrapper that launched it.
    Every remaining consumer runs from `/usr/local`. An upgraded box still has
    the old chroot copies (and the fingerprint matches the `pfb_py_*` archive glob), which `dnsbl_cache stage` and
    `teardown` remove through `PFB_PY_RETIRED`."""
    source = SHELL.read_text()
    match = re.search(r"^\s*PFB_PY_RETIRED='([^']*)'", source, re.MULTILINE)
    assert match is not None, "PFB_PY_RETIRED assignment not found in pfblockerng.sh"
    assert match.group(1).split() == RETIRED_CHROOT_FILES
