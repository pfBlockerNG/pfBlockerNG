"""Release/3.3: an AS entry collects only the ranges of rows whose asn column is that AS.

``whoisconvert()`` in ``pfblockerng.sh`` reads IPinfo's ``asn.csv``
(``start_ip,end_ip,asn,name,domain``). The free-text name column follows the asn
column, so a row of another AS whose name is ``AS<n>``, or whose quoted name holds
``,AS<n>,``, must not add its range to the list, and a lookup that matches only such
names must fail like any other lookup that finds nothing (pfBlockerNG issue #4605).

The function runs under ``bash --posix``: it compares with ``[ a == b ]``, which
pfSense's ``/bin/sh`` accepts and ``dash`` rejects.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "src" / "usr" / "local" / "pkg" / "pfblockerng" / "pfblockerng.sh"

# Every top-level function body the script declares.
_FUNCTION = re.compile(r"^\w+\(\) ?\{\n.*?^\}\n", re.MULTILINE | re.DOTALL)

_ASN_CSV = """\
start_ip,end_ip,asn,name,domain
203.0.113.64,203.0.113.127,AS64500,Example Net,example.net
2001:db8::,2001:db8::ffff,AS64500,Example Net,example.net
198.51.100.0,198.51.100.63,AS64501,AS64500,example.org
198.51.100.64,198.51.100.127,AS64502,"Foo,AS64500,Bar",foo.example
2001:db8:1::,2001:db8:1::ffff,AS64501,AS64500,example.org
203.0.113.0,203.0.113.63,AS164500,Prefix Net,example.com
203.0.113.192,203.0.113.255,AS6450012,Long Net,example.com
198.51.100.192,198.51.100.255,AS64505,AS64504,example.org
"""

_ALIAS = "pfB_ASN_v4"


@dataclass
class _Outcome:
    orig: str
    failed: bool
    stdout: str
    stderr: str


def _whoisconvert(tmp_path: Path, entry: str, vtype: str, previous: str | None = None) -> _Outcome:
    """Run ``whoisconvert()`` for one AS entry against the fixture ``asn.csv``."""
    orig_dir = tmp_path / "original"
    orig_dir.mkdir()
    asn_csv = tmp_path / "asn.csv"
    asn_csv.write_text(_ASN_CSV, encoding="utf-8")
    orig = orig_dir / f"{_ALIAS}.orig"
    if previous is not None:
        orig.write_text(previous, encoding="utf-8")

    prelude = "\n".join(
        [
            f"pfborig={shlex.quote(str(orig_dir))}/",
            f"pathasncsv={shlex.quote(str(asn_csv))}",
            f"errorlog={shlex.quote(str(tmp_path / 'error.log'))}",
            f"alias={_ALIAS}",
            f"max={vtype}",
            f"dedup={shlex.quote(entry)}",
            "now=now",
        ]
    )
    script = _SCRIPT.read_text(encoding="utf-8")
    proc = subprocess.run(
        ["bash", "--posix", "-c", prelude + "\n" + "".join(_FUNCTION.findall(script)) + "whoisconvert\n"],
        env={**os.environ, "LC_ALL": "C"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"whoisconvert exited {proc.returncode}: {proc.stderr}"
    return _Outcome(
        orig=orig.read_text(encoding="utf-8"),
        failed=(orig_dir / f"{_ALIAS}.fail").exists(),
        stdout=proc.stdout,
        stderr=proc.stderr,
    )


def test_a_v4_lookup_collects_only_rows_whose_asn_column_is_the_queried_as(tmp_path: Path) -> None:
    """Rows of AS64501/AS64502 that name AS64500, and AS164500/AS6450012, stay out."""
    outcome = _whoisconvert(tmp_path, "AS64500", "_v4")
    expected = "203.0.113.64-203.0.113.127\n"
    assert outcome.orig == expected, f".orig: expected {expected!r}, got {outcome.orig!r}\n{outcome.stderr}"
    assert not outcome.failed, f"a lookup that found its own row wrote .fail\n{outcome.stdout}"


def test_a_v6_lookup_collects_only_rows_whose_asn_column_is_the_queried_as(tmp_path: Path) -> None:
    """The v6 row of AS64501, named AS64500, stays out of AS64500's v6 list."""
    outcome = _whoisconvert(tmp_path, "AS64500", "_v6")
    expected = "2001:db8::-2001:db8::ffff\n"
    assert outcome.orig == expected, f".orig: expected {expected!r}, got {outcome.orig!r}\n{outcome.stderr}"
    assert not outcome.failed, f"a lookup that found its own row wrote .fail\n{outcome.stdout}"


def test_an_as_found_only_in_another_rows_name_fails_and_keeps_the_previous_list(tmp_path: Path) -> None:
    """AS64504 owns no row; AS64505's name does not make the lookup succeed."""
    previous = "192.0.2.7\n"
    outcome = _whoisconvert(tmp_path, "AS64504", "_v4", previous=previous)
    assert outcome.failed, f"expected .fail for an AS with no row of its own\n{outcome.stdout}"
    assert "Failed to collect ASN" in outcome.stdout, f"stdout: {outcome.stdout!r}"
    assert outcome.orig == previous, f".orig: expected the previous {previous!r}, got {outcome.orig!r}"
