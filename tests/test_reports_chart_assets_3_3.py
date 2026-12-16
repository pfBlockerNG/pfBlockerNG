"""The Reports charts load only libraries the package ships (issue #4726).

pfSense 26.10 no longer carries d3 and nvd3 in its own vendor folder, so a page
that loads them from there draws no chart.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

_WWW = Path(__file__).parents[1] / "src/usr/local/www"
_PAGE = _WWW / "pfblockerng/pfblockerng_alerts.php"
_CHARTS = _WWW / "pfblockerng/vendor/charts"


def test_every_chart_library_the_page_loads_is_shipped() -> None:
    source = _PAGE.read_text(encoding="utf-8")
    urls = re.findall(r"""(?:src|href)=["']([^"'?]*vendor/[^"'?]+)""", source)
    assert [Path(url).name for url in urls] == ["d3.min.js", "d3pie.min.js", "nv.d3.min.js", "nv.d3.min.css"]
    # filemtime() of a file the package does not ship warns on every page load.
    stamped = re.findall(r"filemtime\('/usr/local/www/([^']*vendor/[^']+)'\)", source)
    assert [Path(path).name for path in stamped] == ["d3.min.js", "d3pie.min.js", "nv.d3.min.js"]
    for path in [f"pfblockerng/{url}" for url in urls] + stamped:
        assert path.startswith("pfblockerng/vendor/charts/"), f"loaded from outside the package: {path}"
        assert (_WWW / path).is_file(), f"not shipped: {path}"


def test_the_shipped_libraries_match_their_manifest() -> None:
    lines = (_CHARTS / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
    listed = {name: digest for digest, name in (line.split("  ", 1) for line in lines)}
    shipped = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in _CHARTS.iterdir()
        if path.name != "MANIFEST.sha256"
    }
    assert shipped == listed
