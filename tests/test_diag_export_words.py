"""The sanitized export hides at least what the smoke diagnostics hide (issue #1485)."""

from __future__ import annotations

import re
from pathlib import Path

from tests.smoke.helpers import _SENSITIVE_TAG_WORDS

ENGINE = Path(__file__).parents[1] / "src/usr/local/pkg/pfblockerng/pfblockerng_diagnostics.inc"


def test_the_export_knows_every_sensitive_word_of_the_harness() -> None:
    declared = re.search(r"const SECRET_WORDS = \[([^]]*)\]", ENGINE.read_text(encoding="utf-8"))
    assert declared is not None
    assert set(_SENSITIVE_TAG_WORDS) <= set(re.findall(r"'(\w+)'", declared[1]))
