"""Other modules, such as pfBlockerNG/feeds, whose tests run Core's script runner, can fetch the Go module under go/.

Go packs a module only when all its platforms accept the name of every file in it, test data included. One other name
makes the whole module impossible to import, at every commit that has it (issue #5692).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from scripts._git_paths import nul_listing

_ROOT = Path(__file__).parent.parent

# Of the names that golang.org/x/mod/module.CheckFilePath refuses, those a file here could plausibly get: a Windows
# device, also with an extension, a final dot, and these characters. Go takes letters outside ASCII,
# but nothing here needs them.
_DEVICE = re.compile(r"(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)", re.IGNORECASE)
_CHARACTERS = re.compile(r"[\"'*<>?`|/\\:;]|[^ -~]")


def _refused(path: str) -> bool:
    return any(_DEVICE.match(part) or part.endswith(".") or _CHARACTERS.search(part) for part in path.split("/"))


@pytest.mark.parametrize(
    "path", ["go/nul", "go/CON.txt", "go/lpt1/x.go", "go/name.", "go/bad:name", "go/a\nb", "go/a\u2014b"]
)
def test_a_name_that_go_cannot_pack_is_refused(path: str) -> None:
    assert _refused(path)


@pytest.mark.parametrize("path", ["go/nul-byte", "go/console.txt", "go/com10", "go/.name", "go/a b+c.go"])
def test_a_name_that_go_can_pack_is_accepted(path: str) -> None:
    assert not _refused(path)


def test_go_accepts_every_file_name_of_the_module() -> None:
    paths = nul_listing(_ROOT, "ls-files", "-z", "go")
    assert "go/go.mod" in paths
    assert [path for path in paths if _refused(path)] == [], "Go cannot pack the module with these names"
