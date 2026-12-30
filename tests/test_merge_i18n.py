"""The interface text catalogs merge by key (issue #6442).

Each catalog is one sorted JSON object with one key on a line, so two branches that add keys at the same place
conflict in Git's line merge although no key has two values. ``scripts/merge-i18n.py`` is the merge driver that
``scripts/setup-hooks.sh`` configures and ``.gitattributes`` names for every file of the ``i18n`` folder.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.gitenv import scrubbed_git_env

ROOT = Path(__file__).resolve().parent.parent
DRIVER = ROOT / "scripts" / "merge-i18n.py"
CATALOG = "src/usr/local/pkg/pfblockerng/i18n"


def _catalog(texts: dict[str, str]) -> str:
    return json.dumps(dict(sorted(texts.items())), indent="\t", ensure_ascii=False) + "\n"


def _merge(tmp_path: Path, base: str, ours: str, theirs: str) -> tuple[int, str]:
    for name, text in (("base", base), ("ours", ours), ("theirs", theirs)):
        (tmp_path / name).write_text(text, encoding="utf-8")
    done = subprocess.run(
        [sys.executable, str(DRIVER), "base", "ours", "theirs"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert "Traceback" not in done.stderr, done.stderr
    (tmp_path / "said").write_text(done.stderr, encoding="utf-8")
    return done.returncode, (tmp_path / "ours").read_text(encoding="utf-8")


def test_keys_added_at_the_same_place_merge_sorted(tmp_path: Path) -> None:
    """Both branches add a key after ``b``: every key is kept, in order, in the format of the catalog."""
    base = {"a": "A", "b": "B", "z": "Z"}
    status, merged = _merge(tmp_path, _catalog(base), _catalog(base | {"c": "Ç"}), _catalog(base | {"d": "D"}))

    assert status == 0
    assert merged == _catalog(base | {"c": "Ç", "d": "D"})


def test_each_side_keeps_its_change_and_its_removal(tmp_path: Path) -> None:
    """A text changed on one side, a key removed on the other or on both, and a key added on both with one text."""
    base = {"a": "A", "b": "B", "c": "C", "gone": "G"}
    ours = {"a": "A2", "b": "B", "c": "C", "n": "N"}
    theirs = {"a": "A", "c": "C", "n": "N"}

    assert _merge(tmp_path, _catalog(base), _catalog(ours), _catalog(theirs)) == (
        0,
        _catalog({"a": "A2", "c": "C", "n": "N"}),
    )


def test_a_key_with_two_texts_gets_the_line_merge_with_its_markers(tmp_path: Path) -> None:
    """Two texts for one key, and a changed text against a removed key: Git's line merge marks them and exits 1."""
    base = {"a": "A", "k": "K", "z": "Z"}
    for ours, theirs in (({"k": "ours"}, {"k": "theirs"}), ({}, {"k": "theirs"})):
        mine = {key: text for key, text in base.items() if key != "k"} | ours
        status, merged = _merge(tmp_path, _catalog(base), _catalog(mine), _catalog(base | theirs))

        assert status == 1
        assert "<<<<<<< ours\n" in merged and '\t"k": "theirs",\n>>>>>>> theirs\n' in merged


def test_a_catalog_that_both_sides_add_merges_by_key(tmp_path: Path) -> None:
    """Git gives an empty base for a file that both branches add, such as a new language."""
    assert _merge(tmp_path, "", _catalog({"a": "Á"}), _catalog({"b": "B"})) == (0, _catalog({"a": "Á", "b": "B"}))


@pytest.mark.parametrize(
    "ours",
    ['{\n\t"a": "A",\n\t"a": "A"\n}\n', '{\n\t"a": "A",\n\t"n": null\n}\n', '[\n\t"a"\n]\n', "{\n"],
    ids=["a key twice", "a value that is no text", "no object", "no JSON"],
)
def test_a_side_that_is_no_catalog_gets_the_line_merge(tmp_path: Path, ours: str) -> None:
    """Nothing is dropped or repaired without a word: the line merge stops at the difference."""
    status, merged = _merge(tmp_path, '{\n\t"a": "A"\n}\n', ours, '{\n\t"a": "B"\n}\n')

    assert status == 1
    assert "<<<<<<< ours\n" in merged and '"a": "B"' in merged


def test_a_side_that_is_an_empty_file_is_no_catalog(tmp_path: Path) -> None:
    """Only the base may be empty; an emptied side must not read as a removal of every key."""
    base = {"a": "A", "b": "B", "c": "C"}
    status, merged = _merge(tmp_path, _catalog(base), "", _catalog(base | {"bb": "N"}))

    assert status == 1
    assert "<<<<<<< ours\n" in merged and '"bb": "N"' in merged


LONG = {f"k{n:02}": "T" for n in range(12)}


@pytest.mark.parametrize(
    ("ours", "theirs"),
    [
        (_catalog(LONG).replace('"k00": "T",', '"k00": "T"'), _catalog(LONG | {"k11": "changed"})),
        ('{\n\t"k": "ours",' + _catalog(LONG)[1:], _catalog(LONG)[:-3] + ',\n\t"k": "theirs"\n}\n'),
        (
            _catalog(LONG).replace('"k00": "T"', '"k00": ' + "[" * 100000 + "]" * 100000),
            _catalog(LONG | {"k11": "changed"}),
        ),
    ],
    ids=[
        "a lost comma far from the other change",
        "one key added twice at two places",
        "a value nested too deep to parse",
    ],
)
def test_a_line_merge_that_gives_no_catalog_is_a_conflict(tmp_path: Path, ours: str, theirs: str) -> None:
    """Git joins changes that are far apart without a marker; a result that is no catalog still stops the merge."""
    status, merged = _merge(tmp_path, _catalog(LONG), ours, theirs)

    assert status == 1
    assert '"k11": "changed"' in merged or '"k": "theirs"' in merged, "the line merge wrote its result"
    assert "is no catalog" in (tmp_path / "said").read_text(encoding="utf-8"), (
        "the file has no mark, so the driver says why"
    )


def _run(repo: Path, *argv: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = scrubbed_git_env(drop_git_vars=True) | {"LC_ALL": "C"}  # the control below reads a message of Git
    return subprocess.run(argv, cwd=cwd or repo, env=env, capture_output=True, text=True, check=False)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return _run(repo, "git", *args)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """This repository's attributes and setup script, and two branches that add a key at the same place."""
    repo = tmp_path / "repo"
    (repo / CATALOG).mkdir(parents=True)
    (repo / "scripts").mkdir()
    shutil.copy(ROOT / ".gitattributes", repo / ".gitattributes")
    shutil.copy(ROOT / "scripts" / "setup-hooks.sh", repo / "scripts" / "setup-hooks.sh")
    shutil.copy(DRIVER, repo / "scripts" / "merge-i18n.py")
    base = {"a": "A", "z": "Z"}
    assert _git(repo, "init", "-q", "-b", "devel").returncode == 0
    for name, value in (("user.email", "t@t"), ("user.name", "t"), ("commit.gpgsign", "false")):
        _git(repo, "config", name, value)

    def commit(texts: dict[str, str]) -> None:
        (repo / CATALOG / "fr.json").write_text(_catalog(texts), encoding="utf-8")
        _git(repo, "add", "-A")
        assert _git(repo, "commit", "-q", "-m", "texts").returncode == 0

    commit(base)
    _git(repo, "checkout", "-q", "-b", "topic")
    commit(base | {"c": "C"})
    _git(repo, "checkout", "-q", "devel")
    commit(base | {"d": "D"})
    _git(repo, "checkout", "-q", "topic")
    return repo


def test_a_rebase_in_a_clone_that_ran_the_setup_merges_a_translation_by_key(repo: Path) -> None:
    assert "CONFLICT (content)" in _git(repo, "rebase", "devel").stdout, (
        "the line merge must conflict here, or this test proves nothing"
    )
    _git(repo, "rebase", "--abort")

    assert _run(repo, "sh", "scripts/setup-hooks.sh").returncode == 0
    (repo / "scripts" / "sub").mkdir()  # Git runs the driver from the top of the worktree, wherever the command starts
    done = _run(repo, "git", "rebase", "devel", cwd=repo / "scripts" / "sub")

    assert done.returncode == 0, done.stdout + done.stderr
    assert (repo / CATALOG / "fr.json").read_text(encoding="utf-8") == _catalog(
        {"a": "A", "c": "C", "d": "D", "z": "Z"}
    )
