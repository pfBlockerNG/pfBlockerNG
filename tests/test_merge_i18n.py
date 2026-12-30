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
    return done.returncode, (tmp_path / "ours").read_text(encoding="utf-8")


def test_keys_added_at_the_same_place_merge_sorted(tmp_path: Path) -> None:
    """Both branches add a key after ``b``: every key is kept, in order, in the format of the catalog."""
    base = {"a": "A", "b": "B", "z": "Z"}
    status, merged = _merge(tmp_path, _catalog(base), _catalog(base | {"c": "Ç"}), _catalog(base | {"d": "D"}))

    assert status == 0
    assert merged == _catalog(base | {"c": "Ç", "d": "D"})


def test_each_side_keeps_its_change_and_its_removal(tmp_path: Path) -> None:
    """A text changed on one side, a key removed on the other, and the same key added on both with one text."""
    base = {"a": "A", "b": "B", "c": "C"}
    ours = {"a": "A2", "b": "B", "c": "C", "n": "N"}
    theirs = {"a": "A", "c": "C", "n": "N"}

    assert _merge(tmp_path, _catalog(base), _catalog(ours), _catalog(theirs)) == (
        0,
        _catalog({"a": "A2", "c": "C", "n": "N"}),
    )


def test_one_key_with_two_texts_is_the_only_conflict(tmp_path: Path) -> None:
    """Only the key that both sides gave another text stands between markers; the other additions are merged."""
    base = {"a": "A", "z": "Z"}
    status, merged = _merge(
        tmp_path, _catalog(base), _catalog(base | {"k": "ours", "c": "C"}), _catalog(base | {"k": "theirs", "d": "D"})
    )

    assert status == 1
    assert merged == (
        '{\n\t"a": "A",\n\t"c": "C",\n\t"d": "D",\n'
        '<<<<<<< ours\n\t"k": "ours",\n=======\n\t"k": "theirs",\n>>>>>>> theirs\n'
        '\t"z": "Z"\n}\n'
    )


def test_a_change_against_a_removal_is_a_conflict(tmp_path: Path) -> None:
    base = {"a": "A", "k": "K"}
    status, merged = _merge(tmp_path, _catalog(base), _catalog({"a": "A"}), _catalog(base | {"k": "K2"}))

    assert status == 1
    assert '<<<<<<< ours\n=======\n\t"k": "K2"\n>>>>>>> theirs\n' in merged


def test_a_file_that_is_no_catalog_gets_the_line_merge(tmp_path: Path) -> None:
    """A side that is not one JSON object, or that has a key twice, is left to Git's own merge."""
    base = '{\n\t"a": "A"\n}\n'
    status, merged = _merge(tmp_path, base, '{\n\t"a": "A",\n\t"a": "A"\n}\n', '{\n\t"a": "B"\n}\n')

    assert status == 1
    assert "<<<<<<< " in merged and '"a": "B"' in merged


def test_a_side_that_is_no_json_object_gets_the_line_merge(tmp_path: Path) -> None:
    assert _merge(tmp_path, "[]\n", "[]\n", "[1]\n") == (0, "[1]\n")


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=repo, env=scrubbed_git_env(drop_git_vars=True), capture_output=True, text=True, check=False
    )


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
        _git(repo, "add", ".gitattributes", CATALOG)  # the scripts stay untracked, so a test can take the driver away
        assert _git(repo, "commit", "-q", "-m", "texts").returncode == 0

    commit(base)
    _git(repo, "checkout", "-q", "-b", "topic")
    commit(base | {"c": "C"})
    _git(repo, "checkout", "-q", "devel")
    commit(base | {"d": "D"})
    _git(repo, "checkout", "-q", "topic")
    return repo


def test_a_rebase_in_a_clone_that_ran_the_setup_merges_a_translation_by_key(repo: Path) -> None:
    assert _git(repo, "rebase", "devel").returncode != 0, (
        "the line merge must conflict here, or this test proves nothing"
    )
    _git(repo, "rebase", "--abort")

    assert (
        subprocess.run(
            ["sh", "scripts/setup-hooks.sh"],
            cwd=repo,
            env=scrubbed_git_env(drop_git_vars=True),
            capture_output=True,
            check=False,
        ).returncode
        == 0
    )
    (repo / "scripts" / "sub").mkdir()
    done = subprocess.run(
        ["git", "rebase", "devel"],
        cwd=repo / "scripts" / "sub",
        env=scrubbed_git_env(drop_git_vars=True),
        capture_output=True,
        text=True,
        check=False,
    )

    assert done.returncode == 0, done.stdout + done.stderr
    assert (repo / CATALOG / "fr.json").read_text(encoding="utf-8") == _catalog(
        {"a": "A", "c": "C", "d": "D", "z": "Z"}
    )


def test_a_commit_older_than_the_driver_gets_the_line_merge(repo: Path) -> None:
    """A branch cut before the script existed has no script in its tree: Git's own merge runs, markers and all."""
    subprocess.run(
        ["sh", "scripts/setup-hooks.sh"],
        cwd=repo,
        env=scrubbed_git_env(drop_git_vars=True),
        capture_output=True,
        check=False,
    )
    (repo / "scripts" / "merge-i18n.py").unlink()

    assert _git(repo, "rebase", "devel").returncode != 0
    assert "<<<<<<< " in (repo / CATALOG / "fr.json").read_text(encoding="utf-8")
