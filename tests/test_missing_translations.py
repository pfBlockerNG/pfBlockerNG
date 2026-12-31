"""The weekly job keeps one issue for each language with texts that nobody has translated (issue #6689)."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "missing-translations.yml"
TEXTS = Path("src/usr/local/pkg/pfblockerng/i18n")
TITLE = "[translations] {}: texts without a translation"
GH = """#!/bin/sh
case "$*" in
  "issue list "*"--state open --label translation "*) [ -n "$GH_OPEN" ] || exit 1 ;;
  "issue list "*) printf 'not the open ones of the label: %s\\n' "$*" >&2; exit 1 ;;
esac
case "$*" in
  "issue list "*) printf '%s\\n' "$GH_OPEN" ;;
  "issue edit "*|"issue close "*) printf '%s %s\\n' "$2" "$3" >> "$GH_LOG" ;;
  "issue create "*) printf 'create %s\\n' "$6" >> "$GH_LOG" ;;
  *) printf 'unexpected: %s\\n' "$*" >&2; exit 1 ;;
esac
while [ $# -gt 0 ]; do
  [ "$1" != --body-file ] || cat "$2" > "$GH_BODY"
  shift
done
"""


def _run(tmp_path: Path, files: dict[str, dict[str, str]], opened: list[str] | None) -> tuple[list[str], str]:
    """What the job does, with the open issues numbered from 1 (None: unknown), and the last text it wrote."""
    steps = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["report"]["steps"]
    script = next(
        step["run"] for step in steps if step.get("name") == "Open, update or close the issue of each language"
    )
    folder = tmp_path / "repo" / TEXTS
    folder.mkdir(parents=True)
    for name, texts in files.items():
        (folder / f"{name}.json").write_text(json.dumps(texts), encoding="utf-8")
    (tmp_path / "gh").write_text(GH, encoding="utf-8")
    (tmp_path / "gh").chmod(0o755)
    log, body = tmp_path / "gh.log", tmp_path / "body"
    env = os.environ | {
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "REPO": "owner/repo",
        "GH_LOG": str(log),
        "GH_BODY": str(body),
        "GH_OPEN": ""
        if opened is None
        else json.dumps([{"number": i, "title": title, "state": "OPEN"} for i, title in enumerate(opened, 1)]),
        "TMPDIR": str(tmp_path),
    }
    subprocess.run(["bash", "-c", script], cwd=tmp_path / "repo", env=env, check=True, capture_output=True, text=True)
    read = [path.read_text(encoding="utf-8") if path.exists() else "" for path in (log, body)]
    return read[0].splitlines(), read[1]


@pytest.mark.parametrize(
    ("own", "opened", "expected"),
    [
        ({"a": "Um"}, [], ["create " + TITLE.format("pt_BR")]),
        ({"a": "Um"}, ["another issue", TITLE.format("fr"), TITLE.format("pt_BR")], ["edit 3"]),
        ({"a": "Um", "b": "Dois"}, [TITLE.format("fr"), TITLE.format("pt_BR")], ["close 2"]),
        ({"a": "Um", "b": "Dois"}, ["another issue"], []),
    ],
)
def test_each_language_has_at_most_one_open_issue(
    tmp_path: Path, own: dict[str, str], opened: list[str], expected: list[str]
) -> None:
    assert _run(tmp_path, {"en": {"a": "One", "b": "Two"}, "pt_BR": own}, opened)[0] == expected


def test_every_language_file_is_looked_at(tmp_path: Path) -> None:
    files = {"en": {"a": "One"}, "de": {}, "fr": {"a": "Un"}, "pt_BR": {}}
    done, _ = _run(tmp_path, files, [TITLE.format("fr")])
    assert done == ["create " + TITLE.format("de"), "close 1", "create " + TITLE.format("pt_BR")]


def test_the_issue_lists_the_texts_and_how_many_there_are(tmp_path: Path) -> None:
    english = {"a": "One", "b": "Two: `<port>` @all", "c": "Three"}
    _, body = _run(tmp_path, {"en": english, "fr": {"a": "Un", "c": ""}}, [])
    assert "```text\nb: Two: `<port>` @all\nc: Three\n```\n" in body, "an empty text is shown in English too"
    assert "**2**" in body
    assert "a: One" not in body


def test_an_open_issue_gets_the_current_list(tmp_path: Path) -> None:
    _, body = _run(tmp_path, {"en": {"a": "One", "b": "Two"}, "fr": {"a": "Un"}}, [TITLE.format("fr")])
    assert "```text\nb: Two\n```\n" in body


def test_the_notice_of_an_unread_translation_is_not_missed(tmp_path: Path) -> None:
    """A native speaker who has read a file takes this key out of it: interface-texts.md, "Add a language"."""
    files = {"en": {"general.translation.help": "No native speaker has read these texts."}, "fr": {}}
    assert _run(tmp_path, files, [TITLE.format("fr")])[0] == ["close 1"]


def test_an_unknown_state_of_the_issues_opens_none(tmp_path: Path) -> None:
    with pytest.raises(subprocess.CalledProcessError):
        _run(tmp_path, {"en": {"a": "One"}, "fr": {}}, None)
    assert not (tmp_path / "gh.log").exists()


def test_a_long_list_is_cut_and_says_so(tmp_path: Path) -> None:
    english = {f"key.{i:04d}": "x" * 80 for i in range(3500)}
    _, body = _run(tmp_path, {"en": english, "de": {}}, [])
    assert body.count("\nkey.") == 200
    assert "**3500**" in body
    assert "first 200" in body
    assert len(body) < 65536, "GitHub refuses a longer issue"
