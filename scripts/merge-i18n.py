#!/usr/bin/env python3
"""Git merge driver for the interface text catalogs: merges `i18n/<locale>.json` by key (issue #6442).

Usage, as `scripts/setup-hooks.sh` configures it: merge-i18n.py <base> <ours> <theirs>. The result replaces <ours>.
Git's own line merge, with its conflict markers, gets every case this merge does not decide: a key that the two
sides gave two texts, and a side that is no catalog. A line merge without a conflict whose result is no catalog
(a lost comma, a key twice) still exits 1, so the merge stops.
"""

from __future__ import annotations

import json
import subprocess
import sys


def read(path: str, added: bool = False) -> dict[str, str]:
    """The catalog at `path`. The base of a catalog that both sides add (`added`) is an empty file and holds no key."""

    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        texts = dict(pairs)
        if len(texts) != len(pairs) or not all(isinstance(text, str) for text in texts.values()):
            raise ValueError("a key stands twice, or a value is no text")
        return texts

    with open(path, encoding="utf-8") as catalog:
        texts = json.loads(catalog.read() or ("{}" if added else ""), object_pairs_hook=unique)
    if not isinstance(texts, dict):
        raise ValueError("no JSON object")
    return texts


def main(base_path: str, ours_path: str, theirs_path: str) -> int:
    try:
        base, ours, theirs = read(base_path, added=True), read(ours_path), read(theirs_path)
        merged = {}
        for key in sorted(ours.keys() | theirs.keys()):
            mine, other, old = ours.get(key), theirs.get(key), base.get(key)
            if mine != other and old not in (mine, other):
                raise ValueError(f"{key} has two texts")
            if (text := other if mine == old else mine) is not None:
                merged[key] = text
        result = (json.dumps(merged, indent="\t", ensure_ascii=False) + "\n").encode("utf-8")
    except (ValueError, RecursionError):
        labels = ["-L", "ours", "-L", "base", "-L", "theirs"]
        if subprocess.call(["git", "merge-file", *labels, ours_path, base_path, theirs_path]):
            return 1
        try:
            read(ours_path)
        except (ValueError, RecursionError) as error:
            # The file carries no conflict mark, so this line is all the user gets
            print(
                f"merge-i18n: the line merge left a file that is no catalog ({error}); repair it, then git add",
                file=sys.stderr,
            )
            return 1
        return 0

    with open(ours_path, "wb") as catalog:
        catalog.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
