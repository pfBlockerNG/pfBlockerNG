#!/usr/bin/env python3
"""Git merge driver for the interface text catalogs: merges `i18n/<locale>.json` by key (issue #6442).

Usage, as `scripts/setup-hooks.sh` configures it: merge-i18n.py <base> <ours> <theirs>. The result replaces <ours>.
Exit 0: merged. Exit 1: a key has two texts; only such keys stand between conflict markers.
A side that is not one JSON object without a repeated key is left to Git's own line merge.
"""

import json
import subprocess
import sys


def read(path: str) -> dict[str, object]:
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        texts = dict(pairs)
        if len(texts) != len(pairs):
            raise ValueError("a key stands twice")
        return texts

    with open(path, encoding="utf-8") as catalog:
        texts = json.load(catalog, object_pairs_hook=unique)
    if not isinstance(texts, dict):
        raise ValueError("no JSON object")
    return texts


def main(base_path: str, ours_path: str, theirs_path: str) -> int:
    try:
        base, ours, theirs = read(base_path), read(ours_path), read(theirs_path)
    except (OSError, ValueError):
        labels = ["-L", "ours", "-L", "base", "-L", "theirs"]
        return 1 if subprocess.call(["git", "merge-file", *labels, ours_path, base_path, theirs_path]) else 0

    merged: dict[str, object] = {}
    conflicts: dict[str, tuple[object, object]] = {}
    for key in sorted(ours.keys() | theirs.keys()):
        mine, other, old = ours.get(key), theirs.get(key), base.get(key)
        if mine != other and old not in (mine, other):
            conflicts[key] = (mine, other)
        elif (text := other if mine == old else mine) is not None:
            merged[key] = text

    if not conflicts:
        result = json.dumps(merged, indent="\t", ensure_ascii=False)
    else:
        keys = sorted(merged.keys() | conflicts.keys())

        def row(key: str, text: object) -> list[str]:
            if text is None:  # the side that removed the key
                return []
            comma = "," if key != keys[-1] else ""
            return [f"\t{json.dumps(key, ensure_ascii=False)}: {json.dumps(text, ensure_ascii=False)}{comma}"]

        lines = ["{"]
        for key in keys:
            if key in conflicts:
                mine, other = conflicts[key]
                lines += ["<<<<<<< ours", *row(key, mine), "=======", *row(key, other), ">>>>>>> theirs"]
            else:
                lines += row(key, merged[key])
        result = "\n".join([*lines, "}"])
    with open(ours_path, "w", encoding="utf-8") as catalog:
        catalog.write(result + "\n")
    return 1 if conflicts else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
