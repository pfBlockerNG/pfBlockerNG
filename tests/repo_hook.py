"""A copy of the package's repository script for a test that starts it.

The script takes pkg, timeout, uname, its log and its boot marker from fixed paths, whatever the environment
holds (issue #6237), so a test gives a copy other paths before it starts it.
"""

from __future__ import annotations

from pathlib import Path

HOOK = Path(__file__).resolve().parent.parent / "src/usr/local/etc/rc.d/pfblockerng_repo_generate.sh"


def write_hook(target: Path, machine: Path, fixed: dict[str, Path] | None = None) -> Path:
    """Write the script to ``target`` with each path of ``fixed`` replaced, and with ``machine`` in place of uname(1).

    ``machine`` is written too: it answers ``TEST_MACHINE``, or amd64, what ``uname -p`` answers on most boxes (#4322).
    """
    machine.write_text('#!/bin/sh\necho "${TEST_MACHINE:-amd64}"\n')
    machine.chmod(0o755)
    text = HOOK.read_text()
    for path, own in {"/usr/bin/uname": machine, **(fixed or {})}.items():
        assert path in text, path
        text = text.replace(path, str(own))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    return target
