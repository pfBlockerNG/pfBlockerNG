"""Pins the appliance-side diagnostic contracts the #1732 lint endpoint parses.

The server-side syntax-lint endpoint (issue #1732) shells out to the box's real
interpreter and parses its stderr into line-mapped CodeMirror diagnostics:

* ``/bin/sh -n /dev/stdin`` for shell hook scripts — content on stdin, never
  executed, never written to disk.  The ``/dev/stdin`` operand is load-bearing:
  FreeBSD sh prints NO line number at all when parsing bare stdin
  (``/bin/sh: Syntax error: <detail>``), but names the operand and the line
  when given a file path — and ``/dev/stdin`` is enough to trigger the
  file-shaped, line-numbered format (``/dev/stdin: <line>: Syntax error:
  <detail>``) while the content still arrives down the pipe.  (Linux dash,
  the ash sibling, line-numbers bare stdin too — FreeBSD does not.)

The Python hook probe runs only where the box has a Python (pfBlockerNG provides
none since #4322), so its ``line N: msg`` format is pinned by PHPUnit alone.

This test keeps those live-probed formats pinned on the real smoke image: if a
pfSense/FreeBSD update ever changes them under the endpoint's parser, this
fails loudly on the appliance instead of the lint gutter silently degrading to
file-level diagnostics.

``_SH_DIAG_RE`` mirrors the PHP-side extraction regex in
``pfb_lint_parse_sh_stderr()`` (pfblockerng_extra.inc) — keep the two in sync.
"""

from __future__ import annotations

import re
import shlex
import subprocess

import pytest

from .conftest import SmokeVM

pytestmark = pytest.mark.smoke

# Mirrors the PHP parser's per-line extraction (pfb_lint_parse_sh_stderr):
# "/dev/stdin: <line>: Syntax error: <detail>" — operand name free-form, the
# line number and the literal "Syntax error:" marker are the load-bearing parts.
_SH_DIAG_RE = re.compile(r"(\d+): Syntax error: (.+)$")


def _stdin_probe(vm: SmokeVM, command: str, content: str) -> subprocess.CompletedProcess[str]:
    """Feed ``content`` on stdin to ``command`` on the guest; echo the rc."""
    quoted = shlex.quote(content)
    return vm.ssh(f"printf %s {quoted} | {command}; echo rc=$?", timeout=30)


def _rc_of(result: subprocess.CompletedProcess[str]) -> int:
    match = re.search(r"rc=(\d+)", result.stdout)
    assert match, f"no rc marker in stdout: {result.stdout!r} stderr={result.stderr!r}"
    return int(match.group(1))


def test_sh_n_valid_script_is_silent_and_zero(smoke_vm: SmokeVM) -> None:
    result = _stdin_probe(smoke_vm, "/bin/sh -n /dev/stdin", "echo ok\n")
    assert _rc_of(result) == 0, f"sh -n rejected a valid script: stderr={result.stderr!r}"
    assert result.stderr.strip() == "", f"sh -n emitted noise on a valid script: {result.stderr!r}"


@pytest.mark.parametrize(
    ("content", "expected_line"),
    [
        # EOF-unexpected: the diagnostic points at the EOF line (2), not the if line.
        pytest.param("if true; then\n", 2, id="unterminated-if"),
        # FreeBSD sh reports the OPENING line for an unterminated quote (dash
        # reports the EOF line) — exactly why this pin exists.
        pytest.param('echo "unterminated\n', 1, id="unterminated-quote"),
        pytest.param("do\n", 1, id="stray-keyword"),
        # Error mid-file: line numbers must track the real source line, not reset.
        pytest.param("echo one\necho two\ndo\n", 3, id="line-number-tracks-source"),
    ],
)
def test_sh_n_syntax_error_format_is_line_mapped(smoke_vm: SmokeVM, content: str, expected_line: int) -> None:
    result = _stdin_probe(smoke_vm, "/bin/sh -n /dev/stdin", content)
    assert _rc_of(result) != 0, f"sh -n accepted a broken script: {content!r}"
    match = _SH_DIAG_RE.search(result.stderr)
    assert match, (
        "sh -n stderr did not match the endpoint's extraction regex "
        f"{_SH_DIAG_RE.pattern!r} — raw stderr: {result.stderr!r}"
    )
    assert int(match.group(1)) == expected_line, (
        f"sh -n reported line {match.group(1)}, expected {expected_line}; raw stderr: {result.stderr!r}"
    )
