"""pfb_feed_normalize.py (issue #1797): detection + conversion contract.

Runs the shipped script under the DEV interpreter (sys.executable — dev/CI
tooling; the appliance reaches it only through the ``pfb_python.sh`` package wrapper).
Skips when charset_normalizer is not installed in the dev environment.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("charset_normalizer")

SCRIPT = Path(__file__).resolve().parent.parent / "src/usr/local/pkg/pfblockerng/pfb_feed_normalize.py"


def run_script(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_latin1_body_converts_to_utf8_with_zero_replacements(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    # A realistic Latin-1 body — large enough for deterministic detection.
    src.write_bytes(b"b\xfccher-stra\xdfe.example.com\ncaf\xe9.example.com\n" * 200)

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    encoding, count = proc.stdout.split()
    assert int(count) == 0, f"a total single-byte codec must decode every byte, got {count} replacements ({encoding})"
    out = dst.read_bytes().decode("utf-8")  # must not raise
    assert "bücher" in out
    assert "café" in out


def test_replacement_count_is_reported_on_stdout(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    # A pre-existing U+FFFD rides through the count — the wrong-guess signal
    # channel itself is what this pins.
    src.write_bytes(("ok.example.com\n" * 50 + "bad�.example.com\n").encode("utf-8"))

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    _encoding, count = proc.stdout.split()
    assert int(count) == 1, f"expected exactly the one U+FFFD to be counted, got {count}"


IDN_ENTRIES = ["bücher-angebot.example", "пример.example", "例え.example"]


@pytest.mark.parametrize(
    "damage",
    [
        pytest.param(b"# caf\xe9\n", id="one-latin1-byte"),
        pytest.param(b"# " + b"\xe9\xe8\xe0 " * 200 + b"\n", id="more-bad-bytes-than-utf8-characters"),
        pytest.param("# 例".encode()[:-1], id="character-cut-in-half-at-eof"),
    ],
)
def test_bad_bytes_on_one_line_leave_the_utf8_lines_alone(tmp_path: Path, damage: bytes) -> None:
    # The detector never answers utf_8 for a file with one bad byte (it only
    # offers codecs that decode EVERY byte); the guessed code page must not be
    # applied to the lines that are valid UTF-8, or every IDN entry is garbled.
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    entries = [f"ads{n}.tracker-{n}.example.com" for n in range(80)] + IDN_ENTRIES
    src.write_bytes("".join(f"{e}\n" for e in entries).encode() + damage)

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    assert dst.read_bytes().decode("utf-8").splitlines()[: len(entries)] == entries


def test_legacy_lines_between_utf8_lines_still_convert(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    src.write_bytes(b"b\xfccher-stra\xdfe.example.com\ncaf\xe9.example.com\n" * 200 + "müller.example.com\n".encode())

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    lines = dst.read_bytes().decode("utf-8").splitlines()
    assert lines[-3:] == ["bücher-straße.example.com", "café.example.com", "müller.example.com"]


def load_module():  # type: ignore[no-untyped-def]
    import importlib.util

    spec = importlib.util.spec_from_file_location("pfb_feed_normalize", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_a_charset_word_in_a_comment_does_not_rewrite_the_rules(tmp_path: Path) -> None:
    # The detector used to try a codec named in the first 8 KiB first. A comment naming an EBCDIC codec must
    # not turn the rules of an Adblock-style list into control characters: the file has no codec that fits
    # without the declaration, so the script declines (the caller then keeps the raw bytes).
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    rules = [f"||ads{n}.tracker-{n}.example.com^" for n in range(600)]
    header = b"! Maintainer: Jos\xe9, charset=cp037, full coverage\n"
    src.write_bytes(header + "".join(f"{r}\n" for r in rules).encode())

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 1
    assert "no encoding match" in proc.stderr
    assert not proc.stdout.startswith("cp037")


@pytest.mark.parametrize(
    ("codec", "names"),
    [
        pytest.param("cp1251", ["пример.example", "тест.example", "сайт.example"], id="cp1251"),
        pytest.param("koi8_r", ["пример.example", "тест.example", "сайт.example"], id="koi8_r"),
        pytest.param("gb18030", ["例子.example", "测试.example"], id="gb18030"),
        pytest.param("shift_jis", ["例え.example", "テスト.example"], id="shift_jis"),
    ],
)
def test_an_honest_charset_declaration_on_a_mostly_ascii_feed_is_trusted(
    tmp_path: Path, codec: str, names: list[str]
) -> None:
    # Few native names among many ASCII rows: left alone, the detector prefers another single-byte code page
    # and misspells every name. A declaration that keeps ASCII as ASCII is the feed's own word and is used.
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    rows = [f"ads{n}.tracker-{n}.example.com" for n in range(800)]
    body = rows[:300] + [names[0]] + rows[300:600] + names[1:] + rows[600:]
    src.write_bytes(f"# charset={codec}\n".encode() + "".join(f"{r}\n" for r in body).encode(codec))

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    assert proc.stdout.split()[0].replace("-", "_").lower() == codec
    assert dst.read_bytes().decode("utf-8").splitlines()[1:] == body


def test_a_charset_word_cannot_turn_a_comment_into_a_rule(tmp_path: Path) -> None:
    # With the declared codec trusted, this file detects as cp037 and the comment decodes to a rule.
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    rules = [f"||ads{n}.tracker-{n}.example.com^" for n in range(600)]
    hidden_rule = b"! " + "@@||allowed.example.com^".encode("cp037") + b"\n"
    src.write_bytes(b"! Jos\xe9, charset=cp037\n" + "".join(f"{r}\n" for r in rules).encode() + hidden_rule)

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 1
    assert "no encoding match" in proc.stderr
    assert not dst.exists()


def test_a_mixed_utf8_feed_with_a_charset_word_keeps_its_entries(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    entries = [f"ads{n}.tracker-{n}.example.com" for n in range(80)] + IDN_ENTRIES
    src.write_bytes(b"! Jos\xe9, charset=cp037\n" + "".join(f"{e}\n" for e in entries).encode())

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    assert not proc.stdout.startswith("cp037"), proc.stdout
    assert dst.read_bytes().decode("utf-8").splitlines()[1 : 1 + len(entries)] == entries


def test_a_damaged_line_keeps_its_own_line_end() -> None:
    # An ASCII-remapping codec turns the damaged line's LF into a control character; the line end is kept
    # so the next rule does not glue onto it.
    import io

    module = load_module()
    data = b"ok.example.com\n" + b"caf\xe9.example.com\n" + b"after.example.com\n"
    out = list(module.decode_lines(io.BytesIO(data), "cp037"))
    assert len(out) == 3
    assert out[0] == "ok.example.com\n"
    assert out[2] == "after.example.com\n"
    assert out[1].endswith("\n") and out[1].count("\n") == 1


def test_an_unterminated_damaged_last_line_gets_no_invented_line_end() -> None:
    import io

    module = load_module()
    out = list(module.decode_lines(io.BytesIO(b"ok.example.com\ncaf\xe9"), "cp037"))
    assert out[0] == "ok.example.com\n"
    assert len(out) == 2
    assert not out[1].endswith("\n")


def test_a_bomless_utf16_feed_keeps_its_non_ascii_names(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    rows = ["ads1.example.com"] * 50 + ["café.example.com"] + ["ads2.example.com"] * 50
    src.write_bytes("".join(f"{r}\n" for r in rows).encode("utf-16-le"))

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    assert dst.read_bytes().decode("utf-8").splitlines() == rows


def test_a_bom_marked_utf16_feed_still_converts_as_a_whole(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    rows = [f"ads{n}.tracker.example.com" for n in range(200)]
    src.write_bytes(b"\xff\xfe" + "".join(f"{r}\n" for r in rows).encode("utf-16-le"))

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    assert dst.read_bytes().decode("utf-8").lstrip("\ufeff").splitlines() == rows


def test_missing_source_file_fails_loudly(tmp_path: Path) -> None:
    proc = run_script(str(tmp_path / "absent.orig"), str(tmp_path / "out"))
    assert proc.returncode == 1
    assert proc.stderr != ""


def test_wrong_argument_count_fails_with_usage(tmp_path: Path) -> None:
    proc = run_script(str(tmp_path / "only-one"))
    assert proc.returncode == 1
    assert "usage" in proc.stderr
