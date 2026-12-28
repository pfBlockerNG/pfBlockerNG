"""pfb_feed_normalize.py (issue #1797): detection + conversion contract.

Runs the shipped script under the DEV interpreter (sys.executable — dev/CI
tooling; the appliance reaches it only through the ``pfb_python.sh`` package wrapper).
Skips when charset_normalizer is not installed in the dev environment.
"""

from __future__ import annotations

import io
import subprocess
import sys
from pathlib import Path
from typing import Any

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
    encoding, count, _dropped = proc.stdout.split()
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
    _encoding, count, _dropped = proc.stdout.split()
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


CAP = 1 << 20


def test_a_line_over_the_cap_is_dropped_and_counted_by_the_converter(tmp_path: Path) -> None:
    # The converter reads a line only up to the 1 MiB cap; a longer line is dropped whole, and the count
    # is the third stdout field so the caller logs one total.
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    rows = [b"b\xfccher-stra\xdfe.example.com", b"caf\xe9.example.com"] * 200
    long_line = b"x" * (8 * CAP) + b"\n"
    src.write_bytes(b"".join(r + b"\n" for r in rows[:200]) + long_line + b"".join(r + b"\n" for r in rows[200:]))

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    _encoding, _replaced, dropped = proc.stdout.split()
    assert int(dropped) == 1
    assert dst.read_bytes().decode("utf-8").splitlines() == ["bücher-straße.example.com", "café.example.com"] * 200


def test_the_line_cap_keeps_a_line_of_exactly_the_cap_and_drops_an_unterminated_longer_one() -> None:
    import io

    module = load_module()
    dropped = [0]
    data = b"a\xe9\n" + b"c" * CAP + b"\n" + b"y" * (CAP + 1) + b"\nb\xe9\n" + b"z" * (CAP + 1)
    out = list(module.decode_lines(io.BytesIO(data), "latin_1", dropped))
    assert out == ["aé\n", "c" * CAP + "\n", "bé\n"]
    assert dropped == [2]


class ReadRecorder(io.BytesIO):
    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.sizes: list[int] = []

    def readline(self, size: int | None = -1) -> bytes:  # type: ignore[override]
        self.sizes.append(-1 if size is None else size)
        return super().readline(size)


def test_a_huge_line_is_never_read_whole() -> None:
    # Every read the line decoder makes is bounded by the cap, so a feed that is one 32 MiB line costs no
    # more than a normal one; the line is drained in pieces and dropped.
    import tracemalloc

    module = load_module()
    fin = ReadRecorder(b"ok\xe9\n" + b"x" * (32 * CAP) + b"\nafter\n")
    dropped = [0]
    tracemalloc.start()
    out = list(module.decode_lines(fin, "latin_1", dropped))
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert out == ["oké\n", "after\n"]
    assert dropped == [1]
    assert all(0 < s <= CAP + 2 for s in fin.sizes), fin.sizes
    assert peak < 4 * CAP, f"peak {peak} bytes while decoding a 32 MiB line"


WIDE = ["utf_16", "utf_16_le", "utf_16_be", "utf_32", "utf_32_le", "utf_32_be"]
EBCDIC = ["cp037", "cp273", "cp424", "cp500", "cp875", "cp1026", "cp1140"]
NARROW = ["utf_8", "ascii", "latin_1", "cp1252", "cp1251", "koi8_r", "shift_jis", "gb18030", "big5", "euc_jp"]


@pytest.mark.parametrize("encoding", WIDE + EBCDIC)
def test_a_codec_whose_line_end_is_not_the_byte_0x0a_is_decoded_in_chunks(encoding: str) -> None:
    # Splitting such a file at 0x0A bytes cuts characters (UTF-16/32) or misses the line ends (EBCDIC).
    module = load_module()
    assert module.decoder_for(encoding) is module.decode_chunks


@pytest.mark.parametrize("encoding", NARROW)
def test_a_codec_that_keeps_0x0a_as_its_line_end_is_decoded_line_by_line(encoding: str) -> None:
    module = load_module()
    assert module.decoder_for(encoding) is module.decode_lines


class FakeMatch:
    def __init__(self, encoding: str) -> None:
        self.encoding = encoding


class FakeFromPath:
    def __init__(self, encoding: str) -> None:
        self.encoding = encoding
        self.calls: list[dict[str, object]] = []

    def __call__(self, src: str, **kwargs: object) -> FakeFromPath:
        self.calls.append(kwargs)
        return self

    def best(self) -> FakeMatch:
        return FakeMatch(self.encoding)


def test_a_wide_file_with_no_declaration_is_detected_once(tmp_path: Path) -> None:
    # A second pass is only worth it when the file declared a codec.
    module = load_module()
    src = tmp_path / "feed.orig"
    src.write_bytes("".join(f"ads{n}.example.com\n" for n in range(100)).encode("utf-16-le"))
    from_path = FakeFromPath("utf_16_le")

    assert module.detect(from_path, str(src)).encoding == "utf_16_le"
    assert len(from_path.calls) == 1


def test_a_declared_codec_that_rewrites_ascii_is_detected_again_without_it(tmp_path: Path) -> None:
    module = load_module()
    src = tmp_path / "feed.orig"
    src.write_bytes(b"! charset=cp037\n" + b"ads.example.com\n" * 100)
    from_path = FakeFromPath("cp037")

    module.detect(from_path, str(src))
    assert from_path.calls == [{}, {"preemptive_behaviour": False}]


# Issue #5039: detection has to decide from a bounded sample. A file no bigger than the
# limit is still the whole file, so today's answer does not move for it.
SAMPLE_LIMIT = 512 * 1024
HEAD = 8 * 1024
CHUNK = 64 * 1024


def _detector_calls(module, path: Path):  # type: ignore[no-untyped-def]
    from charset_normalizer import from_bytes, from_path

    seen: list[object] = []

    def detector(payload: Any, **kwargs: Any) -> object:
        seen.append(payload)
        if isinstance(payload, str):
            return from_path(payload, **kwargs)
        return from_bytes(payload, **kwargs)

    best = module.detect(detector, str(path))
    return best, seen


def _first_sample(seen: list[object]) -> bytes | None:
    for payload in seen:
        if isinstance(payload, bytes):
            return payload
    return None


def _declared_cp1251(size: int) -> bytes:
    line = "пример.example.com\n".encode("cp1251")
    header = b"# charset=cp1251\n"
    block = line * 1024
    parts = [header]
    total = len(header)
    while total < size:
        parts.append(block)
        total += len(block)
    return b"".join(parts)[:size]


def sampling_module() -> Any:
    """The converter as it reads a feed that is too large to be read whole, with a lower limit for that."""
    module = load_module()
    module.WHOLE_LIMIT = SAMPLE_LIMIT
    return module


@pytest.mark.parametrize("size", [3 << 20, 16 << 20])
def test_5039_a_feed_up_to_16_mib_is_read_whole(tmp_path: Path, size: int) -> None:
    row = b"ads.example.com\n"
    src = tmp_path / "feed.orig"
    src.write_bytes(
        "# Copyright \xa9 2026\n".encode("latin-1") + b"#" * 15 + b"\n" + row * ((size - 36) // 16) + b"\n" * 4
    )
    assert src.stat().st_size <= size

    best, seen = _detector_calls(load_module(), src)

    assert best is not None
    assert _first_sample(seen) == src.read_bytes()


def test_5039_a_larger_feed_is_not(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    src.write_bytes(b"ads.example.com\n" * ((16 << 16) + 1) + "müller.example\n".encode("latin-1"))

    best, seen = _detector_calls(load_module(), src)

    assert best is not None
    assert all(len(payload) <= SAMPLE_LIMIT for payload in seen)


@pytest.mark.parametrize("size", [SAMPLE_LIMIT - 1, SAMPLE_LIMIT])
def test_5039_a_file_up_to_the_sample_limit_is_the_whole_file(tmp_path: Path, size: int) -> None:
    src = tmp_path / "feed.orig"
    data = _declared_cp1251(size)
    src.write_bytes(data)
    module = sampling_module()

    _best, seen = _detector_calls(module, src)

    payload = _first_sample(seen)
    assert payload is not None, f"expected the whole file, actual {type(seen[0]).__name__ if seen else 'no call'}"
    assert payload == data


def test_5039_detection_of_a_large_declared_feed_stays_within_a_bounded_sample(tmp_path: Path) -> None:
    # Peak memory has to stay under a fixed ceiling on a feed of at least 4 MiB. The ceiling does not
    # depend on how fast the machine is; reading the whole feed clears it.
    import tracemalloc

    src = tmp_path / "feed.orig"
    data = _declared_cp1251(8 << 20)
    assert len(data) >= 4 << 20
    src.write_bytes(data)
    module = sampling_module()
    tracemalloc.start()
    best, seen = _detector_calls(module, src)
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    ceiling = 8 << 20
    assert peak < ceiling, f"expected peak under {ceiling} bytes, actual {peak}"
    payload = _first_sample(seen)
    assert payload is not None, f"expected a byte sample, actual {type(seen[0]).__name__ if seen else 'no call'}"
    assert len(payload) <= SAMPLE_LIMIT, f"expected at most {SAMPLE_LIMIT} bytes, actual {len(payload)}"
    assert len(payload) < len(data)
    assert payload == data[: len(payload)]
    assert best is not None and best.encoding.replace("-", "_").lower() == "cp1251"


def test_5039_only_the_lines_the_codec_is_applied_to_are_in_the_sample(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    odd = "müller.example\n".encode("latin-1")
    ascii_rows, utf8_rows = b"ads.example.com\n" * (1 << 17), "bücher.example\n".encode() * 9000
    src.write_bytes(b"# a feed\n" + ascii_rows + utf8_rows + odd + b"x.example\n")

    _best, seen = _detector_calls(sampling_module(), src)

    payload = _first_sample(seen)
    assert payload is not None
    assert payload.startswith(odd + b"ads.example.com\n")
    assert payload.count("ü".encode()) == 0, "a valid UTF-8 row is never read with the codec"
    assert len(payload) <= 64 * 1024 + 16, "filled up with plain rows"


CJK = {
    "shift_jis": "日本 広告 銀行 ニュース 天気 東京 ショップ Ａ社",
    "gb18030": "中国 广告 银行 新闻 天气 北京 商店",
    "big5": "中國 廣告 銀行 新聞 天氣 台北 商店",
    "euc_jp": "日本 広告 銀行 ニュース 天気 東京 ショップ",
    "euc_kr": "한국 광고 은행 뉴스 날씨 서울 상점",
}


@pytest.mark.parametrize("codec", CJK)
@pytest.mark.parametrize("shift", range(4))
def test_5039_a_sample_never_ends_inside_a_character(tmp_path: Path, codec: str, shift: int) -> None:
    words = CJK[codec].split()
    rows = "".join(f"{words[n % len(words)]}-{words[(n * 3 + 1) % len(words)]}.example\n" for n in range(60_000))
    text = "#" * shift + "\n" + rows
    src = tmp_path / "feed.orig"
    src.write_bytes(text.encode(codec))
    assert src.stat().st_size > SAMPLE_LIMIT

    best, seen = _detector_calls(sampling_module(), src)

    assert best is not None
    assert all(len(payload) <= SAMPLE_LIMIT for payload in seen)
    # A plain yes or no: a diff of two such texts takes minutes.
    same = src.read_bytes().decode(best.encoding, "replace") == text
    assert same, best.encoding


def test_5039_a_character_whose_second_byte_is_ascii_stays_whole(tmp_path: Path) -> None:
    # Shift-JIS writes a fullwidth A as 0x82 0x60: the second byte alone looks like ASCII.
    words = CJK["shift_jis"].split()
    names = "".join(f"# {words[n % len(words)]}-{words[(n * 3 + 1) % len(words)]}.example\n" for n in range(9000))
    text = "a" * (HEAD - 1) + "Ａ\n" + "ads.example.com\n" * 30_000 + names
    src = tmp_path / "feed.orig"
    src.write_bytes(text.encode("shift_jis"))

    best, _seen = _detector_calls(sampling_module(), src)

    assert best is not None
    # A plain yes or no: a diff of two such texts takes minutes.
    same = src.read_bytes().decode(best.encoding, "replace") == text
    assert same, best.encoding


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-16"])
def test_5039_a_utf16_sample_never_ends_between_two_surrogates(tmp_path: Path, codec: str) -> None:
    pad = SAMPLE_LIMIT // 2 - (2 if codec == "utf-16" else 1)
    text = ("ads.example.com\n" * (pad // 16 + 1))[:pad] + "\U0001f600" * 9 + ".example\n" * 5000
    src = tmp_path / "feed.orig"
    src.write_bytes(text.encode(codec))

    best, _seen = _detector_calls(sampling_module(), src)

    assert best is not None
    # A plain yes or no: a diff of two such texts takes minutes.
    same = src.read_bytes().decode(best.encoding, "replace") == text
    assert same, best.encoding


def test_5039_rows_with_one_odd_byte_do_not_use_up_the_sample(tmp_path: Path) -> None:
    sparse = (b"# \xe9\n" + b"ads.example.com\n" * 5000) * 12
    names = "".join(f"пример{n}-новости.example\n" for n in range(9000)).encode("cp1251")
    src = tmp_path / "feed.orig"
    src.write_bytes(sparse + names)

    _best, seen = _detector_calls(sampling_module(), src)

    payload = _first_sample(seen)
    assert payload is not None
    assert payload.count("новости".encode("cp1251")) > 8000


def test_5039_a_utf32_sample_stays_4_byte_aligned_across_chunk_boundaries(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    row = "café.example.com\n".encode("utf-32-le")
    data = row * ((SAMPLE_LIMIT // len(row)) + 3)
    assert len(data) > SAMPLE_LIMIT
    src.write_bytes(data)
    module = sampling_module()

    _best, seen = _detector_calls(module, src)

    payload = _first_sample(seen)
    assert payload is not None, f"expected a byte sample, actual {type(seen[0]).__name__ if seen else 'no call'}"
    assert payload == data[: len(payload)]
    assert len(payload) % 4 == 0
    assert HEAD < len(payload) <= SAMPLE_LIMIT
    assert len(payload) == SAMPLE_LIMIT


def test_5039_an_ascii_only_feed_larger_than_the_sample_detects_as_the_whole_file(tmp_path: Path) -> None:
    from charset_normalizer import from_path

    src = tmp_path / "feed.orig"
    data = b"ads.example.com\n" * 200000
    assert len(data) > SAMPLE_LIMIT
    src.write_bytes(data)
    module = sampling_module()
    best, seen = _detector_calls(module, src)
    payload = _first_sample(seen)
    assert payload is not None, f"expected a byte sample, actual {type(seen[0]).__name__ if seen else 'no call'}"
    assert len(payload) <= SAMPLE_LIMIT
    assert len(payload) < len(data)
    assert payload.isascii() and b"\x00" not in payload
    expected = from_path(str(src)).best()
    assert best is not None and expected is not None
    assert best.encoding == expected.encoding, f"expected {expected.encoding}, actual {best.encoding}"


def test_5039_a_late_stray_byte_after_utf8_rows_is_still_in_the_sample(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    row = "bücher-angebot.example\n".encode()
    count = (1 << 20) // len(row) + 80
    raw = row * count
    assert len(raw) > (1 << 20)
    src.write_bytes(raw + b"# caf\xe9\n")
    module = sampling_module()

    _best, seen = _detector_calls(module, src)

    payload = _first_sample(seen)
    assert payload is not None, f"expected a byte sample, actual {type(seen[0]).__name__ if seen else 'no call'}"
    assert len(payload) <= SAMPLE_LIMIT
    assert len(payload) < src.stat().st_size
    assert b"\xe9" in payload


def test_5039_utf8_idn_rows_survive_one_late_latin1_byte(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    row = "bücher-angebot.example\n"
    count = (1 << 20) // len(row.encode()) + 80
    raw = row.encode() * count
    assert len(raw) > (1 << 20)
    src.write_bytes(raw + b"# caf\xe9\n")

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    assert dst.read_bytes().decode("utf-8").splitlines()[:count] == [row.rstrip("\n")] * count


LONG_HEADER = [
    pytest.param("cp1251", ["пример.example", "тест.example"], id="cp1251"),
    pytest.param("latin_1", ["café.example", "bücher.example"], id="latin_1"),
    pytest.param("shift_jis", ["例え.example", "テスト.example"], id="shift_jis"),
]


def _long_ascii_header(codec: str, names: list[str], declare: bool) -> bytes:
    pad = b"ads.example.com\n" * (((2 << 20) + CHUNK) // len(b"ads.example.com\n"))
    assert len(pad) > (2 << 20)
    body = "".join(f"{name}\n" for name in names * 30).encode(codec)
    if declare:
        return f"# charset={codec}\n".encode() + pad + body
    return pad + body


@pytest.mark.parametrize(("codec", "names"), LONG_HEADER)
def test_5039_a_long_ascii_header_with_a_declaration_keeps_the_names(
    tmp_path: Path, codec: str, names: list[str]
) -> None:
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    src.write_bytes(_long_ascii_header(codec, names, True))

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    assert proc.stdout.split()[0].replace("-", "_").lower() == codec
    text = dst.read_bytes().decode("utf-8")
    for name in names:
        assert name in text, name


@pytest.mark.parametrize(("codec", "names"), LONG_HEADER)
def test_5039_a_long_ascii_header_without_a_declaration_matches_the_whole_file(
    tmp_path: Path, codec: str, names: list[str]
) -> None:
    from charset_normalizer import from_path

    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    src.write_bytes(_long_ascii_header(codec, names, False))
    expected = from_path(str(src)).best()

    proc = run_script(str(src), str(dst))

    assert expected is not None
    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    assert proc.stdout.split()[0] == expected.encoding, f"expected {expected.encoding}, actual {proc.stdout!r}"


@pytest.mark.parametrize(
    ("encoding", "bom"),
    [
        pytest.param("utf-16-le", b"", id="utf-16-le"),
        pytest.param("utf-16-be", b"", id="utf-16-be"),
        pytest.param("utf-32-le", b"", id="utf-32-le"),
        pytest.param("utf-32-be", b"", id="utf-32-be"),
        pytest.param("utf-16-le", b"\xff\xfe", id="utf-16-le-bom"),
        pytest.param("utf-16-be", b"\xfe\xff", id="utf-16-be-bom"),
        pytest.param("utf-32-le", b"\xff\xfe\x00\x00", id="utf-32-le-bom"),
        pytest.param("utf-32-be", b"\x00\x00\xfe\xff", id="utf-32-be-bom"),
    ],
)
def test_5039_wide_names_past_a_chunk_boundary_survive(tmp_path: Path, encoding: str, bom: bytes) -> None:
    early = "café.example.com"
    late = "bücher.example.com"
    rows = [early, *[f"ads{n}.example.com" for n in range(5000)], late]
    raw = bom + "".join(f"{row}\n" for row in rows).encode(encoding)
    assert len(raw) > HEAD + CHUNK
    src = tmp_path / "feed.orig"
    dst = tmp_path / "feed.conv"
    src.write_bytes(raw)

    proc = run_script(str(src), str(dst))

    assert proc.returncode == 0, f"stderr: {proc.stderr!r}"
    lines = dst.read_bytes().decode("utf-8").lstrip("\ufeff").splitlines()
    assert early in lines
    assert late in lines


@pytest.mark.parametrize("rows", [1, 50, 2000])
def test_5039_a_few_other_bytes_in_a_large_ascii_feed_do_not_bring_the_whole_feed_in(tmp_path: Path, rows: int) -> None:
    # The common feed that fails the UTF-8 check: plain names, and some rows in another encoding at the end.
    src = tmp_path / "feed.orig"
    odd = "".join(f"müller{n}-café.example\n" for n in range(rows)).encode("latin-1")
    src.write_bytes(b"ads.example.com\n" * (3 << 16) + odd)
    assert src.stat().st_size > 3 << 20

    _best, seen = _detector_calls(sampling_module(), src)

    assert seen
    assert all(isinstance(payload, bytes) and len(payload) <= SAMPLE_LIMIT for payload in seen)
    assert odd.splitlines()[0] in seen[0], "the row that failed the check is in the sample"


NATIVE = {**CJK, "cp1251": "пример банк новости реклама погода", "cp1253": "παράδειγμα τράπεζα νέα αθήνα"}


def _native_rows(codec: str, count: int, end: str = "\n") -> str:
    words = NATIVE[codec].split()
    return "".join(
        f"0.0.0.0 {words[n % len(words)]}-{words[(n * 3 + 1) % len(words)]}.example{end}" for n in range(count)
    )


def _kept(module: Any, src: Path, rows: str) -> bool:
    best, _seen = _detector_calls(module, src)
    return best is not None and rows in src.read_bytes().decode(best.encoding, "replace")


@pytest.mark.parametrize("codec", NATIVE)
@pytest.mark.parametrize("at", [100, 506 * 1024, 510 * 1024])
@pytest.mark.parametrize("length", [512 * 1024, (1 << 20) + 4096])
def test_5039_a_long_row_before_the_names_does_not_decide(tmp_path: Path, codec: str, at: int, length: int) -> None:
    # A row over 1 MiB is dropped by the converter; a shorter one is one row among the others.
    rows = _native_rows(codec, 8000)
    word = NATIVE[codec].split()[0]
    src = tmp_path / "feed.orig"
    src.write_bytes(("a" * at + " " + word + " " + "a" * (length - at) + "\n" + rows).encode(codec))

    kept = _kept(sampling_module(), src, rows)
    assert kept


@pytest.mark.parametrize("codec", NATIVE)
def test_5039_a_feed_with_cr_line_ends_is_one_long_row(tmp_path: Path, codec: str) -> None:
    rows = _native_rows(codec, 9000, "\r")
    src = tmp_path / "feed.orig"
    src.write_bytes(("ads.example.com\r" * 33_000 + rows).encode(codec))
    assert SAMPLE_LIMIT < src.stat().st_size < 1 << 20

    kept = _kept(sampling_module(), src, rows)
    assert kept


@pytest.mark.parametrize("last", ["0.0.0.0 bücher", "0.0.0.0 café", "müller"])
def test_5039_the_last_row_needs_no_line_end(tmp_path: Path, last: str) -> None:
    src = tmp_path / "feed.orig"
    src.write_bytes(b"ads.example.com\n" * 40_000 + last.encode("latin-1"))

    kept = _kept(sampling_module(), src, last)
    assert kept


def test_5039_utf16_without_a_zero_byte_at_the_start(tmp_path: Path) -> None:
    text = "日本" * 3000 + "\n" + "ads.example.com\n" * 20_000
    src = tmp_path / "feed.orig"
    src.write_bytes(text.encode("utf-16-be"))

    kept = _kept(sampling_module(), src, text)
    assert kept


@pytest.mark.parametrize("codec", NATIVE)
def test_5039_other_bytes_only_at_the_start_of_a_utf8_feed(tmp_path: Path, codec: str) -> None:
    # The rest is valid UTF-8, which the codec is never used for, so it must not take part in the choice.
    rows = _native_rows(codec, 80)
    src = tmp_path / "feed.orig"
    src.write_bytes(
        "bücher.example\n".encode() * 20 + rows.encode(codec) + "bücher-пример-例え.example\n".encode() * 20_000
    )

    best, seen = _detector_calls(sampling_module(), src)

    payload = _first_sample(seen)
    assert best is not None and payload is not None
    assert payload.startswith(rows.encode(codec))
    assert payload.count("bücher".encode()) == 0


def test_5039_a_name_in_a_comment_at_the_top_of_a_utf8_feed(tmp_path: Path) -> None:
    src = tmp_path / "feed.orig"
    src.write_bytes("# Maintainer: José\n".encode("latin-1") + "bücher-пример.example\n".encode() * 30_000)

    best, _seen = _detector_calls(sampling_module(), src)
    assert best is not None


@pytest.mark.parametrize("codec", NATIVE)
def test_5039_a_comment_far_before_the_names_of_a_cr_feed(tmp_path: Path, codec: str) -> None:
    rows = _native_rows(codec, 9000, "\r")
    head = "# " + NATIVE[codec].split()[0] + "\r" + "ads.example.com\r" * 22_000
    src = tmp_path / "feed.orig"
    src.write_bytes((head + rows).encode(codec))
    assert SAMPLE_LIMIT < src.stat().st_size < 1 << 20

    kept = _kept(sampling_module(), src, rows)
    assert kept


@pytest.mark.parametrize("codec", ["cp037", "cp500"])
def test_5039_an_ebcdic_feed_is_read_as_it_is(tmp_path: Path, codec: str) -> None:
    # Its line end is not 0x0A, so all of it is one row, and no byte of it is ASCII text.
    text = "0.0.0.0 muller-cafe.example\n" * 24_000
    src = tmp_path / "feed.orig"
    src.write_bytes(text.encode(codec))
    assert SAMPLE_LIMIT < src.stat().st_size < 1 << 20

    kept = _kept(sampling_module(), src, text)
    assert kept


@pytest.mark.parametrize(
    "comment",
    ["# Copyright \xa9 2026", "# Author: Jos\xe9!", "# Updated\xa0daily", "# M\xfcller List", "# Ad \xb7 Tracker List"],
)
@pytest.mark.parametrize("rows", ["ads.example.com\n", "bücher-пример.example\n"])
def test_5039_one_comment_never_makes_a_feed_utf16(tmp_path: Path, comment: str, rows: str) -> None:
    src = tmp_path / "feed.orig"
    src.write_bytes(comment.encode("latin-1") + b"\n" + rows.encode() * 40_000)

    best, _seen = _detector_calls(sampling_module(), src)

    assert best is not None
    assert "\n".encode("latin-1").decode(best.encoding, "replace") == "\n", best.encoding


@pytest.mark.parametrize("codec", [codec for codec in NATIVE if codec != "cp1253"])
@pytest.mark.parametrize("count", [10, 20, 40])
@pytest.mark.parametrize("before", [0, 10, 30_000])
def test_5039_a_few_rows_in_a_large_ascii_feed_are_found(tmp_path: Path, codec: str, count: int, before: int) -> None:
    rows = _native_rows(codec, count)
    src = tmp_path / "feed.orig"
    src.write_bytes(b"# a comment line here\n" * before + rows.encode(codec) + b"ads.example.com\n" * 40_000)

    # Which encodings a few rows give away depends on the version of the library: never fewer than with the whole feed.
    whole, sampled = _kept(load_module(), src, rows), _kept(sampling_module(), src, rows)
    assert sampled or not whole


def test_5039_a_declaration_behind_other_rows_still_counts(tmp_path: Path) -> None:
    rows = _native_rows("cp1251", 9000)
    src = tmp_path / "feed.orig"
    src.write_bytes(("# список\n# charset=cp1251\n" + rows).encode("cp1251"))

    best, _seen = _detector_calls(sampling_module(), src)

    assert best is not None and best.encoding == "cp1251"


@pytest.mark.parametrize("extra", range(16))
@pytest.mark.parametrize("mark", ["\x97", "\x92", "\x95"])
def test_5039_the_length_of_a_comment_does_not_decide(tmp_path: Path, extra: int, mark: str) -> None:
    # The plain rows behind a small sample are whole rows: a part of one would weigh as much as all others together.
    src = tmp_path / "feed.orig"
    comment = f"# Blocklist {mark} Updated daily{'x' * extra}\n".encode("latin-1")
    src.write_bytes(comment + b"0.0.0.0 ads.example.com\n" * 30_000)

    best, seen = _detector_calls(sampling_module(), src)

    payload = _first_sample(seen)
    assert payload is not None and payload.endswith(b"\nads.example.com\n")
    assert best is not None
    assert b"\n".decode(best.encoding, "replace") == "\n", best.encoding


@pytest.mark.parametrize("codec", CJK)
def test_5039_a_cut_long_row_ends_with_a_whole_character(tmp_path: Path, codec: str) -> None:
    words = CJK[codec].split()
    row = " ".join(words[n % len(words)] + words[(n * 3 + 1) % len(words)] for n in range(75_000)) + "\n"
    src = tmp_path / "feed.orig"
    src.write_bytes(row.encode(codec))
    assert SAMPLE_LIMIT < src.stat().st_size < 1 << 20

    _best, seen = _detector_calls(sampling_module(), src)

    payload = _first_sample(seen)
    assert payload is not None and len(payload) <= SAMPLE_LIMIT
    payload.decode({"shift_jis": "cp932"}.get(codec, codec))
