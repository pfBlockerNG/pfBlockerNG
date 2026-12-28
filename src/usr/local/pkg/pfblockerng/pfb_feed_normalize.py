"""Detect a downloaded feed file's encoding and convert it to UTF-8 (issue #1797).

Usage:
  /usr/local/pkg/pfblockerng/pfb_python.sh \
    /usr/local/pkg/pfblockerng/pfb_feed_normalize.py <src> <dst>

Runs only for files that already FAILED the iconv UTF-8 validity gate in
pfb_feed_normalize_generate(); the caller never hands it valid UTF-8.
Detection gets a file of up to 16 MiB whole. Of a larger one it gets at most
512 KiB: the lines that are not valid UTF-8, which are the ones the codec is
applied to. A bounded prefix alone would detect a long ASCII header as ascii and
lose every high byte. UTF-16/32 and EBCDIC have no such lines: there it is the
start of the file.
A codec the file declares about itself ("# charset=cp1251") is trusted
only while it keeps ASCII as ASCII; a declaration that rewrites ASCII (an EBCDIC
codec named in a comment would turn every rule into control characters) is
ignored and the file is detected again without it. Conversion streams with
errors='replace': a line is read only up to the 1 MiB cap, and a longer line is
dropped whole and counted. The caller caps the converted UTF-8 lines again
before its strip pass.

The detector only offers codecs that decode EVERY byte of the file, so for a
UTF-8 feed with one stray byte (a Latin-1 comment, a download cut off inside a
multi-byte character) it never answers utf_8 -- it answers some single-byte
code page that happens to cover the bad byte. Applied to the whole file that
garbles every Unicode entry (IDN U-labels) into mojibake that is then punycoded
and staged under the wrong name. So the file is converted line by line and the
codec is applied only to the lines that are not valid UTF-8: provable UTF-8
validity outranks the guess, and a codec named in a comment (an EBCDIC one, say)
cannot rewrite the rules of a feed. A file in a codec whose line end is not the
single byte 0x0A (UTF-16/32, with or without a byte-order mark, and EBCDIC) is
converted as a whole, 1 MiB at a time, with no line split.

stdout on success: "<detected-encoding> <replacement-count> <dropped-lines>\n", exit 0.
A nonzero replacement count means bytes the detected codec could not decode
were replaced with U+FFFD -- the caller logs it as a wrong-detection signal
(pre-existing U+FFFD in the input counts too; the signal stays a signal).
Any failure: message on stderr, exit 1, dst content undefined.
"""

from __future__ import annotations

import codecs
import re
import sys
from collections.abc import Iterator
from typing import BinaryIO

ASCII = bytes(range(128))
MAX_LINE = 1 << 20  # PFB_FEED_NORMALIZE_MAX_LINE in pfblockerng.inc
WHOLE_LIMIT = 16 << 20  # issue #5039: detection takes about five times the size of what it is given
SAMPLE_LIMIT = 512 * 1024
HEAD = 8 * 1024
LONG_LINE = 64 * 1024
PLAIN_ROW = b"ads.example.com\n"
_BREAKS = [bytes([n]) for n in range(0x30)]


def keeps_ascii(encoding: str) -> bool:
    try:
        return ASCII.decode(encoding) == ASCII.decode("ascii")
    except (UnicodeDecodeError, LookupError):
        return False


def declares_codec(buf: bytes) -> bool:
    from charset_normalizer.utils import any_specified_encoding

    return any_specified_encoding(buf[:HEAD]) is not None


def _whole(piece: bytes) -> bytes:
    # A cut may fall inside a character. No byte below 0x30 is part of one in the multi-byte codecs,
    # so what follows the last of them is left out.
    return piece[: max(map(piece.rfind, _BREAKS)) + 1] or piece


def _whole_wide(sample: bytes) -> bytes:
    # UTF-16/32: stay 4-byte aligned, and do not end between two surrogates.
    end = len(sample) - len(sample) % 4
    while end > 4 and (0xD8 <= sample[end - 1] <= 0xDB or 0xD8 <= sample[end - 2] <= 0xDB):
        end -= 4
    return sample[:end]


def _is_utf8(line: bytes) -> bool:
    try:
        line.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _read_sample(src: str) -> bytes:
    with open(src, "rb") as fin:
        start = fin.read(WHOLE_LIMIT + 1)
        if len(start) <= WHOLE_LIMIT:
            return start
        start = start[:SAMPLE_LIMIT]
        if start.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) or start.count(0) * 64 >= len(start):
            return _whole_wide(start)
        if b"\n" not in start and re.search(rb"[\x15\x25]", start):  # EBCDIC, by its line ends
            return _whole(start)
        # The declaration first, then what decode_lines() applies the codec to: the lines within
        # the cap that are not valid UTF-8.
        lines = start[: start.rfind(b"\n", 0, HEAD) + 1].splitlines(True)
        parts = [line for line in lines if line.isascii() and declares_codec(line)][:1]
        room = SAMPLE_LIMIT - sum(map(len, parts))
        fin.seek(0)
        for line in capped_lines(fin, [0]):
            if _is_utf8(line):
                continue
            if len(line) > LONG_LINE:  # its words with other bytes; the rest of it tells nothing
                words = [word for word in re.split(rb"[\x00-\x2f]+", line) if not word.isascii()]
                line = b" ".join(words)
                line = (line if len(line) < room else _whole(line[: room - 1])) + b"\n"
            if len(line) > room:
                break
            parts.append(line)
            room -= len(line)
    # A few bytes alone can pass for UTF-16: among plain rows, as in the feed itself, they do not.
    # Whole rows, as the detection weighs a cut one at the end like all others together.
    sample = b"".join(parts)
    if not sample.endswith(b"\n") and len(sample) < SAMPLE_LIMIT:
        sample += b"\n"
    return sample + PLAIN_ROW * (1 + (LONG_LINE - len(sample)) // len(PLAIN_ROW))


def detect(from_bytes, src: str):  # type: ignore[no-untyped-def]
    sample = _read_sample(src)
    best = from_bytes(sample).best()
    if best is not None and not keeps_ascii(best.encoding) and declares_codec(sample):
        # A codec that rewrites ASCII is never taken from the file's own words. Without a declaration
        # the second pass would read the same bytes again for the same answer.
        best = from_bytes(sample, preemptive_behaviour=False).best()
    return best


def decode_chunks(fin: BinaryIO, encoding: str) -> Iterator[str]:
    decoder = codecs.getincrementaldecoder(encoding)("replace")
    while chunk := fin.read(1 << 20):
        yield decoder.decode(chunk)
    yield decoder.decode(b"", final=True)


def capped_lines(fin: BinaryIO, dropped: list[int]) -> Iterator[bytes]:
    # A line is read only up to the cap; the rest of a longer one is read in pieces and dropped with it.
    while line := fin.readline(MAX_LINE + 2):
        if len(line) - line.endswith(b"\n") <= MAX_LINE:
            yield line
            continue
        while not line.endswith(b"\n") and (line := fin.readline(1 << 16)):
            pass
        dropped[0] += 1


def decode_lines(fin: BinaryIO, encoding: str, dropped: list[int] | None = None) -> Iterator[str]:
    # Only the lines that are not valid UTF-8 get the detected codec; a bad
    # byte on one line must not re-read the entries on every other line.
    for line in capped_lines(fin, [0] if dropped is None else dropped):
        try:
            yield line.decode("utf-8")
        except UnicodeDecodeError:
            # Keep the line end: a codec that remaps ASCII turns it into a control
            # character that the later strip pass would delete, gluing two rules.
            body = line.removesuffix(b"\n")
            yield body.decode(encoding, "replace") + ("\n" if len(body) != len(line) else "")


def decoder_for(encoding: str):  # type: ignore[no-untyped-def]
    # Line by line only where the byte 0x0A is the line end: not UTF-16/32, not EBCDIC.
    if b"\n".decode(encoding, "replace") == "\n":
        return decode_lines
    return decode_chunks


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: pfb_feed_normalize.py <src> <dst>", file=sys.stderr)
        return 1
    src, dst = argv[1], argv[2]

    try:
        from charset_normalizer import from_bytes
    except ImportError:
        print("charset_normalizer is not installed", file=sys.stderr)
        return 1

    try:
        best = detect(from_bytes, src)
    except OSError as exc:
        print(f"detection failed: {exc}", file=sys.stderr)
        return 1
    if best is None:
        print("no encoding match", file=sys.stderr)
        return 1

    encoding = best.encoding
    del best  # the match holds the bytes it decoded
    replaced = 0
    dropped = [0]
    try:
        with open(src, "rb") as fin, open(dst, "wb") as fout:
            if decoder_for(encoding) is decode_lines:
                texts = decode_lines(fin, encoding, dropped)
            else:
                texts = decode_chunks(fin, encoding)
            for text in texts:
                replaced += text.count("\ufffd")
                fout.write(text.encode("utf-8"))
    except (LookupError, OSError, ValueError) as exc:
        print(f"conversion failed: {exc}", file=sys.stderr)
        return 1

    print(f"{encoding} {replaced} {dropped[0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
