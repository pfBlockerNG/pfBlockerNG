"""Detect a downloaded feed file's encoding and convert it to UTF-8 (issue #1797).

Usage:
  /usr/local/pkg/pfblockerng/pfb_python.sh \
    /usr/local/pkg/pfblockerng/pfb_feed_normalize.py <src> <dst>

Runs only for files that already FAILED the iconv UTF-8 validity gate in
pfb_feed_normalize_generate(); the caller never hands it valid UTF-8.
Detection reads the WHOLE file via charset_normalizer.from_path() (a bounded
prefix mis-detects a long-ASCII-header file as ascii and loses every high
byte). A codec the file declares about itself ("# charset=cp1251") is trusted
only while it keeps ASCII as ASCII; a declaration that rewrites ASCII (an EBCDIC
codec named in a comment would turn every rule into control characters) is
ignored and the file is detected again without it. Conversion streams with
errors='replace' so memory stays bounded on multi-megabyte feeds; the caller has
already dropped every line over its length cap.

The detector only offers codecs that decode EVERY byte of the file, so for a
UTF-8 feed with one stray byte (a Latin-1 comment, a download cut off inside a
multi-byte character) it never answers utf_8 -- it answers some single-byte
code page that happens to cover the bad byte. Applied to the whole file that
garbles every Unicode entry (IDN U-labels) into mojibake that is then punycoded
and staged under the wrong name. So the file is converted line by line and the
codec is applied only to the lines that are not valid UTF-8: provable UTF-8
validity outranks the guess, and a codec named in a comment (an EBCDIC one, say)
cannot rewrite the rules of a feed. Only a file that carries a byte-order mark
(UTF-16/32), or that is detected as a fixed-width encoding, is converted as a
whole, chunk by chunk: its line ends are not single 0x0A bytes.

stdout on success: "<detected-encoding> <replacement-count>\n", exit 0.
A nonzero replacement count means bytes the detected codec could not decode
were replaced with U+FFFD -- the caller logs it as a wrong-detection signal
(pre-existing U+FFFD in the input counts too; the signal stays a signal).
Any failure: message on stderr, exit 1, dst content undefined.
"""

from __future__ import annotations

import codecs
import sys
from collections.abc import Iterator
from typing import BinaryIO

WIDE_PREFIXES = ("utf_16", "utf_32")
ASCII = bytes(range(128))


def keeps_ascii(encoding: str) -> bool:
    try:
        return ASCII.decode(encoding) == ASCII.decode("ascii")
    except (UnicodeDecodeError, LookupError):
        return False


def detect(from_path, src: str):  # type: ignore[no-untyped-def]
    best = from_path(src).best()
    if best is not None and not keeps_ascii(best.encoding):
        # Declared, or guessed: a codec that rewrites ASCII is never taken from the file's own words.
        best = from_path(src, preemptive_behaviour=False).best()
    return best


def decode_chunks(fin: BinaryIO, encoding: str) -> Iterator[str]:
    decoder = codecs.getincrementaldecoder(encoding)("replace")
    while chunk := fin.read(1 << 20):
        yield decoder.decode(chunk)
    yield decoder.decode(b"", final=True)


def decode_lines(fin: BinaryIO, encoding: str) -> Iterator[str]:
    # Only the lines that are not valid UTF-8 get the detected codec; a bad
    # byte on one line must not re-read the entries on every other line.
    while line := fin.readline():
        try:
            yield line.decode("utf-8")
        except UnicodeDecodeError:
            # Keep the line end: a codec that remaps ASCII turns it into a control
            # character that the later strip pass would delete, gluing two rules.
            body = line.removesuffix(b"\n")
            yield body.decode(encoding, "replace") + ("\n" if len(body) != len(line) else "")


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: pfb_feed_normalize.py <src> <dst>", file=sys.stderr)
        return 1
    src, dst = argv[1], argv[2]

    try:
        from charset_normalizer import from_path
    except ImportError:
        print("charset_normalizer is not installed", file=sys.stderr)
        return 1

    try:
        best = detect(from_path, src)
    except OSError as exc:
        print(f"detection failed: {exc}", file=sys.stderr)
        return 1
    if best is None:
        print("no encoding match", file=sys.stderr)
        return 1

    encoding = best.encoding
    replaced = 0
    try:
        decode = decode_chunks if encoding.startswith(WIDE_PREFIXES) else decode_lines
        with open(src, "rb") as fin, open(dst, "wb") as fout:
            for text in decode(fin, encoding):
                replaced += text.count("\ufffd")
                fout.write(text.encode("utf-8"))
    except (LookupError, OSError, ValueError) as exc:
        print(f"conversion failed: {exc}", file=sys.stderr)
        return 1

    print(f"{encoding} {replaced}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
