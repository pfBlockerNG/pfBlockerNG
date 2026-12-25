"""A minimal MaxMind DB 2.0 writer for tests: 24-, 28- or 32-bit records, the data types the GeoIP lookups read,
and maps written entry by entry so a key may repeat. The dev box has no MaxMind module."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Ptr:
    """A pointer to an offset in the data section, in its smallest form unless ``size`` (1-4 bytes) is given."""

    offset: int
    size: int = 0


_POINTER_BASES = (0, 2048, 526336, 0)


def _pointer(ptr: Ptr) -> bytes:
    size = ptr.size or next(n for n in (1, 2, 3, 4) if n == 4 or ptr.offset - _POINTER_BASES[n - 1] < 1 << (8 * n + 3))
    value = ptr.offset - _POINTER_BASES[size - 1]
    if size == 4:
        return bytes([(1 << 5) | (3 << 3)]) + value.to_bytes(4, "big")
    return bytes([(1 << 5) | ((size - 1) << 3) | (value >> (8 * size))]) + (value & ((1 << (8 * size)) - 1)).to_bytes(
        size, "big"
    )


@dataclass(frozen=True)
class Uint:
    """An unsigned integer of 16, 32 or 64 bits; a plain int is written with 32."""

    value: int
    bits: int


class Pairs(list[tuple[str, Any]]):
    """A map written entry by entry, so a key may repeat."""


def _ctrl(kind: int, size: int) -> bytes:
    if size < 29:
        head, extra = size, b""
    elif size < 285:
        head, extra = 29, bytes([size - 29])
    elif size < 65821:
        head, extra = 30, (size - 285).to_bytes(2, "big")
    else:
        head, extra = 31, (size - 65821).to_bytes(3, "big")
    if kind <= 7:
        return bytes([(kind << 5) | head]) + extra
    return bytes([head, kind - 7]) + extra


def encode(value: Any) -> bytes:
    if isinstance(value, Ptr):
        return _pointer(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _ctrl(2, len(raw)) + raw
    if isinstance(value, bool):
        return _ctrl(14, int(value))
    if isinstance(value, int):
        value = Uint(value, 32)
    if isinstance(value, Uint):
        raw = value.value.to_bytes((value.value.bit_length() + 7) // 8, "big") if value.value else b""
        return _ctrl({16: 5, 32: 6, 64: 9}[value.bits], len(raw)) + raw
    if isinstance(value, dict):
        value = Pairs(value.items())
    if isinstance(value, Pairs):
        return _ctrl(7, len(value)) + b"".join(encode(k) + encode(v) for k, v in value)
    if isinstance(value, list):
        return _ctrl(11, len(value)) + b"".join(encode(v) for v in value)
    raise TypeError(value)


class Data:
    """The data section, appended to piece by piece; each piece's offset is kept for pointers to it."""

    def __init__(self) -> None:
        self.buf = bytearray()

    def add(self, value: Any) -> int:
        offset = len(self.buf)
        self.buf += encode(value)
        return offset

    def add_raw(self, raw: bytes) -> int:
        offset = len(self.buf)
        self.buf += raw
        return offset


def _node(left: int, right: int, record_size: int) -> bytes:
    if record_size == 28:
        nibbles = ((left >> 24) << 4) | (right >> 24)
        return (left & 0xFFFFFF).to_bytes(3, "big") + bytes([nibbles]) + (right & 0xFFFFFF).to_bytes(3, "big")
    width = record_size // 8
    return left.to_bytes(width, "big") + right.to_bytes(width, "big")


def database(
    data: Data, networks: dict[str, int], ip_version: int = 6, record_size: int = 24, major_version: int = 2
) -> bytes:
    """A database of ``record_size``-bit records whose networks point at offsets in ``data``."""
    bits = 128 if ip_version == 6 else 32
    tree: list[list[Any]] = [[None, None]]
    for network, offset in networks.items():
        net = ipaddress.ip_network(network)
        if ip_version == 6 and net.version == 4:
            net = ipaddress.ip_network(f"::{net.network_address}/{96 + net.prefixlen}")
        value = int(net.network_address)
        node = 0
        for i in range(net.prefixlen - 1):
            bit = (value >> (bits - 1 - i)) & 1
            if tree[node][bit] is None:
                tree.append([None, None])
                tree[node][bit] = len(tree) - 1
            node = tree[node][bit]
        tree[node][(value >> (bits - net.prefixlen)) & 1] = ("data", offset)
    count = len(tree)

    def record(entry: Any) -> int:
        if entry is None:
            return count
        if isinstance(entry, tuple):
            return count + 16 + entry[1]
        return int(entry)

    search = b"".join(_node(record(left), record(right), record_size) for left, right in tree)
    metadata = encode(
        {
            "node_count": count,
            "record_size": Uint(record_size, 16),  # libmaxminddb refuses metadata of another integer type
            "ip_version": Uint(ip_version, 16),
            "binary_format_major_version": Uint(major_version, 16),
            "binary_format_minor_version": Uint(0, 16),
            "build_epoch": Uint(1_766_000_000, 64),
            "database_type": "GeoLite2-Country",
            "languages": ["en"],
            "description": {"en": "test"},
        }
    )
    return search + bytes(16) + bytes(data.buf) + b"\xab\xcd\xefMaxMind.com" + metadata
