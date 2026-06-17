"""XXH64 checksums.

ColdCrate uses XXH64 for integrity (detecting corruption), not for tamper
resistance.  We depend on the C ``xxhash`` library: at the scale ColdCrate
targets (multi-GB chunks, TB-scale datasets) a pure-Python hash would dominate
runtime, so the fast implementation is a hard requirement rather than an
optional accelerator.
"""

from __future__ import annotations

from typing import Union

import xxhash

_Bytes = Union[bytes, bytearray, memoryview]


def xxh64(data: _Bytes) -> int:
    """Return XXH64(data) as an unsigned 64-bit integer (seed 0)."""
    return xxhash.xxh64(data).intdigest()


def xxh64_pair(first: _Bytes, second: _Bytes) -> int:
    """Return XXH64(first ‖ second) without materialising the concatenation.

    Used for the entry checksum, which covers ``resource_id ‖ payload`` of the
    stored (compressed/encrypted) bytes.
    """
    h = xxhash.xxh64()
    h.update(first)
    h.update(second)
    return h.intdigest()


__all__ = ["xxh64", "xxh64_pair"]
