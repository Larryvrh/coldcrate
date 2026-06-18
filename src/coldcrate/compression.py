"""Per-entry payload compression.

The compression algorithm is fixed per chunk (recorded in the chunk header) but
each entry independently opts in or out via its flags.  Backends are imported
lazily so the base install stays dependency-free; using an algorithm whose
backend is not installed raises a clear :class:`CompressionError`.

Stored layout of a compressed payload (see SPEC §7.3)::

    [u64 original_len][compressed_bytes...]

The ``original_len`` prefix is produced here and sits *inside* the encrypted
region when encryption is also enabled, so it never leaks the plaintext size.
"""

from __future__ import annotations

import struct
from typing import Any, Union

from .errors import CompressionError

NONE = 0
LZ4 = 1
ZSTD = 2

_NAME_TO_ID = {"none": NONE, "lz4": LZ4, "zstd": ZSTD}
_ID_TO_NAME = {v: k for k, v in _NAME_TO_ID.items()}

_U64 = struct.Struct("<Q")

_Bytes = Union[bytes, bytearray, memoryview]


def name_to_id(name: str) -> int:
    try:
        return _NAME_TO_ID[name]
    except KeyError:
        raise CompressionError(
            f"unknown compression {name!r}; expected one of {sorted(_NAME_TO_ID)}"
        ) from None


def id_to_name(algo_id: int) -> str:
    try:
        return _ID_TO_NAME[algo_id]
    except KeyError:
        raise CompressionError(f"unknown compression id {algo_id}") from None


def _lz4() -> Any:
    try:
        import lz4.block as block  # type: ignore
    except ImportError:
        raise CompressionError(
            "lz4 backend not installed; run `pip install coldcrate[lz4]`"
        ) from None
    return block


def _zstd() -> Any:
    try:
        import zstandard  # type: ignore
    except ImportError:
        raise CompressionError(
            "zstd backend not installed; run `pip install coldcrate[zstd]`"
        ) from None
    return zstandard


def ensure_available(algo_id: int) -> None:
    """Raise immediately if the backend for ``algo_id`` cannot be imported.

    Called at chunk-create time so a missing backend fails fast rather than on
    the first ``append``.
    """
    if algo_id == LZ4:
        _lz4()
    elif algo_id == ZSTD:
        _zstd()
    elif algo_id != NONE:
        raise CompressionError(f"unknown compression id {algo_id}")


def compress(algo_id: int, raw: _Bytes, *, level: int | None = None) -> bytes:
    """Compress ``raw`` into the stored ``[u64 original_len][data]`` blob.

    ``level`` is the algorithm's compression level (zstd ~1..22, lz4 HC level);
    ``None`` uses the backend default. It is a writer-side choice only and is not
    recorded — decompression never needs it.
    """
    raw = bytes(raw)
    try:
        if algo_id == LZ4:
            block = _lz4()
            if level is not None:
                data = block.compress(raw, store_size=False, compression=level)
            else:
                data = block.compress(raw, store_size=False)
        elif algo_id == ZSTD:
            zstandard = _zstd()
            cctx = zstandard.ZstdCompressor(level=3 if level is None else level)
            data = cctx.compress(raw)
        else:
            raise CompressionError(f"cannot compress with algorithm id {algo_id}")
    except CompressionError:
        raise
    except Exception as exc:
        raise CompressionError(f"compression failed (level={level}): {exc}") from None
    return _U64.pack(len(raw)) + data


def decompress(algo_id: int, blob: _Bytes) -> bytes:
    """Reverse :func:`compress`: read the length prefix and inflate."""
    blob = bytes(blob)
    if len(blob) < 8:
        raise CompressionError("compressed payload is shorter than its length prefix")
    (original_len,) = _U64.unpack_from(blob, 0)
    data = blob[8:]
    # The input may be untrusted (e.g. a wrong decryption key turns the payload
    # into garbage with an absurd length prefix); convert any backend failure
    # into a clean CompressionError instead of leaking a backend exception.
    try:
        if algo_id == LZ4:
            block = _lz4()
            out = block.decompress(data, uncompressed_size=original_len)
        elif algo_id == ZSTD:
            zstandard = _zstd()
            dctx = zstandard.ZstdDecompressor()
            out = dctx.decompress(data, max_output_size=original_len)
        else:
            raise CompressionError(f"cannot decompress with algorithm id {algo_id}")
    except CompressionError:
        raise
    except Exception as exc:
        raise CompressionError(f"decompression failed: {exc}") from None
    if len(out) != original_len:
        raise CompressionError(
            f"decompressed length {len(out)} != recorded original length {original_len}"
        )
    return out


__all__ = [
    "NONE",
    "LZ4",
    "ZSTD",
    "name_to_id",
    "id_to_name",
    "ensure_available",
    "compress",
    "decompress",
]
