"""ColdCrate — a row-wise, self-describing, single-file cold-storage format.

A chunk is an append-only stream: a 128-byte header, an embedded JSON schema
that fully describes every row, then a sequence of length-prefixed entries.
Payloads can be per-entry compressed (LZ4 / Zstd) and encrypted
(AES-256-XTS, passphrase-derived).  Fast lookup is the caller's job via an
external manifest of ``(resource_id, offset)``; the format stays a clean byte
container.

Quick start::

    import coldcrate as cc

    schema = cc.Schema(fields=[
        cc.Field("source", "utf8"),
        cc.Field("width", "u32"),
        cc.Field("data", "bytes"),
    ])

    with cc.ChunkWriter.create("data.coldcrate", schema, compression="zstd") as w:
        r = w.append(b"img-001", {"source": "http://...", "width": 800, "data": b"..."})
        # r.offset / r.checksum -> manifest

    with cc.ChunkReader.open("data.coldcrate") as r:
        entry = r.read_at(r_offset)
        for entry in r.scan():
            ...
"""

from __future__ import annotations

from .errors import (
    ColdCrateError,
    CompressionError,
    EncryptionError,
    InvalidChunkError,
    InvalidEntryError,
    SchemaError,
)
from .format import (
    FORMAT_VERSION,
    MAGIC,
    ChunkHeader,
)
from .reader import ChunkReader, Entry, RawEntry
from .schema import Field, FixedArray, Schema, Struct, VarArray
from .writer import AppendResult, ChunkWriter, RepairResult, repair

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "MAGIC",
    "FORMAT_VERSION",
    # schema
    "Schema",
    "Field",
    "Struct",
    "FixedArray",
    "VarArray",
    # io
    "ChunkWriter",
    "ChunkReader",
    "Entry",
    "RawEntry",
    "AppendResult",
    "ChunkHeader",
    # maintenance
    "repair",
    "RepairResult",
    # errors
    "ColdCrateError",
    "InvalidChunkError",
    "InvalidEntryError",
    "SchemaError",
    "CompressionError",
    "EncryptionError",
]
