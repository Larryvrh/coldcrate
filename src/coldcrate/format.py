"""On-disk framing: chunk header and entry preamble.

Layout (little-endian throughout)::

    Chunk Header (128 bytes)
      -- immutable region (written once at create) --
      0   8  magic            b"COLDCRT\\0"
      8   2  version          u16  (= 2; readers also accept 1)
      10  2  flags            u16  (reserved, 0)
      12  16 chunk_id         UUID
      28  8  created_at       u64  (Unix microseconds)
      36  4  schema_size      u32  (schema JSON length, excl. alignment padding)
      40  1  compression      u8   (0 none / 1 lz4 / 2 zstd)
      41  1  encryption       u8   (0 none / 1 aes-256-xts)
      42  16 kdf_salt         16B  (scrypt salt; zero when not encrypted)
      58  1  kdf_log2n        u8   (scrypt N = 2**log2n)
      59  1  kdf_r            u8
      60  1  kdf_p            u8
      61  3  _reserved        zero
      -- mutable region (rewritten on flush; rebuildable by scan) --
      64  8  entry_count      u64
      72  8  tail_offset      u64  (offset just past the last complete entry)
      80  48 _reserved_mut    zero

    Entry preamble (24 bytes)
      0   4  entry_magic      u32  (0xE4E4E4E4)
      4   2  rid_len          u16  (1..512)
      6   2  flags            u16  (bit0 tombstone, bit1 compressed, bit2 encrypted)
      8   8  payload_len      u64  (stored payload size, post compress+encrypt)
      16  8  checksum         u64  (XXH64 of resource_id ‖ stored payload)

The mutable region is a fast-path cache: ``tail_offset`` is written last and
acts as a commit marker.  A reader trusts it only if ``tail_offset`` equals the
real file size; otherwise both counters read as unknown and the truth must come
from a scan.  Because both counters sit in the first 4 KiB page they reach disk
atomically, so they can never be torn relative to each other.
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass

from .errors import InvalidChunkError

MAGIC = b"COLDCRT\x00"
# v1: resource_id stored in plaintext even in encrypted chunks.
# v2: resource_id is encrypted in encrypted chunks (writers emit v2; readers
#     still accept v1 and treat its rids as plaintext).
FORMAT_VERSION = 2
MIN_READ_VERSION = 1
HEADER_SIZE = 128
HEADER_IMMUTABLE_SIZE = 64
SCHEMA_OFFSET = HEADER_SIZE

ENTRY_MAGIC = 0xE4E4E4E4
ENTRY_MAGIC_BYTES = struct.pack("<I", ENTRY_MAGIC)
PREAMBLE_SIZE = 24

# entry flags
FLAG_TOMBSTONE = 0x0001
FLAG_COMPRESSED = 0x0002
FLAG_ENCRYPTED = 0x0004

MIN_RID_LEN = 1
MAX_RID_LEN = 512

# Sanity cap on the embedded schema block when reading a (possibly untrusted)
# chunk: a real schema is at most kilobytes to low megabytes, so refuse to read
# and parse a wildly oversized schema_size rather than allocate it.
MAX_SCHEMA_BYTES = 8 * 1024 * 1024

_IMMUTABLE = struct.Struct("<8sHH16sQIBB16sBBB3s")
_MUTABLE = struct.Struct("<QQ48s")
_PREAMBLE = struct.Struct("<IHHQQ")
_U64 = struct.Struct("<Q")

assert _IMMUTABLE.size == HEADER_IMMUTABLE_SIZE
assert _IMMUTABLE.size + _MUTABLE.size == HEADER_SIZE
assert _PREAMBLE.size == PREAMBLE_SIZE

# byte offsets of the two mutable counters (written separately on flush so the
# count is guaranteed to hit disk no later than the tail_offset commit marker).
ENTRY_COUNT_OFFSET = HEADER_IMMUTABLE_SIZE      # 64
TAIL_OFFSET_OFFSET = HEADER_IMMUTABLE_SIZE + 8  # 72


def align8(value: int) -> int:
    if value < 0:
        raise ValueError("value must be non-negative")
    return (value + 7) & ~7


@dataclass(frozen=True)
class ChunkHeader:
    version: int
    flags: int
    chunk_id: uuid.UUID
    created_at: int
    schema_size: int
    compression: int
    encryption: int
    kdf_salt: bytes
    kdf_log2n: int
    kdf_r: int
    kdf_p: int
    # mutable region: both None unless the on-disk commit marker validates.
    entry_count: "int | None"
    tail_offset: "int | None"

    @property
    def data_start(self) -> int:
        """First byte of the entry region."""
        return SCHEMA_OFFSET + align8(self.schema_size)

    @property
    def rids_encrypted(self) -> bool:
        """Whether resource_ids are stored encrypted (v2 + encrypted chunk)."""
        return self.version >= 2 and self.encryption != 0


def pack_immutable(
    *,
    chunk_id: uuid.UUID,
    created_at: int,
    schema_size: int,
    compression: int,
    encryption: int,
    kdf_salt: bytes,
    kdf_log2n: int,
    kdf_r: int,
    kdf_p: int,
) -> bytes:
    return _IMMUTABLE.pack(
        MAGIC,
        FORMAT_VERSION,
        0,
        chunk_id.bytes,
        created_at,
        schema_size,
        compression,
        encryption,
        kdf_salt,
        kdf_log2n,
        kdf_r,
        kdf_p,
        b"\x00\x00\x00",
    )


def pack_mutable(entry_count: int, tail_offset: int) -> bytes:
    return _MUTABLE.pack(entry_count, tail_offset, b"\x00" * 48)


def pack_count(entry_count: int) -> bytes:
    return _U64.pack(entry_count)


def pack_tail(tail_offset: int) -> bytes:
    return _U64.pack(tail_offset)


def parse_header(raw: bytes, file_size: int) -> ChunkHeader:
    """Parse a 128-byte header.  ``file_size`` validates the commit marker."""
    if len(raw) < HEADER_SIZE:
        raise _invalid("chunk header is truncated")
    (
        magic,
        version,
        flags,
        chunk_id_bytes,
        created_at,
        schema_size,
        compression,
        encryption,
        kdf_salt,
        kdf_log2n,
        kdf_r,
        kdf_p,
        _reserved,
    ) = _IMMUTABLE.unpack(raw[:HEADER_IMMUTABLE_SIZE])

    if magic != MAGIC:
        raise _invalid("chunk magic mismatch (not a ColdCrate file)")
    if not (MIN_READ_VERSION <= version <= FORMAT_VERSION):
        raise _invalid(f"unsupported ColdCrate format version: {version}")
    if compression not in (0, 1, 2):
        raise _invalid(f"unknown compression id {compression}")
    if encryption not in (0, 1):
        raise _invalid(f"unknown encryption id {encryption}")

    entry_count, tail_offset, _reserved_mut = _MUTABLE.unpack(
        raw[HEADER_IMMUTABLE_SIZE:HEADER_SIZE]
    )

    # Commit-marker validation: trust the cached counters only if tail_offset
    # matches the real end of file.  Otherwise the header is stale/dirty and we
    # report "unknown" rather than a misleading value.
    if tail_offset != file_size:
        entry_count = None
        tail_offset = None

    return ChunkHeader(
        version=version,
        flags=flags,
        chunk_id=uuid.UUID(bytes=chunk_id_bytes),
        created_at=created_at,
        schema_size=schema_size,
        compression=compression,
        encryption=encryption,
        kdf_salt=kdf_salt,
        kdf_log2n=kdf_log2n,
        kdf_r=kdf_r,
        kdf_p=kdf_p,
        entry_count=entry_count,
        tail_offset=tail_offset,
    )


def pack_preamble(rid_len: int, flags: int, payload_len: int, checksum: int) -> bytes:
    return _PREAMBLE.pack(ENTRY_MAGIC, rid_len, flags, payload_len, checksum)


def unpack_preamble(raw: bytes) -> "tuple[int, int, int, int, int]":
    """Return (entry_magic, rid_len, flags, payload_len, checksum)."""
    return _PREAMBLE.unpack(raw)


def valid_rid_len(rid_len: int) -> bool:
    return MIN_RID_LEN <= rid_len <= MAX_RID_LEN


def _invalid(msg: str) -> InvalidChunkError:
    return InvalidChunkError(msg)


__all__ = [
    "MAGIC",
    "FORMAT_VERSION",
    "HEADER_SIZE",
    "SCHEMA_OFFSET",
    "ENTRY_MAGIC",
    "ENTRY_MAGIC_BYTES",
    "PREAMBLE_SIZE",
    "FLAG_TOMBSTONE",
    "FLAG_COMPRESSED",
    "FLAG_ENCRYPTED",
    "MIN_RID_LEN",
    "MAX_RID_LEN",
    "ENTRY_COUNT_OFFSET",
    "TAIL_OFFSET_OFFSET",
    "align8",
    "ChunkHeader",
    "pack_immutable",
    "pack_mutable",
    "pack_count",
    "pack_tail",
    "parse_header",
    "pack_preamble",
    "unpack_preamble",
    "valid_rid_len",
]
