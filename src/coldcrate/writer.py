"""Append entries to a ColdCrate chunk."""

from __future__ import annotations

import os
import time
import uuid as _uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from . import compression as _comp
from . import crypto as _crypto
from . import format as _fmt
from .checksum import xxh64_pair
from .errors import (
    ColdCrateError,
    CompressionError,
    EncryptionError,
    InvalidChunkError,
)
from .schema import Schema

_Bytes = Union[bytes, bytearray, memoryview]


@dataclass(frozen=True)
class AppendResult:
    """Returned by :meth:`ChunkWriter.append`; feed these into a manifest."""

    offset: int
    checksum: int


@dataclass(frozen=True)
class RepairResult:
    entry_count: int
    tail_offset: int
    truncated_bytes: int


class ChunkWriter:
    """Append-only writer for a single ColdCrate chunk.

    The header's mutable counters are **not** rewritten on every ``append`` (that
    would force a seek-back per row).  They are committed on :meth:`flush` and
    :meth:`close`.  Between flushes the on-disk header reads as "unknown" to other
    openers; durability is at flush boundaries, and ``flush(sync=True)`` adds
    ``fsync``.
    """

    def __init__(
        self,
        file,
        header: _fmt.ChunkHeader,
        schema: Schema,
        master: Optional[bytearray],
        tail: int,
        count: int,
        compression_level: Optional[int] = None,
    ) -> None:
        self._file = file
        self._header = header
        self._schema = schema
        self._comp_id = header.compression
        self._comp_level = compression_level
        self._enc_id = header.encryption
        self._master = master
        self._master_view = bytes(master) if master is not None else None
        self._tail = tail
        self._count = count
        self._closed = False

    # ------------------------------------------------------------------ #
    # construction
    # ------------------------------------------------------------------ #
    @classmethod
    def create(
        cls,
        path: Union[str, os.PathLike],
        schema: Schema,
        *,
        compression: str = "none",
        compression_level: Optional[int] = None,
        encryption: str = "none",
        passphrase: Union[str, bytes, None] = None,
        kdf: Optional[Tuple[int, int, int]] = None,
        chunk_id: Optional[_uuid.UUID] = None,
        created_at: Optional[int] = None,
    ) -> "ChunkWriter":
        """Create a new chunk.

        ``compression_level`` tunes the algorithm's effort (zstd ~1..22, lz4 HC
        level); ``None`` is the backend default. It is a writer-side choice and
        is not stored — readers never need it.

        ``kdf`` overrides the scrypt cost as ``(log2n, r, p)`` (default
        ``(15, 8, 1)``).  The params are stored in the header, so the file stays
        self-describing.  For cold storage, where key derivation happens rarely,
        raising ``log2n`` (e.g. to 17–20) makes offline passphrase guessing
        proportionally more expensive.
        """
        if not isinstance(schema, Schema):
            raise TypeError("schema must be a coldcrate.Schema")

        comp_id = _comp.name_to_id(compression)
        enc_id = _encryption_name_to_id(encryption)

        if compression_level is not None and comp_id == _comp.NONE:
            raise CompressionError("compression_level is only meaningful when compression is enabled")

        # Fail fast if a requested backend is missing, before creating the file.
        if comp_id != _comp.NONE:
            _comp.ensure_available(comp_id)

        master: Optional[bytearray] = None
        salt = b"\x00" * 16
        log2n, r, p = 0, 0, 0
        if enc_id != 0:
            if passphrase is None:
                raise EncryptionError("encryption requires a passphrase")
            if kdf is None:
                log2n, r, p = _crypto.DEFAULT_LOG2N, _crypto.DEFAULT_R, _crypto.DEFAULT_P
            else:
                log2n, r, p = kdf
                _crypto.validate_kdf_params(log2n, r, p)
            salt = os.urandom(16)
            master = _crypto.derive_master(passphrase, salt, log2n=log2n, r=r, p=p)
        elif kdf is not None:
            raise EncryptionError("kdf is only meaningful when encryption is enabled")

        if chunk_id is None:
            chunk_id = _uuid.uuid4()
        if created_at is None:
            created_at = time.time_ns() // 1000

        schema_bytes = schema.to_json_bytes()
        schema_size = len(schema_bytes)
        data_start = _fmt.SCHEMA_OFFSET + _fmt.align8(schema_size)
        # When the chunk is encrypted, the schema is encrypted too (same per-unit
        # scheme at the fixed pseudo-offset SCHEMA_OFFSET): an encrypted chunk's
        # field names/types/descriptions are as sensitive as its values, and the
        # schema is useless without the key anyway.  XTS is length-preserving, so
        # schema_size and the layout are unchanged.
        if master is not None:
            schema_stored = _crypto.encrypt_payload(
                bytes(master), _fmt.SCHEMA_OFFSET, schema_bytes
            )
        else:
            schema_stored = schema_bytes

        header = _fmt.ChunkHeader(
            version=_fmt.FORMAT_VERSION,
            flags=0,
            chunk_id=chunk_id,
            created_at=created_at,
            schema_size=schema_size,
            compression=comp_id,
            encryption=enc_id,
            kdf_salt=salt,
            kdf_log2n=log2n,
            kdf_r=r,
            kdf_p=p,
            entry_count=0,
            tail_offset=data_start,
        )

        file = Path(path).open("xb")
        try:
            _lock_exclusive(file)
            file.write(
                _fmt.pack_immutable(
                    chunk_id=chunk_id,
                    created_at=created_at,
                    schema_size=schema_size,
                    compression=comp_id,
                    encryption=enc_id,
                    kdf_salt=salt,
                    kdf_log2n=log2n,
                    kdf_r=r,
                    kdf_p=p,
                )
            )
            file.write(_fmt.pack_mutable(0, data_start))
            file.write(schema_stored)
            pad = data_start - (_fmt.SCHEMA_OFFSET + schema_size)
            if pad:
                file.write(b"\x00" * pad)
            file.flush()
        except Exception:
            file.close()
            if master is not None:
                _crypto.wipe(master)
                _crypto.munlock(master)
            raise

        return cls(
            file, header, schema, master, tail=data_start, count=0,
            compression_level=compression_level,
        )

    @classmethod
    def open(
        cls,
        path: Union[str, os.PathLike],
        *,
        passphrase: Union[str, bytes, None] = None,
        compression_level: Optional[int] = None,
    ) -> "ChunkWriter":
        """Open an existing chunk to append more entries (a writer only appends)."""
        from .reader import _open_header_schema  # local import avoids a cycle

        file = Path(path).open("r+b")
        try:
            _lock_exclusive(file)
            header, schema, master = _open_header_schema(file, passphrase)
            file_size = os.fstat(file.fileno()).st_size
            # Only a clean chunk (committed tail == file size) can be appended to.
            if header.tail_offset is None:
                raise InvalidChunkError(
                    "chunk is not in a clean state (header tail_offset != file "
                    "size); call coldcrate.repair() before appending"
                )
            if header.encryption != 0 and master is None:
                raise EncryptionError(
                    "chunk is encrypted; open() requires the passphrase"
                )
            file.seek(file_size)
            return cls(
                file,
                header,
                schema,
                master,
                tail=file_size,
                count=header.entry_count or 0,
                compression_level=compression_level,
            )
        except Exception:
            file.close()
            raise

    # ------------------------------------------------------------------ #
    # properties
    # ------------------------------------------------------------------ #
    @property
    def header(self) -> _fmt.ChunkHeader:
        return self._header

    @property
    def schema(self) -> Schema:
        return self._schema

    @property
    def entry_count(self) -> int:
        return self._count

    @property
    def tail_offset(self) -> int:
        return self._tail

    # ------------------------------------------------------------------ #
    # append
    # ------------------------------------------------------------------ #
    def append(
        self,
        resource_id: _Bytes,
        row: Dict[str, Any],
        *,
        compress: Optional[bool] = None,
        encrypt: Optional[bool] = None,
    ) -> AppendResult:
        if self._closed:
            raise ColdCrateError("writer is closed")
        rid = self._check_rid(resource_id)

        do_comp = (self._comp_id != _comp.NONE) if compress is None else compress
        if do_comp and self._comp_id == _comp.NONE:
            raise CompressionError(
                "chunk has no compression algorithm; cannot compress this entry"
            )
        do_enc = (self._enc_id != 0) if encrypt is None else encrypt
        if do_enc and self._enc_id == 0:
            raise EncryptionError(
                "chunk is not encrypted; cannot encrypt this entry"
            )

        raw = self._schema.encode_row(row)
        blob = _comp.compress(self._comp_id, raw, level=self._comp_level) if do_comp else raw
        if do_enc:
            stored = _crypto.encrypt_payload(self._master_view, self._tail, blob)
        else:
            stored = bytes(blob)

        flags = 0
        if do_comp:
            flags |= _fmt.FLAG_COMPRESSED
        if do_enc:
            flags |= _fmt.FLAG_ENCRYPTED
        return self._write_entry(rid, stored, flags)

    def append_tombstone(self, resource_id: _Bytes) -> AppendResult:
        """Append a deletion marker for ``resource_id``: an entry with the
        tombstone flag and an empty payload.

        Interpretation is the caller's, the same way resource_id uniqueness is —
        the usual convention is "the latest entry for a resource_id wins, and a
        tombstone means it is logically deleted". The marker carries no row, so
        it is exempt from the schema; readers return ``fields=None`` for it.
        """
        if self._closed:
            raise ColdCrateError("writer is closed")
        rid = self._check_rid(resource_id)
        return self._write_entry(rid, b"", _fmt.FLAG_TOMBSTONE)

    def _check_rid(self, resource_id: _Bytes) -> bytes:
        rid = bytes(resource_id)
        if not _fmt.valid_rid_len(len(rid)):
            raise ValueError(
                f"resource_id length must be in {_fmt.MIN_RID_LEN}..{_fmt.MAX_RID_LEN}"
            )
        return rid

    def _write_entry(self, rid: bytes, stored: bytes, flags: int) -> AppendResult:
        offset = self._tail
        checksum = xxh64_pair(rid, stored)
        preamble = _fmt.pack_preamble(len(rid), flags, len(stored), checksum)
        entry_end = offset + _fmt.PREAMBLE_SIZE + len(rid) + len(stored)
        pad = _fmt.align8(entry_end) - entry_end

        self._file.write(preamble)
        self._file.write(rid)
        if stored:
            self._file.write(stored)
        if pad:
            self._file.write(b"\x00" * pad)

        self._tail = _fmt.align8(entry_end)
        self._count += 1
        return AppendResult(offset=offset, checksum=checksum)

    def append_many(
        self, items: Iterable[Tuple[_Bytes, Dict[str, Any]]]
    ) -> List[AppendResult]:
        """Append a sequence of ``(resource_id, row)`` pairs.  No implicit flush."""
        return [self.append(rid, row) for rid, row in items]

    # ------------------------------------------------------------------ #
    # durability
    # ------------------------------------------------------------------ #
    def flush(self, *, sync: bool = False) -> None:
        """Commit pending entries and the mutable header counters.

        Writes ``entry_count`` first, then ``tail_offset`` (the commit marker),
        each followed by a flush — and, when ``sync`` is set, an ``fsync`` —
        so the tail can never reach disk ahead of the count.
        """
        if self._closed:
            return
        self._file.flush()
        fileno = self._file.fileno()

        self._file.seek(_fmt.ENTRY_COUNT_OFFSET)
        self._file.write(_fmt.pack_count(self._count))
        self._file.flush()
        if sync:
            os.fsync(fileno)

        self._file.seek(_fmt.TAIL_OFFSET_OFFSET)
        self._file.write(_fmt.pack_tail(self._tail))
        self._file.flush()
        if sync:
            os.fsync(fileno)

        self._file.seek(self._tail)  # restore the append position

    def close(self, *, sync: bool = False) -> None:
        if self._closed:
            return
        try:
            self.flush(sync=sync)
        finally:
            self._file.close()
            if self._master is not None:
                _crypto.wipe(self._master)
                _crypto.munlock(self._master)
            self._master = None
            self._master_view = None
            self._closed = True

    def __enter__(self) -> "ChunkWriter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def _lock_exclusive(file) -> None:
    """Best-effort advisory exclusive lock so two writers can't interleave into
    one chunk and corrupt it. A no-op where flock is unavailable (e.g. Windows),
    so single-writer discipline remains the caller's responsibility there."""
    try:
        import fcntl
    except ImportError:  # pragma: no cover - platform dependent
        return
    try:
        fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise ColdCrateError(
            "chunk is locked by another writer (concurrent write not allowed)"
        ) from None


def _encryption_name_to_id(name: str) -> int:
    mapping = {"none": 0, "aes-256-xts": 1}
    try:
        return mapping[name]
    except KeyError:
        raise EncryptionError(
            f"unknown encryption {name!r}; expected one of {sorted(mapping)}"
        ) from None


def repair(path: Union[str, os.PathLike]) -> RepairResult:
    """Recover a chunk left dirty by a crash and rewrite its header counters.

    Scans the longest valid contiguous run of entries from the data start
    (validating each by checksum — no passphrase needed, since the checksum
    covers the stored ciphertext), truncates any trailing incomplete bytes, and
    commits the recomputed ``entry_count`` / ``tail_offset``.

    Note: this keeps the longest *valid prefix*.  If corruption sits in the
    middle of the chunk, everything after it is discarded.
    """
    from .reader import _read_header

    with Path(path).open("r+b") as file:
        header = _read_header(file)  # repair is keyless: it never touches the schema
        fileno = file.fileno()
        file_size = os.fstat(fileno).st_size
        data_start = header.data_start

        pos = data_start
        count = 0
        last_end = data_start
        while pos + _fmt.PREAMBLE_SIZE <= file_size:
            file.seek(pos)
            pre = file.read(_fmt.PREAMBLE_SIZE)
            magic, rid_len, _flags, plen, checksum = _fmt.unpack_preamble(pre)
            if magic != _fmt.ENTRY_MAGIC or not _fmt.valid_rid_len(rid_len):
                break
            entry_end = pos + _fmt.PREAMBLE_SIZE + rid_len + plen
            if entry_end > file_size:
                break
            rid = file.read(rid_len)
            stored = file.read(plen)
            if xxh64_pair(rid, stored) != checksum:
                break
            count += 1
            last_end = _fmt.align8(entry_end)
            pos = last_end

        truncated = file_size - last_end
        if truncated > 0:
            file.truncate(last_end)

        file.seek(_fmt.ENTRY_COUNT_OFFSET)
        file.write(_fmt.pack_count(count))
        file.flush()
        os.fsync(fileno)
        file.seek(_fmt.TAIL_OFFSET_OFFSET)
        file.write(_fmt.pack_tail(last_end))
        file.flush()
        os.fsync(fileno)

    return RepairResult(entry_count=count, tail_offset=last_end, truncated_bytes=truncated)


__all__ = ["ChunkWriter", "AppendResult", "RepairResult", "repair"]
