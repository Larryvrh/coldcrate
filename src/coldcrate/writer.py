"""Append entries to a ColdCrate chunk."""

from __future__ import annotations

import os
import time
import uuid as _uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Tuple, Union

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
    """The location of an appended entry; record it in your manifest.

    Attributes:
        offset: Absolute byte offset of the entry, for :meth:`ChunkReader.read_at`.
        checksum: XXH64 of ``resource_id`` concatenated with the stored payload.
    """

    offset: int
    checksum: int


@dataclass(frozen=True)
class RepairResult:
    """The outcome of :func:`repair`.

    Attributes:
        entry_count: Number of valid entries recovered.
        tail_offset: New end-of-data offset after truncation.
        truncated_bytes: How many trailing bytes were discarded.
    """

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
        file: BinaryIO,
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
        """Create a new chunk file and write its header and schema.

        The compression and encryption *algorithms*, the KDF parameters, and the
        salt are written into the header, so the chunk is self-describing: a
        reader re-derives everything from the file and never needs them passed
        back. The ``compression_level`` and ``passphrase`` are the only inputs
        that are *not* stored.

        Args:
            path: Filesystem path for the new chunk. Opened exclusively; an
                existing path raises ``FileExistsError``.
            schema: The :class:`~coldcrate.Schema` every appended row must match.
            compression: Algorithm applied per entry: ``"none"``, ``"lz4"``, or
                ``"zstd"``. Recorded in the header.
            compression_level: Backend effort (zstd ~1–22, lz4 HC level); ``None``
                uses the backend default. Writer-side only and not stored —
                decompression never needs it.
            encryption: ``"none"`` or ``"aes-256-xts"``. The latter requires
                ``passphrase``. Recorded in the header.
            passphrase: The sole encryption secret (``str`` or ``bytes``). Never
                stored; required again at read time to decode fields.
            kdf: scrypt cost as ``(log2n, r, p)``; defaults to ``(15, 8, 1)``.
                ``log2n`` must be in ``1..32``. Stored in the header.
            chunk_id: Override the generated UUIDv4 (e.g. for reproducible files).
            created_at: Override the creation time (Unix microseconds).

        Returns:
            An open :class:`ChunkWriter` positioned to append.

        Raises:
            EncryptionError: ``encryption`` is enabled without a ``passphrase``,
                ``kdf`` is invalid, or ``kdf`` is given without encryption.
            CompressionError: the requested compression backend is not installed,
                or ``compression_level`` is given without compression.
            FileExistsError: ``path`` already exists.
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
        """Open an existing chunk to append more entries.

        A writer only ever appends, so there is no read mode here. The chunk's
        compression and encryption settings come from its header; only secrets
        and writer-side knobs are passed.

        Args:
            path: Path to an existing, cleanly-closed chunk.
            passphrase: Required if the chunk is encrypted (to decode its schema
                and key the new entries); ignored otherwise.
            compression_level: Effort for entries appended in this session; see
                :meth:`create`. Not stored.

        Returns:
            An open :class:`ChunkWriter` positioned at the end of the chunk.

        Raises:
            InvalidChunkError: the file is not a valid chunk, or it was left in a
                dirty state by a crash (call :func:`coldcrate.repair` first).
            EncryptionError: the chunk is encrypted but no ``passphrase`` was given.
            ColdCrateError: another writer holds the advisory lock on the chunk.
        """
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
            # schema is only None for an encrypted chunk opened without a key,
            # which the check above has already rejected
            assert schema is not None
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
        """Serialise a row, optionally compress and encrypt it, and append it.

        Args:
            resource_id: Opaque per-entry handle, 1–512 bytes, stored in plaintext.
            row: A dict whose keys and value types match the chunk's schema.
                Nested structs are nested dicts; arrays are lists.
            compress: Whether to compress this entry. ``None`` follows the chunk's
                compression setting; pass ``False`` to store an already-compressed
                blob verbatim.
            encrypt: Whether to encrypt this entry. ``None`` follows the chunk's
                encryption setting.

        Returns:
            An :class:`AppendResult` with the entry's absolute ``offset`` and
            ``checksum`` — record these in your manifest.

        Raises:
            SchemaError: ``row`` does not match the schema (wrong type, missing
                non-nullable field, out-of-range integer, or unknown key).
            ValueError: ``resource_id`` length is outside ``1..512``.
            CompressionError: ``compress=True`` but the chunk has no compression
                algorithm.
            EncryptionError: ``encrypt=True`` but the chunk is not encrypted.
        """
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
            assert self._master_view is not None  # do_enc implies the chunk is keyed
            stored = _crypto.encrypt_payload(self._master_view, self._tail, blob)
        else:
            stored = bytes(blob)

        flags = 0
        if do_comp:
            flags |= _fmt.FLAG_COMPRESSED
        if do_enc:
            flags |= _fmt.FLAG_ENCRYPTED
        return self._write_entry(self._stored_rid(rid), stored, flags)

    def append_tombstone(self, resource_id: _Bytes) -> AppendResult:
        """Append a logical-deletion marker for ``resource_id``.

        Writes an entry with the tombstone flag and an empty payload (exempt from
        the schema). Resolving deletions is the caller's job, the same way
        ``resource_id`` uniqueness is: the usual convention is "the latest entry
        for a ``resource_id`` wins, and a tombstone means it is deleted". Readers
        return such an entry with ``tombstone=True`` and ``fields=None``.

        Args:
            resource_id: The handle to mark deleted (1–512 bytes).

        Returns:
            An :class:`AppendResult` for the marker entry.

        Raises:
            ValueError: ``resource_id`` length is outside ``1..512``.
        """
        if self._closed:
            raise ColdCrateError("writer is closed")
        rid = self._check_rid(resource_id)
        return self._write_entry(self._stored_rid(rid), b"", _fmt.FLAG_TOMBSTONE)

    def _check_rid(self, resource_id: _Bytes) -> bytes:
        rid = bytes(resource_id)
        if not _fmt.valid_rid_len(len(rid)):
            raise ValueError(
                f"resource_id length must be in {_fmt.MIN_RID_LEN}..{_fmt.MAX_RID_LEN}"
            )
        return rid

    def _stored_rid(self, rid: bytes) -> bytes:
        """Encrypt the resource_id when the chunk is encrypted (separate keystream
        from the payload), else store it as-is. Length-preserving."""
        if self._enc_id != 0:
            assert self._master_view is not None  # an encrypted chunk is keyed
            return _crypto.encrypt_rid(self._master_view, self._tail, rid)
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
        """Append many entries, a convenience wrapper over :meth:`append`.

        Args:
            items: An iterable of ``(resource_id, row)`` pairs, each appended with
                the chunk's default compression/encryption.

        Returns:
            One :class:`AppendResult` per item, in order. There is no implicit
            flush — call :meth:`flush` or :meth:`close` to commit the header.

        Raises:
            SchemaError | ValueError | CompressionError | EncryptionError: as
                :meth:`append`, for the offending item.
        """
        return [self.append(rid, row) for rid, row in items]

    # ------------------------------------------------------------------ #
    # durability
    # ------------------------------------------------------------------ #
    def flush(self, *, sync: bool = False) -> None:
        """Commit buffered entries and the mutable header counters.

        Writes ``entry_count`` first, then ``tail_offset`` (the commit marker),
        each followed by a flush, so the tail can never reach disk ahead of the
        count. Until a flush, a concurrent reader sees the header as "unknown"
        rather than stale.

        Args:
            sync: If ``True``, also ``fsync`` after each counter write, making the
                committed state durable across power loss (at a latency cost).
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
        """Flush, close the file, and wipe the derived key.

        Commits the header counters (see :meth:`flush`), releases the file and
        its advisory lock, and zeroes the in-memory master key. Idempotent, and
        invoked automatically on context-manager exit.

        Args:
            sync: Forwarded to the final :meth:`flush` for power-loss durability.
        """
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

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def _lock_exclusive(file: BinaryIO) -> None:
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

    Scans the longest valid contiguous run of entries from the data start,
    validating each by checksum (no passphrase needed — the checksum covers the
    stored ciphertext), truncates any trailing incomplete bytes, and commits the
    recomputed ``entry_count`` / ``tail_offset``. This keeps the longest *valid
    prefix*: if corruption sits in the middle of the chunk, everything after it
    is discarded.

    Args:
        path: Path to the chunk to repair in place.

    Returns:
        A :class:`RepairResult` with the recovered ``entry_count``, the new
        ``tail_offset``, and how many ``truncated_bytes`` were removed.

    Raises:
        InvalidChunkError: ``path`` is not a valid ColdCrate chunk.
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
