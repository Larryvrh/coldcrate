"""Read and scan entries from a ColdCrate chunk."""

from __future__ import annotations

import mmap as _mmap
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterator, Optional, Tuple, Union

from . import compression as _comp
from . import crypto as _crypto
from . import format as _fmt
from .checksum import xxh64_pair
from .errors import EncryptionError, InvalidEntryError
from .schema import Schema


@dataclass(frozen=True)
class Entry:
    """A decoded entry.

    Attributes:
        offset: Absolute byte offset of the entry in the chunk.
        resource_id: The entry's opaque handle.
        fields: The decoded row, or ``None`` for a tombstone (deletion marker).
        checksum_ok: ``True``/``False`` integrity result, or ``None`` if the
            checksum was not verified (``scan(verify=False)``).
        flags: Raw entry flag bits; prefer the ``tombstone`` / ``compressed`` /
            ``encrypted`` properties.
    """

    offset: int
    resource_id: bytes
    fields: Optional[Dict[str, Any]]
    checksum_ok: Optional[bool]
    flags: int

    @property
    def tombstone(self) -> bool:
        return bool(self.flags & _fmt.FLAG_TOMBSTONE)

    @property
    def compressed(self) -> bool:
        return bool(self.flags & _fmt.FLAG_COMPRESSED)

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & _fmt.FLAG_ENCRYPTED)


@dataclass(frozen=True)
class RawEntry:
    """An entry whose payload is left in stored form (not decrypted/decompressed).

    Attributes:
        offset: Absolute byte offset of the entry in the chunk.
        resource_id: The entry's opaque handle.
        payload: The stored payload bytes, exactly as on disk.
        checksum_ok: As :class:`Entry`.
        flags: As :class:`Entry`.
    """

    offset: int
    resource_id: bytes
    payload: bytes
    checksum_ok: Optional[bool]
    flags: int

    @property
    def tombstone(self) -> bool:
        return bool(self.flags & _fmt.FLAG_TOMBSTONE)

    @property
    def compressed(self) -> bool:
        return bool(self.flags & _fmt.FLAG_COMPRESSED)

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & _fmt.FLAG_ENCRYPTED)


class ChunkReader:
    """Random-access and sequential reader for a ColdCrate chunk.

    By default the file is memory-mapped: random ``read_at`` lookups (the
    manifest-driven access pattern over many large chunks) become zero-copy
    slices and the OS manages the working-set cache across files.  Pass
    ``mmap=False`` to use positional reads instead.
    """

    def __init__(
        self,
        file: BinaryIO,
        header: _fmt.ChunkHeader,
        schema: Optional[Schema],
        master: Optional[bytearray],
        mm: Optional[_mmap.mmap],
    ) -> None:
        self._file = file
        self._fileno = file.fileno()
        self._header = header
        self._schema = schema
        self._comp_id = header.compression
        self._enc_id = header.encryption
        self._rids_encrypted = header.rids_encrypted
        self._master = master
        self._master_view = bytes(master) if master is not None else None
        self._mm = mm
        self._file_size = os.fstat(self._fileno).st_size
        self._data_start = header.data_start
        self._closed = False

    @classmethod
    def open(
        cls,
        path: Union[str, os.PathLike],
        *,
        passphrase: Union[str, bytes, None] = None,
        mmap: bool = True,
    ) -> "ChunkReader":
        """Open a chunk for reading.

        Args:
            path: Path to an existing chunk.
            passphrase: Needed only to decode the fields of an encrypted chunk.
                Without it the header, ``resource_id``s, integrity checks, and
                :meth:`scan_raw` still work, but :attr:`schema` is ``None`` and
                field decoding raises.
            mmap: If ``True`` (default), memory-map the file for efficient random
                access; pass ``False`` to use positional reads instead.

        Returns:
            An open :class:`ChunkReader`.

        Raises:
            InvalidChunkError: ``path`` is not a valid ColdCrate chunk.
            EncryptionError: the passphrase is given but wrong (the schema fails
                to decrypt).
        """
        file = Path(path).open("rb")
        try:
            header, schema, master = _open_header_schema(file, passphrase)
            mm = None
            if mmap and os.fstat(file.fileno()).st_size > 0:
                mm = _mmap.mmap(file.fileno(), 0, access=_mmap.ACCESS_READ)
            return cls(file, header, schema, master, mm)
        except Exception:
            file.close()
            raise

    @property
    def header(self) -> _fmt.ChunkHeader:
        return self._header

    @property
    def schema(self) -> Optional[Schema]:
        """The row schema, or ``None`` if the chunk is encrypted and was opened
        without the passphrase (the schema is encrypted alongside the data)."""
        return self._schema

    # ------------------------------------------------------------------ #
    # buffer access (mmap slice or positional read)
    # ------------------------------------------------------------------ #
    def _slice(self, offset: int, n: int) -> bytes:
        # Both paths return a bytes copy.  We deliberately do not hand out
        # memoryviews of the mmap: a slice held by a traceback during error
        # handling would block mmap.close() with "exported pointers exist".
        if self._mm is not None:
            if offset + n > self._file_size:
                raise InvalidEntryError("read past end of chunk")
            return self._mm[offset : offset + n]
        data = os.pread(self._fileno, n, offset)
        if len(data) != n:
            raise InvalidEntryError("read past end of chunk")
        return data

    # ------------------------------------------------------------------ #
    # decode pipeline (stored payload -> row dict)
    # ------------------------------------------------------------------ #
    def _rid_plain(self, offset: int, stored_rid: bytes) -> bytes:
        """Decrypt the resource_id when the chunk stores it encrypted (v2 +
        encrypted), else return it unchanged."""
        if not self._rids_encrypted:
            return stored_rid
        if self._master_view is None:
            raise EncryptionError(
                "resource_ids are encrypted; reopen with the passphrase"
            )
        return _crypto.decrypt_rid(self._master_view, offset, stored_rid)

    def _decode(self, offset: int, flags: int, stored: bytes) -> Dict[str, Any]:
        if self._schema is None:
            raise EncryptionError(
                "chunk schema is encrypted; reopen with the passphrase to decode entries"
            )
        blob = stored
        if flags & _fmt.FLAG_ENCRYPTED:
            if self._master_view is None:
                raise EncryptionError(
                    "entry is encrypted; reader was opened without a passphrase"
                )
            blob = _crypto.decrypt_payload(self._master_view, offset, bytes(blob))
        if flags & _fmt.FLAG_COMPRESSED:
            blob = _comp.decompress(self._comp_id, bytes(blob))
        return self._schema.decode_row(blob)

    # ------------------------------------------------------------------ #
    # random access
    # ------------------------------------------------------------------ #
    def read_at(self, offset: int) -> Entry:
        """Read a single entry by its absolute offset.

        Args:
            offset: Absolute byte offset of the entry, as returned by
                :class:`AppendResult` and stored in a manifest.

        Returns:
            The decoded :class:`Entry`. Its ``checksum_ok`` reports integrity; a
            mismatch is reported there, not raised.

        Raises:
            InvalidEntryError: ``offset`` is not the start of a valid entry, or
                the entry is truncated.
            EncryptionError: the chunk is encrypted and was opened without a
                passphrase.
        """
        if offset < self._data_start:
            raise InvalidEntryError("offset is before the entry region")
        if offset + _fmt.PREAMBLE_SIZE > self._file_size:
            raise InvalidEntryError("entry preamble is truncated")

        pre = self._slice(offset, _fmt.PREAMBLE_SIZE)
        magic, rid_len, flags, plen, checksum = _fmt.unpack_preamble(bytes(pre))
        if magic != _fmt.ENTRY_MAGIC:
            raise InvalidEntryError("entry magic mismatch")
        if not _fmt.valid_rid_len(rid_len):
            raise InvalidEntryError("resource_id length out of range")
        entry_end = offset + _fmt.PREAMBLE_SIZE + rid_len + plen
        if entry_end > self._file_size:
            raise InvalidEntryError("entry is truncated")

        stored_rid = bytes(self._slice(offset + _fmt.PREAMBLE_SIZE, rid_len))
        stored = self._slice(offset + _fmt.PREAMBLE_SIZE + rid_len, plen)
        checksum_ok = xxh64_pair(stored_rid, stored) == checksum
        resource_id = self._rid_plain(offset, stored_rid)
        fields = None if (flags & _fmt.FLAG_TOMBSTONE) else self._decode(offset, flags, stored)
        return Entry(
            offset=offset,
            resource_id=resource_id,
            fields=fields,
            checksum_ok=checksum_ok,
            flags=flags,
        )

    # ------------------------------------------------------------------ #
    # sequential scan
    # ------------------------------------------------------------------ #
    def scan(self, *, verify: bool = True) -> Iterator[Entry]:
        """Iterate over every decoded entry from start to end.

        Args:
            verify: If ``True`` (default), every yielded entry is checksum-
                validated and, on any framing or checksum failure, the scanner
                resyncs byte-by-byte — a corrupt region is skipped rather than
                aborting the scan (cold-storage recovery). If ``False``, the
                framing is trusted, the checksum is skipped (``checksum_ok`` is
                ``None``), and iteration stops at the first anomaly; faster, but
                no recovery.

        Yields:
            One :class:`Entry` per valid entry, in file order.

        Raises:
            EncryptionError: the chunk is encrypted and was opened without the
                passphrase (use :meth:`scan_raw` for a keyless pass).
        """
        for offset, flags, rid, stored, ok in self._walk(verify):
            fields = None if (flags & _fmt.FLAG_TOMBSTONE) else self._decode(offset, flags, stored)
            yield Entry(
                offset=offset,
                resource_id=self._rid_plain(offset, bytes(rid)),
                fields=fields,
                checksum_ok=ok,
                flags=flags,
            )

    def scan_raw(self, *, verify: bool = True) -> Iterator[RawEntry]:
        """Iterate over entries with payloads left in stored form.

        Like :meth:`scan`, but yields the payload still compressed/encrypted, so
        it needs no passphrase — useful for integrity patrol or copying a chunk
        without the key.

        Args:
            verify: Same meaning as in :meth:`scan`.

        Yields:
            One :class:`RawEntry` per entry, in file order.
        """
        for offset, flags, rid, stored, ok in self._walk(verify):
            yield RawEntry(
                offset=offset,
                resource_id=bytes(rid),
                payload=bytes(stored),
                checksum_ok=ok,
                flags=flags,
            )

    def _walk(
        self, verify: bool
    ) -> Iterator[Tuple[int, int, bytes, bytes, Optional[bool]]]:
        pos = self._data_start
        size = self._file_size
        while pos + _fmt.PREAMBLE_SIZE <= size:
            pre = bytes(self._slice(pos, _fmt.PREAMBLE_SIZE))
            magic, rid_len, flags, plen, checksum = _fmt.unpack_preamble(pre)

            if magic != _fmt.ENTRY_MAGIC or not _fmt.valid_rid_len(rid_len):
                if verify:
                    pos += 1
                    continue
                break

            entry_end = pos + _fmt.PREAMBLE_SIZE + rid_len + plen
            if entry_end > size:
                break  # truncated trailing entry: nothing more to recover

            rid = self._slice(pos + _fmt.PREAMBLE_SIZE, rid_len)
            stored = self._slice(pos + _fmt.PREAMBLE_SIZE + rid_len, plen)

            ok: Optional[bool] = None
            if verify:
                if xxh64_pair(rid, stored) != checksum:
                    pos += 1  # not a real entry boundary; resync
                    continue
                ok = True

            yield pos, flags, rid, stored, ok
            pos = _fmt.align8(entry_end)

    def close(self) -> None:
        """Release the mmap, file descriptor, and derived key. Idempotent; also
        invoked by the context-manager exit."""
        if self._closed:
            return
        if self._mm is not None:
            self._mm.close()
            self._mm = None
        self._file.close()
        if self._master is not None:
            _crypto.wipe(self._master)
            _crypto.munlock(self._master)
        self._master = None
        self._master_view = None
        self._closed = True

    def __enter__(self) -> "ChunkReader":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def _read_header(file: BinaryIO) -> _fmt.ChunkHeader:
    """Parse just the 128-byte header (cleartext; no schema, no key needed)."""
    file.seek(0)
    raw = file.read(_fmt.HEADER_SIZE)
    file_size = os.fstat(file.fileno()).st_size
    return _fmt.parse_header(raw, file_size)


def _open_header_schema(
    file: BinaryIO, passphrase: Union[str, bytes, None]
) -> Tuple[_fmt.ChunkHeader, Optional[Schema], Optional[bytearray]]:
    """Read header, derive the master key (if encrypted + passphrase), and read
    the schema — decrypting it when the chunk is encrypted.

    Returns ``(header, schema_or_None, master_or_None)``.  ``schema`` is ``None``
    only for an encrypted chunk opened without a passphrase: the schema is
    encrypted alongside the data, so without the key the structure stays hidden
    (header, resource_id, and stored bytes remain accessible).
    """
    from .errors import InvalidChunkError

    header = _read_header(file)
    if header.schema_size > _fmt.MAX_SCHEMA_BYTES:
        raise InvalidChunkError(
            f"schema block size {header.schema_size} exceeds the {_fmt.MAX_SCHEMA_BYTES} "
            "byte limit (refusing to parse a possibly hostile chunk)"
        )

    master = None
    if header.encryption != 0 and passphrase is not None:
        # the KDF params come from the header and may be corrupt -> validate
        # before use so a bad value is a clean error, not a scrypt crash
        _crypto.validate_kdf_params(header.kdf_log2n, header.kdf_r, header.kdf_p)
        master = _crypto.derive_master(
            passphrase,
            header.kdf_salt,
            log2n=header.kdf_log2n,
            r=header.kdf_r,
            p=header.kdf_p,
        )

    file.seek(_fmt.SCHEMA_OFFSET)
    schema_bytes = file.read(header.schema_size)
    if len(schema_bytes) != header.schema_size:
        raise InvalidChunkError("schema block is truncated")

    if header.encryption == 0:
        return header, Schema.from_json_bytes(schema_bytes), None

    if master is None:
        return header, None, None  # encrypted schema, no key -> structure hidden

    # The schema is encrypted at the fixed pseudo-offset SCHEMA_OFFSET, reusing
    # the per-unit key scheme.  A wrong passphrase yields garbage that fails to
    # parse -> we surface that as a clean "wrong passphrase" at open() time.
    try:
        plain = _crypto.decrypt_payload(bytes(master), _fmt.SCHEMA_OFFSET, schema_bytes)
        schema = Schema.from_json_bytes(plain)
    except EncryptionError:
        raise
    except Exception:
        raise EncryptionError(
            "could not decode schema (wrong passphrase or corrupted header)"
        ) from None
    return header, schema, master


__all__ = ["ChunkReader", "Entry", "RawEntry"]
