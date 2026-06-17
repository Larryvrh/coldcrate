"""Read and scan entries from a ColdCrate chunk."""

from __future__ import annotations

import mmap as _mmap
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Union

from . import compression as _comp
from . import crypto as _crypto
from . import format as _fmt
from .checksum import xxh64_pair
from .errors import EncryptionError, InvalidEntryError
from .schema import Schema


@dataclass(frozen=True)
class Entry:
    """A decoded entry.  ``checksum_ok`` is ``None`` when verification was skipped."""

    offset: int
    resource_id: bytes
    fields: Dict[str, Any]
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
    """An entry with its payload left in stored form (not decrypted/decompressed)."""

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
        file,
        header: _fmt.ChunkHeader,
        schema: Schema,
        master: Optional[bytearray],
        mm: Optional[_mmap.mmap],
    ) -> None:
        self._file = file
        self._fileno = file.fileno()
        self._header = header
        self._schema = schema
        self._comp_id = header.compression
        self._enc_id = header.encryption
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
        file = Path(path).open("rb")
        try:
            header, schema = _read_header_and_schema(file)
            master = None
            if header.encryption != 0 and passphrase is not None:
                master = _crypto.derive_master(
                    passphrase,
                    header.kdf_salt,
                    log2n=header.kdf_log2n,
                    r=header.kdf_r,
                    p=header.kdf_p,
                )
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
    def schema(self) -> Schema:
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
    def _decode(self, offset: int, flags: int, stored) -> Dict[str, Any]:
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

        rid = bytes(self._slice(offset + _fmt.PREAMBLE_SIZE, rid_len))
        stored = self._slice(offset + _fmt.PREAMBLE_SIZE + rid_len, plen)
        checksum_ok = xxh64_pair(rid, stored) == checksum
        fields = self._decode(offset, flags, stored)
        return Entry(
            offset=offset,
            resource_id=rid,
            fields=fields,
            checksum_ok=checksum_ok,
            flags=flags,
        )

    # ------------------------------------------------------------------ #
    # sequential scan
    # ------------------------------------------------------------------ #
    def scan(self, *, verify: bool = True) -> Iterator[Entry]:
        """Yield decoded entries from start to end.

        ``verify=True`` (default): every yielded entry is checksum-validated;
        on any framing or checksum failure the scanner resyncs byte-by-byte,
        so a corrupt region is skipped rather than aborting the whole scan
        (cold-storage recovery behaviour).

        ``verify=False``: trust the framing, skip the checksum (``checksum_ok``
        is ``None``), and stop at the first structural anomaly.  Faster, but no
        recovery.
        """
        for offset, flags, rid, stored, ok in self._walk(verify):
            fields = self._decode(offset, flags, stored)
            yield Entry(
                offset=offset,
                resource_id=bytes(rid),
                fields=fields,
                checksum_ok=ok,
                flags=flags,
            )

    def scan_raw(self, *, verify: bool = True) -> Iterator[RawEntry]:
        """Like :meth:`scan` but yields stored (still encrypted/compressed)
        payloads.  Needs no passphrase — useful for integrity patrol or copying.
        """
        for offset, flags, rid, stored, ok in self._walk(verify):
            yield RawEntry(
                offset=offset,
                resource_id=bytes(rid),
                payload=bytes(stored),
                checksum_ok=ok,
                flags=flags,
            )

    def _walk(self, verify: bool):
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

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def _read_header_and_schema(file) -> "tuple[_fmt.ChunkHeader, Schema]":
    file.seek(0)
    raw = file.read(_fmt.HEADER_SIZE)
    file_size = os.fstat(file.fileno()).st_size
    header = _fmt.parse_header(raw, file_size)
    file.seek(_fmt.SCHEMA_OFFSET)
    schema_bytes = file.read(header.schema_size)
    if len(schema_bytes) != header.schema_size:
        from .errors import InvalidChunkError

        raise InvalidChunkError("schema block is truncated")
    schema = Schema.from_json_bytes(schema_bytes)
    return header, schema


__all__ = ["ChunkReader", "Entry", "RawEntry"]
