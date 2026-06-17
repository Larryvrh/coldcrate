"""Exception hierarchy for ColdCrate.

All errors derive from :class:`ColdCrateError` so callers can catch the whole
family with a single ``except``.
"""

from __future__ import annotations


class ColdCrateError(Exception):
    """Base class for every ColdCrate error."""


class InvalidChunkError(ColdCrateError):
    """The file is not a valid ColdCrate chunk (bad magic, version, header)."""


class InvalidEntryError(ColdCrateError):
    """An entry is malformed, truncated, or fails structural decoding."""


class SchemaError(ColdCrateError):
    """The schema is invalid, or a row value does not match the schema."""


class CompressionError(ColdCrateError):
    """A required compression backend is missing or (de)compression failed."""


class EncryptionError(ColdCrateError):
    """Encryption is required but unavailable (missing passphrase / backend)."""


__all__ = [
    "ColdCrateError",
    "InvalidChunkError",
    "InvalidEntryError",
    "SchemaError",
    "CompressionError",
    "EncryptionError",
]
