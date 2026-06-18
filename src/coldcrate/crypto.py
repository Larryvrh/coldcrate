"""Per-entry payload encryption (AES-256-XTS), keyed by a passphrase.

Design (mirrors the approach validated in ``reference/bsx.py``):

* The passphrase is the *only* secret the caller supplies.  A random 16-byte
  salt and the scrypt cost parameters live in the chunk header, so the file
  fully describes how to re-derive its own key.  Two chunks with the same
  passphrase get different salts -> different master keys -> no cross-chunk
  ciphertext correlation.
* ``master_key = scrypt(passphrase, salt, N, r, p)`` (32 bytes).
* Each entry's payload is split into 16 MiB units (the XTS maximum; a typical
  entry is a single unit).  For an entry whose preamble sits at absolute
  ``entry_offset``, unit ``i`` is encrypted under
  ``unit_key = BLAKE2b(entry_offset ‖ i, key=master_key, person=...)`` (64 bytes
  = two AES-256 subkeys).  Because ``entry_offset`` is globally unique within a
  chunk, no two units ever share a key.
* AES-256-XTS is length-preserving, so the stored payload length equals the
  plaintext length and the preamble needs no extra field.  The final unit, if
  shorter than one AES block, falls back to AES-256-CTR (XTS needs >= 16 bytes).
* The schema and the resource_id are encrypted the same way. The resource_id
  uses a *separate* BLAKE2b domain (``_RID_PERSON``) so that, at the same
  ``entry_offset``, the rid and the payload never share a keystream.

This layer provides confidentiality only, not authentication — identical to a
full-disk encryption threat model.  Integrity against random corruption comes
from the XXH64 checksum; defence against active tampering must be layered on top
by the caller (e.g. an HMAC over the chunk).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
from typing import Any, Optional, Union

from .errors import EncryptionError

# Fixed per-chunk crypto parameters.
# Each entry's payload is encrypted as XTS data units of this size. Unlike a
# raw byte-stream tool (bsx.py used 64 KiB for intra-stream addressability),
# ColdCrate always decodes a whole entry — there is no intra-entry random
# access — so we use the largest standards-compliant XTS data unit (2**20 AES
# blocks = 16 MiB) to minimise per-unit key-derivation + cipher-construction
# overhead. A payload <= 16 MiB is a single unit; larger payloads split into
# 16 MiB units. Changing this value changes the ciphertext (existing encrypted
# chunks would no longer decrypt).
UNIT_SIZE = 1 << 24  # 16 MiB (XTS maximum data unit)
DEFAULT_LOG2N = 15   # scrypt N = 2**15
DEFAULT_R = 8
DEFAULT_P = 1
# Upper bound on log2n. Real values are ~14..24; this caps absurd or corrupted
# header values (kdf_log2n is a u8, so a flipped byte could be up to 255) so
# `n = 1 << log2n` can't overflow C limits inside scrypt.
MAX_KDF_LOG2N = 32
# BLAKE2b personalisation strings (exactly 16 bytes each). Payload/schema and
# resource_id use *different* domains so that, at the same entry offset, the rid
# and the payload never share a keystream.
_PERSON = b"coldcrt-ekey\x00\x00\x00\x00"
_RID_PERSON = b"coldcrt-rkey\x00\x00\x00\x00"

assert len(_PERSON) == 16 and len(_RID_PERSON) == 16

_Bytes = Union[bytes, bytearray, memoryview]


# --------------------------------------------------------------------------- #
# best-effort memory hygiene (no-op where libc/mlock is unavailable)
# --------------------------------------------------------------------------- #
_libc: Optional["ctypes.CDLL"]
try:
    _libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
except Exception:  # pragma: no cover - platform dependent
    _libc = None


def _addr(buf: bytearray) -> int:
    return ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))


def mlock(buf: bytearray) -> bool:
    if _libc is None or len(buf) == 0:
        return False
    try:
        return _libc.mlock(_addr(buf), len(buf)) == 0
    except Exception:  # pragma: no cover
        return False


def munlock(buf: bytearray) -> None:
    if _libc is None or len(buf) == 0:
        return
    try:
        _libc.munlock(_addr(buf), len(buf))
    except Exception:  # pragma: no cover
        pass


def wipe(buf: bytearray) -> None:
    if len(buf) == 0:
        return
    ctypes.memset(_addr(buf), 0, len(buf))


# --------------------------------------------------------------------------- #
# key derivation
# --------------------------------------------------------------------------- #
def as_passphrase_bytes(passphrase: Union[str, bytes, bytearray]) -> bytes:
    if isinstance(passphrase, str):
        return passphrase.encode("utf-8")
    if isinstance(passphrase, (bytes, bytearray)):
        return bytes(passphrase)
    raise EncryptionError("passphrase must be str or bytes")


def validate_kdf_params(log2n: int, r: int, p: int) -> None:
    """Reject scrypt parameters that don't fit the header's u8 fields or are
    nonsensical.  Each of log2n / r / p is stored as a single byte."""
    for name, value in (("log2n", log2n), ("r", r), ("p", p)):
        if not isinstance(value, int) or not (0 <= value <= 255):
            raise EncryptionError(f"kdf {name} must be an int in 0..255, got {value!r}")
    if log2n < 1 or r < 1 or p < 1:
        raise EncryptionError("kdf log2n, r, p must each be >= 1")
    if log2n > MAX_KDF_LOG2N:
        raise EncryptionError(f"kdf log2n {log2n} exceeds maximum {MAX_KDF_LOG2N}")


def derive_master(
    passphrase: Union[str, bytes, bytearray],
    salt: bytes,
    *,
    log2n: int = DEFAULT_LOG2N,
    r: int = DEFAULT_R,
    p: int = DEFAULT_P,
) -> bytearray:
    """Derive the 32-byte master key; mlock it so it resists being swapped out."""
    pw = as_passphrase_bytes(passphrase)
    n = 1 << log2n
    maxmem = 128 * r * n * 2 + (1 << 20)
    # Parameters may come from a corrupted header; convert any scrypt failure
    # (overflow / excessive memory / bad value) into a clean EncryptionError.
    try:
        dk = hashlib.scrypt(pw, salt=salt, n=n, r=r, p=p, maxmem=maxmem, dklen=32)
    except (ValueError, OverflowError, MemoryError) as exc:
        raise EncryptionError(
            f"key derivation failed (bad or excessive KDF parameters): {exc}"
        ) from None
    key = bytearray(dk)
    mlock(key)
    return key


def _unit_key(master: bytes, entry_offset: int, unit_index: int, person: bytes) -> bytes:
    data = entry_offset.to_bytes(8, "little") + unit_index.to_bytes(8, "little")
    return hashlib.blake2b(
        data, key=master, person=person, digest_size=64
    ).digest()


# --------------------------------------------------------------------------- #
# unit cipher
# --------------------------------------------------------------------------- #
_CIPHERS = None


def _ciphers() -> Any:
    # Resolve the backend once; this sits in the per-unit hot path.
    global _CIPHERS
    if _CIPHERS is None:
        try:
            from cryptography.hazmat.primitives.ciphers import (
                Cipher,
                algorithms,
                modes,
            )
        except ImportError:
            raise EncryptionError(
                "cryptography backend not installed; run `pip install coldcrate[crypto]`"
            ) from None
        _CIPHERS = (Cipher, algorithms, modes)
    return _CIPHERS


def _process_unit(key64: bytes, unit_index: int, data: bytes, encrypt: bool) -> bytes:
    n = len(data)
    if n == 0:
        return b""
    Cipher, algorithms, modes = _ciphers()
    tweak = unit_index.to_bytes(16, "little")
    if n >= 16:
        cipher = Cipher(algorithms.AES(key64), modes.XTS(tweak))
    else:
        # XTS needs a full block; the trailing sub-block uses CTR (length-preserving).
        cipher = Cipher(algorithms.AES(key64[:32]), modes.CTR(tweak))
    op = cipher.encryptor() if encrypt else cipher.decryptor()
    return op.update(data) + op.finalize()


def _transform(
    master: bytes, entry_offset: int, data: _Bytes, encrypt: bool, person: bytes
) -> bytes:
    data = bytes(data)
    n = len(data)
    if n == 0:
        return b""
    # Fast path for the common single-unit payload (<= 16 MiB): no intermediate
    # buffer, one key derivation, one cipher.
    if n <= UNIT_SIZE:
        return _process_unit(_unit_key(master, entry_offset, 0, person), 0, data, encrypt)
    parts = []
    pos = 0
    i = 0
    while pos < n:
        unit = data[pos : pos + UNIT_SIZE]
        parts.append(
            _process_unit(_unit_key(master, entry_offset, i, person), i, unit, encrypt)
        )
        pos += len(unit)
        i += 1
    return b"".join(parts)


def encrypt_rid(master: bytes, entry_offset: int, rid: _Bytes) -> bytes:
    """Encrypt a resource_id under a domain separate from the payload."""
    return _transform(master, entry_offset, rid, True, _RID_PERSON)


def decrypt_rid(master: bytes, entry_offset: int, stored_rid: _Bytes) -> bytes:
    """Inverse of :func:`encrypt_rid`."""
    return _transform(master, entry_offset, stored_rid, False, _RID_PERSON)


def encrypt_payload(master: bytes, entry_offset: int, plaintext: _Bytes) -> bytes:
    """Encrypt a payload; output length equals input length."""
    return _transform(master, entry_offset, plaintext, True, _PERSON)


def decrypt_payload(master: bytes, entry_offset: int, ciphertext: _Bytes) -> bytes:
    """Inverse of :func:`encrypt_payload`."""
    return _transform(master, entry_offset, ciphertext, False, _PERSON)


__all__ = [
    "UNIT_SIZE",
    "DEFAULT_LOG2N",
    "DEFAULT_R",
    "DEFAULT_P",
    "mlock",
    "munlock",
    "wipe",
    "as_passphrase_bytes",
    "derive_master",
    "encrypt_payload",
    "decrypt_payload",
    "encrypt_rid",
    "decrypt_rid",
]
