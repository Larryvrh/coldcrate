"""Encryption: passphrase round-trip, keyless access, wrong key, salt uniqueness."""

from __future__ import annotations

import pytest

import coldcrate as cc


def schema():
    return cc.Schema(fields=[cc.Field("secret", "utf8"), cc.Field("blob", "bytes")])


def test_encrypted_roundtrip(tmp_path):
    path = tmp_path / "e.coldcrate"
    payload = b"\x00\x01\x02" * 50000  # ~150 KiB, a single XTS unit at the 16 MiB unit size
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="pw"
    ) as w:
        off = w.append(b"k", {"secret": "top", "blob": payload}).offset
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        e = r.read_at(off)
        assert e.encrypted and not e.compressed
        assert e.fields["secret"] == "top"
        assert e.fields["blob"] == payload
        assert e.checksum_ok is True


def test_encrypt_requires_passphrase(tmp_path):
    with pytest.raises(cc.EncryptionError):
        cc.ChunkWriter.create(tmp_path / "x.coldcrate", schema(), encryption="aes-256-xts")


def test_keyless_open_hides_schema_but_allows_raw(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="pw"
    ) as w:
        off = w.append(b"rid-1", {"secret": "top", "blob": b"data"}).offset
    with cc.ChunkReader.open(path) as r:  # no passphrase
        # schema is encrypted alongside the data: structure stays hidden
        assert r.schema is None
        # header, resource_id, and stored bytes remain accessible
        assert r.header.encryption == 1
        raws = list(r.scan_raw())
        assert raws[0].resource_id == b"rid-1"
        assert raws[0].encrypted and raws[0].checksum_ok is True
        with pytest.raises(cc.EncryptionError):
            r.read_at(off)  # field decode needs the key


def test_schema_bytes_not_in_cleartext(tmp_path):
    """Field names must not appear in cleartext on disk for an encrypted chunk."""
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path,
        cc.Schema(fields=[cc.Field("patient_ssn", "utf8"), cc.Field("blob", "bytes")]),
        encryption="aes-256-xts", passphrase="pw",
    ) as w:
        w.append(b"k", {"patient_ssn": "x", "blob": b"y"})
    raw = path.read_bytes()
    assert b"patient_ssn" not in raw
    # but a plaintext chunk *does* expose the schema (self-description)
    ppath = tmp_path / "p.coldcrate"
    with cc.ChunkWriter.create(
        ppath, cc.Schema(fields=[cc.Field("patient_ssn", "utf8"), cc.Field("blob", "bytes")])
    ) as w:
        w.append(b"k", {"patient_ssn": "x", "blob": b"y"})
    assert b"patient_ssn" in ppath.read_bytes()


def test_wrong_passphrase_fails_fast_at_open(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="right"
    ) as w:
        w.append(b"k", {"secret": "top", "blob": b"x" * 200})
    # schema fails to decrypt -> open() itself rejects the wrong passphrase
    with pytest.raises(cc.ColdCrateError):
        cc.ChunkReader.open(path, passphrase="wrong")


def test_salt_makes_ciphertext_differ(tmp_path):
    """Same passphrase + same data in two chunks -> different stored bytes."""
    row = {"secret": "same", "blob": b"identical" * 100}
    stored = []
    for name in ("a", "b"):
        path = tmp_path / f"{name}.coldcrate"
        with cc.ChunkWriter.create(
            path, schema(), encryption="aes-256-xts", passphrase="pw"
        ) as w:
            w.append(b"k", row)
        with cc.ChunkReader.open(path) as r:
            stored.append(list(r.scan_raw())[0].payload)
    assert stored[0] != stored[1]


def test_custom_kdf_params_stored_and_used(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="pw", kdf=(16, 8, 1)
    ) as w:
        off = w.append(b"k", {"secret": "v", "blob": b"d"}).offset
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        # header records the chosen cost, and decryption uses it
        assert (r.header.kdf_log2n, r.header.kdf_r, r.header.kdf_p) == (16, 8, 1)
        assert r.read_at(off).fields["secret"] == "v"


def test_invalid_kdf_rejected(tmp_path):
    with pytest.raises(cc.EncryptionError):
        cc.ChunkWriter.create(
            tmp_path / "x.coldcrate", schema(),
            encryption="aes-256-xts", passphrase="pw", kdf=(0, 8, 1),
        )


def test_kdf_without_encryption_rejected(tmp_path):
    with pytest.raises(cc.EncryptionError):
        cc.ChunkWriter.create(tmp_path / "x.coldcrate", schema(), kdf=(16, 8, 1))


def test_open_append_encrypted_needs_passphrase(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="pw"
    ) as w:
        w.append(b"k", {"secret": "a", "blob": b"1"})
    with pytest.raises(cc.EncryptionError):
        cc.ChunkWriter.open_append(path)
    with cc.ChunkWriter.open_append(path, passphrase="pw") as w:
        w.append(b"k2", {"secret": "b", "blob": b"2"})
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        assert sorted(e.resource_id for e in r.scan()) == [b"k", b"k2"]
