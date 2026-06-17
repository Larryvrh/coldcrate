"""Encryption: passphrase round-trip, keyless access, wrong key, salt uniqueness."""

from __future__ import annotations

import pytest

import coldcrate as cc


def schema():
    return cc.Schema(fields=[cc.Field("secret", "utf8"), cc.Field("blob", "bytes")])


def test_encrypted_roundtrip(tmp_path):
    path = tmp_path / "e.coldcrate"
    payload = b"\x00\x01\x02" * 50000  # spans multiple 64 KiB XTS units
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


def test_keyless_open_allows_inspection(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="pw"
    ) as w:
        off = w.append(b"rid-1", {"secret": "top", "blob": b"data"}).offset
    with cc.ChunkReader.open(path) as r:  # no passphrase
        assert r.schema.fields[0].name == "secret"
        raws = list(r.scan_raw())
        assert raws[0].resource_id == b"rid-1"
        assert raws[0].encrypted and raws[0].checksum_ok is True
        with pytest.raises(cc.EncryptionError):
            r.read_at(off)  # field decode needs the key


def test_wrong_passphrase_fails_cleanly(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="right"
    ) as w:
        off = w.append(b"k", {"secret": "top", "blob": b"x" * 200}).offset
    with cc.ChunkReader.open(path, passphrase="wrong") as r:
        with pytest.raises(cc.ColdCrateError):
            r.read_at(off)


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
