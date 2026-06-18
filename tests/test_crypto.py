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


def test_keyless_open_hides_schema_and_rid_but_allows_raw(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="pw"
    ) as w:
        off = w.append(b"rid-1", {"secret": "top", "blob": b"data"}).offset
    with cc.ChunkReader.open(path) as r:  # no passphrase
        # schema and resource_id are both encrypted: structure stays hidden
        assert r.schema is None
        assert r.header.encryption == 1
        raws = list(r.scan_raw())
        # keyless reads see the resource_id as ciphertext, not "rid-1"
        assert raws[0].resource_id != b"rid-1"
        assert len(raws[0].resource_id) == len(b"rid-1")   # length-preserving
        # but integrity still works without the key
        assert raws[0].encrypted and raws[0].checksum_ok is True
        with pytest.raises(cc.EncryptionError):
            r.read_at(off)  # field/rid decode needs the key
    # with the passphrase the resource_id decrypts back
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        assert r.read_at(off).resource_id == b"rid-1"
        assert [e.resource_id for e in r.scan()] == [b"rid-1"]


def test_schema_and_rid_not_in_cleartext(tmp_path):
    """Neither field names nor the resource_id appear in cleartext on disk for an
    encrypted chunk; a plaintext chunk exposes both (self-description)."""
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path,
        cc.Schema(fields=[cc.Field("patient_ssn", "utf8"), cc.Field("blob", "bytes")]),
        encryption="aes-256-xts", passphrase="pw",
    ) as w:
        w.append(b"patient-12345", {"patient_ssn": "x", "blob": b"y"})
    raw = path.read_bytes()
    assert b"patient_ssn" not in raw       # field name (schema) hidden
    assert b"patient-12345" not in raw     # resource_id hidden

    ppath = tmp_path / "p.coldcrate"
    with cc.ChunkWriter.create(
        ppath, cc.Schema(fields=[cc.Field("patient_ssn", "utf8"), cc.Field("blob", "bytes")])
    ) as w:
        w.append(b"patient-12345", {"patient_ssn": "x", "blob": b"y"})
    raw = ppath.read_bytes()
    assert b"patient_ssn" in raw and b"patient-12345" in raw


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


def test_rids_encrypted_property():
    import uuid
    from coldcrate.format import ChunkHeader

    def hdr(version, encryption):
        return ChunkHeader(
            version=version, flags=0, chunk_id=uuid.uuid4(), created_at=0,
            schema_size=0, compression=0, encryption=encryption,
            kdf_salt=b"\x00" * 16, kdf_log2n=0, kdf_r=0, kdf_p=0,
            entry_count=0, tail_offset=0,
        )
    assert hdr(2, 1).rids_encrypted is True     # v2 + encrypted -> rid encrypted
    assert hdr(2, 0).rids_encrypted is False    # plaintext chunk
    assert hdr(1, 1).rids_encrypted is False    # legacy v1: rid was plaintext
    assert hdr(1, 0).rids_encrypted is False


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


def test_open_encrypted_needs_passphrase(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(
        path, schema(), encryption="aes-256-xts", passphrase="pw"
    ) as w:
        w.append(b"k", {"secret": "a", "blob": b"1"})
    with pytest.raises(cc.EncryptionError):
        cc.ChunkWriter.open(path)
    with cc.ChunkWriter.open(path, passphrase="pw") as w:
        w.append(b"k2", {"secret": "b", "blob": b"2"})
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        assert sorted(e.resource_id for e in r.scan()) == [b"k", b"k2"]
