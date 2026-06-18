"""Validation for resource_id encryption (format v2) — the crypto invariants and
backward compatibility that a production release must guarantee.
"""

from __future__ import annotations

import pytest

import coldcrate as cc
from coldcrate import crypto


def _schema():
    return cc.Schema(fields=[cc.Field("v", "u32"), cc.Field("blob", "bytes")])


# --- the critical crypto invariant: separate keystreams ---------------------- #
def test_rid_and_payload_keystreams_are_independent():
    """At the *same* entry_offset, encrypting identical plaintext as a rid vs a
    payload must yield different ciphertext — otherwise the two share a keystream
    and XORing them would leak data. This is the whole reason for the separate
    BLAKE2b domain; assert it directly at the crypto layer."""
    master = b"\x11" * 32
    offset = 4096
    plain = b"A" * 64  # identical bytes, same offset
    ct_payload = crypto.encrypt_payload(master, offset, plain)
    ct_rid = crypto.encrypt_rid(master, offset, plain)
    assert ct_payload != ct_rid                      # distinct keystreams
    assert ct_payload != plain and ct_rid != plain   # both actually encrypted
    # and each is its own exact inverse
    assert crypto.decrypt_payload(master, offset, ct_payload) == plain
    assert crypto.decrypt_rid(master, offset, ct_rid) == plain
    # cross-decryption must NOT recover the plaintext (different domains)
    assert crypto.decrypt_rid(master, offset, ct_payload) != plain


def test_rid_ciphertext_depends_on_offset():
    """The same rid at different offsets must encrypt differently (offset is part
    of the key derivation)."""
    master = b"\x22" * 32
    plain = b"rid-AAAAAAAAAAAA"
    assert crypto.encrypt_rid(master, 1000, plain) != crypto.encrypt_rid(master, 2000, plain)


# --- end-to-end roundtrip across rid sizes (CTR <16, XTS >=16) --------------- #
@pytest.mark.parametrize("rid", [
    b"x",                # 1  -> CTR
    b"x" * 15,           # 15 -> CTR
    b"y" * 16,           # 16 -> XTS boundary
    b"z" * 17,           # 17 -> XTS
    bytes(range(40)),    # 40 -> XTS, varied bytes
    b"q" * 512,          # 512 -> max length, XTS
])
def test_encrypted_rid_roundtrip_sizes(tmp_path, rid):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(path, _schema(), encryption="aes-256-xts", passphrase="pw") as w:
        off = w.append(rid, {"v": 1, "blob": b"data"}).offset
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        assert r.read_at(off).resource_id == rid
        assert [e.resource_id for e in r.scan()] == [rid]


def test_distinct_rid_not_in_cleartext_but_roundtrips(tmp_path):
    path = tmp_path / "e.coldcrate"
    rid = b"patient-record-00112233-distinctive"
    with cc.ChunkWriter.create(path, _schema(), encryption="aes-256-xts", passphrase="pw") as w:
        off = w.append(rid, {"v": 1, "blob": b"x"}).offset
    assert rid not in path.read_bytes()              # not leaked on disk
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        assert r.read_at(off).resource_id == rid


def test_same_rid_different_offset_differs_on_disk(tmp_path):
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(path, _schema(), encryption="aes-256-xts", passphrase="pw") as w:
        w.append(b"dup-rid-AAAAAAAA", {"v": 1, "blob": b"a"})
        w.append(b"dup-rid-AAAAAAAA", {"v": 2, "blob": b"b"})
    with cc.ChunkReader.open(path) as r:             # keyless: ciphertext rids
        a, b = [e.resource_id for e in r.scan_raw()]
        assert a != b                                # same rid, different offset -> differ
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        assert [e.resource_id for e in r.scan()] == [b"dup-rid-AAAAAAAA", b"dup-rid-AAAAAAAA"]


# --- tombstones in encrypted chunks ----------------------------------------- #
def test_encrypted_tombstone_rid_is_hidden_and_roundtrips(tmp_path):
    path = tmp_path / "e.coldcrate"
    rid = b"sensitive-id-to-delete"
    with cc.ChunkWriter.create(path, _schema(), encryption="aes-256-xts", passphrase="pw") as w:
        w.append(rid, {"v": 1, "blob": b"x"})
        toff = w.append_tombstone(rid).offset
    assert rid not in path.read_bytes()              # the tombstone's rid is encrypted too
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        t = r.read_at(toff)
        assert t.tombstone and t.fields is None and t.resource_id == rid


# --- per-entry plaintext payload still encrypts the rid (chunk-level) -------- #
def test_rid_encrypted_even_when_payload_opted_out(tmp_path):
    path = tmp_path / "e.coldcrate"
    rid = b"still-secret-id-here"
    with cc.ChunkWriter.create(
        path, _schema(), compression="zstd", encryption="aes-256-xts", passphrase="pw"
    ) as w:
        off = w.append(rid, {"v": 1, "blob": b"x"}, encrypt=False, compress=False).offset
    raw = path.read_bytes()
    assert rid not in raw                            # rid encrypted despite encrypt=False payload
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        e = r.read_at(off)
        assert e.resource_id == rid and not e.encrypted   # payload flag off, rid still hidden


# --- backward compatibility: read a genuine v1 (plaintext-rid) encrypted chunk #
def test_reads_legacy_v1_encrypted_chunk(tmp_path, monkeypatch):
    """A 0.1.0 chunk is v1: encrypted payload + schema, but PLAINTEXT resource_id.
    Simulate one (identity rid encryption + version 1) and confirm the current
    reader reads it correctly — rid as plaintext, payload/schema decrypted."""
    from coldcrate import format as fmt

    monkeypatch.setattr(crypto, "encrypt_rid", lambda master, off, rid: bytes(rid))
    monkeypatch.setattr(fmt, "FORMAT_VERSION", 1)

    path = tmp_path / "v1.coldcrate"
    schema = cc.Schema(fields=[cc.Field("secret", "utf8")])
    with cc.ChunkWriter.create(path, schema, encryption="aes-256-xts", passphrase="pw") as w:
        off = w.append(b"legacy-rid", {"secret": "top"}).offset
    monkeypatch.undo()

    # v1 stored the rid in plaintext...
    assert b"legacy-rid" in path.read_bytes()
    # ...but the schema (field name) and payload were still encrypted
    assert b"secret" not in path.read_bytes()
    # the current reader handles it: version 1 -> rid is plaintext, rest decrypts
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        assert r.header.version == 1 and r.header.rids_encrypted is False
        e = r.read_at(off)
        assert e.resource_id == b"legacy-rid"
        assert e.fields == {"secret": "top"} and e.checksum_ok is True
        assert [e.resource_id for e in r.scan()] == [b"legacy-rid"]
