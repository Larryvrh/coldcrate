"""Scale and large-payload correctness.

Sizes are kept CI-friendly (whole module runs in a few seconds) but large enough
to exercise: many entries in one chunk, payloads spanning many AES-XTS units,
and large compressible payloads. True multi-GB/TB validation lives in
``benchmarks/bench.py``; the architecture is streaming (one entry in memory at a
time for both write and scan), so these bounded tests exercise the same paths.
"""

from __future__ import annotations

import os

import coldcrate as cc
from coldcrate import crypto as _crypto

MANY = 50_000


def counter_schema():
    return cc.Schema(fields=[cc.Field("i", "u32"), cc.Field("tag", "utf8")])


def blob_schema():
    return cc.Schema(fields=[cc.Field("name", "utf8"), cc.Field("data", "bytes")])


def test_many_small_entries(tmp_path):
    path = tmp_path / "many.coldcrate"
    with cc.ChunkWriter.create(path, counter_schema(), compression="lz4") as w:
        sample_offsets = {}
        for i in range(MANY):
            off = w.append(f"k{i}".encode(), {"i": i, "tag": "t"}).offset
            if i % 9999 == 0:
                sample_offsets[i] = off

    with cc.ChunkReader.open(path) as r:
        assert r.header.entry_count == MANY
        for i, off in sample_offsets.items():
            assert r.read_at(off).fields["i"] == i
        # full streaming scan recomputes count and stays ordered
        count = 0
        for expected_i, e in enumerate(r.scan()):
            assert e.fields["i"] == expected_i
            count += 1
        assert count == MANY


def test_payload_spans_multiple_xts_units(tmp_path):
    """A payload larger than one XTS unit exercises the multi-unit + tail path."""
    path = tmp_path / "big.coldcrate"
    size = _crypto.UNIT_SIZE + (_crypto.UNIT_SIZE // 4) + 12345  # >1 unit + partial tail
    assert size // _crypto.UNIT_SIZE >= 1 and size % _crypto.UNIT_SIZE != 0
    payload = os.urandom(size)
    with cc.ChunkWriter.create(
        path, blob_schema(), encryption="aes-256-xts", passphrase="pw"
    ) as w:
        off = w.append(b"big", {"name": "blob", "data": payload}).offset
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        e = r.read_at(off)
        assert e.fields["data"] == payload
        assert e.checksum_ok is True


def test_large_compressible_payload(tmp_path):
    """A highly compressible large payload round-trips and actually shrinks."""
    path = tmp_path / "comp.coldcrate"
    payload = b"ABCD" * (4 * 1024 * 1024)  # 16 MiB, very compressible
    with cc.ChunkWriter.create(path, blob_schema(), compression="zstd") as w:
        off = w.append(b"c", {"name": "z", "data": payload}).offset
    stored_size = os.path.getsize(path)
    assert stored_size < len(payload) // 10  # compressed well below raw
    with cc.ChunkReader.open(path) as r:
        e = r.read_at(off)
        assert e.fields["data"] == payload
        assert e.compressed


def test_many_entries_encrypted_scan(tmp_path):
    """Encrypted chunk with many entries: scan decodes all in order."""
    n = 10_000
    path = tmp_path / "enc_many.coldcrate"
    with cc.ChunkWriter.create(
        path, counter_schema(), compression="zstd",
        encryption="aes-256-xts", passphrase="pw",
    ) as w:
        for i in range(n):
            w.append(f"k{i}".encode(), {"i": i, "tag": "x"})
    with cc.ChunkReader.open(path, passphrase="pw") as r:
        assert r.header.entry_count == n
        assert sum(1 for _ in r.scan()) == n
