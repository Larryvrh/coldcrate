"""End-to-end write/read across compression and access modes."""

from __future__ import annotations

import pytest

import coldcrate as cc


def simple_schema():
    return cc.Schema(fields=[
        cc.Field("category", "utf8"),
        cc.Field("width", "u32"),
        cc.Field("blob", "bytes"),
    ])


def make_rows(n):
    return [
        (f"id-{i:05d}".encode(), {
            "category": ["cat", "dog", "bird"][i % 3],
            "width": i * 7,
            "blob": (b"x" * (i % 50)) + bytes([i & 0xFF]),
        })
        for i in range(n)
    ]


@pytest.mark.parametrize("compression", ["none", "lz4", "zstd"])
def test_roundtrip_compression(tmp_path, compression):
    path = tmp_path / "c.coldcrate"
    rows = make_rows(200)
    offsets = {}
    with cc.ChunkWriter.create(path, simple_schema(), compression=compression) as w:
        for rid, row in rows:
            offsets[rid] = w.append(rid, row).offset

    with cc.ChunkReader.open(path) as r:
        assert r.header.entry_count == 200
        # random access by offset
        for rid, row in rows:
            e = r.read_at(offsets[rid])
            assert e.resource_id == rid
            assert e.fields == row
            assert e.checksum_ok is True
        # full scan, in order
        scanned = list(r.scan())
        assert [e.resource_id for e in scanned] == [rid for rid, _ in rows]
        assert all(e.checksum_ok for e in scanned)


def test_mmap_vs_pread_consistency(tmp_path):
    path = tmp_path / "m.coldcrate"
    rows = make_rows(50)
    with cc.ChunkWriter.create(path, simple_schema(), compression="zstd") as w:
        offs = [w.append(rid, row).offset for rid, row in rows]

    with cc.ChunkReader.open(path, mmap=True) as rm, \
         cc.ChunkReader.open(path, mmap=False) as rp:
        for off in offs:
            assert rm.read_at(off).fields == rp.read_at(off).fields


def test_scan_verify_false_sets_checksum_none(tmp_path):
    path = tmp_path / "v.coldcrate"
    with cc.ChunkWriter.create(path, simple_schema()) as w:
        w.append(b"k", {"category": "x", "width": 1, "blob": b"y"})
    with cc.ChunkReader.open(path) as r:
        (e,) = list(r.scan(verify=False))
        assert e.checksum_ok is None
        assert e.fields["category"] == "x"


def test_per_entry_compress_optout(tmp_path):
    path = tmp_path / "o.coldcrate"
    with cc.ChunkWriter.create(path, simple_schema(), compression="zstd") as w:
        a = w.append(b"compressed", {"category": "a", "width": 1, "blob": b"z" * 1000})
        w.append(b"raw", {"category": "b", "width": 2, "blob": b"q" * 1000}, compress=False)
    with cc.ChunkReader.open(path) as r:
        comp = r.read_at(a.offset)
        assert comp.compressed
        raws = {e.resource_id: e for e in r.scan_raw()}
        assert raws[b"compressed"].compressed
        assert not raws[b"raw"].compressed


def test_compression_level_changes_size_and_roundtrips(tmp_path):
    import random as _r
    rng = _r.Random(0)
    # word-salad has exploitable long-range repetition, so higher zstd effort
    # finds more matches and produces a clearly smaller result
    words = [b"the", b"quick", b"brown", b"fox", b"jumps", b"over", b"lazy",
             b"dog", b"data", b"cold", b"crate", b"storage", b"entry", b"chunk"]
    payload = b" ".join(rng.choice(words) for _ in range(120000))
    schema = cc.Schema(fields=[cc.Field("data", "bytes")])
    sizes = {}
    for lvl in (1, 19):
        path = tmp_path / f"z{lvl}.coldcrate"
        with cc.ChunkWriter.create(path, schema, compression="zstd", compression_level=lvl) as w:
            off = w.append(b"k", {"data": payload}).offset
        sizes[lvl] = path.stat().st_size
        with cc.ChunkReader.open(path) as r:
            assert r.read_at(off).fields["data"] == payload  # lossless regardless of level
    assert sizes[19] < sizes[1]  # higher effort compresses more


def test_compression_level_requires_compression(tmp_path):
    with pytest.raises(cc.CompressionError):
        cc.ChunkWriter.create(
            tmp_path / "x.coldcrate",
            cc.Schema(fields=[cc.Field("v", "u32")]),
            compression_level=5,  # no compression algorithm set
        )


def test_compress_without_algorithm_raises(tmp_path):
    path = tmp_path / "n.coldcrate"
    with cc.ChunkWriter.create(path, simple_schema(), compression="none") as w:
        with pytest.raises(cc.CompressionError):
            w.append(b"k", {"category": "x", "width": 1, "blob": b"y"}, compress=True)


def test_rid_length_bounds(tmp_path):
    path = tmp_path / "r.coldcrate"
    with cc.ChunkWriter.create(path, simple_schema()) as w:
        with pytest.raises(ValueError):
            w.append(b"", {"category": "x", "width": 1, "blob": b"y"})
        with pytest.raises(ValueError):
            w.append(b"x" * 513, {"category": "x", "width": 1, "blob": b"y"})
        w.append(b"x" * 512, {"category": "x", "width": 1, "blob": b"y"})  # ok


def test_open(tmp_path):
    path = tmp_path / "a.coldcrate"
    with cc.ChunkWriter.create(path, simple_schema()) as w:
        o1 = w.append(b"first", {"category": "a", "width": 1, "blob": b"1"}).offset
    with cc.ChunkWriter.open(path) as w:
        assert w.entry_count == 1
        o2 = w.append(b"second", {"category": "b", "width": 2, "blob": b"2"}).offset
    assert o2 > o1
    with cc.ChunkReader.open(path) as r:
        assert r.header.entry_count == 2
        assert r.read_at(o2).resource_id == b"second"


def test_complex_nested_roundtrip_full_pipeline(tmp_path):
    """A deeply/widely nested row survives the full encode -> compress ->
    encrypt -> decrypt -> decompress -> decode pipeline byte-exactly."""
    schema = cc.Schema(fields=[
        cc.Field("id", "u64"),
        cc.Field("meta", cc.Struct([
            cc.Field("source", "utf8"),
            cc.Field("dims", cc.Struct([cc.Field("w", "u32"), cc.Field("h", "u32")])),
        ])),
        cc.Field("embedding", cc.FixedArray("f32", 8), nullable=True),
        cc.Field("records", cc.VarArray(cc.Struct([
            cc.Field("name", "utf8"),
            cc.Field("score", "f64"),
            cc.Field("flags", cc.VarArray("u8")),
            cc.Field("blobs", cc.VarArray("bytes")),
        ]))),
    ])
    rows = []
    for i in range(60):
        rows.append((f"r{i}".encode(), {
            "id": i,
            "meta": {"source": f"http://s/{i}", "dims": {"w": 100 + i, "h": 200 + i}},
            # None on some rows exercises the nullable path
            "embedding": None if i % 3 == 0 else [float(k) for k in range(8)],
            "records": [
                {
                    "name": f"rec{j}",
                    "score": j / 4,  # multiples of 0.25 -> exact in f64
                    "flags": [j % 256, (j * 2) % 256],
                    "blobs": [bytes([j & 0xFF]) * (j % 5)],
                }
                for j in range(i % 7)  # variable-length nesting, incl. empty
            ],
        }))

    for comp, enc, pw in [("none", "none", None), ("zstd", "aes-256-xts", "pw")]:
        path = tmp_path / f"complex-{comp}-{enc}.coldcrate"
        offs = []
        with cc.ChunkWriter.create(path, schema, compression=comp, encryption=enc, passphrase=pw) as w:
            for rid, row in rows:
                offs.append(w.append(rid, row).offset)
        with cc.ChunkReader.open(path, passphrase=pw) as r:
            for (rid, row), off in zip(rows, offs):
                e = r.read_at(off)
                assert e.resource_id == rid
                assert e.fields == row  # exact deep equality across all nesting
            assert [e.fields for e in r.scan()] == [row for _, row in rows]


def test_tombstone_marker(tmp_path):
    path = tmp_path / "t.coldcrate"
    with cc.ChunkWriter.create(path, simple_schema()) as w:
        live = w.append(b"alive", {"category": "x", "width": 1, "blob": b"y"}).offset
        dead = w.append_tombstone(b"alive").offset  # later marker deletes the rid
    with cc.ChunkReader.open(path) as r:
        t = r.read_at(dead)
        assert t.tombstone
        assert t.resource_id == b"alive"
        assert t.fields is None  # no row — exempt from the schema
        assert t.checksum_ok is True
        assert not r.read_at(live).tombstone

        # scan yields both; deletion is caller logic (latest per rid wins)
        entries = list(r.scan())
        assert [e.tombstone for e in entries] == [False, True]
        latest = {e.resource_id: e for e in entries}  # last write wins
        assert latest[b"alive"].tombstone  # rid resolves to deleted
