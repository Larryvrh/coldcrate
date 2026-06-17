"""End-to-end workflows over many chunks with an external manifest.

Mirrors the intended production usage: a dataset is sharded across chunks, an
external manifest records (resource_id, chunk, offset, + a few metadata fields)
from each append, and analysis/sampling runs off the manifest, touching chunk
payloads only when needed.
"""

from __future__ import annotations

import json
import random

import coldcrate as cc

CATEGORIES = ["cat", "dog", "bird", "rare"]


def dataset_schema():
    return cc.Schema(
        description="sharded image dataset",
        fields=[
            cc.Field("category", "utf8"),
            cc.Field("width", "u32"),
            cc.Field("height", "u32"),
            cc.Field("blob", "bytes"),
        ],
    )


def _category_for(i: int) -> str:
    # make "rare" genuinely rare (~1 in 50)
    if i % 50 == 0:
        return "rare"
    return CATEGORIES[i % 3]


def build_dataset(tmp_path, *, n_chunks=6, per_chunk=150, compression="zstd",
                  passphrase=None):
    """Write a sharded dataset + a JSONL manifest sidecar; return manifest path."""
    rng = random.Random(1234)
    schema = dataset_schema()
    manifest_path = tmp_path / "manifest.jsonl"
    with open(manifest_path, "w") as mf:
        item = 0
        for c in range(n_chunks):
            chunk_path = tmp_path / f"shard-{c:03d}.coldcrate"
            with cc.ChunkWriter.create(
                chunk_path, schema,
                compression=compression,
                encryption="aes-256-xts" if passphrase else "none",
                passphrase=passphrase,
            ) as w:
                for _ in range(per_chunk):
                    cat = _category_for(item)
                    width = rng.randint(64, 4096)
                    height = rng.randint(64, 4096)
                    rid = f"item-{item:06d}".encode()
                    res = w.append(rid, {
                        "category": cat, "width": width, "height": height,
                        "blob": bytes((item + k) & 0xFF for k in range(item % 32)),
                    })
                    mf.write(json.dumps({
                        "rid": rid.decode(),
                        "chunk": chunk_path.name,
                        "offset": res.offset,
                        "category": cat,
                        "width": width,
                        "height": height,
                    }) + "\n")
                    item += 1
    return manifest_path, item


def load_manifest(manifest_path):
    with open(manifest_path) as f:
        return [json.loads(line) for line in f]


def test_random_access_via_manifest(tmp_path):
    manifest_path, total = build_dataset(tmp_path)
    manifest = load_manifest(manifest_path)
    assert len(manifest) == total
    rng = random.Random(7)
    readers = {}
    try:
        for rec in rng.sample(manifest, 100):
            r = readers.get(rec["chunk"])
            if r is None:
                r = readers[rec["chunk"]] = cc.ChunkReader.open(tmp_path / rec["chunk"])
            e = r.read_at(rec["offset"])
            assert e.resource_id.decode() == rec["rid"]
            assert e.fields["category"] == rec["category"]
            assert e.fields["width"] == rec["width"]
    finally:
        for r in readers.values():
            r.close()


def test_stratified_sampling(tmp_path):
    """Sample k items per category using only the manifest, then fetch payloads."""
    manifest_path, _ = build_dataset(tmp_path)
    manifest = load_manifest(manifest_path)
    by_cat = {}
    for rec in manifest:
        by_cat.setdefault(rec["category"], []).append(rec)
    assert set(by_cat) == set(CATEGORIES)

    rng = random.Random(99)
    k = 5
    readers = {}
    try:
        for cat, recs in by_cat.items():
            sample = rng.sample(recs, min(k, len(recs)))
            for rec in sample:
                r = readers.get(rec["chunk"]) or readers.setdefault(
                    rec["chunk"], cc.ChunkReader.open(tmp_path / rec["chunk"]))
                e = r.read_at(rec["offset"])
                assert e.fields["category"] == cat
    finally:
        for r in readers.values():
            r.close()


def test_manifest_rebuild_from_scan(tmp_path):
    """Losing the manifest must be fully recoverable by scanning the chunks."""
    manifest_path, _ = build_dataset(tmp_path)
    original = load_manifest(manifest_path)
    original_index = {(rec["chunk"], rec["offset"]): rec for rec in original}

    rebuilt = {}
    for chunk in sorted({rec["chunk"] for rec in original}):
        with cc.ChunkReader.open(tmp_path / chunk) as r:
            for e in r.scan():
                rebuilt[(chunk, e.offset)] = {
                    "rid": e.resource_id.decode(),
                    "category": e.fields["category"],
                    "width": e.fields["width"],
                }
    assert len(rebuilt) == len(original_index)
    for key, rec in original_index.items():
        assert rebuilt[key]["rid"] == rec["rid"]
        assert rebuilt[key]["category"] == rec["category"]
        assert rebuilt[key]["width"] == rec["width"]


def test_cross_chunk_query(tmp_path):
    """Find every 'rare' item across all chunks via the manifest, verify by read."""
    manifest_path, _ = build_dataset(tmp_path)
    manifest = load_manifest(manifest_path)
    rare = [rec for rec in manifest if rec["category"] == "rare"]
    assert len(rare) > 0
    readers = {}
    try:
        for rec in rare:
            r = readers.get(rec["chunk"]) or readers.setdefault(
                rec["chunk"], cc.ChunkReader.open(tmp_path / rec["chunk"]))
            assert r.read_at(rec["offset"]).fields["category"] == "rare"
    finally:
        for r in readers.values():
            r.close()


def test_keyless_integrity_patrol_encrypted(tmp_path):
    """Ops can verify every entry's checksum across encrypted chunks w/o the key."""
    manifest_path, total = build_dataset(tmp_path, passphrase="patrol-pw")
    manifest = load_manifest(manifest_path)
    chunks = sorted({rec["chunk"] for rec in manifest})
    seen = 0
    for chunk in chunks:
        with cc.ChunkReader.open(tmp_path / chunk) as r:  # no passphrase
            assert r.schema is None  # encrypted schema stays hidden
            for raw in r.scan_raw():
                assert raw.checksum_ok is True
                assert raw.encrypted
                seen += 1
    assert seen == total


def test_encrypted_dataset_decodes_with_key(tmp_path):
    manifest_path, _ = build_dataset(tmp_path, passphrase="data-pw")
    manifest = load_manifest(manifest_path)
    rec = manifest[123]
    with cc.ChunkReader.open(tmp_path / rec["chunk"], passphrase="data-pw") as r:
        e = r.read_at(rec["offset"])
        assert e.resource_id.decode() == rec["rid"]
        assert e.fields["category"] == rec["category"]
        assert e.fields["width"] == rec["width"]
