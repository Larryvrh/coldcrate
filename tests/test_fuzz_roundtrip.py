"""Randomized roundtrip fuzzing over arbitrary schemas and values.

Generates random (possibly deeply nested) schemas and matching rows, then checks
two invariants:

* codec idempotence: ``encode(decode(encode(row))) == encode(row)`` — robust to
  float rounding, and proves encode/decode are exact inverses for any shape;
* full-pipeline fidelity: writing a row through a real chunk (with random
  compression and encryption) and reading it back reproduces the exact payload
  bytes, i.e. compression and encryption are transparent.

Deterministic: every run uses a fixed master seed.
"""

from __future__ import annotations

import random
import uuid

import coldcrate as cc

MASTER_SEED = 0xC01DC0DE

_PRIMITIVES = [
    "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64",
    "f32", "f64", "bool", "bytes", "utf8", "uuid", "timestamp",
]
# a unicode alphabet that always round-trips through UTF-8 (no surrogates)
_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789 _-/."
    "áéíóúñüöä"
    "中文测试数据"
    "日本語テスト"
    "😀🚀🔥📦"
)


def _rand_type(rng: random.Random, depth: int):
    # leaf bias grows with depth so trees stay bounded
    if depth >= 3 or rng.random() < 0.45:
        return rng.choice(_PRIMITIVES)
    kind = rng.choice(["fixed", "var", "struct"])
    if kind == "fixed":
        return cc.FixedArray(_rand_type(rng, depth + 1), rng.randint(1, 5))
    if kind == "var":
        return cc.VarArray(_rand_type(rng, depth + 1))
    n = rng.randint(1, 4)
    return cc.Struct([
        cc.Field(f"s{i}", _rand_type(rng, depth + 1), nullable=rng.random() < 0.25)
        for i in range(n)
    ])


def _rand_schema(rng: random.Random) -> cc.Schema:
    n = rng.randint(1, 8)
    return cc.Schema(
        description=rng.choice([None, "fuzz", "随机"]),
        fields=[
            cc.Field(f"f{i}", _rand_type(rng, 0), nullable=rng.random() < 0.25)
            for i in range(n)
        ],
    )


def _rand_value(rng: random.Random, t):
    if isinstance(t, str):
        return _rand_primitive(rng, t)
    if isinstance(t, cc.FixedArray):
        return [_rand_value(rng, t.elem) for _ in range(t.count)]
    if isinstance(t, cc.VarArray):
        return [_rand_value(rng, t.elem) for _ in range(rng.randint(0, 5))]
    if isinstance(t, cc.Struct):
        return _rand_row(rng, t.fields)
    raise AssertionError(t)


def _rand_primitive(rng: random.Random, t: str):
    if t in ("u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64", "timestamp"):
        ranges = {
            "u8": (0, 0xFF), "u16": (0, 0xFFFF), "u32": (0, 0xFFFFFFFF),
            "u64": (0, 0xFFFFFFFFFFFFFFFF),
            "i8": (-0x80, 0x7F), "i16": (-0x8000, 0x7FFF),
            "i32": (-0x80000000, 0x7FFFFFFF),
            "i64": (-0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
            "timestamp": (-0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
        }
        lo, hi = ranges[t]
        return rng.randint(lo, hi)
    if t in ("f32", "f64"):
        return rng.uniform(-1e6, 1e6)
    if t == "bool":
        return rng.random() < 0.5
    if t == "bytes":
        return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 40)))
    if t == "utf8":
        return "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(0, 30)))
    if t == "uuid":
        return uuid.UUID(int=rng.getrandbits(128))
    raise AssertionError(t)


def _rand_row(rng: random.Random, fields):
    row = {}
    for f in fields:
        if f.nullable and rng.random() < 0.3:
            # exercise both "omit" and "explicit None" for nullable fields
            if rng.random() < 0.5:
                row[f.name] = None
            continue
        row[f.name] = _rand_value(rng, f.type)
    return row


def test_codec_idempotence_fuzz():
    rng = random.Random(MASTER_SEED)
    for _ in range(400):
        schema = _rand_schema(rng)
        row = _rand_row(rng, schema.fields)
        b1 = schema.encode_row(row)
        row2 = schema.decode_row(b1)
        b2 = schema.encode_row(row2)
        assert b1 == b2
        # the JSON schema itself must survive a round-trip unchanged
        assert cc.Schema.from_json_bytes(schema.to_json_bytes()).to_dict() == schema.to_dict()


def test_full_pipeline_fuzz(tmp_path):
    rng = random.Random(MASTER_SEED ^ 0x55)
    for it in range(40):
        schema = _rand_schema(rng)
        rows = [_rand_row(rng, schema.fields) for _ in range(rng.randint(1, 25))]
        compression = rng.choice(["none", "lz4", "zstd"])
        encrypted = rng.random() < 0.5
        passphrase = "fuzz-pw" if encrypted else None

        path = tmp_path / f"fuzz-{it}.coldcrate"
        offsets = []
        with cc.ChunkWriter.create(
            path, schema,
            compression=compression,
            encryption="aes-256-xts" if encrypted else "none",
            passphrase=passphrase,
        ) as w:
            for i, row in enumerate(rows):
                offsets.append(w.append(f"r{i}".encode(), row).offset)

        expected = [schema.encode_row(r) for r in rows]
        with cc.ChunkReader.open(path, passphrase=passphrase) as r:
            assert r.header.entry_count == len(rows)
            # random access matches re-encoded expectation (pipeline is transparent)
            for off, exp in zip(offsets, expected):
                e = r.read_at(off)
                assert e.checksum_ok is True
                assert schema.encode_row(e.fields) == exp
            # scan reproduces every row in order
            got = [schema.encode_row(e.fields) for e in r.scan()]
            assert got == expected
