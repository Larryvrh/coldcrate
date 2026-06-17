"""Randomized roundtrip fuzzing over arbitrary complex nested schemas/values.

Generates random, deeply/widely nested schemas and matching random rows, then
checks correctness two ways:

* codec idempotence: ``encode(decode(encode(row))) == encode(row)`` — proves
  encode/decode are exact inverses for any shape (robust to float rounding);
* full-pipeline exact equality: write each random row through a real chunk with
  random compression + encryption, read it back, and assert the decoded value
  equals the original exactly. Floats are drawn from exactly-representable
  values so ``==`` is meaningful end to end.

Deterministic: every run uses a fixed master seed.
"""

from __future__ import annotations

import random
import uuid

import coldcrate as cc

MASTER_SEED = 0xC01DC0DE
MAX_DEPTH = 5  # random schema nesting depth (well under the 64-level cap)

_PRIMITIVES = [
    "u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64",
    "f32", "f64", "bool", "bytes", "utf8", "uuid", "timestamp",
]
_INT_RANGES = {
    "u8": (0, 0xFF), "u16": (0, 0xFFFF), "u32": (0, 0xFFFFFFFF),
    "u64": (0, 0xFFFFFFFFFFFFFFFF),
    "i8": (-0x80, 0x7F), "i16": (-0x8000, 0x7FFF),
    "i32": (-0x80000000, 0x7FFFFFFF),
    "i64": (-0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
    "timestamp": (-0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
}
# unicode alphabet that always round-trips through UTF-8 (no surrogates)
_ALPHABET = (
    "abcdefghijklmnopqrstuvwxyz0123456789 _-/."
    "áéíóúñüöä中文测试日本語テスト😀🚀🔥📦"
)


# --------------------------------------------------------------------------- #
# random schema
# --------------------------------------------------------------------------- #
def _rand_type(rng: random.Random, depth: int):
    if depth >= MAX_DEPTH or rng.random() < 0.4:
        return rng.choice(_PRIMITIVES)
    kind = rng.choice(["fixed", "var", "struct", "struct"])  # bias toward width
    if kind == "fixed":
        return cc.FixedArray(_rand_type(rng, depth + 1), rng.randint(1, 4))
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
        description=rng.choice([None, "fuzz", "随机复杂"]),
        fields=[
            cc.Field(f"f{i}", _rand_type(rng, 0), nullable=rng.random() < 0.25)
            for i in range(n)
        ],
    )


# --------------------------------------------------------------------------- #
# random value matching a type (floats kept exactly representable)
# --------------------------------------------------------------------------- #
def _rand_primitive(rng: random.Random, t: str):
    if t in _INT_RANGES:
        lo, hi = _INT_RANGES[t]
        return rng.randint(lo, hi)
    if t in ("f32", "f64"):
        # multiples of 1/8 with |n| < 2**20 are exact in both f32 and f64
        return rng.randint(-1_000_000, 1_000_000) / 8.0
    if t == "bool":
        return rng.random() < 0.5
    if t == "bytes":
        return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 24)))
    if t == "utf8":
        return "".join(rng.choice(_ALPHABET) for _ in range(rng.randint(0, 20)))
    if t == "uuid":
        return uuid.UUID(int=rng.getrandbits(128))
    raise AssertionError(t)


def _rand_value(rng: random.Random, t):
    if isinstance(t, str):
        return _rand_primitive(rng, t)
    if isinstance(t, cc.FixedArray):
        return [_rand_value(rng, t.elem) for _ in range(t.count)]
    if isinstance(t, cc.VarArray):
        return [_rand_value(rng, t.elem) for _ in range(rng.randint(0, 4))]
    if isinstance(t, cc.Struct):
        return _rand_row(rng, t.fields, omit_nullable=False)
    raise AssertionError(t)


def _rand_row(rng: random.Random, fields, *, omit_nullable: bool):
    """Build a random row. ``omit_nullable=False`` always sets every key (None
    for nulls) so it deep-equals what decode() returns; ``True`` may omit
    nullable keys to also exercise the omitted-field path (idempotence test)."""
    row = {}
    for f in fields:
        if f.nullable and rng.random() < 0.3:
            if omit_nullable and rng.random() < 0.5:
                continue  # omitted == explicit None
            row[f.name] = None
        else:
            row[f.name] = _rand_value(rng, f.type)
    return row


# --------------------------------------------------------------------------- #
# tests
# --------------------------------------------------------------------------- #
def test_codec_idempotence_fuzz():
    rng = random.Random(MASTER_SEED)
    for _ in range(500):
        schema = _rand_schema(rng)
        row = _rand_row(rng, schema.fields, omit_nullable=True)
        b1 = schema.encode_row(row)
        b2 = schema.encode_row(schema.decode_row(b1))
        assert b1 == b2
        # the JSON schema itself must survive a round-trip unchanged
        assert cc.Schema.from_json_bytes(schema.to_json_bytes()).to_dict() == schema.to_dict()


def test_full_pipeline_fuzz_exact(tmp_path):
    """Random complex schema + random rows, written and read back through the
    full compress/encrypt pipeline, must decode to the exact original value."""
    rng = random.Random(MASTER_SEED ^ 0xABCDEF)
    for it in range(50):
        schema = _rand_schema(rng)
        rows = [
            (f"r{k}".encode(), _rand_row(rng, schema.fields, omit_nullable=False))
            for k in range(rng.randint(1, 15))
        ]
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
            for rid, row in rows:
                offsets.append(w.append(rid, row).offset)

        with cc.ChunkReader.open(path, passphrase=passphrase) as r:
            assert r.header.entry_count == len(rows)
            for (rid, row), off in zip(rows, offsets):
                e = r.read_at(off)
                assert e.resource_id == rid
                assert e.checksum_ok is True
                # exact deep equality across all nesting, after the full pipeline
                assert e.fields == row, (
                    it, compression, encrypted, schema.to_dict(), row, e.fields
                )
            scanned = list(r.scan())
            assert [e.fields for e in scanned] == [row for _, row in rows]
