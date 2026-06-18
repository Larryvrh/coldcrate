"""Corruption fuzzing: arbitrary byte damage must degrade gracefully.

The invariant: opening, scanning, and random-access of a corrupted chunk must
either succeed (possibly returning fewer entries / checksum_ok=False) or raise a
clean ``ColdCrateError`` — never a raw Python exception, an unbounded
allocation, or a non-terminating scan.
"""

from __future__ import annotations

import random

import pytest

import coldcrate as cc


def _schema():
    return cc.Schema(fields=[
        cc.Field("category", "utf8"),
        cc.Field("dims", cc.Struct([cc.Field("w", "u32"), cc.Field("h", "u32")])),
        cc.Field("tags", cc.VarArray("utf8")),
        cc.Field("blob", "bytes"),
    ])


def _row(i):
    return {
        "category": ["a", "b", "c"][i % 3],
        "dims": {"w": i, "h": i * 2},
        "tags": [f"t{j}" for j in range(i % 4)],
        "blob": bytes((i + k) & 0xFF for k in range(i % 40)),
    }


def _build(path, **kw):
    with cc.ChunkWriter.create(path, _schema(), **kw) as w:
        return [w.append(f"id{i}".encode(), _row(i)).offset for i in range(25)]


def _exercise(path, offsets, passphrase):
    """Every reader operation must terminate and only raise ColdCrateError."""
    with cc.ChunkReader.open(path, passphrase=passphrase) as r:
        n = 0
        for e in r.scan():
            assert e.checksum_ok is True
            n += 1
            assert n <= 100_000, "scan did not terminate"
        m = 0
        for raw in r.scan_raw():
            assert raw.checksum_ok is True
            m += 1
            assert m <= 100_000, "scan_raw did not terminate"
        for off in offsets:
            try:
                r.read_at(off)
            except cc.ColdCrateError:
                pass


@pytest.mark.parametrize("kw,pw,seed", [
    ({}, None, 1),
    ({"compression": "zstd"}, None, 2),
    ({"compression": "zstd", "encryption": "aes-256-xts", "passphrase": "pw"}, "pw", 3),
])
def test_corruption_fuzz_never_crashes(tmp_path, kw, pw, seed):
    base_path = tmp_path / "base.coldcrate"
    offsets = _build(base_path, **kw)
    base = base_path.read_bytes()
    rng = random.Random(seed)  # deterministic (PYTHONHASHSEED-independent)

    for it in range(250):
        data = bytearray(base)
        for _ in range(rng.randint(1, 10)):
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        p = tmp_path / f"c{it}.coldcrate"
        p.write_bytes(bytes(data))
        try:
            _exercise(p, offsets, pw)
        except cc.ColdCrateError:
            pass  # a clean format error is the acceptable failure mode
        except AssertionError:
            raise
        except Exception as exc:  # any other exception is a robustness bug
            raise AssertionError(
                f"iter {it} (kw={kw}): non-ColdCrateError {type(exc).__name__}: {exc}"
            )


def test_corrupt_kdf_log2n_is_clean_error(tmp_path):
    """Regression for a fuzz find: a corrupted kdf_log2n made scrypt raise a raw
    OverflowError; it must now be a clean ColdCrateError."""
    path = tmp_path / "e.coldcrate"
    with cc.ChunkWriter.create(path, _schema(), encryption="aes-256-xts", passphrase="pw") as w:
        w.append(b"k", _row(1))
    data = bytearray(path.read_bytes())
    data[58] = 143  # header offset 58 = kdf_log2n -> absurd, would overflow scrypt
    path.write_bytes(bytes(data))
    with pytest.raises(cc.ColdCrateError):
        cc.ChunkReader.open(path, passphrase="pw")


def test_truncation_fuzz_never_crashes(tmp_path):
    """Truncating a chunk at every length must never crash open/scan."""
    base_path = tmp_path / "base.coldcrate"
    offsets = _build(base_path, compression="zstd")
    base = base_path.read_bytes()
    rng = random.Random(7)
    for _ in range(120):
        cut = rng.randrange(0, len(base) + 1)
        p = tmp_path / f"t{cut}.coldcrate"
        p.write_bytes(base[:cut])
        try:
            _exercise(p, offsets, None)
        except cc.ColdCrateError:
            pass
        except AssertionError:
            raise
        except Exception as exc:
            raise AssertionError(f"cut={cut}: non-ColdCrateError {type(exc).__name__}: {exc}")
