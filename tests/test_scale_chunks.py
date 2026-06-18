"""Many-chunk and concurrency behaviour for the thousand-chunk / TB regime.

Covers the operational realities of a large chunk set: opening and closing
readers across hundreds of chunks without leaking file descriptors or mmaps, and
serving concurrent reads from threads. (Each open ``ChunkReader`` holds one fd
and one mmap, so the manifest-driven pattern is to open lazily and close
promptly rather than keep thousands open at once.)
"""

from __future__ import annotations

import os
import random
import threading

import pytest

import coldcrate as cc

N_CHUNKS = 200
PER_CHUNK = 5


def _open_fds():
    """Count this process's open fds (Linux); None elsewhere so we can skip."""
    try:
        return len(os.listdir("/proc/self/fd"))
    except FileNotFoundError:  # pragma: no cover - non-Linux
        return None


def small_schema():
    return cc.Schema(fields=[cc.Field("c", "u32"), cc.Field("i", "u32")])


def _build(tmp_path):
    schema = small_schema()
    manifest = []
    for c in range(N_CHUNKS):
        path = tmp_path / f"c{c:04d}.coldcrate"
        with cc.ChunkWriter.create(path, schema) as w:
            for i in range(PER_CHUNK):
                off = w.append(f"c{c}-{i}".encode(), {"c": c, "i": i}).offset
                manifest.append((str(path), off, c, i))
    return manifest


def test_many_chunks_open_close_churn(tmp_path):
    manifest = _build(tmp_path)
    assert len(manifest) == N_CHUNKS * PER_CHUNK

    fds_before = _open_fds()
    rng = random.Random(0)
    for _ in range(1500):
        path, off, c, i = rng.choice(manifest)
        with cc.ChunkReader.open(path) as r:
            e = r.read_at(off)
            assert e.fields["c"] == c and e.fields["i"] == i
    fds_after = _open_fds()
    if fds_before is not None:
        # a few fds of slack for interpreter bookkeeping; must not grow with churn
        assert fds_after <= fds_before + 5, (fds_before, fds_after)


def test_no_fd_leak_on_repeated_open(tmp_path):
    path = tmp_path / "x.coldcrate"
    with cc.ChunkWriter.create(path, small_schema()) as w:
        off = w.append(b"k", {"c": 1, "i": 2}).offset
    fds_before = _open_fds()
    for _ in range(500):
        with cc.ChunkReader.open(path) as r:
            assert r.read_at(off).fields["c"] == 1
    fds_after = _open_fds()
    if fds_before is not None:
        assert fds_after <= fds_before + 2, (fds_before, fds_after)


def test_bounded_concurrent_open_readers(tmp_path):
    """Hold a bounded set of readers open at once and read from each."""
    manifest = _build(tmp_path)
    chunk_paths = sorted({m[0] for m in manifest})[:64]
    readers = [cc.ChunkReader.open(p) for p in chunk_paths]
    try:
        for r, path in zip(readers, chunk_paths):
            mine = [m for m in manifest if m[0] == path]
            for _, off, c, i in mine:
                e = r.read_at(off)
                assert e.fields["c"] == c and e.fields["i"] == i
    finally:
        for r in readers:
            r.close()


def test_concurrent_threaded_reads_same_reader(tmp_path):
    """read_at is stateless (positional); many threads can share one reader."""
    schema = cc.Schema(fields=[cc.Field("i", "u32"), cc.Field("blob", "bytes")])
    path = tmp_path / "big.coldcrate"
    n = 4000
    offsets = []
    with cc.ChunkWriter.create(path, schema, compression="zstd") as w:
        for i in range(n):
            offsets.append(w.append(f"k{i}".encode(), {"i": i, "blob": bytes([i & 0xFF]) * 32}).offset)

    errors = []
    with cc.ChunkReader.open(path) as r:
        def worker(seed):
            rng = random.Random(seed)
            try:
                for _ in range(1000):
                    idx = rng.randrange(n)
                    e = r.read_at(offsets[idx])
                    if e.fields["i"] != idx:
                        errors.append((idx, e.fields["i"]))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(s,)) for s in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    assert not errors


def test_exclusive_create_rejects_double_create(tmp_path):
    path = tmp_path / "c.coldcrate"
    with cc.ChunkWriter.create(path, small_schema()):
        pass
    with pytest.raises(FileExistsError):  # opened with "xb" — exclusive create
        cc.ChunkWriter.create(path, small_schema())


def test_second_writer_is_locked_out(tmp_path):
    pytest.importorskip("fcntl")  # advisory lock needs flock
    path = tmp_path / "c.coldcrate"
    with cc.ChunkWriter.create(path, small_schema()) as w1:
        w1.append(b"k", {"c": 0, "i": 0})
        # a concurrent appender on the same (locked) chunk must fail fast
        with pytest.raises(cc.ColdCrateError):
            cc.ChunkWriter.open_append(path)
    # once the first writer releases, appending works again
    with cc.ChunkWriter.open_append(path) as w2:
        w2.append(b"k2", {"c": 1, "i": 1})
    with cc.ChunkReader.open(path) as r:
        assert sorted(e.resource_id for e in r.scan()) == [b"k", b"k2"]


def test_readers_not_blocked_by_writer_lock(tmp_path):
    pytest.importorskip("fcntl")
    path = tmp_path / "c.coldcrate"
    with cc.ChunkWriter.create(path, small_schema()) as w:
        off = w.append(b"k", {"c": 5, "i": 6}).offset
        w.flush()
        # the writer's exclusive lock must not block readers
        with cc.ChunkReader.open(path) as r:
            assert r.read_at(off).fields["c"] == 5


def test_manifest_free_recovery_at_scale(tmp_path):
    """Rebuild every (rid, offset) by scanning all chunks — the no-manifest path."""
    manifest = _build(tmp_path)
    expected = {(p, off) for p, off, _, _ in manifest}
    rebuilt = set()
    for path in sorted({m[0] for m in manifest}):
        with cc.ChunkReader.open(path) as r:
            for e in r.scan():
                rebuilt.add((path, e.offset))
    assert rebuilt == expected
