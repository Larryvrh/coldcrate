"""Durability commit-marker semantics, crash recovery, and corruption scan."""

from __future__ import annotations

import os

import pytest

import coldcrate as cc
from coldcrate import format as fmt


def schema():
    return cc.Schema(fields=[cc.Field("v", "u32"), cc.Field("blob", "bytes")])


def _write_n(path, n, *, flush=True):
    w = cc.ChunkWriter.create(path, schema())
    offs = [w.append(f"k{i}".encode(), {"v": i, "blob": b"x" * 20}).offset for i in range(n)]
    if flush:
        w.close()
    else:
        # simulate a crash: drop the writer without flushing the header.
        w._file.flush()
        os.fsync(w._file.fileno())
        w._file.close()
        w._closed = True
    return offs


def test_clean_header_is_trusted(tmp_path):
    path = tmp_path / "c.coldcrate"
    _write_n(path, 10)
    with cc.ChunkReader.open(path) as r:
        assert r.header.entry_count == 10
        assert r.header.tail_offset == os.path.getsize(path)


def test_dirty_header_reads_as_none(tmp_path):
    path = tmp_path / "d.coldcrate"
    _write_n(path, 10, flush=False)  # entries on disk, header counters stale
    with cc.ChunkReader.open(path) as r:
        # commit marker (tail_offset) != file size -> both unknown, never stale-but-wrong
        assert r.header.entry_count is None
        assert r.header.tail_offset is None
        # but the data is fully scannable regardless of the header cache
        assert len(list(r.scan())) == 10


def test_repair_recovers_dirty_chunk(tmp_path):
    path = tmp_path / "r.coldcrate"
    _write_n(path, 10, flush=False)
    res = cc.repair(path)
    assert res.entry_count == 10
    assert res.truncated_bytes == 0
    with cc.ChunkReader.open(path) as r:
        assert r.header.entry_count == 10
        assert r.header.tail_offset == os.path.getsize(path)


def test_repair_truncates_trailing_partial(tmp_path):
    path = tmp_path / "p.coldcrate"
    _write_n(path, 5)
    size = os.path.getsize(path)
    # append a half-written entry (garbage) past the clean end
    with open(path, "r+b") as f:
        f.seek(size)
        f.write(fmt.ENTRY_MAGIC_BYTES + b"\x10\x00" + b"\x00" * 30)  # looks startish, truncated
    res = cc.repair(path)
    assert res.entry_count == 5
    assert res.truncated_bytes > 0
    assert os.path.getsize(path) == size
    with cc.ChunkReader.open(path) as r:
        assert r.header.entry_count == 5


def test_open_append_refuses_dirty(tmp_path):
    path = tmp_path / "a.coldcrate"
    _write_n(path, 3, flush=False)
    with pytest.raises(cc.InvalidChunkError):
        cc.ChunkWriter.open_append(path)
    cc.repair(path)
    with cc.ChunkWriter.open_append(path) as w:  # now clean
        assert w.entry_count == 3


def test_scan_recovers_past_corruption(tmp_path):
    path = tmp_path / "x.coldcrate"
    offs = _write_n(path, 6)
    # corrupt one byte inside entry #2's payload region
    target = offs[2] + fmt.PREAMBLE_SIZE + 3  # inside resource_id/payload
    with open(path, "r+b") as f:
        f.seek(target)
        orig = f.read(1)
        f.seek(target)
        f.write(bytes([orig[0] ^ 0xFF]))
    with cc.ChunkReader.open(path) as r:
        # verify=True resyncs past the corrupt entry; the other 5 survive
        recovered = list(r.scan())
        assert len(recovered) == 5
        assert offs[2] not in [e.offset for e in recovered]
        assert all(e.checksum_ok for e in recovered)


def test_read_at_reports_bad_checksum(tmp_path):
    path = tmp_path / "b.coldcrate"
    offs = _write_n(path, 3)
    target = offs[1] + fmt.PREAMBLE_SIZE + 2
    with open(path, "r+b") as f:
        f.seek(target)
        b = f.read(1)
        f.seek(target)
        f.write(bytes([b[0] ^ 0xFF]))
    with cc.ChunkReader.open(path) as r:
        e = r.read_at(offs[1])
        # read_at does not resync; it reports the mismatch rather than raising
        assert e.checksum_ok is False


def test_not_a_coldcrate_file(tmp_path):
    path = tmp_path / "junk.bin"
    path.write_bytes(b"not a coldcrate file" + b"\x00" * 200)
    with pytest.raises(cc.InvalidChunkError):
        cc.ChunkReader.open(path)
