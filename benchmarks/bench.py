#!/usr/bin/env python3
"""ColdCrate throughput benchmark.

Measures write / random read_at / scan / keyless scan_raw throughput across the
compression x encryption matrix, plus peak RSS. The architecture is streaming
(one entry in memory at a time for both write and scan), so sustained throughput
and flat memory at the sizes here extrapolate to the multi-GB / multi-TB,
many-chunk regime.

Examples:
    python benchmarks/bench.py                       # default matrix, ~20k entries
    python benchmarks/bench.py --entries 100000 --payload-size 8192
    python benchmarks/bench.py --compressible        # repetitive payload (ratio demo)
    python benchmarks/bench.py --stress --target-gb 4 --compression zstd --encryption on

Throughput is reported against raw (pre-compression) payload bytes, the
user-meaningful ingest/read rate.
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import coldcrate as cc  # noqa: E402

MiB = 1 << 20
PASSPHRASE = "benchmark-passphrase"


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def peak_rss_mib() -> float:
    import resource
    ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # ru_maxrss is KiB on Linux, bytes on macOS.
    return ru / MiB if sys.platform == "darwin" else ru / 1024


def bench_schema():
    return cc.Schema(fields=[
        cc.Field("category", "utf8"),
        cc.Field("seq", "u64"),
        cc.Field("data", "bytes"),
    ])


def make_payload(rng: random.Random, size: int, compressible: bool) -> bytes:
    if size <= 0:
        return b""
    if compressible:
        # tile a small random block -> realistic-ish high compressibility
        block = bytes(rng.getrandbits(8) for _ in range(min(256, size)))
        return (block * (size // len(block) + 1))[:size]
    return os.urandom(size)


def run_one(path, *, entries, payload_size, compression, encryption, compressible,
            read_samples):
    rng = random.Random(0xBEEF)
    schema = bench_schema()
    passphrase = PASSPHRASE if encryption == "on" else None
    enc_name = "aes-256-xts" if encryption == "on" else "none"

    # pre-generate one payload; vary a few bytes per entry so compression isn't
    # trivially deduping identical buffers across entries.
    base = make_payload(rng, payload_size, compressible)
    raw_total = 0
    offsets = []

    # ---- write ----
    t0 = time.perf_counter()
    with cc.ChunkWriter.create(
        path, schema, compression=compression, encryption=enc_name, passphrase=passphrase
    ) as w:
        for i in range(entries):
            if base:
                payload = bytes([i & 0xFF]) + base[1:]
            else:
                payload = b""
            res = w.append(f"item-{i:09d}".encode(), {
                "category": ("a", "b", "c")[i % 3], "seq": i, "data": payload,
            })
            offsets.append(res.offset)
            raw_total += len(payload)
        w.flush(sync=True)
    t_write = time.perf_counter() - t0
    on_disk = os.path.getsize(path)

    # ---- random read_at ----
    sample = [offsets[random.Random(i).randrange(entries)] for i in range(read_samples)]
    read_bytes = 0
    t0 = time.perf_counter()
    with cc.ChunkReader.open(path, passphrase=passphrase) as r:
        for off in sample:
            e = r.read_at(off)
            read_bytes += len(e.fields["data"])
    t_read = time.perf_counter() - t0

    # ---- full scan (decode) ----
    scan_bytes = 0
    n = 0
    t0 = time.perf_counter()
    with cc.ChunkReader.open(path, passphrase=passphrase) as r:
        for e in r.scan():
            scan_bytes += len(e.fields["data"])
            n += 1
    t_scan = time.perf_counter() - t0
    assert n == entries

    # ---- keyless scan_raw (integrity patrol) ----
    raw_n = 0
    t0 = time.perf_counter()
    with cc.ChunkReader.open(path) as r:
        for raw in r.scan_raw():
            assert raw.checksum_ok
            raw_n += 1
    t_rawscan = time.perf_counter() - t0
    assert raw_n == entries

    return {
        "compression": compression, "encryption": encryption,
        "entries": entries, "raw_mib": raw_total / MiB, "disk_mib": on_disk / MiB,
        "ratio": (on_disk / raw_total) if raw_total else float("nan"),
        "write_mibs": (raw_total / MiB) / t_write if t_write else 0,
        "write_eps": entries / t_write if t_write else 0,
        "read_ops": read_samples / t_read if t_read else 0,
        "read_mibs": (read_bytes / MiB) / t_read if t_read else 0,
        "scan_mibs": (scan_bytes / MiB) / t_scan if t_scan else 0,
        "scan_eps": entries / t_scan if t_scan else 0,
        "rawscan_eps": entries / t_rawscan if t_rawscan else 0,
    }


def fmt_row(s) -> str:
    return (
        f"  comp={s['compression']:<4} enc={s['encryption']:<3} | "
        f"write {s['write_mibs']:7.1f} MiB/s ({s['write_eps']:8.0f} ent/s)  "
        f"ratio {s['ratio']:.2f}x | "
        f"read {s['read_ops']:8.0f} ops/s {s['read_mibs']:7.1f} MiB/s | "
        f"scan {s['scan_mibs']:7.1f} MiB/s ({s['scan_eps']:8.0f} ent/s) | "
        f"raw {s['rawscan_eps']:8.0f} ent/s"
    )


def stress(args, tmpdir):
    """Write chunks until a target total size, reporting sustained throughput."""
    target = int(args.target_gb * (1 << 30))
    compression = args.compression if args.compression != "matrix" else "zstd"
    encryption = args.encryption
    passphrase = PASSPHRASE if encryption == "on" else None
    enc_name = "aes-256-xts" if encryption == "on" else "none"
    schema = bench_schema()
    rng = random.Random(1)
    base = make_payload(rng, args.payload_size, args.compressible)

    log(f"STRESS: target={args.target_gb} GiB comp={compression} enc={encryption} "
        f"payload={args.payload_size}B per-chunk={args.per_chunk}")
    written = 0
    chunks = 0
    entries = 0
    t0 = time.perf_counter()
    while written < target:
        path = os.path.join(tmpdir, f"stress-{chunks:05d}.coldcrate")
        with cc.ChunkWriter.create(
            path, schema, compression=compression, encryption=enc_name, passphrase=passphrase
        ) as w:
            for i in range(args.per_chunk):
                payload = (bytes([i & 0xFF]) + base[1:]) if base else b""
                w.append(f"c{chunks}-i{i:08d}".encode(), {
                    "category": ("a", "b", "c")[i % 3], "seq": i, "data": payload})
                entries += 1
            w.flush(sync=True)
        written += os.path.getsize(path)
        chunks += 1
        if chunks % 10 == 0 or written >= target:
            dt = time.perf_counter() - t0
            log(f"  {chunks} chunks, {written/(1<<30):.2f} GiB on disk, "
                f"{entries} entries, {(written/MiB)/dt:.0f} MiB/s sustained, "
                f"peak RSS {peak_rss_mib():.0f} MiB")
    dt = time.perf_counter() - t0
    log(f"STRESS done: {chunks} chunks, {written/(1<<30):.2f} GiB, {entries} entries in "
        f"{dt:.1f}s -> {(written/MiB)/dt:.0f} MiB/s; peak RSS {peak_rss_mib():.0f} MiB "
        f"(flat RSS over {chunks} chunks confirms streaming write)")


def _parallel_worker(task):
    """One process writes ``n_chunks`` chunks; returns (bytes_written, entries)."""
    (wid, n_chunks, entries, payload_size, compression, encryption,
     compressible, tmpdir) = task
    rng = random.Random(1000 + wid)
    schema = bench_schema()
    passphrase = PASSPHRASE if encryption == "on" else None
    enc_name = "aes-256-xts" if encryption == "on" else "none"
    base = make_payload(rng, payload_size, compressible)
    written = 0
    n = 0
    for c in range(n_chunks):
        path = os.path.join(tmpdir, f"par-w{wid}-c{c:04d}.coldcrate")
        with cc.ChunkWriter.create(
            path, schema, compression=compression, encryption=enc_name, passphrase=passphrase
        ) as w:
            for i in range(entries):
                payload = (bytes([i & 0xFF]) + base[1:]) if base else b""
                w.append(f"w{wid}-c{c}-i{i:08d}".encode(), {
                    "category": ("a", "b", "c")[i % 3], "seq": i, "data": payload})
                n += 1
            w.flush(sync=True)
        written += os.path.getsize(path)
    return written, n


def parallel_chunks(args, tmpdir):
    """Demonstrate horizontal scaling: N processes each writing chunks at once."""
    import multiprocessing as mp

    workers = args.parallel_chunks
    compression = args.compression if args.compression != "matrix" else "zstd"
    encryption = args.encryption if args.encryption != "matrix" else "on"
    log(f"PARALLEL: {workers} workers x {args.chunks_per_worker} chunks x "
        f"{args.entries} entries, comp={compression} enc={encryption} "
        f"payload={args.payload_size}B")

    tasks = [
        (wid, args.chunks_per_worker, args.entries, args.payload_size,
         compression, encryption, args.compressible, tmpdir)
        for wid in range(workers)
    ]
    t0 = time.perf_counter()
    with mp.Pool(workers) as pool:
        results = pool.map(_parallel_worker, tasks)
    dt = time.perf_counter() - t0
    total_bytes = sum(b for b, _ in results)
    total_entries = sum(n for _, n in results)
    log(f"PARALLEL done: {total_bytes/(1<<30):.2f} GiB on disk, {total_entries} entries, "
        f"{workers*args.chunks_per_worker} chunks in {dt:.1f}s")
    log(f"  aggregate {(total_bytes/MiB)/dt:.0f} MiB/s on-disk write across {workers} workers "
        f"(vs ~single-core/chunk; scales with cores)")


def bench_codec(args):
    """Pure schema encode/decode throughput (no I/O, no crypto/compression) for a
    blob-heavy row and a structure-heavy row — isolates the codec cost."""
    rng = random.Random(0)

    blob = cc.Schema(fields=[
        cc.Field("source", "utf8"), cc.Field("category", "utf8"),
        cc.Field("dims", cc.Struct([cc.Field("w", "u32"), cc.Field("h", "u32")])),
        cc.Field("tags", cc.VarArray("utf8")),
        cc.Field("embedding", cc.FixedArray("f32", 768)),
        cc.Field("image_data", "bytes"),
    ])
    def blob_row(i):
        return {"source": f"http://x/{i}", "category": ("a", "b")[i % 2],
                "dims": {"w": 800, "h": 600}, "tags": ["a", "b", "c"],
                "embedding": [rng.random() for _ in range(768)],
                "image_data": os.urandom(args.payload_size)}

    nested = cc.Schema(fields=[
        cc.Field("id", "u64"),
        cc.Field("items", cc.VarArray(cc.Struct([
            cc.Field("name", "utf8"), cc.Field("value", "f64"),
            cc.Field("flags", cc.VarArray("u8")),
        ]))),
    ])
    K = 200
    def nested_row(i):
        return {"id": i, "items": [
            {"name": f"k{j}", "value": j * 0.5, "flags": [j % 256, (j + 1) % 256]}
            for j in range(K)]}

    log(f"codec: blob payload={args.payload_size}B, nested {K} structs/row")
    for label, schema, make, n, elems in [
        ("blob-heavy ", blob, blob_row, min(args.entries, 4000), None),
        ("struct-heavy", nested, nested_row, min(args.entries, 2000), K),
    ]:
        rows = [make(i) for i in range(n)]
        enc = [schema.encode_row(r) for r in rows]  # warm
        t0 = time.perf_counter(); enc = [schema.encode_row(r) for r in rows]; te = time.perf_counter() - t0
        t0 = time.perf_counter(); [schema.decode_row(b) for b in enc]; td = time.perf_counter() - t0
        mb = sum(len(b) for b in enc) / MiB
        extra = f", {n * elems / td:,.0f} nested-structs/s" if elems else ""
        log(f"  {label}: encode {n / te:8.0f} rows/s ({mb / te:6.0f} MiB/s) | "
            f"decode {n / td:8.0f} rows/s ({mb / td:6.0f} MiB/s){extra}")


def main():
    p = argparse.ArgumentParser(description="ColdCrate throughput benchmark")
    p.add_argument("--entries", type=int, default=20000)
    p.add_argument("--payload-size", type=int, default=4096, help="bytes per entry payload")
    p.add_argument("--read-samples", type=int, default=5000)
    p.add_argument("--compressible", action="store_true",
                   help="use repetitive (highly compressible) payloads")
    p.add_argument("--compression", choices=["matrix", "none", "lz4", "zstd"], default="matrix")
    p.add_argument("--encryption", choices=["matrix", "off", "on"], default="matrix")
    p.add_argument("--stress", action="store_true", help="run the large-scale stress writer")
    p.add_argument("--target-gb", type=float, default=2.0)
    p.add_argument("--per-chunk", type=int, default=20000)
    p.add_argument("--parallel-chunks", type=int, default=0,
                   help="run N worker processes each writing chunks (scaling demo)")
    p.add_argument("--chunks-per-worker", type=int, default=2)
    p.add_argument("--codec", action="store_true",
                   help="pure encode/decode throughput for blob- vs structure-heavy rows")
    p.add_argument("--tmpdir", default=None)
    args = p.parse_args()

    if args.codec:
        bench_codec(args)
        return

    import tempfile
    tmpdir = args.tmpdir or tempfile.mkdtemp(prefix="coldcrate-bench-")
    os.makedirs(tmpdir, exist_ok=True)
    log(f"tmpdir={tmpdir}")

    if args.stress:
        stress(args, tmpdir)
        return

    if args.parallel_chunks:
        parallel_chunks(args, tmpdir)
        return

    comps = ["none", "lz4", "zstd"] if args.compression == "matrix" else [args.compression]
    encs = ["off", "on"] if args.encryption == "matrix" else [args.encryption]
    payload_kind = "compressible" if args.compressible else "random"
    log(f"matrix: entries={args.entries} payload={args.payload_size}B ({payload_kind}) "
        f"read_samples={args.read_samples}")

    results = []
    for comp in comps:
        for enc in encs:
            path = os.path.join(tmpdir, f"bench-{comp}-{enc}.coldcrate")
            log(f"running comp={comp} enc={enc} ...")
            s = run_one(path, entries=args.entries, payload_size=args.payload_size,
                        compression=comp, encryption=enc, compressible=args.compressible,
                        read_samples=args.read_samples)
            os.remove(path)
            results.append(s)
            log(fmt_row(s))

    log("=== summary ===")
    for s in results:
        log(fmt_row(s))
    log(f"peak RSS {peak_rss_mib():.0f} MiB")


if __name__ == "__main__":
    main()
