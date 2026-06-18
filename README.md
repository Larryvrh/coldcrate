# ColdCrate

A row-wise, **self-describing**, single-file **cold-storage** format for Python.

A *chunk* is an append-only stream: a fixed header, an embedded JSON schema that
fully describes every row, then a sequence of length-prefixed entries. Payloads
can be **per-entry compressed** (LZ4 / Zstd) and **encrypted** (AES-256-XTS,
derived from a passphrase). It is designed for datasets where each unit is a
structured row plus a heavy blob — images, embeddings, documents — that you want
to archive once and sample / read back by offset later.

ColdCrate deliberately does **not** include an index. Fast lookup is the
caller's job: keep an external manifest of `(resource_id, offset, …)` built from
the `AppendResult` of each append (or rebuilt by a full `scan()`). Without a
manifest the `resource_id` carries no semantics, so an index inside the file
would be redundant; with one, the offset already lives in the manifest. The
format stays a clean byte container.

## Install

```bash
pip install coldcrate            # core (xxhash checksums only)
pip install coldcrate[zstd]      # + Zstd compression
pip install coldcrate[lz4]       # + LZ4 compression
pip install coldcrate[crypto]    # + AES-256-XTS encryption
pip install coldcrate[all]       # everything
```

Compression and encryption backends are optional and imported lazily; using one
that isn't installed raises a clear error.

Compression effort is tunable via `compression_level` on `create()` (zstd
~1..22, lz4 HC level; `None` = backend default). It is a writer-side speed/ratio
choice and is not stored — readers never need it:

```python
cc.ChunkWriter.create("data.coldcrate", schema, compression="zstd", compression_level=19)
```

## Quick start

```python
import coldcrate as cc

schema = cc.Schema(
    description="image dataset",
    fields=[
        cc.Field("source",     "utf8", description="origin URL"),
        cc.Field("category",   "utf8"),
        cc.Field("dimensions", cc.Struct([
            cc.Field("width",  "u32"),
            cc.Field("height", "u32"),
        ])),
        cc.Field("tags",       cc.VarArray("utf8")),
        cc.Field("embedding",  cc.FixedArray("f32", 768), nullable=True),
        cc.Field("image_data", "bytes"),
    ],
)

# write
manifest = []
with cc.ChunkWriter.create("images.coldcrate", schema, compression="zstd") as w:
    r = w.append(b"img-001", {
        "source": "http://example.com/a.jpg",
        "category": "cat",
        "dimensions": {"width": 800, "height": 600},
        "tags": ["cute", "outdoor"],
        "embedding": None,
        "image_data": jpeg_bytes,
    })
    manifest.append((b"img-001", r.offset))

# random read via the manifest offset
with cc.ChunkReader.open("images.coldcrate") as r:
    entry = r.read_at(manifest[0][1])
    print(entry.fields["category"], entry.checksum_ok)

    # or sweep everything
    for entry in r.scan():
        ...
```

### Encryption

The passphrase is the only secret you supply. A random salt and scrypt
parameters are stored in the header, so the file describes how to re-derive its
own key.

```python
with cc.ChunkWriter.create(
    "secret.coldcrate", schema,
    compression="zstd", encryption="aes-256-xts", passphrase="correct horse",
) as w:
    w.append(b"k", {...})

with cc.ChunkReader.open("secret.coldcrate", passphrase="correct horse") as r:
    entry = r.read_at(off)            # decrypted transparently
```

When a chunk is encrypted, its **schema is encrypted too** — field names and
types are as sensitive as the values. Opening **without** the passphrase still
works for header inspection, `resource_id`, integrity checks, and `scan_raw()`
(stored bytes); the schema (`reader.schema` is `None`) and decoded fields need
the key. A wrong passphrase is rejected at `open()` time, because the schema
fails to decrypt.

For cold storage, consider raising the scrypt cost so offline passphrase
guessing is proportionally more expensive — the default `(log2n, r, p) =
(15, 8, 1)` is the interactive-login default, and key derivation happens rarely
for archival data:

```python
cc.ChunkWriter.create(
    path, schema, encryption="aes-256-xts", passphrase=pw, kdf=(18, 8, 1),
)
```

> **Threat model:** AES-256-XTS provides confidentiality, not authentication
> (the payload length is preserved, leaving nowhere to store a MAC). The XXH64
> checksum detects *corruption*, not *tampering*. If your threat model includes
> active modification, layer an HMAC or signature over the chunk yourself.

## Type system

Primitives: `u8 u16 u32 u64 i8 i16 i32 i64 f32 f64 bool bytes utf8 uuid timestamp`
(`timestamp` is Unix microseconds, an `i64`). Composites nest arbitrarily:

| Python helper | meaning |
| --- | --- |
| `Struct([Field(...), ...])` | nested record (a `dict` value) |
| `FixedArray(elem, n)` | fixed-length array (a `list` of `n`) |
| `VarArray(elem)` | variable-length array (a `list`) |

Any `Field` may be `nullable=True` (value `None`, or omit the key).

Validation is strict: out-of-range integers, wrong Python types, missing
non-nullable fields, and unknown field names all raise `SchemaError` rather than
being silently coerced. Nesting is capped at 64 levels and the embedded schema
block at 8 MiB on read, so a pathological or hostile schema (e.g. from an
untrusted chunk) raises a clean `SchemaError`/`InvalidChunkError` instead of
exhausting the stack.

## Deletion (tombstones)

The format is append-only, so deletion is logical. `append_tombstone(rid)` writes
a marker (the tombstone flag, an empty payload) for a `resource_id`; a reader
returns it as an `Entry` with `tombstone is True` and `fields is None`. Resolving
deletions is caller logic, like `resource_id` uniqueness — the usual rule is "the
latest entry per `resource_id` wins, and a tombstone means it is deleted":

```python
w.append(b"img-001", {...})
w.append_tombstone(b"img-001")   # later marker logically deletes img-001

# rebuild live state from a scan
live = {}
for e in r.scan():
    if e.tombstone:
        live.pop(e.resource_id, None)
    else:
        live[e.resource_id] = e.offset
```

## Durability and recovery

`append()` writes the entry and nothing else. The header's `entry_count` /
`tail_offset` counters are committed on `flush()` / `close()`; `flush(sync=True)`
adds `fsync`. `tail_offset` is written last and acts as a commit marker:

- A reader trusts the cached counters **only** if `tail_offset == file size`.
  Otherwise `header.entry_count` and `header.tail_offset` read as `None` —
  never a misleading stale value.
- After a crash, `coldcrate.repair(path)` scans the longest valid contiguous run
  of entries (validated by checksum, no passphrase needed), truncates any
  trailing partial bytes, and rewrites the counters. `ChunkWriter.open()` refuses
  to append to a dirty chunk until you do this.

## Concurrency

One chunk has a single writer: `create()`/`open()` take a best-effort
advisory exclusive lock (`fcntl.flock` where available), so a second writer fails
fast with a `ColdCrateError` instead of interleaving and corrupting the file.
`create()` is also an exclusive create (a second `create` raises
`FileExistsError`). Readers take no lock — many `ChunkReader`s (and threads
sharing one) can read concurrently, including while a writer appends. Parallelism
across chunks is unrestricted: each chunk is an independent file.

## Performance and scale

ColdCrate is streaming: one entry is in memory at a time for both writing and
scanning, so memory stays flat regardless of chunk or dataset size, and a single
chunk can far exceed RAM. Horizontal throughput comes from sharding a dataset
across many chunks and writing them in parallel processes — each chunk is an
independent file.

Indicative single-core throughput (20k × 8 KiB random-payload entries, on a
developer host — your numbers depend on data and hardware):

| pipeline | write | scan | random `read_at` |
| --- | --- | --- | --- |
| plain | ~1.0 GiB/s | ~1.5 GiB/s | ~145k ops/s |
| + zstd | ~480 MiB/s | ~1.2 GiB/s | ~120k ops/s |
| + AES-256-XTS | ~350 MiB/s | ~430 MiB/s | ~34k ops/s |

Encryption is the dominant per-entry cost: a fresh per-unit key + cipher per
16 MiB XTS unit, so one setup per entry for payloads up to 16 MiB and a handful
for larger blobs. Since chunks are independent, aggregate write throughput
scales with cores: on a 22-core host, 8 parallel encrypted + zstd writers reach
~1.4 GiB/s aggregate versus ~250 MiB/s for one. For multi-TB datasets, shard
across chunks and run roughly one writer per core (or per machine).

A single entry is processed wholly in memory, so a very large payload (hundreds
of MB to GB) transiently uses a few times its size in RAM during
compress/encrypt and decode — ensure headroom for GB-scale blobs. A single
variable-length field (`bytes`/`utf8`) is capped at ~4 GiB by its u32 length
prefix; split anything larger across entries.

Keyless `scan_raw()` (integrity patrol) runs at ~320k entries/s regardless of
compression/encryption, so a whole archive can be checksum-verified without keys.

Each open `ChunkReader` holds one file descriptor and one mmap — both cheap, so
pooling thousands of open readers is fine. The only ceilings are configurable
limits, not real overhead: the `ulimit -n` soft limit (often 1024 by default —
raise it if you exceed it) and, for mmaps, Linux `vm.max_map_count` (~65k). mmap
residency is reclaimable page cache, not retained RAM. For **encrypted** chunks,
keep readers open: `open()` runs scrypt (tens of ms at the default cost, more if
you raised `log2n`), which dwarfs any fd concern — reusing a reader across reads
matters far more than closing it. `read_at` is stateless and positional, so one
reader can be shared across threads. Closing as you go only helps for a one-pass
sweep over tens of thousands of chunks where you'd rather not raise `ulimit`.

Measure on your own hardware:

```bash
python benchmarks/bench.py                          # compression x encryption matrix
python benchmarks/bench.py --codec                  # pure encode/decode throughput
python benchmarks/bench.py --parallel-chunks 16     # multi-process scaling
python benchmarks/bench.py --stress --target-gb 10  # sustained large write
python benchmarks/gil_scaling_probe.py              # why encryption isn't threaded
```

## License

MIT.
