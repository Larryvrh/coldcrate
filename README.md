<p align="center">
  <img src="https://raw.githubusercontent.com/Larryvrh/coldcrate/main/assets/logo.png" alt="ColdCrate" width="520">
</p>

<p align="center">
  <b>A row-wise, self-describing, single-file format for cold storage.</b><br>
  Structured rows + heavy blobs, archived once and read back by offset — with built-in compression and encryption.
</p>

<p align="center">
  <a href="https://pypi.org/project/coldcrate/"><img alt="PyPI" src="https://img.shields.io/pypi/v/coldcrate?color=2b7bba"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.9%2B-2b7bba">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-2b7bba"></a>
  <img alt="Format" src="https://img.shields.io/badge/format-v1-2b7bba">
  <img alt="Dependencies" src="https://img.shields.io/badge/core%20deps-xxhash-2b7bba">
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a>
</p>

---

## What is ColdCrate?

ColdCrate is a file **format** (and a small, dependency-light Python library) for archiving datasets where each record is a **structured row plus a heavy blob** — think images with metadata, embeddings, documents, model shards.

A *chunk* is a single file: a small header, an **embedded JSON schema** that fully describes every row, then an **append-only** stream of length-prefixed entries. Each entry's payload can be **compressed** (LZ4 / Zstd) and **encrypted** (AES-256-XTS, derived from a passphrase) independently.

```
┌──────────────┬───────────────┬──────── append-only ────────────────┐
│  Header 128B │  JSON schema  │  entry · entry · entry · entry · …   │
└──────────────┴───────────────┴──────────────────────────────────────┘
                  ▲ travels with the data — the file explains itself
```

It deliberately ships **no built-in index**. Fast lookup is the caller's job via an external manifest of `(resource_id, offset)` — so the format stays a clean, predictable byte container.

## Why ColdCrate?

- 📦 **Self-describing.** The schema lives in the file. Hand someone a chunk and they can read every field name, type, and description — no side-channel docs. `scan()` can fully rebuild a lost manifest.
- 🧬 **Real types, real nesting.** `u8…u64 / i8…i64 / f32 / f64 / bool / bytes / utf8 / uuid / timestamp`, plus fixed/variable arrays and nested structs, arbitrarily composed.
- 🗜️ **Compression built in.** Per-entry LZ4 or Zstd with a tunable level; skip it per-entry for already-compressed blobs.
- 🔐 **Encryption built in.** AES-256-XTS keyed from a passphrase (random salt + scrypt in the header). The schema is encrypted too, so field names don't leak. Wrong passphrase fails fast at `open()`.
- ➕ **Append-only, no seal.** Keep appending anytime; a crash never corrupts prior entries. Checksummed `scan()` recovers what's valid; `repair()` truncates trailing garbage.
- 🧊 **Built for scale.** Streaming write/read (flat memory regardless of chunk size), 8-byte aligned for `mmap`, and embarrassingly parallel across chunks — multi-GB chunks, thousands of them, are the design target.
- 🪶 **Light.** Core install pulls in only `xxhash`. Compression and crypto backends are optional extras, imported lazily.
- 🔎 **Fully typed.** Ships `py.typed` (PEP 561) and is mypy-strict clean, so your type checker sees every signature.

## Install

```bash
pip install coldcrate            # core (xxhash checksums only)
pip install coldcrate[zstd]      # + Zstd compression
pip install coldcrate[lz4]       # + LZ4 compression
pip install coldcrate[crypto]    # + AES-256-XTS encryption
pip install coldcrate[all]       # everything
```

Backends are imported lazily; using one you didn't install raises a clear `CompressionError` / `EncryptionError`.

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

# --- write ---
manifest = []
with cc.ChunkWriter.create("images.coldcrate", schema, compression="zstd") as w:
    res = w.append(b"img-001", {
        "source": "http://example.com/a.jpg",
        "category": "cat",
        "dimensions": {"width": 800, "height": 600},
        "tags": ["cute", "outdoor"],
        "embedding": None,
        "image_data": jpeg_bytes,
    })
    manifest.append((b"img-001", res.offset))   # remember where it landed

# --- read by offset (manifest-driven) ---
with cc.ChunkReader.open("images.coldcrate") as r:
    entry = r.read_at(manifest[0][1])
    print(entry.fields["category"], entry.checksum_ok)

    # or sweep everything in order
    for entry in r.scan():
        ...
```

A **row is a `dict`** matching the schema: nested structs are nested dicts, arrays are lists. Validation is strict — out-of-range ints, wrong types, missing non-nullable fields, and unknown keys all raise `SchemaError` instead of being silently coerced.

## When to use it — and when not to

**Reach for ColdCrate when:**

- You archive many structured records, each with a sizable blob, and read them back **by offset** (or by full scan) rather than by ad-hoc query.
- You want **one self-contained file** that explains itself, optionally compressed and encrypted, with no database to run.
- Your access pattern is **write-mostly-once, read-occasionally** — cold storage, dataset shipping, ML training shards.

**Look elsewhere when:**

| You need… | Use instead |
| --- | --- |
| Ad-hoc queries / secondary indexes | SQLite, DuckDB, a real DB |
| Columnar analytics over wide tables | Parquet / Arrow |
| In-place random update or delete | a mutable store (ColdCrate is append-only) |
| Authentication against active tampering, out of the box | add an HMAC/signature yourself (XTS has no MAC — see [Encryption](#encryption)) |
| Reading one sub-field without touching the rest | — reads decode the **whole** row eagerly |
| A non-Python reader today | — only the Python implementation exists (the format is simple, though) |

## Core concepts

- **Chunk** — one file. Created once with a fixed header + schema, then appended to.
- **Schema** — the row definition, embedded as JSON. One schema per chunk; every entry conforms to it.
- **resource_id** — an opaque per-entry handle (1–512 bytes) used to reference entries from a manifest. Plaintext in a plain chunk; **encrypted** (alongside the schema and payload) in an encrypted chunk, so a sensitive id doesn't leak.
- **Manifest** — *your* external index: typically `(resource_id, chunk_path, offset, …)` rows you collect from each `append()`. ColdCrate has no built-in index because without a manifest a `resource_id` has no meaning to look up, and with one the offset already lives there. A full `scan()` rebuilds it.

## What's stored vs what you supply

A chunk is self-describing: the algorithms and parameters needed to read it are written into the header and schema, so there's no way to mis-specify them on open and silently corrupt a read.

| set at `create()` | stored in the chunk? | needed at read time? |
| --- | --- | --- |
| `schema` | ✅ embedded JSON | no — read from the file |
| `compression` algorithm | ✅ header | no |
| `encryption` algorithm | ✅ header | no |
| `kdf` params + random salt | ✅ header | no |
| `chunk_id`, `created_at` | ✅ header | no |
| `compression_level` | ❌ writer-side only | never — decompression doesn't need it |
| `passphrase` | ❌ it's the secret | **yes**, for encrypted chunks |

So the **only** thing you pass to `ChunkReader.open()` is the `passphrase`, and only for encrypted chunks. You can't "mismatch" the compression/encryption algorithm, level, or KDF — they come from the file, not from you. A **wrong passphrase fails fast at `open()`** (the encrypted schema won't decrypt), never a silent garbage read.

## Guide

### Schema & types

Primitives are strings; composites are helper objects, nesting arbitrarily.

| Type | Python value |
| --- | --- |
| `u8 u16 u32 u64 i8 i16 i32 i64` | `int` (range-checked) |
| `f32 f64` | `float` |
| `bool` | `bool` (strict — not `0/1`) |
| `bytes` | `bytes` / `bytearray` / `memoryview` |
| `utf8` | `str` |
| `uuid` | `uuid.UUID` (or 16 bytes) |
| `timestamp` | `int` — Unix microseconds (no timezone magic) |
| `Struct([Field, …])` | nested `dict` |
| `FixedArray(elem, n)` | `list` of exactly `n` |
| `VarArray(elem)` | `list` of any length |

Any `Field` can be `nullable=True` (value `None`, or omit the key). Nesting is capped at 64 levels and the embedded schema at 8 MiB on read, so a pathological or hostile schema raises a clean error instead of exhausting the stack. A single variable-length field (`bytes`/`utf8`/array) is bounded by a u32 length prefix (~4 GiB).

### Compression

Set per chunk; opt out per entry. The level is a writer-side speed/ratio knob and is **not** stored (decompression never needs it).

```python
cc.ChunkWriter.create("c.coldcrate", schema, compression="zstd", compression_level=19)
...
w.append(rid, row, compress=False)   # this blob is already compressed (e.g. JPEG)
```

### Encryption

The **passphrase is the only secret you supply.** A random salt and scrypt parameters are stored in the header, so the file fully describes how to re-derive its own key; the same passphrase yields different ciphertext across chunks.

```python
with cc.ChunkWriter.create(
    "secret.coldcrate", schema,
    compression="zstd", encryption="aes-256-xts", passphrase="correct horse",
    kdf=(18, 8, 1),                  # optional: raise scrypt log2n for cold storage
) as w:
    w.append(b"k", {...})

with cc.ChunkReader.open("secret.coldcrate", passphrase="correct horse") as r:
    entry = r.read_at(off)           # decrypted transparently
```

When a chunk is encrypted, its **schema and `resource_id`s are encrypted too** — names and ids are as sensitive as values, so turning on encryption shouldn't leak them. A keyless `open()` still exposes the header, sizes, integrity checks, and `scan_raw()` (stored bytes), but `reader.schema is None` and both the fields *and* the `resource_id` need the key. A **wrong passphrase fails at `open()`** (the schema won't decrypt). The trade-off: rebuilding a `resource_id`→offset manifest now also needs the key — keyless integrity patrol (counts, offsets, checksums) still works without it.

> **Threat model.** AES-256-XTS provides confidentiality, not authentication (length-preserving → nowhere for a MAC). The XXH64 checksum detects *corruption*, not *tampering* (it's unkeyed). If active modification is in scope, layer an HMAC or signature over the chunk yourself.

### Deletion (tombstones)

Append-only ⇒ deletion is logical. `append_tombstone(rid)` writes a marker (tombstone flag, empty payload); a reader returns it with `tombstone is True` and `fields is None`. Resolution is caller logic, like `resource_id` uniqueness:

```python
w.append(b"img-001", {...})
w.append_tombstone(b"img-001")       # later marker logically deletes it

live = {}
for e in r.scan():
    if e.tombstone:
        live.pop(e.resource_id, None)
    else:
        live[e.resource_id] = e.offset
```

### Durability & recovery

`append()` writes the entry and nothing else. The header's `entry_count` / `tail_offset` counters are committed on `flush()` / `close()`; `flush(sync=True)` adds `fsync`. `tail_offset` is written last as a commit marker: a reader trusts the cached counters **only** if `tail_offset == file size`, otherwise both read as `None` — never a misleading stale value.

After a crash, `coldcrate.repair(path)` scans the longest valid run of entries (checksum-validated, no passphrase needed), truncates trailing partial bytes, and rewrites the counters. `ChunkWriter.open()` refuses to append to a dirty chunk until you do this. A corrupt chunk never crashes the reader: `scan()` resyncs past damage and yields what's valid; any malformed input raises a clean `ColdCrateError`.

### Concurrency

One chunk has a **single writer**: `create()` / `open()` take a best-effort advisory exclusive lock (`fcntl.flock` where available), so a second writer fails fast instead of interleaving. **Readers take no lock** — many `ChunkReader`s (and threads sharing one, since `read_at` is positional) can read concurrently, including while a writer appends. Parallelism across chunks is unrestricted: each chunk is an independent file.

### Performance & scale

ColdCrate is streaming — one entry in memory at a time for both write and scan — so memory stays flat regardless of chunk or dataset size, and a single chunk can far exceed RAM. Indicative single-core throughput on **512 KiB incompressible payloads** (a realistic entry size; already-compressed media — your numbers depend on data and hardware):

| pipeline | write | scan | random `read_at` |
| --- | --- | --- | --- |
| plain | ~2.5 GiB/s | ~3.8 GiB/s | ~4.3 GiB/s |
| + zstd | ~1.7 GiB/s | ~3.3 GiB/s | ~3.5 GiB/s |
| + AES-256-XTS | ~1.0 GiB/s | ~2.0 GiB/s | ~2.1 GiB/s |

It's memory-bandwidth-bound at these sizes. Encryption roughly halves write throughput; the gap is much larger for tiny entries (a few KiB), where the per-entry cipher setup dominates rather than the AES itself — so size your entries accordingly. Because chunks are independent, **aggregate throughput scales with cores** — on a 22-core host, 8 parallel encrypted+zstd writers reach ~3.5 GiB/s vs ~700 MiB/s for one (~5×). For multi-TB datasets, shard across chunks and run roughly one writer per core (or per machine):

```python
from concurrent.futures import ProcessPoolExecutor

def write_shard(task):
    path, rows = task
    with cc.ChunkWriter.create(path, SCHEMA, compression="zstd") as w:
        for rid, row in rows:
            w.append(rid, row)

with ProcessPoolExecutor(max_workers=16) as ex:
    list(ex.map(write_shard, shard_tasks))
```

Measure on your own hardware:

```bash
python benchmarks/bench.py                          # compression × encryption matrix
python benchmarks/bench.py --codec                  # pure encode/decode throughput
python benchmarks/bench.py --parallel-chunks 16     # multi-process scaling
python benchmarks/bench.py --stress --target-gb 10  # sustained large write
python benchmarks/gil_scaling_probe.py              # why encryption isn't threaded
```

## Caveats & gotchas

Things worth knowing before you depend on it:

- **No built-in index.** You must keep a manifest of offsets, or `scan()` to find things. This is by design.
- **No authentication.** XTS protects confidentiality only; the checksum is unkeyed. Layer your own MAC/signature if tampering is a threat.
- **Reads decode the whole row.** There's no lazy/partial field access — fetching one sub-field still materializes the entire entry.
- **Big single payloads use a few × their size in RAM** transiently during compress/encrypt/decode. A single variable-length field caps at ~4 GiB; split larger blobs across entries.
- **Encrypted random access: reuse the reader.** `open()` runs scrypt (tens of ms). Opening per read makes the KDF dominate — keep readers open / pool them.
- **Compression `level` isn't stored**; it only affects the writer. Decompression works regardless.
- **One writer per chunk.** Concurrent writers are blocked where `flock` exists, undefined where it doesn't (e.g. Windows) — keep single-writer discipline yourself there.
- **Pre-1.0 format.** The on-disk layout (`FORMAT_VERSION = 2`) may change before 1.0; no cross-version compatibility guarantee yet. (Readers still accept v1 chunks, whose `resource_id`s were plaintext.)

---

## API reference

```python
import coldcrate as cc          # everything below is re-exported here
```

The package ships `py.typed` (PEP 561) and is fully annotated, so type checkers resolve every signature.

| group | symbols |
| --- | --- |
| **Schema & types** | `Schema` · `Field` · `Struct` · `FixedArray` · `VarArray` |
| **Writing** | `ChunkWriter` · `AppendResult` |
| **Reading** | `ChunkReader` · `Entry` · `RawEntry` |
| **Header & recovery** | `ChunkHeader` · `repair()` · `RepairResult` |
| **Errors** | `ColdCrateError` + 5 subclasses |

<details>
<summary><b>Schema, Field &amp; types</b> — define the shape of a row</summary>

```python
Schema(fields: list[Field], description: str | None = None, version: int = 1)
```

The row definition embedded in a chunk; validated on construction (`SchemaError` on a bad shape, nesting capped at 64 levels).

```python
schema.encode_row(row: dict) -> bytes
schema.decode_row(buf: bytes | bytearray | memoryview) -> dict
schema.to_dict() -> dict
schema.to_json_bytes() -> bytes
Schema.from_dict(d: dict) -> Schema            # classmethod
Schema.from_json_bytes(raw: bytes) -> Schema   # classmethod
```

```python
Field(name: str, type: TypeExpr, nullable: bool = False, description: str | None = None)
Struct(fields: list[Field])
FixedArray(elem: TypeExpr, count: int)         # count >= 1
VarArray(elem: TypeExpr)
```

`type` is a **type string** or a composite. `nullable=True` allows `None` (or omitting the key).

**Type strings** — `u8 u16 u32 u64` · `i8 i16 i32 i64` · `f32 f64` · `bool` · `bytes` · `utf8` · `uuid` · `timestamp`

</details>

<details>
<summary><b>ChunkWriter</b> — create a chunk and append entries</summary>

```python
ChunkWriter.create(
    path: str | os.PathLike,
    schema: Schema,
    *,
    compression: str = "none",              # "none" | "lz4" | "zstd"
    compression_level: int | None = None,   # backend level; writer-side, not stored
    encryption: str = "none",               # "none" | "aes-256-xts"  (needs passphrase)
    passphrase: str | bytes | None = None,  # the only encryption secret
    kdf: tuple[int, int, int] | None = None, # (log2n, r, p), default (15, 8, 1)
    chunk_id: uuid.UUID | None = None,
    created_at: int | None = None,          # Unix microseconds
) -> ChunkWriter
```

Create a new chunk — exclusive create, so an existing path raises `FileExistsError` — and write its header and schema.

```python
ChunkWriter.open(path, *, passphrase=None, compression_level=None) -> ChunkWriter
```

Open an existing chunk to append. Needs `passphrase` if encrypted; raises `InvalidChunkError` on a dirty chunk (run `repair()` first) or `ColdCrateError` if another writer holds the lock.

```python
writer.append(resource_id: bytes, row: dict, *,
              compress: bool | None = None, encrypt: bool | None = None) -> AppendResult
writer.append_tombstone(resource_id: bytes) -> AppendResult
writer.append_many(items: Iterable[tuple[bytes, dict]]) -> list[AppendResult]
writer.flush(*, sync: bool = False) -> None
writer.close(*, sync: bool = False) -> None
```

`append` serialises `row` (validated against the schema), optionally compresses + encrypts, and appends it; `compress`/`encrypt` default to the chunk's settings, pass `False` to skip. Header counters commit on `flush`/`close` (`sync=True` adds `fsync`).

**Properties** — `header` · `schema` · `entry_count` · `tail_offset`

</details>

<details>
<summary><b>ChunkReader</b> — read by offset or scan</summary>

```python
ChunkReader.open(path, *, passphrase=None, mmap=True) -> ChunkReader
```

`passphrase` is needed to decode the fields *and* `resource_id`s of an encrypted chunk; the header, sizes, and `scan_raw` (stored bytes) work without it. `mmap=True` memory-maps for random access.

```python
reader.read_at(offset: int) -> Entry
reader.scan(*, verify: bool = True) -> Iterator[Entry]
reader.scan_raw(*, verify: bool = True) -> Iterator[RawEntry]
reader.close() -> None
```

- **`read_at`** — one entry by absolute offset (from a manifest); integrity is reported via `Entry.checksum_ok`, not raised.
- **`scan`** — every decoded entry in order. `verify=True` resyncs past corruption (recovery); `verify=False` is faster, trusts the framing, and stops at the first anomaly.
- **`scan_raw`** — like `scan`, but yields the **stored** (still compressed/encrypted) payload; needs no passphrase.

**Properties** — `header -> ChunkHeader` · `schema -> Schema | None` (`None` for an encrypted chunk opened without the passphrase)

</details>

<details>
<summary><b>Results &amp; header</b> — <code>AppendResult</code>, <code>Entry</code>, <code>RawEntry</code>, <code>ChunkHeader</code></summary>

```python
AppendResult(offset: int, checksum: int)
# record these in your manifest

Entry(offset: int, resource_id: bytes, fields: dict | None,
      checksum_ok: bool | None, flags: int)
# .tombstone  .compressed  .encrypted  — fields is None for a tombstone,
# checksum_ok is None when unverified

RawEntry(offset: int, resource_id: bytes, payload: bytes,
         checksum_ok: bool | None, flags: int)
# payload is the stored (compressed/encrypted) bytes; same flag properties

ChunkHeader(version, flags, chunk_id, created_at, schema_size,
            compression, encryption, kdf_salt, kdf_log2n, kdf_r, kdf_p,
            entry_count, tail_offset)
# .data_start ; entry_count / tail_offset are int or None (non-None => exact)
```

</details>

<details>
<summary><b><code>repair()</code> &amp; errors</b></summary>

```python
coldcrate.repair(path: str | os.PathLike) -> RepairResult
RepairResult(entry_count: int, tail_offset: int, truncated_bytes: int)
```

Recover a crash-dirtied chunk: keep the longest checksum-valid prefix, truncate trailing junk, and rewrite the counters.

All exceptions derive from **`ColdCrateError`**:

| exception | raised when |
| --- | --- |
| `InvalidChunkError` | bad magic/version/header, oversized schema, or dirty on append |
| `InvalidEntryError` | a malformed/truncated entry, or a row that doesn't fit the schema |
| `SchemaError` | invalid schema, or a row value that doesn't match it |
| `CompressionError` | a missing backend or a (de)compression failure |
| `EncryptionError` | a missing passphrase/backend, or bad KDF parameters |

**Constants** — `coldcrate.__version__` · `MAGIC` (`b"COLDCRT\0"`) · `FORMAT_VERSION` (`2`)

</details>

---

## License

[MIT](LICENSE) © larryvrh
