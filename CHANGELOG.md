# Changelog

All notable changes to ColdCrate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/), and the project aims to follow
[Semantic Versioning](https://semver.org/) from 1.0.0 onward.

## [Unreleased]

## [0.1.0] — 2026-06-18

Initial release. The on-disk format is `FORMAT_VERSION = 1` and may still change
before 1.0.0.

### Added
- Row-wise, self-describing, single-file chunk format: 128-byte header, embedded
  JSON schema, append-only stream of length-prefixed entries.
- Type system: `u8…u64 / i8…i64 / f32 / f64 / bool / bytes / utf8 / uuid /
  timestamp`, plus `Struct`, `FixedArray`, `VarArray`, nested arbitrarily, with
  strict validation and a 64-level nesting cap.
- Per-entry compression (LZ4 / Zstd, tunable level) and encryption
  (AES-256-XTS, passphrase-derived via scrypt; the schema is encrypted too).
- `ChunkWriter` (`create` / `open` / `append` / `append_tombstone` /
  `append_many` / `flush` / `close`) and `ChunkReader` (`open` / `read_at` /
  `scan` / `scan_raw`), with a best-effort single-writer advisory lock.
- Crash recovery: commit-marker header counters and `repair()`; `scan()` resyncs
  past corruption and never raises on malformed input.
- Fully typed (`py.typed`, mypy-strict clean). Core depends only on `xxhash`;
  compression/crypto backends are optional extras.
- Benchmarks (`benchmarks/bench.py`, `gil_scaling_probe.py`) and a 78-test suite.

[Unreleased]: https://github.com/larryvrh/coldcrate/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/larryvrh/coldcrate/releases/tag/v0.1.0
