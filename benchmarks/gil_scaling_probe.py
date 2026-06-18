#!/usr/bin/env python3
"""Does threading help AES-XTS encryption? (the probe behind "don't thread it").

Measures thread scaling of `cryptography`'s AES-256-XTS across unit sizes, with a
pure-Python control group to prove the harness detects GIL-bound code. Findings
that informed ColdCrate's decision NOT to add threaded encryption:

* GIL is released during AES update (large units scale ~3x vs the control's ~1x),
* but throughput plateaus at ~2 threads — it is memory-bandwidth-bound, not
  GIL-bound, so more threads don't help and don't stack with cross-chunk
  multiprocess parallelism (same shared bandwidth),
* small units (the many-small-entries case) don't scale at all: the per-unit
  Python overhead dominates the tiny AES.

Re-run on your hardware (memory bandwidth differs):

    python benchmarks/gil_scaling_probe.py
"""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_KEY = os.urandom(64)


def _enc_unit(tweak: bytes, data: bytes) -> bytes:
    c = Cipher(algorithms.AES(_KEY), modes.XTS(tweak))
    e = c.encryptor()
    return e.update(data) + e.finalize()


def _run(units, tweaks, threads: int) -> float:
    n = len(units)

    def work(lo, hi):
        for i in range(lo, hi):
            _enc_unit(tweaks[i], units[i])

    t0 = time.perf_counter()
    if threads == 1:
        work(0, n)
    else:
        per = (n + threads - 1) // threads
        with ThreadPoolExecutor(threads) as ex:
            futs = [ex.submit(work, lo, min(lo + per, n)) for lo in range(0, n, per)]
            for f in futs:
                f.result()
    return time.perf_counter() - t0


def bench(label: str, unit_size: int, n_units: int) -> None:
    units = [os.urandom(unit_size) for _ in range(n_units)]
    tweaks = [i.to_bytes(16, "little") for i in range(n_units)]
    _enc_unit(tweaks[0], units[0])  # warmup
    mb = unit_size * n_units / (1 << 20)
    base = _run(units, tweaks, 1)
    print(f"\n{label} ({mb:.0f} MiB total, {n_units} units of {unit_size} B):", flush=True)
    print(f"  1 thr: {mb / base:8.0f} MiB/s  (baseline)", flush=True)
    for thr in (2, 4, 8):
        dt = _run(units, tweaks, thr)
        print(f"  {thr} thr: {mb / dt:8.0f} MiB/s  speedup {base / dt:.2f}x", flush=True)


def control() -> None:
    def busy(n):
        s = 0
        for _ in range(n):
            s += 1

    big = 40_000_000
    t0 = time.perf_counter(); busy(big); t1 = time.perf_counter() - t0
    t0 = time.perf_counter()
    with ThreadPoolExecutor(4) as ex:
        for f in [ex.submit(busy, big // 4) for _ in range(4)]:
            f.result()
    t4 = time.perf_counter() - t0
    print(f"control (pure-python loop): 1thr {t1:.3f}s -> 4thr {t4:.3f}s, "
          f"speedup {t1 / t4:.2f}x (expect ~1x if GIL-bound)", flush=True)


def main() -> None:
    print("cores:", os.cpu_count(), flush=True)
    control()
    bench("LARGE units (16 MiB)", 16 << 20, 32)
    bench("MEDIUM units (256 KiB)", 256 << 10, 2000)
    bench("SMALL units (8 KiB)", 8 << 10, 20000)


if __name__ == "__main__":
    main()
