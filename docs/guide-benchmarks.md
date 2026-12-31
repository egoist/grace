# Benchmarks and Result Provenance

The checked-in `bench/results*.json` files are **historical snapshots**, not
measurements of the current compiler. Each file records the compiler version in
its `meta` field; compare versions before quoting any number.

| File | Grace version in `meta` | Comparison target | Host |
|---|---|---|---|
| `bench/results.json` | `0.1.0 (llvm-23, ...)` | Blood 0.0.25, C (clang 23.1.5) | AMD Ryzen 7 9700X |
| `bench/results_ai.json` | `0.2.12 (self-hosted, llvm, ...)` | numpy / faiss / usearch / llama.cpp | AMD Ryzen 7 9700X |
| `bench/results_kampfer.json` | `0.2.8 (self-hosted, llvm, ...)` | Kampfer 0.1.0 | Linux, AMD Ryzen 7 9700X |
| `bench/results_runtime.json` | `0.3.2 (self-hosted, x86-64, arm64, ...)` | Rust 1.100.1, Blood 0.0.26, C | AMD Ryzen 7 9700X |
| `bench/results_stdlib.json` | `0.3.2 (self-hosted, x86-64, arm64, ...)` | Rust 1.100.1, Blood 0.0.26 | AMD Ryzen 7 9700X |
| `bench/results_ichor.json` | `0.3.6 (self-hosted, x86-64, arm64, ...)` | Ichor 0.4.0 | Linux, AMD Ryzen 7 9700X |

The current compiler uses the direct self-hosted native backend (no LLVM). None
of the JSON snapshots above were captured with `0.3.8`, so treat their absolute
timings as historical reference only.

## Reproducing measurements

`bench/run.py` writes `meta.grace`, `meta.cpu`, `meta.os`, `meta.captured_at`,
and `meta.grace_git_sha` into its output so a future result can be attributed
unambiguously. It requires:

- Linux with `/proc/cpuinfo` and `clang` (the `bench/measure.c` helper uses
  `vfork() + execvp() + wait4().ru_maxrss` for exact per-process Peak RSS);
- `rustc` / `cargo`, `BLOOD_BIN` (or `blood` on `PATH`), and `python3`.

From the repository root after `sh bootstrap/build.sh`:

```sh
python3 bench/run.py
```

Other suites use their own drivers: `bench/run_stdlib.py`, `bench/run_ai_bench.py`,
`bench/db/run.py`. On macOS, the `vfork`/`ru_maxrss` harness is not available;
use the native `grace test` suites and `examples/` for functional verification
instead of comparing against the checked-in Linux numbers.

## Methodology

The main suite runs warmups followed by ABBA-interleaved timed rounds and
verifies identical stdout checksums across candidates. Memory figures are exact
per-process Peak RSS with zero parent-process floor. Keep the host quiet, use
the same CPU and compiler versions for all candidates, and record the full
`meta` block when publishing results.
