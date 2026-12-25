# Choosing checks

Keep routine validation small. The Rust regression suite is fast; saved-binary
replays, licensed integration checks, and benchmarks are separate opt-in steps.

| Change | Checks |
| --- | --- |
| Rust matching or scoring | Rust tests; replay relevant saved pairs when counterpart selection or security classification changes |
| Native model or persistence | Native unit tests |
| Extraction, graph/UI plumbing, or symbol transfer | Native build, licensed integration test, and a focused GUI check |
| Performance-sensitive implementation | Relevant benchmark after correctness checks |
| Documentation only | Review links and commands; no binary replay |

## Routine checks

For Rust changes:

```sh
cargo test --locked --manifest-path rust_engine/Cargo.toml --lib
```

For native unit checks, use an already configured build directory:

```sh
cmake --build build --target \
  binja_diff_model_tests binja_diff_corpus_model_tests \
  binja_diff_corpus_persistence_tests binja_diff_corpus_metrics_tests \
  binja_diff_corpus_scheduler_tests \
  binja_diff_weighted_cache_tests binja_diff_disk_cache_tests \
  binja_diff_shared_result_cache_tests binja_diff_keyed_work_gate_tests \
  binja_diff_extraction_settling_tests \
  binja_diff_token_emphasis_tests binja_diff_json_text_tests
ctest --test-dir build -L unit --output-on-failure
```

This CTest selection includes the fast Rust suite. Running plain `ctest` also
runs only unit/fixture targets by default. The licensed integration
test is neither built nor registered unless explicitly enabled. Historical
corpus and curl headless utilities are excluded from the default build and
remain available as explicit build targets.

The corpus scheduler target is available when `BINJA_DIFF_BUILD_UI_PLUGIN` is
enabled. It exercises the Qt worker and watcher with an unavailable fixture
pair. A completion callback starts a second run immediately, then destroys
the scheduler after the second completion. It requires no headless license.

The disk-cache test uses a temporary directory to check combined byte/count
limits, access promotion, oversized legacy entries, and exclusions for exports,
pending files, and symlinks. Retention sorts artifacts by eviction priority only
when their total size or count exceeds a limit. The extraction test checks an
actual atomic file write against the previous v1 bytes, restores it through
the production reader, and rejects corrupted, truncated, oversized, and
mismatched artifacts.

The work-gate test checks same-key exclusion, progress on other keys, cancellation
while an owner remains active, exception recovery, lease ownership and bounded
tracking metadata. Eight concurrent cache requests must perform their work once
and return the same object. Headless integration separately exercises four
simultaneous requests through the real whole-binary matching path.

The corpus-metric tests check one-sided filtering, unmatched denominators, exact
and generated-name exclusions, and symbol-flag capture counts. A ten-build,
45-pair filter application captures flags ten times when needed and zero times
for size/name-only filters. A new application must observe fresh flags.

The shared-result cache test checks exact-object discovery after eviction,
replacement/invalidation, payload release after readers close, oversized and
disabled retention, and ownership across an asynchronous worker handoff. It
does not establish GUI behavior; reference-lifetime changes also need a focused
desktop check with corpus drill-down and more than one open result panel.

The diff-model tests check forward and reverse counterpart lookup when addresses
overlap across binaries. Corpus-model tests check that raw function/instruction
totals follow binary IDs and pair direction, and that repeated publications or
multiple edges replace totals rather than accumulate them. They also check
that family, lineage, and transition cells apply one rule for an unchanged
match: the engine's content state when present, otherwise similarity of at
least 0.9995. They also verify that prerelease suffixes only apply immediately
after a shared version number (so `v1.0 < v1.1-rc1 < v1.1`), and that a
non-mutual heuristic link inside an already-merged family is recorded once.

The JSON-text test checks the serializer used for every document that
carries names or token text. A byte sequence that is not valid UTF-8 must be
written as U+FFFD without throwing, the result must parse and serialize
again unchanged, and valid multi-byte text must be byte-identical to the
default serializer's output. The persistence tests save, reload, and export
a manifest whose function and binary names contain such bytes.

For selected-function rendering or patch-signature changes, build the relevant
native tests and run only those checks:

```sh
cmake --build build --target binja_diff_token_emphasis_tests binja_diff_corpus_persistence_tests
ctest --test-dir build -R '^binja_diff_(token_emphasis|corpus_persistence)_tests$' --output-on-failure
```

Token-emphasis tests cover repeated operands, visible and hidden address
columns, the extracted empty separator, linear indentation, comments, and span
text mismatches. Persistence tests reject outdated patch signatures and clear
their classifications, and reject manifests with out-of-range mode/pair-state
enums or edges referencing unknown binaries even when the envelope checksum
matches. Rendering changes also require the desktop checks below.

## Focused diff and corpus GUI checks

After installing the native plugin, restart Binary Ninja or open a fresh
instance to load it. Use existing analyzed BNDBs and leave them unsaved.

1. Open a pair workspace with an older binary as A and a newer binary as B.
   Select a function with removed and added instructions. Click **Diff** in B,
   navigate through both changes, then click **Diff** in A. A must remain red
   for removals and B green for additions, with the same function identities
   and scores throughout.
   Switch Graph → Linear → Graph with visible addresses; changed operands must
   keep their inline markers, and graph entry blocks must retain their colors
   even when a function-label line precedes the instructions. Click **Clear**:
   both panes must lose diff colors and markers. Open an unchanged function:
   it must show zero changed, removed, and added blocks without diff overlays.
   Open both BNDBs freshly and run the workspace before viewing any function,
   so extraction starts from lazily restored functions. A function whose only
   differences are relocated strings and call targets must not be `Strong`,
   and its relocated `adrp`/`add` lines must be cosmetic rather than red/green.
   In Linear view, the blank line after each block must stay uncolored. Type a
   search that hides the selected row: the evidence text must return to the
   selection prompt. Switch Linear → Graph after the panes' Linear cursors have
   diverged: both graphs must open at the selected pair.
2. Open an ordered-lineage corpus with three builds. Select a completed matrix
   cell and record its accepted-match count and mean similarity. Toggle
   **Score filters → Include exact matches** off and on. The selected cell's
   footer must update on each toggle without selecting another cell.
3. Export JSON. For each successful pair, compare its `raw_metrics` source and
   target function/instruction counts with the corresponding `binaries`
   records, using IDs. A build present in both adjacent pairs must retain its
   full count once. Confirm the expected pair/family counts and `partial` state.

Record input names, function addresses, screenshots, and the unmodified export
under `build/`. For an all-pairs check, compare five analyzed builds and verify
that all ten pairs complete before checking the export.

The 30 November review reopened two synthetic x86-64 Mach-O pairs in isolated
profiles on Binary Ninja Personal 6.1.11226-dev. The `reference` → `equal` pair
matched `_fixture_compute` at `0x100000340` on both sides with zero changed,
removed, or added blocks. The `reference` → `changed` pair matched the same
addresses and showed one changed block. The graph marked the `add` operand
change from `0x4` to `0x9` in both panes. The screenshots and pair artifacts
are local to the test build.

### Cache persistence through the MCP UI

With Binary Ninja MCP UI available, exercise the persistence paths on copies of
a BNDB pair, never on the originals. Binary Ninja can report a database as
modified immediately after opening it, and an MCP close with `save: prompt`
can then write it; open originals only for read-only checks and leave them
open rather than closing them through MCP. Open both copies, make A active, and run
**Open Workspace**; both extractions and the A-to-B pair artifact must appear.
Rename a function in B without saving: nothing new may be written. Save B: no
artifact under B's new identity may contain the old name. Rename again, rerun
the workspace while B is unsaved (it must finish rather than restart extraction
and must show the new name), then save: the after-save write must store that
name under B's newest identity. **Rematch** must delete the pair artifact and
rewrite it. Repeat a fresh run with `BINJA_DIFF_SNAPSHOT_CACHE_MB=0` and
`BINJA_DIFF_PAIR_CACHE_MB=0` (`open --env ...` on macOS); artifacts must still be
written. These checks cannot force the race windows themselves.

### Inspect an extraction snapshot

Each persistent extraction under the Binary Ninja cache directory
(`binja_diff_view/extractions/*.cache`; on macOS
`~/Library/Caches/Vector 35/Binary Ninja/`) has a magic line, a base64 identity
whose `path` names the database, a SHA-256 line, and a JSON function list. Skip
the first three lines to read the JSON. Call operands should be mostly code
symbols (`operand_types` 64) and imports (67). A snapshot dominated by possible
addresses (5) was extracted from functions whose analysis was not restored.
Treat cache files as read-only; move one aside, rather than editing it, to force
re-extraction.

## Extraction and symbol integration

The committed memcpy extraction pair has five address-labelled counterparts,
including the changed `copy_record` wrapper. Run its accuracy check against a
release engine:

```sh
python3 tests/accuracy_memcpy_fixture.py build/rust-engine-target/release/librust_diff.dylib
```

The schema-27 baseline is five correct pairs, zero wrong pairs, 100% recall,
and the same mapping in both directions. The changed wrapper's body score is
0.139 (0.158 under schema 26), below the call-neighborhood gate. It is accepted
as a CallGraph match because it is the only unmatched neighbor of two agreeing
matched anchors, and its security lattice state is `Strong` (0.87). Its
confidence is capped at 50%. The Rust tests also require that a second
competing counterpart, or an unrelated body, prevents that match.
This small fixture measures the formerly missed wrapper and guards against regressions. It
cannot calibrate confidence or establish broad-corpus precision and recall.

For labelled real pairs, open curl 8.3.0 → 8.4.0 and sshd 9.7p1 → sshd-session
9.8p1 from `sample_corpora/artifacts`, then run Open Workspace with the older
build as A. In 0.1.8, the CVE fix functions `_do_SOCKS5` and
`_grace_alarm_handler` must both be `Changed`. Layout-only changes are
`Changed` too, because their machine code differs. Rank them below control-flow
changes by similarity and security state; do not expect a `Cosmetic` label.
`docs/history.md` records the measured counts.

Use a headless integration build against any headless-capable Binary Ninja
installation and its matching API. Binary Ninja Personal (Non-Commercial)
supports headless execution starting in development build `6.1.11379`; older
Personal builds do not and still require Commercial or Ultimate. Because
Non-Commercial licenses allow only one running instance at a time, close the
Binary Ninja GUI before running headless tests against a Personal install.

```sh
cmake -S . -B build-headless \
  -DBINJA_DIFF_BUILD_UI_PLUGIN=OFF \
  -DBINJA_DIFF_RUN_INTEGRATION_TESTS=ON
cmake --build build-headless --target binja_diff_symbol_patch_integration_tests
ctest --test-dir build-headless -L integration --output-on-failure
```

Pass `-DBN_INSTALL_DIR="/path/to/Binary Ninja"` (and `-DBN_API_PATH="/path/to/matching/binaryninja-api"`
when not using macOS `Info.plist` auto-selection) to target another installation
such as Commercial.

This builds the required memcpy fixtures and runs their symbol check plus the
Binary Ninja integration test. An unchanged local helper supplies the automatic
matching and symbol-transfer case. The changed wrapper's reference strings are
checked in either matched or unmatched results, including added/removed context
labels. Its selected-function comparison uses the fixture's unstripped symbols
as independent address ground truth. If the matcher abstains, signature setup
publishes an explicit Manual fixture correspondence and reports that fact.
This does not establish automatic discovery of the changed wrapper.

The target fixture is compiled without debug information and stripped, so debug
imports cannot restore the names being tested. The executable takes the
reference, stripped target, unstripped target, and output BNDB as its four
arguments. A missing headless license reports a skip; that is not a
successful integration validation. Use a focused GUI check for rendering changes.

Return to the default selection afterward:

```sh
cmake -S . -B build-headless -DBINJA_DIFF_RUN_INTEGRATION_TESTS=OFF
```

## Saved-input replays and performance

In an isolated Apple Silicon test with a 128 MiB synthetic extraction, peak
process RSS fell from 394 MiB to 138 MiB on read and from 382 MiB to 138 MiB on
write. Each operation ran in its own process. Both writers produced identical
files, and both readers verified the same SHA-256 checksum. These measurements
cover cache I/O, including the retained payload, and exclude the Binary Ninja
GUI, analysis, and Rust matching.

For corpus serialization changes, an opt-in benchmark exports synthetic family
records without opening BinaryViews:

```sh
cmake --build build --target binja_diff_export_benchmark
/usr/bin/time -l build/binja_diff_export_benchmark json build/export-benchmark.json 20000
/usr/bin/time -l build/binja_diff_export_benchmark csv build/export-benchmark.csv 20000
```

The `time -l` option measures peak process memory on macOS. Run each variant in
a fresh process when comparing memory. This benchmark is excluded from the
default build and CTest. The persistence test covers cancellation during output,
destination preservation, temporary-file cleanup, and publication errors.

For prepared-snapshot changes, save the previous release library before building
and compare it with the new release:

```sh
python3 tests/benchmark_snapshots.py /path/to/previous/librust_diff.dylib build/rust-engine-target/release/librust_diff.dylib > build/benchmark-snapshots.json
```

This synthetic ten-build corpus checks output parity across JSON and prepared
paths, including reversed extraction order and unmatched functions. Its prepared
timings include preparing all ten snapshots. It does not measure extraction,
GUI latency, or peak RSS. Unit tests separately cover cancellation, concurrent
snapshot readers, LRU eviction, and active-reader ownership after eviction.

For neighbor-refinement cost, run the sparse 1,000-function call-chain case in
separate processes against the previous and new libraries. Compare the mapping
digests as well as the median times:

```sh
python3 tests/benchmark_neighbor_refinement.py /path/to/previous/librust_diff.dylib > build/neighbor-refinement-before.json
python3 tests/benchmark_neighbor_refinement.py /path/to/new/librust_diff.dylib > build/neighbor-refinement-after.json
```

For selected-function block pruning, run the equal-block and unrelated-block
cases against both libraries. Both result digests must match across versions:

```sh
python3 tests/benchmark_block_pruning.py /path/to/previous/librust_diff.dylib > build/block-pruning-before.jsonl
python3 tests/benchmark_block_pruning.py /path/to/new/librust_diff.dylib > build/block-pruning-after.jsonl
```

For large IL alignment, compare the following benchmark against both release
libraries. It checks exact output for equal and shifted functions, a skewed
unrelated pair, and a shifted token stream. Compare all four result digests:

```sh
python3 tests/benchmark_il_alignment.py /path/to/previous/librust_diff.dylib > build/il-alignment-before.jsonl
python3 tests/benchmark_il_alignment.py build/rust-engine-target/release/librust_diff.dylib > build/il-alignment-after.jsonl
```

The `unrelated-skew` case exercises recursive splits at zero, which previously
retained scoring rows in parent frames. To compare peak process memory on macOS,
run that case in a fresh process for each library:

```sh
/usr/bin/time -l python3 tests/benchmark_il_alignment.py /path/to/library.dylib unrelated-skew
```

Process memory includes Python, JSON, and the result payload; it is broader than
the alignment's auxiliary storage. Rust regressions separately check marked
generated-local renumbering, cross-block alias changes (including inline token
spans and distinct numeric suffixes), exhaustive LCS/similarity parity against
naive DP, non-reciprocal incremental context pruning, and CSV formula/statistics
edge cases.

Latest Apple Silicon release benchmark medians against the `v0.1.10` (`8ac2c1d`)
baseline, with bit-for-bit identical result SHA-256 digests on every case:

| Benchmark | Case | `v0.1.10` median | Current median | Speedup |
| --- | --- | --- | --- | --- |
| `benchmark_snapshots.py` (10×200, 45 pairs) | JSON / prepared | 382.5 ms | 355.6 ms / 211.1 ms | 1.08× / 1.81× |
| `benchmark_neighbor_refinement.py` (1,000 fns) | sparse call chain | 1,336.9 ms | 185.1 ms | 7.2× |
| `benchmark_block_pruning.py` | equal / unrelated | 12.04 ms / 15.75 ms | 0.78 ms / 3.91 ms | 15.4× / 4.0× |
| `benchmark_il_alignment.py` | equal / shifted | 16.57 ms / 16.38 ms | 1.13 ms / 4.13 ms | 14.6× / 4.0× |
| `benchmark_il_alignment.py` | unrelated-skew / token-shifted | 58.07 ms / 0.54 ms | 19.87 ms / 0.29 ms | 2.9× / 1.8× |
| `binja_diff_export_benchmark` (20,000 families) | JSON / CSV | — | 174.7 ms / 33.7 ms | — |

Schema 27 release benchmark medians against the `v0.1.12` (`fcaabb1`) baseline:

| Benchmark | Case | `v0.1.12` median | Schema 27 median | Change |
| --- | --- | ---: | ---: | ---: |
| 10×200 corpus (45 pairs) | JSON / prepared | 279.9 ms / 120.0 ms | 257.6 ms / 116.8 ms | -8.0% / -2.7% |
| 10×200 prepared snapshots | estimated heap | 41.32 MB | 38.09 MB | -7.8% |
| `benchmark_block_pruning.py` | equal / unrelated | 0.81 ms / 1.62 ms | 0.78 ms / 1.48 ms | -3.7% / -8.6% |

Schema 30 (`v0.1.17`) Apple Silicon release benchmark medians against the
`v0.1.16` (`a492627`) baseline, with `result_parity: true` and bit-for-bit
identical output SHA-256 digests on every parity benchmark:

| Benchmark | Case | `v0.1.16` median | `v0.1.17` median | Speedup / Change |
| --- | --- | ---: | ---: | ---: |
| `benchmark_neighbor_refinement.py` (1,000 fns) | sparse call chain | 374.3 ms | 21.9 ms | **17.1× faster** |
| `benchmark_snapshots.py` (10×200, 45 pairs) | JSON / prepared | 379.3 ms / 240.6 ms | 322.9 ms / 203.2 ms | -14.9% / -15.6% |
| `benchmark_snapshots.py` (10×200) | prepared heap | 38.09 MB | 34.30 MB | -10.0% |
| `benchmark_block_pruning.py` | equal / unrelated | 1.01 ms / 2.21 ms | 0.74 ms / 0.93 ms | -26.9% / **2.37×** |
| `benchmark_il_alignment.py` | equal / shifted | 1.27 ms / 4.87 ms | 0.97 ms / 4.08 ms | -23.9% / -16.2% |
| `benchmark_il_alignment.py` | unrelated-skew / token-shifted | 29.64 ms / 0.295 ms | 19.38 ms / 0.252 ms | -34.6% / -14.6% |
| `VBoxDD.dylib` (7.1.10 → 7.2.0, 8,923 vs 8,583 fns) | analysis / total JSON / heap | 803.4 ms / 1,442.0 ms / 869.5 MB | 588.4 ms / 1,203.3 ms / 797.2 MB | -26.8% / -16.6% / -8.3% |
| `gdiplus.dll` CVE-2026-32221 (5,169 vs 5,172 fns) | total JSON | 641.8 ms | 504.5 ms | -21.4% |

See [Binja Diff View v0.1.17 release notes](releases/v0.1.17.md) for the release
summary. Head-to-head matching accuracy against BinDiff 8 (IDA Classroom 9.5 +
BinExport12) and Diaphora across a 5-scenario ARM64 Mach-O ground-truth suite
(65 C functions, `-fvisibility=hidden`, `strip -S -x`, 313 ground-truth pairs)
and real-world CVE binaries:

| Scenario / Suite (GT) | BDV `v0.1.16` (TP/FP/FN, F1) | BDV `v0.1.17` (TP/FP/FN, F1) | BinDiff 8 (TP/FP/FN, F1) | Diaphora (TP/FP/FN, F1) |
| --- | ---: | ---: | ---: | ---: |
| `sym_vs_strip` (62) | 62/0/0 (100.00%) | **62/0/0 (100.00%)** | 62/0/0 (100.00%) | 62/0/0 (100.00%) |
| `patch_stripped` (61) | 60/1/1 (98.36%) | **61/0/0 (100.00%)** | 61/1/0 (99.19%) | 58/1/3 (96.67%) |
| `o1_vs_o2_stripped` (64) | 59/0/5 (95.93%) | **60/0/4 (96.77%)** | 62/0/2 (98.41%) | 58/0/6 (95.08%) |
| `o0_vs_o2_stripped` (64) | 8/0/56 (22.22%) | **32/0/32 (66.67%)** | 38/22/26 (61.29%) | 32/3/32 (64.65%) |
| `o2_vs_os_stripped` (62) | 60/0/2 (98.36%) | **61/0/1 (99.19%)** | 62/0/0 (100.00%) | 57/1/5 (95.00%) |
| **ARM64 GT aggregate (313)** | 249/1/64 (**88.45%** F1; 99.60% P / 79.55% R) | **276/0/37 (93.72% F1; 100.00% P / 88.18% R)** | 285/23/28 (91.79% F1; 92.53% P / 91.05% R) | 267/5/46 (91.28% F1; 98.16% P / 85.30% R) |
| `gdiplus.dll` PDB vs Stripped (4,934) | 4,841/0/93 (99.05% F1; 98.12% R) | **4,933/0/1 (99.99% F1; 99.98% R)** | — | — |
| `gdiplus.dll` CVE-2026-32221 / CVE-2025-53766 | 5,156/5,156 & 5,266/5,266 BinDiff 8 agreement | **5,156/5,156 & 5,266/5,266** (-21.4% / -8.7% time) | reference | — |
| `nwifi.sys` CVE-2024-30078 | 1,003/1,004 BinDiff 8 agreement | **1,003/1,004** (stripped GT 100.00% F1, -5.0% time) | reference | — |

Store generated replay responses, detailed summaries, and benchmark runs under
`build/`. They remain local and ignored by Git.
