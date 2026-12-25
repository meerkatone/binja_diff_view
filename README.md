# Binja Diff View

Binja Diff View compares analyzed binaries inside Binary Ninja. It matches
functions across binaries, highlights code changes in synchronized native
views, and provides focused workflows for reviewing a binary pair or a larger
corpus.

![A changed function in synchronized Graph diff panes, with removed code in red and added code in green](https://raw.githubusercontent.com/meerkatone/binja_diff_view/refs/heads/main/docs/images/function-graph-diff.png)

The graph diff shows `Dot11PacketConverterReceivePacket` in two builds of
`nwifi.sys`. Side A is the baseline; side B is the candidate.

## Install and compatibility

Binja Diff View is a native C++ UI plugin with a bundled Rust matching engine.
It is intended for a **view-only community catalog listing**, with manual
installation from [GitHub releases](https://github.com/meerkatone/binja_diff_view/releases).

The **v0.1.17 macOS Apple Silicon** package was built for **Binary Ninja
6.1.11379 development**, **core ABI 199**, **UI ABI 23**, and **Qt 6.11.1**.
See the [v0.1.17 release notes](docs/releases/v0.1.17.md) for validation details.
The [v0.1.16 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.16)
remains available for build 11338 with match schema 29.
The [v0.1.15 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.15)
remains available for build 11338 with match schema 28.
The [v0.1.14 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.14)
remains available for build 11332 with core ABI 199 and UI ABI 23.
The [v0.1.13 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.13)
and [v0.1.12 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.12)
remain available for build 11278 with core ABI 198 and UI ABI 23.
The [v0.1.11 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.11)
remains available for build 11251 with core ABI 195 and UI ABI 22.
The [v0.1.10 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.10)
remains available for build 11209 with core ABI 195 and UI ABI 22.
The [v0.1.9 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.9)
remains available for build 11164 with core ABI 194 and UI ABI 22.
The [v0.1.8 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.8)
remains available for build 11124 with core ABI 193 and UI ABI 22.
Binary Ninja builds that still use UI ABI 20, such as 6.1.11052, need the
[v0.1.3 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.3)
or a source build.
The [v0.1.6 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.6)
remains available for build 11108 and the
[v0.1.5 package](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.5)
for build 11107; both use core ABI 192 and UI ABI 21. Version 0.1.8 corrects
how patched functions are matched and classified; see the
[release notes](docs/releases/v0.1.8.md).
Other Binary Ninja builds may require rebuilding from source. The catalog's
minimum build number does not guarantee that a prebuilt library works with
every newer build; the native core ABI, UI ABI, and Qt version must match.

1. Download the macOS ARM64 archive and `SHA256SUMS.txt` from the
   [v0.1.17 release](https://github.com/meerkatone/binja_diff_view/releases/tag/v0.1.17).
2. In the download directory, check its checksum:

   ```sh
   shasum -a 256 -c SHA256SUMS.txt --ignore-missing
   ```

3. Quit Binary Ninja and extract the archive. From the extracted directory, run:

   ```sh
   ditto plugins "$HOME/Library/Application Support/Binary Ninja/plugins"
   ```

4. Restart Binary Ninja. Open two analyzed binaries and use
   **Plugins → Binja Diff View → Binja Diff: Open Workspace**.

The archive includes both the native plugin and its private Rust engine;
preserve the `plugins/` directory layout when copying it. No separate
`rust_diff` plugin or Python dependencies are needed.

Windows, Linux, and Intel macOS users must build from source using the
[build instructions below](#build-and-install). Prebuilt packages and fresh
installation validation for those platforms are not provided by this release.

## What it does

- Matches changed, unchanged, added, and removed functions.
- Shows synchronized Graph or Linear views with block, line, and token
  highlighting.
- Compares Disassembly, LLIL, MLIL, HLIL, and supported language views.
- Reports similarity, confidence, match method, instruction delta, byte count,
  and security-review signals.
- Compares several binaries using a matrix, reuse rankings, function families,
  and ordered release changes.
- Transfers function symbols between matched binaries with preview, conflict
  checks, and undo support.
- Keeps diff overlays in memory and does not modify either BNDB unless you
  explicitly transfer symbols.

## Compare two binaries

1. Open two analyzed binaries in Binary Ninja.
2. Make the baseline (older) binary's tab active; it becomes side A.
3. Select **Plugins → Binja Diff View → Binja Diff: Open Workspace**.
4. Wait for matching to finish.
5. Search, filter, or sort the function table.
6. Double-click a matched row, press Enter, or select **Open in graphs**.

The table highlights each row by state:

- **Changed** (amber): the functions matched, but their contents differ.
- **Matched** (green): ordered instructions, CFG topology, and outgoing-call count agree.
- **Cosmetic** (blue): rendering differs, but the normalized contents agree.
- **A only** (red): the function exists only in the baseline binary.
- **B only** (red): the function exists only in the candidate binary.

Side A is the baseline and side B is the candidate binary. Security review
assumes changes run from A to B.

### Review the diff

![The same function in Linear view with corresponding red and green changes](https://raw.githubusercontent.com/meerkatone/binja_diff_view/refs/heads/main/docs/images/function-linear-diff.png)

- Use **View → Graph diff / Linear** or press Space to switch both panes.
- Use **IL** to change the representation shown and compared in both panes.
- Use **Diff**, the previous and next controls, and **Clear** to inspect the
  overlay. **Diff** in either pane preserves the workspace's A → B direction:
  removed instructions in A stay red and added instructions in B stay green.
- Use **Layout → Hide panes** when you want more room for the function table.
- Sort by similarity, confidence, instruction delta, or byte count to choose
  where to review next. Refresh preserves selection, scrolling, and sorting.
- Combine **Changed only** and **Ambiguous only** with the dropdown filter and
  text search. Right-click a column header to show or hide metric columns.
- Use **Evidence** to inspect whether a pairing is a binding unique anchor and
  how many trusted neighbors support or contradict it.

Both graph panes show the same selected-function scores and compact block-change
counts, including on cache hits. Hover over the counts for the full summary;
the results footer retains the function names and scores.

Inline `«…»` markers identify changed operands in Graph and Linear views,
including when addresses and IL indices are visible. Selected-function scores
measure line similarity: a block can still be marked changed at 100% similarity
when its outgoing control-flow targets differ. **Clear** removes the overlays
and markers from both panes.

Selected-function extraction and comparison run in the background. Use Binary
Ninja's Background Tasks to cancel; cancellation takes effect between stages,
so an extraction or comparison already running may finish first.

Similarity and byte count describe different parts of a change. Byte count is
a useful raw size signal, but compiler layout, alignment, inlining, and code
generation can change it without changing behavior. Treat it as supporting
evidence rather than a verdict. Similarity includes instruction order and operands,
but does not prove semantic equivalence. Confidence is a heuristic method score,
not a calibrated probability. Ambiguous inferred pairs are capped at 50%.

Match schema 30 and extraction schema 14 retain schema 29's CFG dominator-checked
guards and block/edge diffing while improving cross-optimization, patched, and
symbolized-vs-stripped matching accuracy and engine throughput: unique real
symbol names are seeded before exact body hashes (preventing tiny stubs from
scrambling), asymmetric symbolized-vs-stripped pairs normalize internal call
symbols without penalizing the stripped side, blended 0/1-round topology
histograms preserve edge similarity across guard insertions, globally unique
strings and distinctive constants anchor cross-optimization pairs, and live
parallel call-graph propagation adds self-recursion and disjoint-string guards.
Compact sorted-vector feature histograms, a sparse fast path for duplicate
buckets, and flattened/reused block and IL alignment buffers cut matching and
diff latency while keeping output deterministic.
The first comparison of a database requests each
function's analysis, because Binary Ninja restores functions lazily and an
unvisited function otherwise renders without symbols. Older saved extractions
and match results are recomputed under these rules. See the
[matching internals](https://github.com/meerkatone/binja_diff_view/blob/main/docs/how-it-works.md) for details.

An **Unmatched · review** row has a possible counterpart supported by a shared
accepted caller and callee. Select the row to see the counterpart and body
similarity. This is a review hint: it does not create a match, change diff scores,
or authorize symbol transfer on its own.

### Combine match filters

Search names, addresses, or match methods, then choose a dropdown filter:

- **Changed matches** or **Cosmetic matches**;
- **Byte size changed**, **Bytes decreased (A > B)**, or **Bytes increased (A < B)**;
- **Low confidence** (below 85%) or **Ambiguous matches** (alternative margin below 1%);
- **Matched**, **Unmatched**, **Unmatched A**, or **Unmatched B**;
- **Match: …** for a method present in the result;
- the security-review filters described below.

Search, the dropdown, **Changed only**, and **Ambiguous only** combine with AND.
For example, select **Match: CallGraph** and check **Changed only** to review
changed call-graph matches. Byte-size, low-confidence, and ambiguity filters
apply to matched pairs; unmatched rows are available through their own filters.
Filtering the table does not rerun matching.

### Use the security filter

The **Security** column ranks changed and added functions for manual review:

- **Security: strong** shows functions with strong direct evidence across the
  security-signal dimensions.
- **Security: relevant** includes Strong and Conflicting results, plus Possible
  results with direct operation evidence and enough supporting context.
- **Bytes decreased (A > B)** and **Bytes increased (A < B)** show size changes
  regardless of security score. **Byte size changed** includes both directions.
- **All functions** shows the complete result, including weaker candidates.

Added and removed instructions contribute directional evidence. Strings, data
references, and non-call code references supply context even inside instruction
operands. Names also supply context, and strings alone cannot produce Strong. Ambiguous
counterpart matches cannot produce Strong either. A removed check is evidence
of a change, not proof that the change fixes a vulnerability. Percentages are
heuristic scores, not probabilities.

These labels prioritize review. They do not establish that a function is
vulnerable or that a change is a security fix.

## Compare a corpus

![Ordered release changes across three ffmpeg builds](https://raw.githubusercontent.com/meerkatone/binja_diff_view/refs/heads/main/docs/images/corpus-changes.png)

1. Open at least three analyzed binaries.
2. Select **Plugins → Binja Diff View → Binja Diff: Open Corpus Workspace**.
3. Choose a comparison mode:

   - **Reference vs many** compares one binary with every target.
   - **Ordered lineage** compares releases in order.
   - **All pairs** compares every binary with every other binary.

4. Arrange the binaries in the required order and select **Start**.
5. Choose a matrix metric to inspect coverage, similarity, confidence, or match
   count.
6. Double-click a completed matrix cell to open that pair in the normal diff
   workspace.

Use the corpus tabs to review:

- **Changes** for modifications, introductions, removals, and returns between
  ordered releases.
- **Matrix** for pairwise coverage and matching scores.
- **Reuse ranking** for binaries that share the most code.
- **Lineage** for each function family's presence and state across builds.
- **Evidence** for function-family links and patch-state details.

Changes cells use labels such as **Changed · similarity 98.4%**. That percentage
describes retained similarity, not the amount of code changed.

Use **Score filters** to include or exclude exact matches, thunks, external
stubs, or small functions. Changing a filter updates the matrix, reuse ranking,
and selected matrix cell's details immediately. The details distinguish filtered
metrics from raw coverage.

To classify patch state, select two occurrences from one family. The dialog
shows the assumed vulnerable/fixed direction and lets you swap it before the
signature is created. Added and removed patch blocks count as directional
evidence, including the confirmed absence of a guard or bypass block.
Saved patch signatures from older versions must be recreated after this update;
the current comparison detects outgoing CFG changes and preserves meaningful
variable identities and numeric suffixes. Older signatures and their saved
classifications are discarded when loading a corpus.

Corpus results can be exported as JSON or CSV. JSON binary records include
function and instruction totals from successful pair snapshots. These are raw
totals, independent of score filters, and are not added together when a binary
participates in several comparisons. If a binary changes after a corpus run,
open a new corpus workspace so the results reflect the current analysis.

## Transfer symbols

1. Select one or more matched function rows.
2. Open the context menu and choose the transfer direction.
3. Review the preview and any naming conflicts.
4. Apply the transfer, then save the target BNDB if you want the names to
   persist.

Existing meaningful names are preserved unless you explicitly allow them to
be overwritten. Each applied batch is a single Binary Ninja undo operation.

To associate unmatched functions, select exactly one **A only** row and one
**B only** row, then use the unmatched-pair action before transferring the
symbol.

## Settings

Find these under **Settings → Binja Diff View**:

| Setting | Default | Effect |
| --- | --- | --- |
| `binjaDiffView.blockMatchThreshold` | `0.5` | Minimum IL line similarity for two basic blocks to pair in the overlay. Lower values pair more blocks; higher values mark more blocks added or removed. |
| `binjaDiffView.colorblindPalette` | off | Use a colorblind-safe overlay palette (vermillion, blue, yellow, grey) instead of red, green, amber, and blue. Applies to new diffs. |
| `binjaDiffView.symbolPortMinConfidence` | `0.9` | Minimum match confidence for the bulk "port all visible symbols" actions. Explicitly selected rows are not filtered. |

## Caches and environment variables

Clean, fully analyzed binaries and BNDBs keep their extractions, function
matches, and corpus settings in an on-disk cache. Reopening an unchanged pair
can reuse those matches while the selected function's overlay is rendered.
Extraction cache reads and writes avoid intermediate copies of the full
serialized snapshot. Raw binaries are also keyed by the effective analysis
settings, so changing a setting recomputes their results. The
cache lives in `binja_diff_view/` under Binary Ninja's cache directory, for
example `~/Library/Caches/Vector 35/Binary Ninja/binja_diff_view` on macOS. It
holds `extractions/`, `matches/`, and `corpora/`. To clear it, quit Binary
Ninja and delete that directory; results are recomputed on the next diff.

Set these before launching Binary Ninja:

| Variable | Default | Effect |
| --- | --- | --- |
| `BINJA_DIFF_DISK_CACHE_MB` | `4096` | Byte budget for cached extractions and matches (512-file limit). `0` bypasses disk reads and writes. |
| `BINJA_DIFF_CACHE_ROOT` | Binary Ninja's cache directory | Alternative root for the whole on-disk cache: extractions, matches, and corpus settings. |
| `BINJA_DIFF_SNAPSHOT_CACHE_MB` | `512` | In-memory budget for extracted binaries and prepared matching features. `0` disables retention. |
| `BINJA_DIFF_PAIR_CACHE_MB` | `256` | In-memory budget for whole-pair match results. `0` disables retention. |
| `BINJA_DIFF_ENGINE_PATH` | unset | Load the Rust engine from this path before the bundled copy. |

## Build and install

The plugin requires CMake 3.15 or newer, a C++20 compiler, Rust with Cargo, and
the Qt 6 version used by your Binary Ninja installation.

Configure CMake with the paths for your Binary Ninja installation and Qt SDK,
then build and install:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DBN_INSTALL_DIR="/path/to/Binary Ninja" \
  -DBINJA_DIFF_QT_ROOT="/path/to/Qt"
cmake --build build
cmake --install build
```

On macOS, both automatic live refresh and explicit installation stage each
signed dylib and rename it into place. Do not overwrite a loaded dylib in place:
dyld can reject cached pages even when the file passes an on-disk signature
check.

On Windows and Linux, also provide an exact compatible Binary Ninja API
checkout with `-DBN_API_PATH=/path/to/binaryninja-api`. Restart Binary Ninja
after installing or rebuilding the native plugin.

If Binary Ninja reports **“built for an outdated UI ABI”** after an application
update, reconfigure, rebuild, and reinstall against that updated application.
On macOS, CMake selects the API tag from the application's version unless an
API path or tag is explicitly pinned; update any explicit override too. The UI
ABI and Qt version must match as well as the core ABI. Restart Binary Ninja to
load the replacement library.

For matching internals, see [How Binja Diff View works](https://github.com/meerkatone/binja_diff_view/blob/main/docs/how-it-works.md).
For the symbol workflow and safeguards, see
[Symbol porting](https://github.com/meerkatone/binja_diff_view/blob/main/docs/symbol-porting.md).
For development checks and desktop acceptance tests, see
[Testing](https://github.com/meerkatone/binja_diff_view/blob/main/docs/testing.md).
Earlier schema notes and validation measurements are kept in
[Schema and validation history](https://github.com/meerkatone/binja_diff_view/blob/main/docs/history.md).
For community catalog submission and release checks, see
[Publishing](https://github.com/meerkatone/binja_diff_view/blob/main/docs/publishing.md).

Authenticated ARM64 calls (`blraa`, `blrab`, `blraaz`, `blrabz`) participate in
call recognition alongside `bl` and `blr`. Authenticated branches and returns
remain distinct. The engine regression suite (130 Rust tests) and all 14 CTest
unit targets pass.

Names and token text that are not valid UTF-8 are shown and stored with the
replacement character (U+FFFD) in place of each invalid sequence. Such text
does not stop a function diff, a patch-signature classification, a corpus
manifest save, or an export.
