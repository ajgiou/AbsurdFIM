# Changelog

All notable changes to AbsurdFIM are documented here. The project is a
deliberately absurd but technically honest file integrity monitor; changes never
touch the core integrity semantics (exit codes 0 clean / 2 changes / 3 CRITICAL
/ 1 error, the HMAC-signed baseline, the hash-chain ledger) without saying so.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning is semver-flavoured starting at 0.1.0.

## [Unreleased]

### Added — robustness
- **CI workflow** (`.github/workflows/tests.yml`): test matrix on Python 3.10,
  3.11 and 3.12 (ubuntu-latest), plus a separate GUI smoke-test job running
  `xvfb-run -a python gui_smoke_test.py`. Nothing is pip-installed, so nothing
  is cached.
- **Packaging metadata** (`pyproject.toml`): setuptools build, project
  `absurdfim` version `0.1.0`, `requires-python >= 3.10`, deliberately empty
  runtime dependencies, console script `absurdfim = "main:main"`. The in-code
  version (`core/__init__.py`) was aligned to 0.1.0.

### Added — usability (all standard-library, all backward compatible)
- **Ledger anchoring**: `--anchor-ledger DEST` prints/writes the latest ledger
  record hash (file path or `-` for stdout); `--check-anchor HASH` verifies it
  (exit 1 on mismatch; with `--scan` the check runs against the pre-scan chain
  head and a mismatch refuses to extend a suspect ledger). New helpers in
  `core/ledger.py`: `latest_hash()`, `verify_anchor()` (plus
  `is_valid_hash_format()`).
- **Strict verification mode**: `--strict` implies `--no-fast-path`,
  `--no-bloom-shortcut`, `--paranoid-entropy` and `--sample-rate 1.0`, and
  replaces large-file block sampling with a full SHA-256 of every file. It is
  the only mode that proves content integrity for every file in one scan —
  at the cost of full I/O. Enforcement lives in `ScanOptions.__post_init__`.
- **Honeyfile customisation**: `--honey-names NAME1,NAME2,...` and
  `--honey-dir SUBDIR` (API: `deploy_honeyfiles(..., names=..., subdir=...)`).
  Custom names get a deterministic plain-text canary; known decoy names keep
  their realistic content; records stay root-relative so verification,
  scanning and watchers are unchanged; path escapes are rejected (exit 1).
  Omitted flags keep the classic four decoys.
- **Sampling strategies**: `--sample-strategy {random,edges,hybrid}` (API:
  `sampler.sample_blocks(..., strategy=...)`, stored per record at baseline
  creation and reproduced by scans). `random` is the unchanged default;
  `edges` always samples the first and last block (tampered file edges are
  always caught); `hybrid` guarantees the edges on top of the classic random
  picks (up to k+2 blocks). Changing the strategy requires re-baselining.
- **Joke-mode alias**: `--demo-checksumless` maps to `--joke-mode`; both keep
  working, both warn it is a demonstration that writes nothing and cannot be
  combined with real operations.

### Added — GUI
- **Strict Scan checkbox** (`python main.py --gui`): exposes the CLI's
  `--strict` mode behind a ttk.Checkbutton next to the scan controls, off by
  default. The BooleanVar is read on the Tk main thread in `scan_now()` and
  the worker receives a plain `bool` (workers never touch Tk variables or
  widgets); the checkbox is disabled while any operation runs and re-enabled
  after, like the buttons. `ScanOptions(strict=True)` keeps enforcing every
  strict implication (no fast path, no Bloom shortcut, paranoid entropy,
  sample-rate 1.0, full SHA-256 of every file) in `__post_init__` — nothing
  in `core/` changed. A persistent label shows the scan mode ("Scan mode:
  Default" / "Scan mode: Strict") of the *displayed* results — neither the
  bottom log bar (CRITICAL alerts overwrite its text) nor the progress label
  (it does not reset after a scan); toggling the checkbox starts nothing and
  changes nothing until the next scan. `gui_smoke_test.py` gained a
  metadata-spoof canary (rewritten in place — same size, same inode — with
  atime_ns/mtime_ns restored): the default scan reports it UNCHANGED (the
  size+mtime+inode fast path is fooled), the strict scan catches it as
  MODIFIED; all pre-existing assertions, including the CRITICAL alert checks,
  still pass.

### Changed — documentation
- **README rewritten** to 67 lines: one-paragraph description, condensed
  when-to-use table, quick start, artifacts table, GUI-vs-CLI parity table,
  test commands, links. Nothing was deleted: the architecture diagram, the
  scan pipeline, techniques A–I, the sampling math, performance trade-offs,
  the security model, statuses/exit codes and known limitations moved to
  **`TECHNICAL.md`** (and were updated for the new flags).
- **`SECURITY.md`** added: supported versions, reporting instructions, scope
  (toy/learning project, not production-hardened), and the explicit statement
  that probabilistic modes are not suitable for compliance.
- **`CHANGELOG.md`** added (this file).

### Tests
- Suite grew from 60 to **81 tests**, covering: anchoring (write/pass/fail,
  pre-scan check semantics, corrupt-tail fail-closed), strict mode (spoofed
  metadata, forced invariants, unsampled-block catch), honeyfile
  customisation (deploy/detect/validate), sampling strategies (edge
  guarantees, tiny files, strategy round-trip, unknown-strategy rejection),
  and the joke alias. Exit-code semantics and deterministic parallel ordering
  remain pinned.

## [0.1.0] — initial state

First packaged snapshot of the deliberately weird but technically solid FIM.

- **Baseline**: HMAC-SHA256-signed snapshot of one directory (stat triple +
  SHA-256 + entropy + Merkle root per file; full leaf layer up to 10 MiB,
  seeded block samples above). Key from `$ABSURDFIM_KEY`, `--keyfile`, or a
  generated mode-0600 `fim.key`; key files inside the monitored root refused.
- **Scan pipeline** (specs A–I): honeyfile paranoia → multi-attribute fast
  path → `--sample-rate` gate → Bloom pre-filter → full verification (Merkle
  leaf diff for small files, seeded block sampling for large ones, escalation
  to full SHA-256 on any sampled mismatch) → entropy heuristic. Symlinks and
  unreadable paths become ERROR rows; the scanner never crashes.
- **Honeyfiles**: realistic OOXML/CSV/credentials decoys, any deviation is
  CRITICAL (exit 3), GUI poll watchdog, CLI `--watch-honey` with ctypes
  inotify on Linux and polling fallback elsewhere.
- **Ledger**: append-only JSONL hash chain per scan, `--verify-ledger` audit
  (0 intact / 1 broken), detects edits, gaps and broken links.
- **Performance**: bounded thread-pool hashing (`--jobs`), streaming Bloom
  build, deterministic result ordering under parallelism.
- **JOKE MODE** (`--joke-mode`): checksum-free "linting" that reads nothing,
  writes nothing, and says so loudly. The absurdity is documented, not hidden.
- **GUI**: Tkinter window (worker threads + queue) for baseline / scan /
  deploy / watchdog.
- **Tests**: 60 tests (stdlib `unittest`) plus a headless GUI smoke test.

[Unreleased]: https://github.com/ajgiou/AbsurdFIM/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ajgiou/AbsurdFIM/releases/tag/v0.1.0
