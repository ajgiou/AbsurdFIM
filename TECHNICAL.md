# AbsurdFIM — technical reference

The deep documentation: architecture, the per-file scan pipeline, the honestly
assessed techniques (A–I), the sampling math, performance trade-offs, the
security model, exit codes, known limitations. The README stays short; nothing
was deleted from the project to get there — it all moved here.

## Repository layout

```
AbsurdFIM/
├── main.py                  CLI entry point (--gui launches the Tkinter app)
├── core/
│   ├── hasher.py            sha256 / entropy / HMAC / deep_measure
│   ├── merkle.py            MerkleTree (build, root, update_leaf, proof, empty)
│   ├── walk.py              symlink-aware traversal (never follows links)
│   ├── sampler.py           seeded block sampling (random | edges | hybrid)
│   ├── ledger.py            append-only hash-chain ledger (JSONL) + anchoring
│   ├── baseline.py          signed baseline + BloomFilter + key management
│   ├── honeyfile.py         decoys, HoneyWatchdog poller + HoneyWatcher (inotify)
│   ├── scanner.py           scan orchestration + report rendering
│   └── joke.py              JOKE MODE (checksum-free demonstration, opt-in)
├── gui/app.py               Tkinter window (worker threads + queue.Queue)
├── test_absurd_fim.py       81 tests (stdlib unittest)
├── gui_smoke_test.py        headless GUI smoke test (run under xvfb)
├── example_scan_output.txt  captured output of real CLI runs
├── TECHNICAL.md             this file
├── SECURITY.md              supported versions, scope, reporting
└── CHANGELOG.md             changes per version
```

## Architecture

```
                       +-----------------------------+
                       |         main.py (CLI)       |
                       | actions + exit codes 0/1/2/3|
                       +---+------------+-------+----+
                           |            |       |
     --create-baseline /   |   --scan   |       |  --verify-ledger
     --deploy-honey        |            |       |
                           v            |       v
              +---------------------+   |   +------------------+
              |   core.baseline     |   |   |   core.ledger    |
              |   resolve key       |   |   |   hash chain     |
              |   sign / load       |   |   |   (JSONL)        |
              |   Bloom build       |   |   +---------+--------+
              +----------+----------+   |             |
                         |              v             |
                         |   +--------------------+   |
                         +-->|   core.scanner     |<--+  (verify_ledger
                             |  per-file pipeline |      recomputes the
                             |  pooled hashing    |      public hashes)
                             |  threads)          |
                             +--+-------------+---+
                                |             |
                     check      |             |  full verify uses
                     decoys     v             v
              +------------------------+  +---------------------------+
              |    core.honeyfile      |  |  support modules          |
              |  deploy decoys         |  |  walk  (never follows     |
              |  check_honeyfiles      |  |         symlinks)         |
              |  HoneyWatchdog (poll)  |  |  hasher (sha256/entropy/  |
              |  HoneyWatcher (inotify,|  |         HMAC)             |
              |   ctypes, Linux-only)  |  |  merkle (blocks, proofs)  |
              +-----------+------------+  |  sampler (seeded blocks)  |
                          |               |  joke   (JOKE MODE)       |
                          v               +---------------------------+
              honeyfiles inside --root
              any disturbance = CRITICAL

              data/ artifacts: baseline.json   bloom.bin   ledger.jsonl
                               skipped.log     fim.key
```

## The scan pipeline (what happens to each file)

```
for each file in baseline AND on disk:
  1. Honeyfile?         → paranoid decoy check; ANY change = CRITICAL
  2. Fast path (D)      → size + mtime + inode all match? UNCHANGED (no content read)
  3. Sample gate (I)    → not selected? MODIFIED (metadata drifted), logged as skipped
  4. Bloom probe (C)    → fingerprint "definitely absent"? MODIFIED without hashing
                          (still reads 1 MiB for the entropy check)
                          "maybe present"? → full verification
  5. Full verification:
       size changed             → full SHA-256 compare
       small files (≤10 MiB)    → per-block Merkle compare, pinpoint changed block
       large files (>10 MiB)    → re-hash k sampled blocks; mismatch escalates to full hash
  6. Entropy (E)        → flags high entropy (> 7.5 bits/byte) as "possible encryption"
                          even if the hash still matches
ADDED / DELETED come from comparing the file lists. Symlinks and unreadable paths
become ERROR rows — the scanner never crashes.
```

`--strict` short-circuits the shortcuts: steps 2–4 never fire (fast path
disabled, Bloom shortcut disabled, `--sample-rate` forced to 1.0), and in step
5 large files get a full SHA-256 over every byte instead of the sampled path.
It is the only mode that proves content integrity for every file in one scan,
and it costs full I/O on every byte.

## The absurd techniques, honestly assessed

### A. Merkle-tree verification
Each file is split into 4 KiB blocks; leaves are block hashes, parents hash their children, and an odd trailing node pairs with itself (Bitcoin-style). The baseline stores each file's root hash plus the full leaf layer for files up to 10 MiB.

- **Actually useful:** a changed file gets pinpointed to the exact block (`changed_blocks` in the report), and `update_leaf()` propagates one changed leaf to the root in O(log n) hashes.
- **Honest trade-off:** to *find* the changed leaf you still have to read the blocks. The saving is in the tree walk, not the read. The plain full SHA-256 remains the final arbiter. A Merkle tree localises — it cannot detect anything the plain hash can't.

### B. Probabilistic block sampling
Files over 10 MiB are **not** fully hashed on scans by default. `sample_blocks(path, k=8, seed, strategy)` picks `k` distinct 4 KiB blocks with a seeded RNG and hashes only those. Any mismatch escalates to full verification.

**The math.** Detecting `t` tampered blocks out of `n` (uniform sampling of `k` blocks without replacement) has probability

```
P(detect) = 1 − C(n−t, k) / C(n, k)
```

Worst case, a single tampered block (`t = 1`): `P = k/n`. For a 100 MiB file with 4 KiB blocks (`n = 25600`) and `k = 8`:

| Scenario | Probability |
| --- | --- |
| Single scan, one tampered block | `8/25600` ≈ **0.031 %** |
| Daily scans for a year | `1 − (1 − k/n)^365` ≈ **10.9 %** |
| Ransomware encrypting half the blocks | `1 − C(n/2, k)/C(n, k)` ≈ **99.97 %** |

That per-scan blindness for small tampering is the deliberately absurd part (the self-test proves it: `test_large_file_sampling_can_miss_outside_blocks`). What keeps the scheme *sound*: any sampled mismatch escalates to full Merkle/SHA-256 verification — sampling alone never produces a false MODIFIED — and the baseline stores the seed, so scans are reproducible.

**Sampling strategies** (`--sample-strategy`, stored per record at `--create-baseline`; scans reproduce the stored choice):

| Strategy | Picks | Interior detection (single tampered block, n = 25600, k = 8) | First/last block |
| --- | --- | --- | --- |
| `random` (default) | k uniform over all blocks | `k/n` ≈ 0.031 % | same odds as any block |
| `edges` | first + last guaranteed; k−2 uniform from the interior | `~(k−2)/(n−2)` ≈ 0.023 % | **always caught (P = 1)** |
| `hybrid` | first + last guaranteed **plus** k uniform picks over the rest (≤ k+2 blocks) | `~k/(n−2)` ≈ 0.031 % | **always caught (P = 1)** |

`edges` and `hybrid` exist because attackers love appending and prepending; they close exactly that door at negligible extra I/O, in exchange for slightly worse (edges) or equal (hybrid) interior odds. Changing the strategy after baselining would compare the wrong blocks — the scan would escalate everything to full hashes and still reach correct verdicts, but do it properly: re-baseline.

### C. Bloom-filter pre-filter
A pure-Python Bloom filter (m = 16n bits, k = 4 hashes, ~0.24 % false-positive rate) is built over the baseline SHA-256 hashes **and** each file's metadata fingerprint `SHA-256(size:mtime_ns:ino)`, saved to `bloom.bin`. At scan time the current fingerprint is probed first:

- "Definitely absent" ⇒ metadata never existed in baseline ⇒ MODIFIED, **without hashing content**.
- "Maybe present" ⇒ run the honest path.

**Trade-offs:** a false positive only wastes work (never flips a verdict). "Absent" verdicts are sound because a drifted fingerprint *is* changed metadata — but the shortcut can't tell "attacker rewrote the file" from "someone ran `touch`". Use `--no-bloom-shortcut` (or `--strict`, which implies it) if you want that nuance back. Bonus: the content-hash side spots ADDED files that are copies/renames of baselined files.

### D. Multi-attribute fast path
`st_size`, `st_mtime_ns`, and `st_ino` must **all** match the baseline — otherwise content work happens. On a match the file is UNCHANGED with zero content I/O, and the entropy verdict reuses the baseline's cached value (identical content ⇒ identical entropy).

**Limits:** the fast path trusts metadata. An attacker who rewrites content and spoofs size/mtime/inode back defeats it. That's what `--paranoid-entropy` (read 1 MiB of *every* file) and re-baselining are for — and it's exactly what `--no-fast-path` turns off entirely: every common file's content is re-read and re-hashed each scan (a self-test spoofs the stat triple and proves the default scan says UNCHANGED while `--no-fast-path` says MODIFIED with the exact changed block). `--strict` implies `--no-fast-path` and also upgrades the large-file path from sampling to a full SHA-256 of every byte. Inode tracking assumes files aren't re-created with identical metadata.

**TOCTOU trade-off, honestly:** the fast path is a metadata shortcut, so its blind spot is the content behind the metadata. `--no-fast-path` removes that trust — but stat-then-read is still not atomic, so a file can change *between* the stat and the read, or after it. No scan-time flag closes that window; narrowing it to near-zero requires watching writes as they happen (`--watch-honey` does that for decoys) or snapshotting the filesystem. Full content re-reads cost full I/O per scan.

### E. Entropy-based ransomware heuristic
Shannon entropy of the first 1 MiB per file; > 7.5 bits/byte (configurable via `--entropy-threshold` at baseline creation) flags `SUSPICIOUS: high entropy — possible encryption`, including files whose hash matches (a high-entropy file baselined as-is keeps flagging).

**Trade-off:** 7.5 is blunt — compressed/encrypted media crosses it legitimately. It's an alert, never a verdict. And 1 MiB is a window, so a tiny payload encrypted at the file's end stays invisible.

### F. Honeyfiles / canary decoys
`deploy_honeyfiles(root)` writes realistic decoys — a minimal `.xlsx`, a `.docx`, a salary CSV, and a `staging_credentials.txt` — assembled from raw OOXML parts with `zipfile` + `xml.sax.saxutils`. Their paths and hashes go into the baseline's separate `honey_baseline` section. `check_honeyfiles()` treats *any* deviation (deletion, rewrite, size change, even a timestamp touch) as CRITICAL. In the GUI a `HoneyWatchdog` daemon thread polls every 2 s, independent of the scan cycle; in the CLI alerts print first and the process exits with code 3.

**Customisation** (CLI: `--honey-names NAME1,NAME2,...` and `--honey-dir SUBDIR`; API: `deploy_honeyfiles(..., names=..., subdir=...)`):

- `--honey-names` replaces the built-in decoy set with your file names. A name that matches a built-in decoy keeps its realistic content and kind; any other name gets a deterministic plain-text canary (kind `canary`) that honestly announces itself. Omitted ⇒ the classic four decoys (backward compatible).
- `--honey-dir SUBDIR` deploys into `root/SUBDIR` (created as needed). Records are keyed by the path relative to the root (`"subdir/name"`), so baseline verification, the scanner, and the watchers work unchanged.
- Both reject path escapes: names must be plain file names, the subdirectory must stay inside the monitored root (no absolute paths, no `..`). Violations are exit code 1.

`--watch-honey` adds an early-warning watcher between scans (`HoneyWatcher`): on Linux it arms **inotify through ctypes** — the stdlib ships no inotify binding and this project ships no dependencies — so a write, attribute touch, rename or deletion of any decoy triggers the paranoid check within milliseconds. Anywhere inotify is unavailable (or registration fails), it silently degrades to the same 2 s polling loop: later alert, identical wording. The watcher never decides verdicts itself — events merely trigger the authoritative stat+hash comparison, and reads (`cat staging_credentials.txt`) are deliberately not watched. `Ctrl-C` stops it.

**Trade-off:** decoys announce themselves to a careful attacker (fixed names in one directory — which is precisely what `--honey-names`/`--honey-dir` let you vary). inotify closes most of the polling blind window but is Linux-only and still not atomic — the check, not the event, is the authority — and outside Linux the 2 s polling window remains.

### G. Tamper-evident ledger
Every scan appends `{seq, timestamp, scan_summary, prev_hash, hash}` to `data/ledger.jsonl`, where `hash` is SHA-256 over the canonical record chained to the previous record (genesis: 64 zeros). `verify_ledger()` detects edited records, broken links, and sequence gaps — and `--verify-ledger` runs it from the CLI: it needs no key and no `--root` (the chain hashes are public), prints `ledger intact : True/False` with per-record problems, and exits 0 intact / 1 broken. A missing ledger is reported, not an error.

**External anchoring** closes the one hole the chain cannot: an attacker who rewrites the *whole* file (rebuilding a self-consistent chain) wins silently against `--verify-ledger` alone. Publish the latest hash somewhere the attacker cannot edit:

- `--anchor-ledger DEST` prints the latest record's hash and writes it to DEST (a file path, or `-` for stdout). Runs after a `--scan` (anchoring the just-appended record), with `--verify-ledger`, or standalone.
- `--check-anchor HASH` verifies the latest ledger hash against HASH; exit 1 on mismatch. Standalone it checks the current head; with `--scan` it checks the ledger *before* the scan appends (an anchor captured after the previous scan can only match there), and a mismatch refuses to extend a possibly-rewritten chain — exit 1, no scan.
- Helpers: `ledger.latest_hash(path)` and `ledger.verify_anchor(expected, path)`.

**Trade-off:** the chain catches *incremental* tampering; the anchor catches *wholesale* rewriting — but only as well as you protect the anchor. If you write it to a file in the same directory, you have achieved nothing; publish it, print it, or store it elsewhere.

### H. Checksum-free demonstration — JOKE MODE
`--joke-mode` (alias `--demo-checksumless`) assigns a random UUID as every file's "checksum" **without reading a single byte**. It prints the required warning ("integrity guarantees are disabled"), cannot be combined with real integrity operations (exit 1 if you try), and writes nothing. It exists to show what an absurd optimization looks like when it stops pretending. The alias exists because "joke mode" undersells how useful a demonstration of *absence of guarantees* can be in a classroom.

### I. Randomised verification schedule
`--sample-rate 0.5` full-verifies a random half of the non-honeyfile set per scan (seedable via `ScanOptions.selection_seed`). Skipped files still get the fast path, so drifted files are still reported MODIFIED — what's lost is the content-level nuance (hash vs metadata-only change) and the entropy read. Every skipped path goes to `skipped.log` and is counted in the report and ledger. Honeyfiles are never skipped. `--strict` forces the rate to 1.0 — partial coverage would be its opposite.

## Performance knobs and trade-offs

- **Parallel hashing** (default): per-file content work in scans runs on a bounded `ThreadPoolExecutor` (`--jobs N`, default auto-capped at 8; `--jobs 1` is sequential). Threads, not processes: SHA-256 releases the GIL inside `hashlib` and the work is I/O-bound. Result order is deterministic — a parallel scan produces the byte-identical report of a sequential one (asserted by the self-test).
- **Streaming Bloom build**: baseline construction feeds the Bloom filter through a generator instead of materialising every fingerprint; memory stays O(1) per file regardless of tree size. Filter size and FP behaviour are unchanged.
- **`--no-fast-path` is the off switch for cheap**: it trades the zero-I/O fast path for full content re-reads of every common file on every scan. Use it when the machine can afford it.
- **`--strict` is the most expensive honest thing here**: no fast path, no Bloom shortcut, no sampling, no skips — every byte of every file is read and hashed each scan. It is the only mode whose UNCHANGED verdicts prove content integrity for every file in one pass; everything cheaper is probabilistic or metadata-based somewhere.
- **Sampling strategies cost nothing extra**: `edges` hashes the same k blocks (just differently chosen); `hybrid` hashes up to k+2. Both re-read only the sampled pages.

## Security model

- The baseline payload is signed with **HMAC-SHA256**; `load_baseline` verifies the signature *before* trusting the content, every startup (CLI and GUI). A wrong key and a tampered file are indistinguishable.
- Key sources, in order: `$ABSURDFIM_KEY`, `--keyfile` / `$ABSURDFIM_KEYFILE`, or a generated `<data-dir>/fim.key`. Generated keys get mode **0600**; looser modes are repaired on load; key files inside the monitored root are refused; the key is never printed or logged.
- Symlinks are **never followed** (they become ERROR rows). Traversal is iterative, `os.scandir`-based, and reports unreadable directories as ERROR entries instead of crashing.
- Comparison digests go through `hmac.compare_digest` where it matters.
- Honeyfile custom names/subdirs are validated against path escapes at the API boundary.

## Statuses & exit codes

| Status      | Meaning                                                   |
| ----------- | --------------------------------------------------------- |
| `UNCHANGED` | fast-path match, or content verified identical            |
| `MODIFIED`  | metadata/content differs from baseline (reason tells which)|
| `ADDED`     | on disk, absent from baseline                             |
| `DELETED`   | in baseline, missing on disk                              |
| `ERROR`     | unreadable path/directory, or un-followed symlink         |

Exit codes: `0` clean · `2` changes detected · `3` CRITICAL honeyfile alert · `1` operational error. Any CRITICAL alert overrides `2`. Additional `1` sources: a broken `--verify-ledger` chain, a `--check-anchor` mismatch, or an anchor request with no ledger records. With `--scan --check-anchor`, a CRITICAL alert (3) keeps precedence over an anchor-related `1`; a pre-scan anchor mismatch aborts the scan with `1`.

## Tests

```bash
python test_absurd_fim.py -v          # 81 tests across hashing, Merkle, Bloom,
                                      # sampler strategies, ledger + anchoring,
                                      # honeyfiles (incl. customisation), the
                                      # watcher, baselines, scanner, strict mode,
                                      # CLI wiring, joke mode
xvfb-run -a python gui_smoke_test.py  # drives the real Tkinter window headlessly
```

The self-test creates temp directories, deploys honeyfiles, builds baselines, mutates files, and asserts the scanner reports the expected statuses. Beyond the basic pipeline it pins down the sharper edges:

- a single-character edit of the baseline payload **with the signature field left byte-identical** is still rejected (HMAC over the canonical payload);
- sampling block indices are pinned for a fixed seed and reproduce from the baseline-stored seed;
- `edges`/`hybrid` baselines always sample the first and last block, and a tampered first or last block is always caught (the interior keeps the honest probabilistic odds);
- a tampered *sampled* block runs the full escalation chain — sampled mismatch → full SHA-256 → MODIFIED with both digests named — while a tampered *unsampled* block is (honestly) missed that scan — and `--strict` catches it;
- spoofed stat metadata is UNCHANGED under the default fast path and MODIFIED under `--strict`;
- parallel scans (`workers=1/4/8`) produce identical verdicts and identical result ordering;
- the honeyfile watcher fires CRITICAL alerts through both backends (real ctypes inotify on Linux, polling forced elsewhere) and reports which backend it chose;
- custom honeyfile names/subdirs deploy, baseline, and alert on modification; path escapes are rejected;
- `--verify-ledger` exits 0 on an intact chain and 1 after a forged record; `--anchor-ledger` publishes the exact latest hash and `--check-anchor` passes on match, fails with 1 on mismatch, and refuses to scan over a stale anchor.

## Example output

[`example_scan_output.txt`](example_scan_output.txt) is a captured session of real runs, not hand-written prose. Read it before running anything yourself — it shows exactly what you will see:

- `--deploy-honey --create-baseline`: which decoys are written, the per-file "hashed …" progress, the signed baseline summary;
- a plain `--scan`: the full report shape — status blocks, the CRITICAL honeyfile alert, Bloom-shortcut and fast-path reasons, entropy flags, the appended ledger record, and exit code 3;
- the same scan with `--no-bloom-shortcut`: how the same files get more nuanced verdicts (full SHA-256 compare, sampled-block escalation with changed blocks listed, metadata-drift UNCHANGED);
- `--scan --sample-rate 0.5`: three files skipped with their paths counted;
- `--joke-mode`: the UUID "checksums" and its warning line;
- a `verify_ledger` run over the resulting hash chain (`ledger intact: True`).

A snippet:

```
 statuses      : UNCHANGED=5  MODIFIED=4  ADDED=1  DELETED=1  ERROR=1
 entropy flags : 3   honeyfile alerts: 1   skipped: 0 (probabilistic coverage)
 *** CRITICAL *** HONEYFILE MODIFIED: performance_review_notes.docx — mtime changed (...); size changed (1061 -> 16); content hash changed (f2416563172d… -> 67579186228e…)
 [UNCHANGED] archive.enc
            └─ fast path: size + mtime_ns + inode all match baseline
            └─ SUSPICIOUS: high entropy — possible encryption (entropy 7.994 bits/byte)
 [MODIFIED ] vault_2027.dat
            └─ sampled block(s) [351] mismatch -> escalated to full SHA-256 verify: digest differs (4905c8dc3e1f… -> 1a16c016e7d0…)
```

(The capture predates the newer flags — `--no-fast-path`, `--jobs`, `--verify-ledger`, `--watch-honey`, `--strict`, `--anchor-ledger`, `--check-anchor`, `--honey-names`, `--honey-dir`, `--sample-strategy` — so it does not show their output; the sections above describe what they print.)

## Known limitations

- Single-node, single-user design.
- The ledger needs an external hash anchor to survive wholesale rewrites (`--anchor-ledger` / `--check-anchor` make the workflow explicit; the anchor is only as safe as where you put it).
- Fast-path trusts stat metadata (see D); `--no-fast-path` removes that trust but stat-then-read remains a TOCTOU window — no scan flag can close it. `--strict` narrows the trust further but is still not a snapshot.
- Sampling (`random`/`edges`/`hybrid`) and `--sample-rate` are probabilistic by design; only `--strict` proves every file in one scan, at full-I/O cost.
- `edges` trades slightly worse interior detection for guaranteed edge detection; it is a re-allocation of the same budget, not extra coverage (that's `hybrid`).
- The inotify honeyfile watcher is Linux-only (ctypes) and still event-triggered, not atomic; elsewhere the 2 s polling window applies.
- Scan-time parallelism is thread-based and tuned for I/O-bound hashing; it is not a claim of multi-core cryptographic throughput.
- `st_ino` is meaningless across filesystems, and restore-from-backup tools that re-create inodes will show as metadata drift until you re-sign the baseline.
- The GUI uses Tk's threaded subset only: workers never touch widgets; all results flow through `queue.Queue` and render on the main loop. The GUI exposes the default scan options plus a "Strict Scan" checkbox (the `--strict` equivalent); `--anchor-ledger`, `--check-anchor`, `--honey-names`, `--honey-dir`, `--sample-strategy` (and the other tuning flags) are CLI-only.
