# AbsurdFIM

**A File Integrity Monitor built from deliberately weird — but technically solid — parts.**

AbsurdFIM takes a signed snapshot ("baseline") of a folder, then on later scans reports every file that was MODIFIED, ADDED, DELETED, UNCHANGED, or ERROR. On top of normal hashing it layers some intentionally absurd optimizations — Merkle trees, random block sampling, a Bloom filter, entropy checks, and decoy honeyfiles. Each is implemented honestly, measured, and its trade-offs documented. The absurdity is the point of the exercise.

Pure Python 3.10+, standard library only. No pip installs.

```
AbsurdFIM/
├── main.py                  CLI entry point (--gui launches the Tkinter app)
├── core/
│   ├── hasher.py            sha256 / entropy / HMAC / deep_measure
│   ├── merkle.py            MerkleTree (build, root, update_leaf, proof)
│   ├── walk.py              symlink-aware traversal (never follows links)
│   ├── sampler.py           seeded random block sampling
│   ├── ledger.py            append-only hash-chain ledger (JSONL)
│   ├── baseline.py          signed baseline + BloomFilter + key management
│   ├── honeyfile.py         decoy deployment + HoneyWatchdog thread
│   ├── scanner.py           scan orchestration + report rendering
│   └── joke.py              JOKE MODE (checksum-free linting, opt-in)
├── gui/app.py               Tkinter window (worker threads + queue.Queue)
├── test_absurd_fim.py       48 tests (stdlib unittest)
├── gui_smoke_test.py        headless GUI smoke test (run under xvfb)
└── example_scan_output.txt  captured output of real CLI runs
```

## Quick start

```bash
# 1) Key: export one, or let AbsurdFIM generate <data-dir>/fim.key (mode 0600)
export ABSURDFIM_KEY='a long random secret'

# 2) Deploy canaries and take the first signed baseline
python main.py --root /srv/important --deploy-honey --create-baseline

# 3) Later scans
python main.py --root /srv/important --scan              # 0 clean, 2 changed, 3 CRITICAL
python main.py --root /srv/important --scan --sample-rate 0.5
python main.py --root /srv/important --scan --no-bloom-shortcut --paranoid-entropy

# 4) The absurd corner
python main.py --root /srv/important --joke-mode

# 5) Or point-and-click
python main.py --gui
```

Artifacts live in `--data-dir` (default `./data`):

| File             | Purpose                                                  |
| ---------------- | -------------------------------------------------------- |
| `baseline.json`  | HMAC-SHA256-signed baseline (files + honeyfiles)         |
| `bloom.bin`      | persisted Bloom filter over baseline hashes/fingerprints |
| `ledger.jsonl`   | tamper-evident scan history (hash chain)                 |
| `skipped.log`    | which files `--sample-rate` skipped, per scan            |
| `fim.key`        | generated secret key, mode 0600 (never logged)           |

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
       large files (>10 MiB)    → re-hash k random blocks; mismatch escalates to full hash
  6. Entropy (E)        → flags high entropy (> 7.5 bits/byte) as "possible encryption"
                          even if the hash still matches
ADDED / DELETED come from comparing the file lists. Symlinks and unreadable paths
become ERROR rows — the scanner never crashes.
```

## The absurd techniques, honestly assessed

### A. Merkle-tree verification
Each file is split into 4 KiB blocks; leaves are block hashes, parents hash their children, and an odd trailing node pairs with itself (Bitcoin-style). The baseline stores each file's root hash plus the full leaf layer for files up to 10 MiB.

- **Actually useful:** a changed file gets pinpointed to the exact block (`changed_blocks` in the report), and `update_leaf()` propagates one changed leaf to the root in O(log n) hashes.
- **Honest trade-off:** to *find* the changed leaf you still have to read the blocks. The saving is in the tree walk, not the read. The plain full SHA-256 remains the final arbiter. A Merkle tree localises — it cannot detect anything the plain hash can't.

### B. Probabilistic block sampling
Files over 10 MiB are **not** fully hashed on scans. `sample_blocks(path, k=8, seed)` picks `k` distinct 4 KiB blocks with a seeded RNG and hashes only those. Any mismatch escalates to full verification.

- **The math:** detecting `t` tampered blocks out of `n` has probability `1 − C(n−t, k)/C(n, k)`. A single tampered block is caught with probability `k/n` — **≈ 0.031 % per scan** for a 100 MiB file with `k = 8`. That blindness is the absurd part (the self-test proves it: `test_large_file_sampling_can_miss_outside_blocks`).
- **What it's still good for:** ransomware that encrypts half the blocks is caught ~99.97 % of the time, and repeated scans compound the odds. The seed makes scans reproducible.

### C. Bloom-filter pre-filter
A pure-Python Bloom filter (m = 16n bits, k = 4 hashes, ~0.24 % false-positive rate) is built over the baseline SHA-256 hashes **and** each file's metadata fingerprint `SHA-256(size:mtime_ns:ino)`, saved to `bloom.bin`. At scan time the current fingerprint is probed first:

- "Definitely absent" ⇒ metadata never existed in baseline ⇒ MODIFIED, **without hashing content**.
- "Maybe present" ⇒ run the honest path.

**Trade-offs:** a false positive only wastes work (never flips a verdict). "Absent" verdicts are sound because a drifted fingerprint *is* changed metadata — but the shortcut can't tell "attacker rewrote the file" from "someone ran `touch`". Use `--no-bloom-shortcut` if you want that nuance back. Bonus: the content-hash side spots ADDED files that are copies/renames of baselined files.

### D. Multi-attribute fast path
`st_size`, `st_mtime_ns`, and `st_ino` must **all** match the baseline — otherwise content work happens. On a match the file is UNCHANGED with zero content I/O, and the entropy verdict reuses the baseline's cached value (identical content ⇒ identical entropy).

**Limits:** the fast path trusts metadata. An attacker who rewrites content and spoofs size/mtime/inode back defeats it. That's what `--paranoid-entropy` (read 1 MiB of *every* file) and re-baselining are for. Inode tracking assumes files aren't re-created with identical metadata.

### E. Entropy-based ransomware heuristic
Shannon entropy of the first 1 MiB per file; > 7.5 bits/byte (configurable via `--entropy-threshold` at baseline creation) flags `SUSPICIOUS: high entropy — possible encryption`, including files whose hash matches (a high-entropy file baselined as-is keeps flagging).

**Trade-off:** 7.5 is blunt — compressed/encrypted media crosses it legitimately. It's an alert, never a verdict. And 1 MiB is a window, so a tiny payload encrypted at the file's end stays invisible.

### F. Honeyfiles / canary decoys
`deploy_honeyfiles(root)` writes realistic decoys — a minimal `.xlsx`, a `.docx`, a salary CSV, and a `staging_credentials.txt` — assembled from raw OOXML parts with `zipfile` + `xml.sax.saxutils`. Their paths and hashes go into the baseline's separate `honey_baseline` section. `check_honeyfiles()` treats *any* deviation (deletion, rewrite, size change, even a timestamp touch) as CRITICAL. In the GUI a `HoneyWatchdog` daemon thread polls every 2 s, independent of the scan cycle; in the CLI alerts print first and the process exits with code 3.

**Trade-off:** decoys announce themselves to a careful attacker (fixed names in one directory), and polling has a 2 s blind window (inotify would be tighter but isn't in the stdlib).

### G. Tamper-evident ledger
Every scan appends `{seq, timestamp, scan_summary, prev_hash, hash}` to `data/ledger.jsonl`, where `hash` is SHA-256 over the canonical record chained to the previous record (genesis: 64 zeros). `verify_ledger()` detects edited records, broken links, and sequence gaps.

**Trade-off:** the chain catches *incremental* tampering, not wholesale rewriting — an attacker who rebuilds the whole file wins silently unless you anchor the latest `hash` somewhere external (publish it, print it, store it elsewhere).

### H. Checksum-free linting — JOKE MODE
`--joke-mode` assigns a random UUID as every file's "checksum" **without reading a single byte**. It prints the required warning, cannot be combined with real integrity operations, and writes nothing. It exists to show what an absurd optimization looks like when it stops pretending.

### I. Randomised verification schedule
`--sample-rate 0.5` full-verifies a random half of the non-honeyfile set per scan (seedable via `ScanOptions.selection_seed`). Skipped files still get the fast path, so drifted files are still reported MODIFIED — what's lost is the content-level nuance (hash vs metadata-only change) and the entropy read. Every skipped path goes to `skipped.log` and is counted in the report and ledger. Honeyfiles are never skipped.

## Security model

- The baseline payload is signed with **HMAC-SHA256**; `load_baseline` verifies the signature *before* trusting the content, every startup (CLI and GUI). A wrong key and a tampered file are indistinguishable.
- Key sources, in order: `$ABSURDFIM_KEY`, `--keyfile` / `$ABSURDFIM_KEYFILE`, or a generated `<data-dir>/fim.key`. Generated keys get mode **0600**; looser modes are repaired on load; key files inside the monitored root are refused; the key is never printed or logged.
- Symlinks are **never followed** (they become ERROR rows). Traversal is iterative, `os.scandir`-based, and reports unreadable directories as ERROR entries instead of crashing.
- Comparison digests go through `hmac.compare_digest` where it matters.

## Statuses & exit codes

| Status      | Meaning                                                   |
| ----------- | --------------------------------------------------------- |
| `UNCHANGED` | fast-path match, or content verified identical            |
| `MODIFIED`  | metadata/content differs from baseline (reason tells which)|
| `ADDED`     | on disk, absent from baseline                             |
| `DELETED`   | in baseline, missing on disk                              |
| `ERROR`     | unreadable path/directory, or un-followed symlink         |

Exit codes: `0` clean · `2` changes detected · `3` CRITICAL honeyfile alert · `1` operational error. Any CRITICAL alert overrides `2`.

## Tests

```bash
python test_absurd_fim.py -v          # 48 tests across hashing, Merkle, Bloom,
                                      # sampler, ledger, honeyfiles, baselines,
                                      # scanner, joke mode
xvfb-run -a python gui_smoke_test.py  # drives the real Tkinter window headlessly
```

The self-test creates temp directories, deploys honeyfiles, builds baselines, mutates files, and asserts the scanner reports the expected statuses — including that a tampered large file is caught via sampling escalation, that a tampered *unsampled* block is (honestly) missed, and that the ledger verifies.

## Example output

`example_scan_output.txt` has full captured runs. A snippet:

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

## Known limitations

- Single-node, single-user design.
- The ledger needs an external hash anchor to survive wholesale rewrites.
- Fast-path trusts stat metadata (see D).
- Sampling and `--sample-rate` are probabilistic by design.
- `st_ino` is meaningless across filesystems, and restore-from-backup tools that re-create inodes will show as metadata drift until you re-sign the baseline.
- The GUI uses Tk's threaded subset only: workers never touch widgets; all results flow through `queue.Queue` and render on the main loop.