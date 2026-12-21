"""Scan orchestration (specs A–I): fast path → Bloom → sampling/Merkle → entropy.

Per-file decision pipeline for files present in both baseline and disk::

    1. honeyfile?            → dedicated paranoid check (hash always, CRITICAL alerts)
    2. multi-attribute fast path (spec D, optional — see trust_fast_path)
       size + mtime_ns + ino all equal  → UNCHANGED, zero content I/O
       (entropy verdict reuses the baseline-cached value — identical content
        implies identical entropy, so no read is needed)
       With ``trust_fast_path=False`` (CLI ``--no-fast-path``) this step is
       skipped entirely: every common file's content is re-read and hashed
       each scan. That defeats an attacker who rewrites content and spoofs
       the stat triple back to baseline values, at the cost of full I/O per
       scan — and it does NOT close the stat/read TOCTOU window, it only
       stops trusting the metadata half of it (see README section D).
    3. not selected by --sample-rate (spec I) → MODIFIED (metadata drifted),
       full verification skipped, logged to data/skipped.log
    4. Bloom pre-filter (spec C): probe SHA-256(size:mtime_ns:ino)
       "definitely absent" → MODIFIED without hashing content
       (first 1 MiB is still read for the entropy heuristic — security beats speed)
       "maybe present"     → full verification below
    5. full verification:
       size differs            → full SHA-256 compare
       leaves stored (≤10 MiB) → stream block hashes, diff against stored
                                 leaves, update_leaf() walk for the changed
                                 ones (spec A); no diff ⇒ UNCHANGED (metadata
                                 drift only)
       large file (spec B)     → re-hash the seeded sampled blocks; any
                                 mismatch escalates to full SHA-256
    6. entropy heuristic (spec E): flag "SUSPICIOUS: high entropy — possible
       encryption" whenever the measured (or cached) entropy exceeds the
       threshold — including files whose hash matches the baseline.

The per-file content work (added-file hashing, full verification) runs on a
bounded ``ThreadPoolExecutor``; results are collected strictly in input order
so the report and the results mapping stay deterministic regardless of thread
completion order (see :func:`_run_file_jobs` for why threads, not processes).

The function never raises for per-file problems: unreadable files become
ERROR results (spec: handle permission errors gracefully).
"""

from __future__ import annotations

import functools
import os
import random
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from core import baseline as baseline_mod
from core import hasher, honeyfile, ledger, sampler, walk
from core.baseline import BloomFilter
from core.merkle import MerkleTree

# Status vocabulary (exactly the five categories of the spec).
UNCHANGED = "UNCHANGED"
MODIFIED = "MODIFIED"
ADDED = "ADDED"
DELETED = "DELETED"
ERROR = "ERROR"

# Display order used by print_report() to group rows (most alarming first).
# Kept as a module constant rather than inlined so every renderer (CLI report,
# GUI, future JSON consumers) agrees on one ordering.
_STATUS_ORDER = {DELETED: 0, MODIFIED: 1, ADDED: 2, ERROR: 3, UNCHANGED: 4}

#: Upper bound on scan-time hashing threads when ScanOptions.workers == 0 (auto).
MAX_DEFAULT_WORKERS = 8

MAX_LEDGER_EXAMPLES = 20


@dataclass
class ScanOptions:
    """Tunables for one scan (all have sane defaults)."""

    data_dir: Path                                   # where bloom/ledger/skip log live
    sample_rate: float = 1.0                         # spec I: 1.0 = verify everything
    selection_seed: int | None = None                # reproducible --sample-rate picks
    bloom_shortcut: bool = True                      # allow the spec-C "definitely absent" shortcut
    write_ledger: bool = True                        # append record to data/ledger.jsonl (spec G)
    paranoid_entropy: bool = False                   # spec E literal mode: read 1 MiB of EVERY file,
                                                     # defeating metadata-spoofing fast-path bypasses
    trust_fast_path: bool = True                     # spec D: trust size+mtime_ns+ino match. False
                                                     # (CLI --no-fast-path) = always re-read content;
                                                     # defeats stat-spoofing, costs full I/O per scan.
                                                     # Still subject to the stat/read TOCTOU window.
    workers: int = 0                                 # hashing thread pool size; 0 = auto (min(8, CPUs)),
                                                     # 1 = sequential. Ordering of results is unaffected.
    strict: bool = False                             # CLI --strict: the paranoid mode. Implies (see
                                                     # __post_init__) no-fast-path, no-bloom-shortcut,
                                                     # paranoid-entropy, sample-rate 1.0 and a full
                                                     # SHA-256 of every file instead of block sampling.
                                                     # The only mode that PROVES content integrity for
                                                     # every file in one scan; costs full I/O per scan.

    def __post_init__(self) -> None:
        """Enforce the --strict implications in one place, not scattered."""
        if self.strict:
            # No fast path (re-read everything), no Bloom shortcut (no
            # metadata-only verdicts), paranoid entropy (1 MiB read of every
            # file — though under strict every byte is read anyway), no
            # --sample-rate skips, and no block sampling anywhere.
            self.trust_fast_path = False
            self.bloom_shortcut = False
            self.paranoid_entropy = True
            self.sample_rate = 1.0


@dataclass
class FileResult:
    """Verdict for one path, relative to the monitored root."""

    path: str
    status: str
    reason: str = ""
    size: int | None = None
    entropy: float | None = None
    high_entropy: bool = False
    probabilistic: bool = False        # verdict relies on sampling / skipped verification
    changed_blocks: list[int] = field(default_factory=list)
    honeyfile: bool = False


@dataclass
class ScanResult:
    """Aggregate outcome of one scan."""

    root: Path
    started_utc: str
    duration_ms: int
    results: dict[str, FileResult]
    summary: dict[str, int]
    alerts: list[str]                  # CRITICAL honeyfile alerts (spec F)
    skipped: list[str]                 # paths not fully verified (--sample-rate)
    ledger_seq: int | None = None
    ledger_hash: str | None = None


def scan(root: Path, baseline: dict[str, Any], options: ScanOptions) -> ScanResult:
    """Run one full scan of *root* against the verified *baseline* (spec orchestration)."""
    started = time.monotonic()
    root = Path(root).resolve()
    started_utc = ledger._utc_now_iso()
    threshold = float(baseline.get("entropy_threshold", baseline_mod.DEFAULT_ENTROPY_THRESHOLD))
    block_size = int(baseline.get("block_size", 4096))
    sample_k = int(baseline.get("sample_k", sampler.DEFAULT_K))

    results: dict[str, FileResult] = {}

    # ---- 0. honeyfiles first: alerts are CRITICAL regardless of scan cycle (spec F)
    honey_alerts = honeyfile.check_honeyfiles(root, baseline)
    honey_section: dict[str, Any] = baseline.get("honey_baseline", {})
    alert_text = [f"*** CRITICAL *** {a}" for a in honey_alerts]
    alert_by_path = {a.path: a for a in honey_alerts}

    # ---- 1. traverse the tree
    treewalk = walk.iter_tree(root)
    disk_rels = {p.relative_to(root).as_posix() for p in treewalk.files}
    base_rels = set(baseline.get("files", {}))

    deleted_rels = sorted(base_rels - disk_rels)
    added_rels = sorted(disk_rels - base_rels)
    common_rels = sorted(disk_rels & base_rels)
    non_honey_common = [rel for rel in common_rels if rel not in honey_section]

    # ---- 2. --sample-rate selection (spec I): fraction of files get FULL verification
    selected: set[str]
    skipped: list[str] = []
    rate = min(max(options.sample_rate, 0.0), 1.0)
    if rate >= 1.0:
        selected = set(non_honey_common)
    else:
        rng = random.Random(options.selection_seed)
        keep = round(len(non_honey_common) * rate)
        selected = set(rng.sample(non_honey_common, keep)) if keep else set()
        skipped = sorted(set(non_honey_common) - selected)
        if options.data_dir is not None:
            log_path = Path(options.data_dir) / "skipped.log"
            try:
                log_path.parent.mkdir(parents=True, exist_ok=True)
                with log_path.open("a", encoding="utf-8") as fh:
                    fh.write(f"{started_utc} sample_rate={rate} skipped={len(skipped)}\n")
                    for rel in skipped:
                        fh.write(f"  {rel}\n")
            except OSError:
                pass  # logging must never break the scan

    # ---- 3. DELETED: in baseline, absent on disk
    for rel in deleted_rels:
        result = FileResult(rel, DELETED, "present in baseline, missing on disk")
        if rel in honey_section:
            result.honeyfile = True
            result.reason = "honeyfile deleted — see CRITICAL alert"
        result.size = baseline["files"][rel]["size"]
        results[rel] = result

    # ---- 4. ADDED: on disk, absent from baseline (content hashing is pooled)
    bloom = None
    if options.data_dir is not None:
        bloom = baseline_mod.load_or_build_bloom(baseline, Path(options.data_dir) / baseline_mod.BLOOM_NAME)
    added_jobs: list[tuple[str, Callable[[], FileResult]]] = [
        (rel, functools.partial(_measure_added_file, rel, root, threshold, bloom))
        for rel in added_rels
    ]
    results.update(_run_file_jobs(added_jobs, _resolve_workers(options)))

    # ---- 5. common files (in baseline and on disk)
    if options.bloom_shortcut and bloom is None and options.data_dir is not None:
        bloom = baseline_mod.load_or_build_bloom(baseline, Path(options.data_dir) / baseline_mod.BLOOM_NAME)

    # Honeyfiles stay sequential (≤4 decoys, and their alert bookkeeping is
    # already done); every other common file becomes a pooled job. Results are
    # merged back in the original sorted common_rels order so the results
    # mapping is byte-for-byte identical to a sequential scan.
    honey_results: dict[str, FileResult] = {}
    common_jobs: list[tuple[str, Callable[[], FileResult]]] = []
    for rel in common_rels:
        if rel in honey_section:
            honey_results[rel] = _check_honey_status(rel, root, rel in alert_by_path)
            continue
        record = baseline["files"][rel]
        common_jobs.append(
            (rel, functools.partial(
                _verify_common_file, rel, root, record, options, selected,
                bloom, block_size, sample_k, threshold,
            ))
        )
    verified = _run_file_jobs(common_jobs, _resolve_workers(options))
    for rel in common_rels:
        results[rel] = honey_results[rel] if rel in honey_results else verified[rel]

    # ---- 6. symlinks and unreadable directories → ERROR entries (never crash)
    for link in treewalk.symlinks:
        rel = link.relative_to(root).as_posix()
        results[rel] = FileResult(rel, ERROR, "symlink not followed (no-follow security policy)")
    for dir_path, reason in treewalk.dir_errors:
        rel = dir_path.relative_to(root).as_posix() + "/"
        results[rel] = FileResult(rel, ERROR, f"cannot list directory: {reason}")

    # ---- 7. summary + ledger (spec G)
    counts = {status: 0 for status in (UNCHANGED, MODIFIED, ADDED, DELETED, ERROR)}
    entropy_flagged: list[str] = []
    for result in results.values():
        counts[result.status] += 1
        if result.high_entropy:
            entropy_flagged.append(result.path)

    summary = {
        "root": str(root),
        "started_utc": started_utc,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "sample_rate": rate,
        "counts": counts,
        "files_seen": len(results),
        "entropy_flagged": entropy_flagged[:MAX_LEDGER_EXAMPLES],
        "entropy_threshold": threshold,
        "honey_alerts": len(alert_text),
        "skipped_count": len(skipped),
        "skipped_sample": skipped[:MAX_LEDGER_EXAMPLES],
        "symlinks_ignored": len(treewalk.symlinks),
    }

    result_obj = ScanResult(
        root=root,
        started_utc=started_utc,
        duration_ms=summary["duration_ms"],
        results=results,
        summary={
            "UNCHANGED": counts[UNCHANGED],
            "MODIFIED": counts[MODIFIED],
            "ADDED": counts[ADDED],
            "DELETED": counts[DELETED],
            "ERROR": counts[ERROR],
            "entropy_flagged": len(entropy_flagged),
            "honey_alerts": len(alert_text),
            "skipped": len(skipped),
        },
        alerts=alert_text,
        skipped=skipped,
    )

    if options.write_ledger:
        sealed = ledger.append_record(
            Path(options.data_dir) / "ledger.jsonl", {"scan_summary": summary}
        )
        result_obj.ledger_seq = sealed["seq"]
        result_obj.ledger_hash = sealed["hash"]
    return result_obj


# --------------------------------------------------------------------- helpers


def _resolve_workers(options: ScanOptions) -> int:
    """Resolve ScanOptions.workers into a concrete thread count (0 = auto)."""
    if options.workers > 0:
        return options.workers
    return max(1, min(MAX_DEFAULT_WORKERS, os.cpu_count() or 1))


def _run_file_jobs(
    jobs: list[tuple[str, Callable[[], FileResult]]],
    workers: int,
) -> dict[str, FileResult]:
    """Run per-file jobs, returning ``{rel: result}`` in *jobs* order.

    Determinism guarantee: results are collected strictly in input order
    regardless of completion order, so a parallel scan produces the exact
    same results mapping (and report) as a sequential one.

    Threads, not processes — deliberately: SHA-256 releases the GIL inside
    ``hashlib`` for large updates and the per-file work is I/O-dominated, so
    a thread pool overlaps disk latency nicely; a process pool would add
    pickling overhead and fork/spawn platform quirks for little gain, and
    entropy is cheap enough that it does not justify one either.
    """
    if workers <= 1 or len(jobs) <= 1:
        return {rel: job() for rel, job in jobs}
    out: dict[str, FileResult] = {}
    with ThreadPoolExecutor(max_workers=min(workers, len(jobs))) as pool:
        futures = [pool.submit(job) for _rel, job in jobs]
        for (rel, _job), future in zip(jobs, futures):
            out[rel] = future.result()  # re-raises unexpected worker errors
    return out


def _measure_added_file(
    rel: str,
    root: Path,
    threshold: float,
    bloom: BloomFilter | None,
) -> FileResult:
    """Stat + hash + entropy one ADDED file (pool worker; never raises)."""
    result = FileResult(rel, ADDED, "not present in the signed baseline")
    try:
        path = root / rel
        result.size = walk.lstat(path).st_size
        result.entropy = round(hasher.entropy(path), 4)
        result.high_entropy = result.entropy > threshold
        content_hash = hasher.sha256_file(path)
        if bloom is not None and bloom.maybe_contains(content_hash):
            result.reason += "; content matches a baselined file (possible rename/copy)"
    except OSError as exc:
        result.status = ERROR
        result.reason = f"added file could not be read: {type(exc).__name__}"
        result.entropy = None
        result.high_entropy = False
    return result


def _verify_common_file(
    rel: str,
    root: Path,
    record: dict[str, Any],
    options: ScanOptions,
    selected: set[str],
    bloom: BloomFilter | None,
    block_size: int,
    sample_k: int,
    threshold: float,
) -> FileResult:
    """The per-common-file pipeline: fast path → sample gate → Bloom → full verify.

    Pool worker; converts per-file ``OSError`` into an ERROR result exactly
    like the sequential loop it replaces (spec: permission errors are graceful).
    """
    try:
        path = root / rel
        st = walk.lstat(path)
        if options.trust_fast_path and (st.st_size, st.st_mtime_ns, st.st_ino) == (
            record["size"],
            record["mtime_ns"],
            record["ino"],
        ):
            # Spec D fast path. Entropy normally reuses the baseline cache:
            # identical content (hash-verified at baseline) implies identical
            # entropy, so no I/O at all. In paranoid mode (spec E taken
            # literally) we still read 1 MiB per file to catch in-place
            # encryption that spoofed size/mtime/inode back to baseline values.
            # With --no-fast-path this branch is unreachable by construction:
            # content is re-read and hashed every scan, which is what defeats
            # a stat-spoofing attacker (at full-I/O cost; TOCTOU window noted
            # in the module docstring).
            if options.paranoid_entropy:
                ent = round(hasher.entropy(path), 4)
            else:
                ent = round(float(record.get("entropy") or 0.0), 4)
            return FileResult(
                rel,
                UNCHANGED,
                "fast path: size + mtime_ns + inode all match baseline",
                size=st.st_size,
                entropy=ent,
                high_entropy=ent > threshold,
            )

        if rel not in selected:
            return FileResult(
                rel,
                MODIFIED,
                "metadata drifted from baseline; full verification skipped by --sample-rate",
                size=st.st_size,
                probabilistic=True,
            )

        fingerprint = hasher.metadata_fingerprint(st.st_size, st.st_mtime_ns, st.st_ino)
        if options.bloom_shortcut and bloom is not None and not bloom.maybe_contains(fingerprint):
            # Spec C shortcut: this exact stat triple was never baselined,
            # so the file changed — no content hashing needed. We still
            # spend 1 MiB of I/O on the entropy heuristic (spec E).
            result = FileResult(
                rel,
                MODIFIED,
                "Bloom pre-filter: metadata fingerprint definitely absent (content not hashed)",
                size=st.st_size,
            )
            _attach_entropy(result, path, threshold)
            return result

        return _full_verify(rel, path, record, block_size, sample_k, threshold, strict=options.strict)
    except OSError as exc:
        return FileResult(rel, ERROR, f"{type(exc).__name__}: {exc}")


def _attach_entropy(result: FileResult, path: Path, threshold: float) -> None:
    """Add the spec-E entropy heuristic to *result* (reads at most 1 MiB)."""
    try:
        result.entropy = round(hasher.entropy(path), 4)
        result.high_entropy = result.entropy > threshold
    except OSError as exc:
        result.status = ERROR
        result.reason += f"; entropy check failed: {type(exc).__name__}: {exc}"


def _check_honey_status(rel: str, root: Path, alerted: bool) -> FileResult:
    """Status line for a honeyfile (the CRITICAL alert itself comes from check_honeyfiles)."""
    if alerted:
        return FileResult(rel, MODIFIED, "honeyfile disturbed — see CRITICAL alert", honeyfile=True)
    return FileResult(rel, UNCHANGED, "honeyfile intact", honeyfile=True)


def _full_verify(
    rel: str,
    path: Path,
    record: dict[str, Any],
    block_size: int,
    sample_k: int,
    threshold: float,
    strict: bool = False,
) -> FileResult:
    """Bloom said "maybe present": do the honest content work (specs A/B/E).

    With ``strict=True`` the large-file sampled path is replaced by a full
    SHA-256 over every byte: sampling exists to save I/O, and strict mode has
    explicitly refused to save I/O.
    """
    st = walk.lstat(path)
    base_size = st.st_size

    if st.st_size != record["size"]:
        # Block layout changed; leaf indices from the baseline are meaningless.
        result = FileResult(rel, MODIFIED, f"size changed {record['size']} -> {st.st_size}; full SHA-256 compare",
                            size=base_size)
        current_hash = hasher.sha256_file(path)
        if current_hash == record["sha256"]:
            result.status = UNCHANGED
            result.reason = "size changed but content digest matches baseline (metadata drift)"
        _attach_entropy(result, path, threshold)
        return result

    if record.get("leaves") is not None:
        # Spec A incremental path: diff the recomputed leaf layer, then walk
        # only the changed leaves up to the root via MerkleTree.update_leaf.
        fresh: dict[int, str] = {}
        changed: list[int] = []
        for index, leaf in MerkleTree.iter_leaf_hashes(path, block_size):
            if record["leaves"][index] != leaf:
                changed.append(index)
            fresh[index] = leaf
        result = FileResult(rel, MODIFIED, "block hashes differ from baseline (Merkle leaf diff)", size=base_size)
        result.changed_blocks = changed
        if not changed:
            result.status = UNCHANGED
            result.reason = "content identical to baseline; metadata drifted (mtime/inode)"
        else:
            tree = MerkleTree.from_leaves(record["leaves"])
            for index in changed:
                tree.update_leaf(index, fresh[index])  # O(log n) walk-up per change
            result.reason = (
                f"{len(changed)} block(s) changed {changed[:8]}{'…' if len(changed) > 8 else ''}; "
                f"Merkle root {record['merkle_root'][:12]}… -> {tree.root[:12]}… (update_leaf walk)"
            )
        _attach_entropy(result, path, threshold)
        return result

    if strict:
        # --strict: full SHA-256 for EVERY file, no block sampling. Coverage
        # is total; cost is full I/O. (The Merkle leaf branch above already
        # reads every block, so only the sampled path needs replacing.)
        current_hash = hasher.sha256_file(path)
        result = FileResult(rel, MODIFIED, "strict full SHA-256", size=base_size)
        if current_hash == record["sha256"]:
            result.status = UNCHANGED
            result.reason = "strict mode: full SHA-256 of every byte matches baseline (metadata drift only)"
        else:
            result.reason = (
                f"strict mode: full SHA-256 of every byte differs from baseline "
                f"({record['sha256'][:12]}… -> {current_hash[:12]}…)"
            )
        _attach_entropy(result, path, threshold)
        return result

    # Spec B large-file path: re-hash only the seeded sampled blocks, using
    # the strategy stored at baseline creation (old baselines: classic random).
    seed = record.get("sample_seed") or 0
    strategy = record.get("sample_strategy") or "random"
    sampled = sampler.sample_blocks(path, k=sample_k, seed=seed, block_size=block_size, strategy=strategy)
    stored = {b["index"]: b["sha256"] for b in (record.get("sampled_blocks") or [])}
    mismatched = [b for b in sampled if stored.get(b.index) != b.sha256]
    result = FileResult(rel, MODIFIED, "sampled block mismatch", size=base_size, probabilistic=True)
    if not mismatched:
        result.status = UNCHANGED
        result.reason = f"probabilistic sample passed ({len(sampled)} of {record['n_blocks']} blocks)"
        _attach_entropy(result, path, threshold)
        return result
    # Escalate: a sampled mismatch means the file DID change; settle it fully.
    result.changed_blocks = [b.index for b in mismatched]
    current_hash = hasher.sha256_file(path)
    if current_hash == record["sha256"]:
        result.status = UNCHANGED
        result.reason = (
            f"sampled block {mismatched[0].index} mismatch escalated to full SHA-256: "
            "content matches baseline (sampling FP impossible — should not happen)"
        )
        result.probabilistic = False
    else:
        result.probabilistic = False  # settled by the full SHA-256, not by sampling
        result.reason = (
            f"sampled block(s) {result.changed_blocks[:8]} mismatch -> escalated to full "
            f"SHA-256 verify: digest differs ({record['sha256'][:12]}… -> {current_hash[:12]}…)"
        )
    _attach_entropy(result, path, threshold)
    return result


# ------------------------------------------------------------------- reporting


def print_report(result: ScanResult) -> str:
    """Render the human-readable CLI report (also used by the self-test)."""
    lines: list[str] = []
    width = 72
    lines.append("=" * width)
    lines.append(" AbsurdFIM scan report")
    lines.append("=" * width)
    lines.append(f" root          : {result.root}")
    lines.append(f" started       : {result.started_utc}   ({result.duration_ms} ms)")
    s = result.summary
    lines.append(
        f" statuses      : UNCHANGED={s['UNCHANGED']}  MODIFIED={s['MODIFIED']}  "
        f"ADDED={s['ADDED']}  DELETED={s['DELETED']}  ERROR={s['ERROR']}"
    )
    lines.append(
        f" entropy flags : {s['entropy_flagged']}   honeyfile alerts: {s['honey_alerts']}   "
        f"skipped: {s['skipped']} (probabilistic coverage)"
    )

    for alert in result.alerts:
        lines.append(f" {alert}")
    lines.append("-" * width)

    for status in sorted({_r.status for _r in result.results.values()}, key=lambda st: _STATUS_ORDER[st]):
        group = sorted((r for r in result.results.values() if r.status == status), key=lambda r: r.path)
        for item in group:
            marker = " *** CRITICAL ***" if item.honeyfile and item.status == MODIFIED else ""
            lines.append(f" [{status:<9}] {item.path}{marker}")
            detail = f"            └─ {item.reason}"
            if item.high_entropy and item.entropy is not None:
                detail += f"\n            └─ SUSPICIOUS: high entropy — possible encryption "
                detail += f"(entropy {item.entropy:.3f} bits/byte)"
            if item.changed_blocks:
                detail += f"\n            └─ changed blocks: {item.changed_blocks[:16]}"
            lines.append(detail)

    if result.ledger_seq is not None:
        lines.append("-" * width)
        lines.append(
            f" ledger        : appended record #{result.ledger_seq} "
            f"(hash {result.ledger_hash[:16]}…) -> data/ledger.jsonl"
        )
    lines.append("=" * width)
    return "\n".join(lines)
