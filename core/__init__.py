"""AbsurdFIM — a File Integrity Monitor built from deliberately unusual parts.

Packages:
    core.hasher     — SHA-256, Shannon entropy, HMAC, metadata fingerprints.
    core.merkle     — Merkle trees over fixed-size file blocks.
    core.walk       — pathlib-safe directory traversal (symlink-aware).
    core.sampler    — probabilistic block sampling for large files.
    core.ledger     — tamper-evident JSONL hash-chain ledger.
    core.baseline   — signed baselines, Bloom filter, key management.
    core.honeyfile  — decoys, the polling watchdog and the ctypes-inotify watcher.
    core.scanner    — scan orchestration (fast path -> Bloom -> Merkle/sampling).
    core.joke       — checksum-free "linting" (JOKE MODE, opt-in only).
"""

from __future__ import annotations

__version__ = "0.1.0"  # kept in sync with pyproject.toml
APP_NAME = "AbsurdFIM"
