"""Low-level cryptographic primitives: SHA-256, Shannon entropy, HMAC, fingerprints.

Pure standard library. All functions are side-effect free (the ``*_file``
helpers only read) so they can be unit-tested against known vectors.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import math
from collections import Counter
from pathlib import Path
from typing import Iterator

#: Read chunk used by :func:`sha256_file`.
DEFAULT_CHUNK_SIZE = 1 << 20  # 1 MiB

#: Entropy window: Shannon entropy is computed over the first 1 MiB (spec E).
ENTROPY_SAMPLE_LIMIT = 1 << 20  # 1 MiB


def sha256_file(path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Return the lowercase SHA-256 hex digest of *path*.

    The file is streamed in *chunk_size* pieces so arbitrarily large files
    never load into memory. Raises ``OSError`` on unreadable files (callers
    convert that into an ERROR status instead of crashing).
    """
    digest = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 hex digest of *data*."""
    return hashlib.sha256(data).hexdigest()


def entropy_of_bytes(data: bytes) -> float:
    """Shannon entropy (bits/byte, range 0.0..8.0) of *data*.

    Empty input is defined as 0.0.
    """
    if not data:
        return 0.0
    counts = Counter(data)  # C-optimised byte counting; fast for 1 MiB windows
    total = len(data)
    ent = 0.0
    for count in counts.values():
        p = count / total
        ent -= p * math.log2(p)
    return ent


def entropy(path: Path, limit: int = ENTROPY_SAMPLE_LIMIT) -> float:
    """Shannon entropy of the first *limit* bytes of *path* (spec E).

    Ransomware-style in-place encryption pushes a file's byte distribution
    towards uniformity (entropy ~7.9+ for AES output), while typical text,
    source code and even most media stay well below 7.5. The window is capped
    at *limit* bytes so the check costs at most 1 MiB of I/O per file.

    ``fh.read(limit)`` returns as soon as EOF or the limit is reached, so a
    short file never triggers a second read. The (at most) one window is
    handed straight to :func:`entropy_of_bytes` — the single place entropy
    is actually computed.
    """
    with Path(path).open("rb") as fh:
        window = fh.read(limit)
    return entropy_of_bytes(window)


def hmac_hex(key: bytes, data: bytes) -> str:
    """Return ``HMAC-SHA256(key, data)`` as lowercase hex.

    Used to sign the baseline JSON (spec: security requirements) and nowhere
    else; *key* is never logged by any caller.
    """
    return _hmac.new(key, data, hashlib.sha256).hexdigest()


def hmac_compare(a: str, b: str) -> bool:
    """Constant-time comparison of two hex digests (signature verification)."""
    return _hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))


def metadata_fingerprint(size: int, mtime_ns: int, ino: int) -> str:
    """SHA-256 of ``size:mtime_ns:ino`` — the Bloom-filter probe (spec C).

    The fingerprint summarises the three multi-attribute fast-path fields
    (spec D) into one string that can be tested against the Bloom filter
    without reading any file content.
    """
    return sha256_bytes(f"{size}:{mtime_ns}:{ino}".encode("ascii"))


def deep_measure(
    path: Path,
    block_size: int,
    entropy_limit: int = ENTROPY_SAMPLE_LIMIT,
) -> tuple[str, float, list[str], int]:
    """Single-pass measurement used at baseline creation time.

    Reads *path* exactly once in *block_size* pieces and returns
    ``(sha256_hex, entropy, leaves, n_blocks)`` where *leaves* are the Merkle
    leaf hashes of every block. One sequential pass yields the content digest,
    the entropy of the first *entropy_limit* bytes and the full leaf set, so
    baseline creation never re-reads a file for each metric.
    """
    digest = hashlib.sha256()
    leaves: list[str] = []
    counts: Counter[int] = Counter()
    sampled_bytes = 0
    n_blocks = 0
    with Path(path).open("rb") as fh:
        while True:
            block = fh.read(block_size)
            if not block:
                break
            n_blocks += 1
            digest.update(block)
            leaves.append(hashlib.sha256(block).hexdigest())
            if sampled_bytes < entropy_limit:
                counts.update(block[: entropy_limit - sampled_bytes])
                sampled_bytes += min(len(block), entropy_limit)
    ent = 0.0
    if sampled_bytes:
        for count in counts.values():
            p = count / sampled_bytes
            ent -= p * math.log2(p)
    return digest.hexdigest(), ent, leaves, n_blocks


def iter_blocks(path: Path, block_size: int) -> Iterator[bytes]:
    """Yield *path*'s content as successive blocks of at most *block_size* bytes."""
    with Path(path).open("rb") as fh:
        while True:
            block = fh.read(block_size)
            if not block:
                return
            yield block
