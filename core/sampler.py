"""Probabilistic block sampling for large files (spec B).

Detection probability (documented as required)
----------------------------------------------
The sampler picks ``k`` distinct block indices out of ``n`` using a seeded
``random.Random`` PRNG. If an attacker tampers with ``t`` of the ``n`` blocks
and we sample ``k`` without replacement, the probability that at least one
sampled block hits a tampered one is::

    P(detect) = 1 - C(n - t, k) / C(n, k)

Worst case (a single tampered block, ``t = 1``): ``P = k / n``.
For a 100 MiB file with 4 KiB blocks (``n = 25600``) and ``k = 8``::

    P(detect, single scan)  = 8 / 25600          ~= 0.031 %
    P(detect, daily scans)  = 1 - (1 - k/n)^365  ~= 10.9 % per year

For ``t`` tampered blocks the numbers improve quickly (e.g. ransomware that
encrypts 50 % of the blocks of that file is caught with probability
``1 - C(n/2, k)/C(n, k)`` ~= 99.97 % for the same parameters).

This per-scan blindness for small tampering is the deliberately absurd part;
what keeps the scheme *sound* is that any single sampled mismatch escalates to
full Merkle/SHA-256 verification (never a false MODIFIED from sampling alone),
and that the baseline stores the seed so scans are reproducible.

Strategies
----------
``sample_blocks(..., strategy=...)`` selects how the k indices are chosen:

* ``random`` (default) — the classic uniform spec-B sampling above. The
  first and last block have no special status, so a tampered edge block is
  caught with the same k/n odds as any other.
* ``edges`` — the first and last block are ALWAYS sampled; the remaining
  k-2 picks come from the middle blocks. A tampered first or last block is
  therefore caught with probability 1.0 per scan, while interior tampering
  keeps the usual ``1 - C(n-t, k)/C(n, k)`` odds. Attackers love appending
  and prepending; this closes exactly that door.
* ``hybrid`` — the first and last block are ALWAYS sampled **plus** the
  usual k uniform picks over all remaining blocks (up to k+2 blocks hashed).
  Strictly at least the ``random`` coverage, at two extra block reads.

All strategies are deterministic for ``(n_blocks, k, seed, strategy)``; the
chosen strategy is stored per record in the baseline at creation time, and
scans re-use it — mixing strategies between baseline and scan would compare
the wrong blocks and only produce harmless full-hash escalations.
"""

from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass
from pathlib import Path

#: Blocks hashed per large file by default (spec B: k = 8).
DEFAULT_K = 8

#: Sampling block size — must match the Merkle block size so indices align.
BLOCK_SIZE = 4096

#: Files above this size take the sampling path instead of full leaf storage.
LARGE_FILE_THRESHOLD = 10 * 1024 * 1024  # 10 MiB

#: Supported block-sampling strategies.
STRATEGIES = ("random", "edges", "hybrid")


@dataclass(frozen=True)
class SampledBlock:
    """One sampled block: its index, byte offset, actual length and digest."""

    index: int
    offset: int
    size: int
    sha256: str


def stable_seed(text: str) -> int:
    """Derive a deterministic 64-bit PRNG seed from *text*.

    Baseline creation uses this so the sampled block indices of a given file
    are reproducible across machines and re-creations (the seed itself is also
    stored in the baseline record, which is the authoritative source).
    """
    return int.from_bytes(hashlib.sha256(text.encode("utf-8")).digest()[:8], "big")


def n_blocks_for(size: int, block_size: int = BLOCK_SIZE) -> int:
    """Number of *block_size* blocks needed to cover *size* bytes (min 1)."""
    if size <= 0:
        return 0
    return -(-size // block_size)  # ceil division


def _pick_block_indices(n_blocks: int, k: int, seed: int, strategy: str) -> list[int]:
    """Deterministic block-index selection shared by every strategy.

    * ``random`` — k uniform picks over all blocks (spec B, unchanged).
    * ``edges``  — first + last block guaranteed, remaining k-2 picks drawn
      uniformly from the interior blocks.
    * ``hybrid`` — first + last block guaranteed, PLUS the usual k uniform
      picks over every other block (up to k+2 indices total).

    Returns the picks sorted ascending. ``k`` is assumed ``<= n_blocks``.
    """
    rng = random.Random(seed)
    if strategy == "random":
        return sorted(rng.sample(range(n_blocks), k))
    edges = [0, n_blocks - 1] if n_blocks > 1 else [0]
    if strategy == "edges":
        fill = k - len(edges)
        if fill <= 0:
            return sorted(edges[:k])
        interior = list(range(1, n_blocks - 1))
        picks = list(edges)
        if interior:
            picks.extend(rng.sample(interior, min(fill, len(interior))))
        return sorted(picks)
    # hybrid: guaranteed edges on top of a classic random sample of the rest.
    rest = [i for i in range(n_blocks) if i not in edges]
    picks = list(edges)
    if rest:
        picks.extend(rng.sample(rest, min(k, len(rest))))
    return sorted(picks)


def sample_blocks(
    path: Path,
    k: int = DEFAULT_K,
    seed: int = 0,
    block_size: int = BLOCK_SIZE,
    strategy: str = "random",
) -> list[SampledBlock]:
    """Hash only *k* pseudo-randomly chosen blocks of *path* (spec B).

    The PRNG is ``random.Random(seed)`` — a Mersenne Twister seeded with the
    baseline-stored seed — so the very same blocks are chosen at baseline and
    scan time without storing every block hash. ``seek``+``read`` touches only
    the sampled pages of the file, which is the entire point for
    multi-gigabyte files. *strategy* selects the index choice (see the module
    docstring); an unknown strategy raises ``ValueError``.

    Returns the records sorted by block index. An empty file yields ``[]``.
    """
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown sampling strategy {strategy!r}; expected one of {STRATEGIES}")
    path = Path(path)
    size = path.stat().st_size
    if size == 0:
        return []
    n_blocks = n_blocks_for(size, block_size)
    picks = _pick_block_indices(n_blocks, min(k, n_blocks), seed, strategy)
    sampled: list[SampledBlock] = []
    with path.open("rb") as fh:
        for index in picks:
            offset = index * block_size
            fh.seek(offset)
            block = fh.read(block_size)
            sampled.append(
                SampledBlock(index=index, offset=offset, size=len(block), sha256=hashlib.sha256(block).hexdigest())
            )
    return sampled


def detection_probability(n_blocks: int, k: int, tampered: int) -> float:
    """Exact ``P(detect) = 1 - C(n-t, k)/C(n, k)`` used by tests and docs."""
    if tampered <= 0:
        return 0.0
    if tampered >= n_blocks or k >= n_blocks - tampered + 1:
        return 1.0
    from math import comb

    return 1.0 - comb(n_blocks - tampered, k) / comb(n_blocks, k)
