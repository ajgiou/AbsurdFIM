"""Merkle-tree verification over fixed-size file blocks (spec A).

Design
------
* Leaf ``i``      = ``SHA-256(block_i)``  (block size defaults to 4 KiB).
* Internal node   = ``SHA-256(left || right)``.
* An odd trailing node at any level is paired with **itself** (Bitcoin-style
  duplication). This keeps the index math trivial:
  ``parent(i) = i // 2`` and ``sibling(i) = i ^ 1`` (self-paired when
  ``i ^ 1`` falls off the end of the level).

The tree is what makes the "recompute only the affected leaf hashes and walk
up" claim real: given stored leaf hashes, replacing one leaf and recomputing
its ancestors costs ``O(log n)`` hash operations instead of rebuilding every
node (see :meth:`MerkleTree.update_leaf`).

Trade-off (documented honestly): to *find* which leaf changed you must read
the blocks, so the saving applies to the tree walk, not the block read. The
full-file SHA-256 fallback is still the final arbiter whenever a root
mismatch needs a complete proof.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterator, Sequence

#: Default Merkle block size (spec A: 4 KiB).
DEFAULT_BLOCK_SIZE = 4096

#: Proof element: (sibling_hash_hex, side) where side is the sibling's position.
Proof = list[tuple[str, str]]


class MerkleTree:
    """A binary Merkle tree over hex-encoded leaf hashes.

    Levels are materialised bottom-up; ``levels[0]`` is the leaf layer and
    ``levels[-1][0]`` is the root.
    """

    def __init__(self, leaves: Sequence[str]) -> None:
        """Build the tree from an existing list of leaf hashes (hex strings)."""
        leaf_list = list(leaves)
        if not leaf_list:
            # Empty-file convention (see empty()): an empty file is ONE empty
            # block, never a zero-leaf tree — a zero-leaf tree would have no
            # root to store, sign or verify against. See the docstring of
            # empty() for why this matters.
            leaf_list = [hashlib.sha256(b"").hexdigest()]
        self._levels: list[list[str]] = [leaf_list]
        self._build_up()

    @classmethod
    def empty(cls) -> "MerkleTree":
        """The canonical tree of a zero-byte file.

        Convention: an empty file is represented as exactly **one** leaf —
        the SHA-256 of the empty byte string — never as a zero-leaf tree.
        A zero-leaf tree has no root at all, so it could not be stored in the
        baseline, signed, or compared at scan time; the single-empty-block
        form keeps empty files first-class (they have a root, proofs, and a
        well-defined "one changed block" semantics) and matches what
        :meth:`iter_leaf_hashes` / :meth:`build_from_file` emit for a
        zero-byte file. ``MerkleTree([])`` normalises to the same tree, so
        both spellings are interchangeable.
        """
        return cls([hashlib.sha256(b"").hexdigest()])

    # ------------------------------------------------------------------ build

    @classmethod
    def build_from_file(cls, path: Path, block_size: int = DEFAULT_BLOCK_SIZE) -> "MerkleTree":
        """Stream *path* in *block_size* blocks and build the tree (spec A)."""
        return cls(hash_hex for _, hash_hex in cls.iter_leaf_hashes(path, block_size))

    @classmethod
    def from_leaves(cls, leaves: Sequence[str]) -> "MerkleTree":
        """Rebuild a tree from leaves stored in a baseline record."""
        return cls(leaves)

    def _build_up(self) -> None:
        while len(self._levels[-1]) > 1:
            self._levels.append(self._pair_level(self._levels[-1]))

    @staticmethod
    def _hash_pair(left: str, right: str) -> str:
        return hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()

    @classmethod
    def _pair_level(cls, level: list[str]) -> list[str]:
        out: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left  # odd node self-pairs
            out.append(cls._hash_pair(left, right))
        return out

    # ------------------------------------------------------------- properties

    @property
    def root(self) -> str:
        """Hex-encoded Merkle root (the value stored per file in the baseline)."""
        return self._levels[-1][0]

    @property
    def leaves(self) -> list[str]:
        """Copy of the leaf (block-hash) layer."""
        return list(self._levels[0])

    @property
    def n_blocks(self) -> int:
        """Number of leaves, i.e. number of blocks the file was split into."""
        return len(self._levels[0])

    # ------------------------------------------------------------ incremental

    def update_leaf(self, index: int, new_hash: str) -> None:
        """Replace leaf *index* and recompute only its path to the root.

        This is the O(log n) incremental walk of spec A: each level recomputes
        exactly one parent from its two children, so updating one leaf of a
        4 GiB file costs ~20 pair-hashes instead of ~4 million.
        """
        if not 0 <= index < len(self._levels[0]):
            raise IndexError(f"leaf index {index} out of range ({len(self._levels[0])} leaves)")
        self._levels[0][index] = new_hash
        idx = index
        for depth in range(len(self._levels) - 1):
            level = self._levels[depth]
            parent_idx = idx // 2
            left = level[parent_idx * 2]
            right = (
                level[parent_idx * 2 + 1]
                if parent_idx * 2 + 1 < len(level)
                else left  # odd trailing node pairs with itself
            )
            self._levels[depth + 1][parent_idx] = self._hash_pair(left, right)
            idx = parent_idx

    # ----------------------------------------------------------------- proofs

    def proof(self, index: int) -> Proof:
        """Return the Merkle inclusion proof for leaf *index*.

        Each element is ``(sibling_hash_hex, side)`` with *side* naming the
        sibling's position (``"left"`` or ``"right"``) relative to the node.
        """
        if not 0 <= index < len(self._levels[0]):
            raise IndexError(f"leaf index {index} out of range ({len(self._levels[0])} leaves)")
        elements: Proof = []
        idx = index
        for level in self._levels[:-1]:
            sibling = idx ^ 1
            if sibling >= len(level):
                sibling = idx  # self-paired odd node
            side = "left" if idx % 2 else "right"
            elements.append((level[sibling], side))
            idx //= 2
        return elements

    @staticmethod
    def verify_proof(leaf: str, proof: Proof, root: str) -> bool:
        """Recompute a root from *leaf* plus its *proof* and compare to *root*."""
        current = leaf
        for sibling_hash, side in proof:
            if side == "left":
                current = MerkleTree._hash_pair(sibling_hash, current)
            else:
                current = MerkleTree._hash_pair(current, sibling_hash)
        return current == root

    # --------------------------------------------------------------- streaming

    @staticmethod
    def iter_leaf_hashes(path: Path, block_size: int = DEFAULT_BLOCK_SIZE) -> Iterator[tuple[int, str]]:
        """Yield ``(block_index, sha256_hex)`` for each block of *path*.

        An empty file yields exactly one leaf: the hash of the empty byte
        string. The stream never materialises the whole file.
        """
        with Path(path).open("rb") as fh:
            index = 0
            while True:
                block = fh.read(block_size)
                if not block:
                    if index == 0:
                        yield 0, hashlib.sha256(b"").hexdigest()
                    return
                yield index, hashlib.sha256(block).hexdigest()
                index += 1
