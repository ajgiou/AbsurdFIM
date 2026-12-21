"""Signed baselines, the Bloom pre-filter, and secret-key management.

Baseline JSON layout (signed with HMAC-SHA256 over the canonical JSON of the
payload without the ``signature`` field)::

    {
      "version": 1,
      "created_utc": "...",
      "root": "/abs/monitored/root",
      "block_size": 4096,
      "entropy_threshold": 7.5,
      "large_file_threshold": 10485760,
      "sample_k": 8,
      "bloom_params": {"m_bits": ..., "k_hashes": 4},
      "files": {
        "rel/path": {"size":.., "mtime_ns":.., "ino":.., "sha256":..,
                     "merkle_root":.., "n_blocks":.., "leaves":[..]|null,
                     "entropy":.., "sample_seed":..|null,
                     "sampled_blocks":[..]|null,
                     "sample_strategy":..|null}
      },
      "honey_baseline": {"rel/path": {...same minus merkle fields...}},
      "signature": "<hmac hex>"
    }

Key handling: the HMAC key comes from ``$ABSURDFIM_KEY`` or a key *file*
outside the monitored tree (``--keyfile`` / ``$ABSURDFIM_KEYFILE`` /
``<data_dir>/fim.key``). Generated key files are written with mode 0600 and
the key value is never logged anywhere.
"""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any, Callable, Iterable

from core import hasher, ledger, sampler, walk
from core.merkle import MerkleTree

BASELINE_VERSION = 1
BASELINE_NAME = "baseline.json"
BLOOM_NAME = "bloom.bin"
HONEY_REGISTRY_NAME = "honey_registry.json"
KEY_FILE_NAME = "fim.key"

DEFAULT_ENTROPY_THRESHOLD = 7.5


class BaselineError(Exception):
    """Baseline could not be loaded or verified."""


class BaselineTamperedError(BaselineError):
    """HMAC signature mismatch — the baseline file was modified or the key is wrong."""


# --------------------------------------------------------------------- keys


def generate_key_file(key_path: Path) -> bytes:
    """Create a fresh 256-bit key file with mode 0600; return the key bytes."""
    key_path = Path(key_path)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    key_path.write_bytes(key.hex().encode("ascii") + b"\n")
    os.chmod(key_path, 0o600)
    return key


def _key_from_file(path: Path) -> bytes:
    raw = Path(path).read_bytes().strip()
    try:
        return bytes.fromhex(raw.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return raw  # allow raw binary key files


def assert_key_location_outside_root(key_path: Path, root: Path) -> None:
    """Refuse key files stored inside the monitored tree (tamper risk)."""
    key_resolved = Path(key_path).resolve()
    root_resolved = Path(root).resolve()
    if key_resolved == root_resolved or root_resolved in key_resolved.parents:
        raise BaselineError(
            f"key file {key_path} is inside the monitored root {root}; "
            "move it outside or use $ABSURDFIM_KEY"
        )


def ensure_key_file_permissions(key_path: Path) -> None:
    """Force mode 0600 on an existing key file and warn-repair anything looser."""
    path = Path(key_path)
    mode = path.stat().st_mode & 0o777
    if mode != 0o600:
        os.chmod(path, 0o600)


def resolve_key(
    root: Path,
    keyfile: Path | None = None,
    data_dir: Path | None = None,
    allow_generate: bool = True,
) -> tuple[bytes, Path | None]:
    """Locate the HMAC secret per policy; return ``(key_bytes, key_path|None)``.

    Order: ``$ABSURDFIM_KEY`` → ``--keyfile`` / ``$ABSURDFIM_KEYFILE`` →
    ``<data_dir>/fim.key`` (generated with 0600 if missing and allowed).
    Raises :class:`BaselineError` if no key is available or the key file sits
    inside the monitored root. The returned key must never be logged.
    """
    env_key = os.environ.get("ABSURDFIM_KEY", "")
    if env_key:
        return env_key.encode("utf-8"), None

    candidate = keyfile or os.environ.get("ABSURDFIM_KEYFILE")
    if candidate:
        path = Path(candidate)
        if not path.exists():
            raise BaselineError(f"key file not found: {path}")
        assert_key_location_outside_root(path, root)
        ensure_key_file_permissions(path)
        return _key_from_file(path), path

    if data_dir is not None:
        path = Path(data_dir) / KEY_FILE_NAME
        if path.exists():
            assert_key_location_outside_root(path, root)
            ensure_key_file_permissions(path)
            return _key_from_file(path), path
        if allow_generate:
            assert_key_location_outside_root(path, root)
            generate_key_file(path)
            return _key_from_file(path), path

    raise BaselineError(
        "no secret key: set $ABSURDFIM_KEY, pass --keyfile, or allow key generation in --data-dir"
    )


# -------------------------------------------------------------- Bloom filter


class BloomFilter:
    """Minimal pure-Python Bloom filter (spec C).

    False-positive rate for ``m = 16n`` bits and ``k = 4`` hashes::

        P_fp = (1 - e^(-k*n/m))^k = (1 - e^(-0.25))^4 ~= 0.24 %

    So roughly 1 in 416 Bloom queries that *should* say "absent" says
    "maybe present" instead — those go down the honest hashing path, which is
    why the pre-filter can never cause a wrong verdict, only wasted work.
    """

    MAGIC = b"ABFIMBLOOM1"

    def __init__(self, m_bits: int, k_hashes: int = 4) -> None:
        if m_bits < 64:
            raise ValueError("Bloom filter needs at least 64 bits")
        if not 1 <= k_hashes <= 32:
            raise ValueError("k_hashes must be in 1..32")
        self.m_bits = m_bits
        self.k_hashes = k_hashes
        self.items_added = 0
        self._bits = bytearray((m_bits + 7) // 8)

    def _probes(self, item: str) -> Iterable[int]:
        for i in range(self.k_hashes):
            digest = hasher.sha256_bytes(f"{i}\x1f{item}".encode("utf-8", "surrogatepass"))
            yield int(digest[:16], 16) % self.m_bits

    def add(self, item: str) -> None:
        """Insert *item* (a hex digest or fingerprint string)."""
        for bit in self._probes(item):
            self._bits[bit >> 3] |= 1 << (bit & 7)
        self.items_added += 1

    def maybe_contains(self, item: str) -> bool:
        """``False`` ⇒ *item* is definitely absent; ``True`` ⇒ maybe (or FP)."""
        return all(self._bits[bit >> 3] & (1 << (bit & 7)) for bit in self._probes(item))

    def expected_fp_rate(self, n: int | None = None) -> float:
        """Theoretical FP rate for *n* inserted items (defaults to items_added)."""
        n = self.items_added if n is None else n
        if n == 0:
            return 0.0
        return (1.0 - 2.718281828459045 ** (-self.k_hashes * n / self.m_bits)) ** self.k_hashes

    # ---------------------------------------------------------- persistence

    def to_bytes(self) -> bytes:
        import struct

        header = self.MAGIC + struct.pack(">QQQ", self.m_bits, self.k_hashes, self.items_added)
        return header + bytes(self._bits)

    @classmethod
    def from_bytes(cls, blob: bytes) -> "BloomFilter":
        import struct

        if not blob.startswith(cls.MAGIC):
            raise ValueError("bad Bloom filter magic")
        m_bits, k_hashes, items = struct.unpack(">QQQ", blob[len(cls.MAGIC) : len(cls.MAGIC) + 24])
        bloom = cls(m_bits, k_hashes)
        expected = len(blob) - len(cls.MAGIC) - 24
        if expected != len(bloom._bits):
            raise ValueError("Bloom filter byte length mismatch")
        bloom._bits = bytearray(blob[len(cls.MAGIC) + 24 :])
        bloom.items_added = items
        return bloom

    def save(self, path: Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(self.to_bytes())

    @classmethod
    def load(cls, path: Path) -> "BloomFilter":
        return cls.from_bytes(Path(path).read_bytes())


def iter_bloom_items(baseline: dict[str, Any]) -> Iterable[str]:
    """Yield the items the pre-filter is built over, one at a time (spec C, extended).

    Per spec: the baseline SHA-256 content hashes of all files. Additionally we
    insert each file's metadata fingerprint ``SHA-256(size:mtime_ns:ino)`` —
    that is what the scan-time query probes — plus the honeyfile entries.

    This is a generator so baseline construction never materialises the full
    fingerprint list in memory: every file contributes exactly two items, so
    a tree with millions of files streams through with O(1) transient state.
    """
    for record in baseline["files"].values():
        yield record["sha256"]
        yield hasher.metadata_fingerprint(record["size"], record["mtime_ns"], record["ino"])
    for record in baseline.get("honey_baseline", {}).values():
        yield record["sha256"]
        yield hasher.metadata_fingerprint(record["size"], record["mtime_ns"], record["ino"])


def build_bloom(baseline: dict[str, Any]) -> BloomFilter:
    """Build the filter from *baseline* using its stored parameters.

    The item count is derived from the record counts (two items per file
    record, files + honeyfiles) so sizing stays identical to a list-based
    build without ever holding the items themselves.
    """
    params = baseline.get("bloom_params") or {}
    n_records = len(baseline.get("files", {})) + len(baseline.get("honey_baseline", {}))
    m_bits = int(params.get("m_bits") or max(1024, 16 * 2 * max(1, n_records)))
    bloom = BloomFilter(m_bits, int(params.get("k_hashes") or 4))
    for item in iter_bloom_items(baseline):
        bloom.add(item)
    return bloom


def save_bloom(baseline: dict[str, Any], bloom: BloomFilter, path: Path) -> None:
    """Persist the filter to *path* and record its parameters in the baseline."""
    baseline["bloom_params"] = {"m_bits": bloom.m_bits, "k_hashes": bloom.k_hashes}
    bloom.save(path)


def load_or_build_bloom(baseline: dict[str, Any], path: Path) -> BloomFilter:
    """Load ``data/bloom.bin``; transparently rebuild if missing or corrupt."""
    try:
        return BloomFilter.load(path)
    except (OSError, ValueError):
        return build_bloom(baseline)


# ------------------------------------------------------------- create / load


def create_baseline(
    root: Path,
    key: bytes,
    *,
    data_dir: Path,
    block_size: int = 4096,
    sample_k: int = sampler.DEFAULT_K,
    sample_strategy: str = "random",
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
    large_file_threshold: int = sampler.LARGE_FILE_THRESHOLD,
    honey_records: dict[str, dict[str, Any]] | None = None,
    progress: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Walk *root* and build the signed baseline (spec A/C + security rules).

    Every regular file gets: stat triple, SHA-256, Shannon entropy of the
    first MiB, Merkle root, block count, and — for files up to
    *large_file_threshold* — the full leaf list. Larger files get a sampled
    block set from a stored seed instead (spec B); *sample_strategy* selects
    how the sampled indices are chosen (``random`` | ``edges`` | ``hybrid``,
    see :mod:`core.sampler`) and is stored per record so scans reproduce the
    exact same picks. Baselines created before this field existed simply lack
    it and keep the classic ``random`` behaviour.

    Symlinks are never followed. Unreadable files raise nothing here: they
    are simply absent from the baseline and will surface as ERROR at scan
    time. Raises ``ValueError`` for an unknown *sample_strategy*.
    """
    if sample_strategy not in sampler.STRATEGIES:
        raise ValueError(
            f"unknown sampling strategy {sample_strategy!r}; expected one of {sampler.STRATEGIES}"
        )
    root = Path(root).resolve()
    data_dir = Path(data_dir)
    files: dict[str, dict[str, Any]] = {}
    treewalk = walk.iter_tree(root)
    for path in treewalk.files:
        rel = path.relative_to(root).as_posix()
        try:
            st = walk.lstat(path)
            sha256_hex, entropy_value, leaves, n_blocks = hasher.deep_measure(path, block_size)
            record: dict[str, Any] = {
                "size": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "ino": st.st_ino,
                "sha256": sha256_hex,
                "entropy": round(entropy_value, 4),
                "n_blocks": n_blocks,
                "merkle_root": MerkleTree.from_leaves(leaves).root,
                "leaves": leaves if st.st_size <= large_file_threshold else None,
                "sample_seed": None,
                "sampled_blocks": None,
                "sample_strategy": None,
            }
            if st.st_size > large_file_threshold:
                seed = sampler.stable_seed(rel)
                record["sample_seed"] = seed
                record["sample_strategy"] = sample_strategy
                record["sampled_blocks"] = [
                    {"index": b.index, "sha256": b.sha256}
                    for b in sampler.sample_blocks(
                        path, k=sample_k, seed=seed, block_size=block_size, strategy=sample_strategy
                    )
                ]
            files[rel] = record
            if progress:
                progress(rel)
        except OSError as exc:
            if progress:
                progress(f"SKIP {rel} ({type(exc).__name__})")

    baseline: dict[str, Any] = {
        "version": BASELINE_VERSION,
        "created_utc": ledger._utc_now_iso(),
        "root": str(root),
        "block_size": block_size,
        "entropy_threshold": entropy_threshold,
        "large_file_threshold": large_file_threshold,
        "sample_k": sample_k,
        "files": files,
        "honey_baseline": dict(honey_records or {}),
    }
    save_baseline(baseline, data_dir / BASELINE_NAME, key)

    bloom = build_bloom(baseline)
    save_bloom(baseline, bloom, data_dir / BLOOM_NAME)
    return baseline


def save_baseline(baseline: dict[str, Any], path: Path, key: bytes) -> None:
    """Sign *baseline* with HMAC-SHA256 and write it to *path*.

    The signature covers the canonical JSON of every field except
    ``signature`` itself, so re-serialisation with different whitespace cannot
    invalidate it.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {k: v for k, v in baseline.items() if k != "signature"}
    signature = hasher.hmac_hex(key, ledger.canonical_json(payload).encode("utf-8"))
    payload["signature"] = signature
    path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8")


def load_baseline(path: Path, key: bytes) -> dict[str, Any]:
    """Load and HMAC-verify *path*; raise on any tampering (startup rule).

    Signature verification happens **before** the content is trusted, per the
    security requirements. A wrong key and a modified file are deliberately
    indistinguishable.
    """
    path = Path(path)
    try:
        blob = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"cannot read baseline {path}: {exc}") from exc
    if not isinstance(blob, dict) or "signature" not in blob:
        raise BaselineError("baseline file has no signature field")
    stored_signature = blob["signature"]
    payload = {k: v for k, v in blob.items() if k != "signature"}
    expected = hasher.hmac_hex(key, ledger.canonical_json(payload).encode("utf-8"))
    if not hasher.hmac_compare(stored_signature, expected):
        raise BaselineTamperedError(
            f"baseline signature verification FAILED for {path} "
            "(file modified, or wrong secret key)"
        )
    if blob.get("version") != BASELINE_VERSION:
        raise BaselineError(f"unsupported baseline version: {blob.get('version')!r}")
    return blob


def merge_honey_records(
    baseline: dict[str, Any],
    records: dict[str, dict[str, Any]],
    root: Path,
    bloom_path: Path | None = None,
) -> dict[str, Any]:
    """Merge freshly deployed honeyfile records into an existing baseline.

    Decoys live in the ``honey_baseline`` section *and* must appear in
    ``files`` (the scan pipeline classifies paths from the file section), so
    each new decoy is measured here — content hash, Merkle root, entropy —
    exactly like any other file. The Bloom filter is rebuilt afterwards so
    its content-hash index includes the decoys.
    """
    root = Path(root)
    honey = baseline.setdefault("honey_baseline", {})
    files = baseline.setdefault("files", {})
    block_size = int(baseline.get("block_size", 4096))
    large_threshold = int(baseline.get("large_file_threshold", sampler.LARGE_FILE_THRESHOLD))
    for rel, record in records.items():
        honey[rel] = record
        if rel in files:
            continue
        path = root / rel
        st = walk.lstat(path)
        sha256_hex, entropy_value, leaves, n_blocks = hasher.deep_measure(path, block_size)
        files[rel] = {
            "size": st.st_size,
            "mtime_ns": st.st_mtime_ns,
            "ino": st.st_ino,
            "sha256": sha256_hex,
            "entropy": round(entropy_value, 4),
            "n_blocks": n_blocks,
            "merkle_root": MerkleTree.from_leaves(leaves).root,
            "leaves": leaves if st.st_size <= large_threshold else None,
            "sample_seed": None,
            "sampled_blocks": None,
        }
    if bloom_path is not None:
        save_bloom(baseline, build_bloom(baseline), Path(bloom_path))
    return baseline


def baseline_paths(baseline: dict[str, Any], data_dir: Path) -> dict[str, Path]:
    """Standard file locations derived from *data_dir*."""
    return {
        "baseline": Path(data_dir) / BASELINE_NAME,
        "bloom": Path(data_dir) / BLOOM_NAME,
        "ledger": Path(data_dir) / "ledger.jsonl",
        "skipped_log": Path(data_dir) / "skipped.log",
        "honey_registry": Path(data_dir) / HONEY_REGISTRY_NAME,
    }
