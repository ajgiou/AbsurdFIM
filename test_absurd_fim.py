#!/usr/bin/env python3
"""AbsurdFIM self-test (standard library only — ``python test_absurd_fim.py``).

Builds throwaway scenarios in temp directories and asserts that:
  * honeyfiles deploy and detect deletion / rewriting / timestamp touches,
  * the honeyfile watcher fires CRITICAL alerts (ctypes inotify on Linux,
    polling fallback elsewhere) and reports its chosen backend honestly,
  * a baseline can be created, HMAC-verified, and rejects tampering —
    including a single-character payload edit with the signature intact,
  * the scanner reports MODIFIED / ADDED / DELETED / UNCHANGED / ERROR,
  * --no-fast-path re-reads content and defeats stat-triple spoofing,
  * parallel (workers>1) and sequential (workers=1) scans agree and keep
    deterministic result ordering,
  * entropy analysis flags high-entropy files even when the hash matches,
  * Merkle proofs, update_leaf and the empty-file convention are consistent,
  * Bloom filter semantics, FP rate and metadata-fingerprint coverage hold,
  * sampling is reproducible with pinned block indices for a fixed seed,
  * the sampled-block escalation runs sampled mismatch → full SHA-256 →
    correct verdict, and --sample-rate skips a fraction and logs it,
  * the ledger verifies and detects edits and gaps (and --verify-ledger
    wires that into the CLI with exit codes),
  * JOKE MODE assigns UUIDs without touching any real state.

Run:  python test_absurd_fim.py -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import random
import stat
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR))

os.environ.setdefault("ABSURDFIM_KEY", "self-test-secret-do-not-use-in-production")

import main as main_mod  # noqa: E402

from core import baseline as baseline_mod  # noqa: E402
from core import hasher, honeyfile, joke, ledger, sampler, walk  # noqa: E402
from core.baseline import BaselineTamperedError, BloomFilter  # noqa: E402
from core.merkle import MerkleTree  # noqa: E402
from core.scanner import ScanOptions, print_report, scan  # noqa: E402


class BaseScenario(unittest.TestCase):
    """Common scaffolding: a temp monitored root plus a temp data dir."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="absurdfim-test-")
        self.root = Path(self._tmp.name) / "monitored"
        self.data = Path(self._tmp.name) / "data"
        self.root.mkdir()
        self.data.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make_baseline(self, **kwargs) -> dict:
        """Create a baseline the same way main.py does: registry honeyfiles included."""
        registry = self.data / baseline_mod.HONEY_REGISTRY_NAME
        honey_records: dict = {}
        if registry.exists():
            import json as _json

            honey_records = _json.loads(registry.read_text(encoding="utf-8"))
        return baseline_mod.create_baseline(
            self.root, b"test-key", data_dir=self.data, honey_records=honey_records, **kwargs
        )

    def deploy_honey(self) -> dict:
        return honeyfile.deploy_honeyfiles(self.root, registry_path=self.data / baseline_mod.HONEY_REGISTRY_NAME)

    def options(self, **kwargs) -> ScanOptions:
        kwargs.setdefault("data_dir", self.data)
        return ScanOptions(**kwargs)

    @staticmethod
    @contextlib.contextmanager
    def no_env_key():
        """Temporarily hide $ABSURDFIM_KEY so file-based key paths get exercised."""
        saved = os.environ.pop("ABSURDFIM_KEY", None)
        try:
            yield
        finally:
            if saved is not None:
                os.environ["ABSURDFIM_KEY"] = saved


# --------------------------------------------------------------------- hasher


class HasherTests(BaseScenario):
    def test_sha256_file_known_vector(self) -> None:
        target = self.root / "vector.bin"
        target.write_bytes(b"hello world")
        self.assertEqual(
            hasher.sha256_file(target),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        )

    def test_hmac_hex_rfc_vector(self) -> None:
        # Cross-checked against `openssl dgst -sha256 -hmac key`.
        self.assertEqual(
            hasher.hmac_hex(b"key", b"The quick brown fox jumps over the lazy dog"),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8",
        )

    def test_entropy_bounds(self) -> None:
        self.assertEqual(hasher.entropy_of_bytes(b""), 0.0)
        self.assertAlmostEqual(hasher.entropy_of_bytes(b"\x00" * 10_000), 0.0, places=6)
        uniform = bytes(range(256)) * 64
        self.assertAlmostEqual(hasher.entropy_of_bytes(uniform), 8.0, places=6)
        random_path = self.root / "rand.bin"
        random_path.write_bytes(os.urandom(256 * 1024))
        self.assertGreater(hasher.entropy(random_path), 7.5)
        text_path = self.root / "text.txt"
        text_path.write_bytes(b"the quick brown fox\n" * 4096)
        self.assertLess(hasher.entropy(text_path), 5.0)

    def test_deep_measure_single_pass_consistency(self) -> None:
        payload = os.urandom(10_000)
        target = self.root / "deep.bin"
        target.write_bytes(payload)
        sha_hex, ent, leaves, n_blocks = hasher.deep_measure(target, block_size=4096)
        self.assertEqual(sha_hex, hasher.sha256_file(target))
        self.assertEqual(n_blocks, 3)  # ceil(10000 / 4096)
        self.assertEqual(len(leaves), 3)
        self.assertEqual(MerkleTree.from_leaves(leaves).root, MerkleTree.build_from_file(target, 4096).root)
        self.assertGreater(ent, 7.0)


# --------------------------------------------------------------------- merkle


class MerkleTests(BaseScenario):
    def _multi_block_file(self, blocks: int) -> Path:
        target = self.root / f"m{blocks}.bin"
        target.write_bytes(b"".join(os.urandom(4096) for _ in range(blocks)))
        return target

    def test_root_matches_rebuild_after_update_leaf(self) -> None:
        path = self._multi_block_file(5)  # odd leaf count exercises self-pairing
        tree = MerkleTree.build_from_file(path, 4096)
        fresh_leaf = hasher.sha256_bytes(b"tampered block content")
        tree.update_leaf(2, fresh_leaf)
        expected_leaves = tree.leaves
        rebuilt = MerkleTree.from_leaves(expected_leaves)
        self.assertEqual(tree.root, rebuilt.root)

    def test_proofs_verify_for_all_indices(self) -> None:
        path = self._multi_block_file(6)
        tree = MerkleTree.build_from_file(path, 4096)
        for index, leaf in enumerate(tree.leaves):
            self.assertTrue(MerkleTree.verify_proof(leaf, tree.proof(index), tree.root), f"index {index}")

    def test_tampered_proof_fails(self) -> None:
        path = self._multi_block_file(4)
        tree = MerkleTree.build_from_file(path, 4096)
        proof = tree.proof(1)
        bad_leaf = hasher.sha256_bytes(b"not the real block")
        self.assertFalse(MerkleTree.verify_proof(bad_leaf, proof, tree.root))

    def test_empty_file_is_one_empty_leaf(self) -> None:
        empty = self.root / "empty"
        empty.write_bytes(b"")
        tree = MerkleTree.build_from_file(empty, 4096)
        canonical = MerkleTree.empty()
        self.assertEqual(tree.n_blocks, 1)
        self.assertEqual(tree.root, hasher.sha256_bytes(b""))
        # empty() is the documented spelling of the convention, and a
        # zero-leaf tree normalises to the exact same single-empty-block tree.
        self.assertEqual(tree.root, canonical.root)
        self.assertEqual(MerkleTree([]).root, canonical.root)
        self.assertEqual(canonical.n_blocks, 1)

    def test_update_leaf_out_of_range(self) -> None:
        tree = MerkleTree.build_from_file(self._multi_block_file(2), 4096)
        with self.assertRaises(IndexError):
            tree.update_leaf(99, "0" * 64)


# ---------------------------------------------------------------------- bloom


class BloomTests(BaseScenario):
    def test_membership_semantics(self) -> None:
        bloom = BloomFilter(m_bits=1024, k_hashes=4)
        bloom.add("aaaaaaaa")
        self.assertTrue(bloom.maybe_contains("aaaaaaaa"))        # maybe ⇒ present
        self.assertFalse(bloom.maybe_contains("bbbbbbbb"))       # absent ⇒ definitely not

    def test_false_positive_rate_bound(self) -> None:
        bloom = BloomFilter(m_bits=16 * 2000, k_hashes=4)  # spec: m=16n, k=4 → ~0.24%
        import hashlib as _h

        inserted = {_h.sha256(str(i).encode()).hexdigest() for i in range(2000)}
        for item in sorted(inserted):
            bloom.add(item)
        probes = [_h.sha256(f"absent-{i}".encode()).hexdigest() for i in range(2000)]
        fps = sum(1 for p in probes if bloom.maybe_contains(p))
        self.assertLess(fps / len(probes), 0.02, "FP rate must stay well under 2%")
        self.assertLess(bloom.expected_fp_rate(), 0.01)

    def test_serialize_round_trip(self) -> None:
        bloom = BloomFilter(m_bits=512, k_hashes=3)
        bloom.add("deadbeef")
        path = self.data / "bloom.bin"
        bloom.save(path)
        restored = BloomFilter.load(path)
        self.assertTrue(restored.maybe_contains("deadbeef"))
        self.assertEqual(restored.m_bits, 512)
        self.assertEqual(restored.k_hashes, 3)


# -------------------------------------------------------------------- sampler


class SamplerTests(BaseScenario):
    def test_deterministic_for_same_seed(self) -> None:
        target = self.root / "big.bin"
        target.write_bytes(os.urandom(1 << 20))
        first = sampler.sample_blocks(target, k=8, seed=42)
        second = sampler.sample_blocks(target, k=8, seed=42)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 8)
        self.assertEqual(len({b.index for b in first}), 8)  # distinct indices

    def test_different_seed_different_blocks(self) -> None:
        target = self.root / "big2.bin"
        target.write_bytes(os.urandom(1 << 20))
        a = {b.index for b in sampler.sample_blocks(target, k=8, seed=1)}
        b = {b.index for b in sampler.sample_blocks(target, k=8, seed=2)}
        self.assertNotEqual(a, b)

    def test_detection_probability_math(self) -> None:
        self.assertAlmostEqual(sampler.detection_probability(25600, 8, 1), 8 / 25600, places=9)
        self.assertEqual(sampler.detection_probability(10, 8, 10), 1.0)
        self.assertEqual(sampler.detection_probability(100, 8, 0), 0.0)

    def test_stable_seed_deterministic(self) -> None:
        self.assertEqual(sampler.stable_seed("big.bin"), sampler.stable_seed("big.bin"))
        self.assertNotEqual(sampler.stable_seed("a"), sampler.stable_seed("b"))

    def test_sample_indices_pinned_for_seed(self) -> None:
        # Pinned indices: the seeded Mersenne Twister must pick exactly the
        # blocks we wrote down, every call, on every re-run of this suite.
        target = self.root / "pinned.bin"
        n_blocks = 300
        target.write_bytes(os.urandom(n_blocks * 4096))
        picks = sampler.sample_blocks(target, k=8, seed=42)
        self.assertEqual([b.index for b in picks], sorted(random.Random(42).sample(range(300), 8)))
        # Reproducible across calls, and distinct indices without replacement.
        self.assertEqual(picks, sampler.sample_blocks(target, k=8, seed=42))
        self.assertEqual(len({b.index for b in picks}), 8)
        # A different seed must move at least one block away from the pin.
        self.assertNotEqual(
            [b.index for b in sampler.sample_blocks(target, k=8, seed=43)],
            [b.index for b in picks],
        )

    def test_baseline_sampling_reproduces_from_stored_seed(self) -> None:
        # The baseline stores the seed (stable_seed(rel)); re-deriving the
        # picks from it — even for a different directory with the same rel
        # name — must reproduce the stored block indices byte-for-byte.
        big = self.root / "repro.bin"
        big.write_bytes(os.urandom(11 * 1024 * 1024))  # > large-file threshold
        baseline = self.make_baseline()
        record = baseline["files"]["repro.bin"]
        self.assertIsNotNone(record["sample_seed"])
        self.assertEqual(record["sample_seed"], sampler.stable_seed("repro.bin"))
        derived = sampler.sample_blocks(
            big, k=baseline["sample_k"], seed=record["sample_seed"], block_size=baseline["block_size"]
        )
        self.assertEqual(
            [(b.index, b.sha256) for b in derived],
            [(b["index"], b["sha256"]) for b in record["sampled_blocks"]],
        )

    def test_edges_and_hybrid_always_sample_first_and_last_block(self) -> None:
        # The whole point of 'edges' (and its 'hybrid' sibling): whatever the
        # seed, a tampered FIRST or LAST block is always in the sample.
        target = self.root / "edges.bin"
        n_blocks = 512
        target.write_bytes(os.urandom(n_blocks * 4096))
        for strategy, expected_len in (("edges", 8), ("hybrid", None)):
            for seed in (0, 1, 42, 12345, 2**33 + 7):
                picks = [b.index for b in sampler.sample_blocks(target, k=8, seed=seed, strategy=strategy)]
                self.assertEqual(picks, sorted(picks))
                self.assertIn(0, picks, (strategy, seed))
                self.assertIn(n_blocks - 1, picks, (strategy, seed))
                if expected_len is not None:
                    self.assertEqual(len(picks), expected_len)
                else:  # hybrid: guaranteed edges + k random picks, deduped
                    self.assertGreaterEqual(len(picks), 8)
                    self.assertLessEqual(len(picks), 10)
        # Deterministic per (seed, strategy) pair, as everything here must be.
        for strategy in sampler.STRATEGIES:
            first = sampler.sample_blocks(target, k=8, seed=99, strategy=strategy)
            self.assertEqual(first, sampler.sample_blocks(target, k=8, seed=99, strategy=strategy))

    def test_edges_strategy_degrades_gracefully_on_tiny_files(self) -> None:
        # n_blocks smaller than k, down to a single block: no crashes, no
        # duplicates, edges still present where they exist.
        for n_blocks in (1, 2, 3, 5):
            target = self.root / f"tiny{n_blocks}.bin"
            target.write_bytes(os.urandom(n_blocks * 4096))
            for strategy in sampler.STRATEGIES:
                picks = [b.index for b in sampler.sample_blocks(target, k=8, seed=5, strategy=strategy)]
                self.assertEqual(len(picks), len(set(picks)), (n_blocks, strategy))
                self.assertLessEqual(len(picks), min(8, n_blocks) + (2 if strategy == "hybrid" else 0))
                self.assertTrue(set(picks) <= set(range(n_blocks)), (n_blocks, strategy))
                if n_blocks >= 2:
                    self.assertIn(0, picks)
                    self.assertIn(n_blocks - 1, picks)

    def test_unknown_sampling_strategy_rejected(self) -> None:
        target = self.root / "whatever.bin"
        target.write_bytes(os.urandom(3 * 4096))
        with self.assertRaises(ValueError):
            sampler.sample_blocks(target, k=2, seed=1, strategy="psychic")
        with self.assertRaises(ValueError):
            self.make_baseline(sample_strategy="psychic")

    def test_edges_baseline_stores_strategy_and_catches_tampered_edges(self) -> None:
        # Baseline with --sample-strategy edges: the strategy is recorded per
        # record, scans reproduce it, and tampering the first or last block is
        # caught (sampled mismatch -> escalated full SHA-256 -> MODIFIED).
        big = self.root / "big.bin"
        big.write_bytes(os.urandom(12 * 1024 * 1024))
        self.baseline = self.make_baseline(sample_strategy="edges")
        record = self.baseline["files"]["big.bin"]
        self.assertEqual(record["sample_strategy"], "edges")
        n_blocks = record["n_blocks"]
        self.assertIn(0, {b["index"] for b in record["sampled_blocks"]})
        self.assertIn(n_blocks - 1, {b["index"] for b in record["sampled_blocks"]})

        def tamper_block(index: int, byte: int) -> None:
            with big.open("r+b") as fh:
                fh.seek(index * 4096 + byte)
                original = fh.read(1)
                fh.seek(index * 4096 + byte)  # read moved the position; write in place
                fh.write(bytes([original[0] ^ 0xFF]))

        # First block tampered → always sampled → caught.
        tamper_block(0, 0)
        result = scan(self.root, self.baseline, self.options(bloom_shortcut=False))
        verdict = result.results["big.bin"]
        self.assertEqual(verdict.status, "MODIFIED")
        self.assertIn("escalated", verdict.reason)
        self.assertIn(0, verdict.changed_blocks)

        # Last block tampered too → caught on the next scan as well.
        tamper_block(n_blocks - 1, 4095)
        result = scan(self.root, self.baseline, self.options(bloom_shortcut=False))
        verdict = result.results["big.bin"]
        self.assertEqual(verdict.status, "MODIFIED")
        self.assertIn(n_blocks - 1, verdict.changed_blocks)

    def test_baseline_strategy_round_trip(self) -> None:
        # The stored strategy reproduces the stored picks through the same
        # code path the scanner uses (record.get("sample_strategy")).
        big = self.root / "hybrid.bin"
        big.write_bytes(os.urandom(11 * 1024 * 1024))
        baseline = self.make_baseline(sample_strategy="hybrid")
        record = baseline["files"]["hybrid.bin"]
        self.assertEqual(record["sample_strategy"], "hybrid")
        derived = sampler.sample_blocks(
            big,
            k=baseline["sample_k"],
            seed=record["sample_seed"],
            block_size=baseline["block_size"],
            strategy=record["sample_strategy"],
        )
        self.assertEqual(
            [(b.index, b.sha256) for b in derived],
            [(b["index"], b["sha256"]) for b in record["sampled_blocks"]],
        )


# --------------------------------------------------------------------- ledger


class LedgerTests(BaseScenario):
    def test_chain_appends_and_verifies(self) -> None:
        path = self.data / "ledger.jsonl"
        for i in range(3):
            sealed = ledger.append_record(path, {"scan_summary": {"n": i}})
            self.assertEqual(sealed["seq"], i + 1)
        ok, problems = ledger.verify_ledger(path)
        self.assertTrue(ok, problems)
        records = ledger.read_records(path)
        self.assertEqual(records[0]["prev_hash"], ledger.GENESIS_HASH)
        self.assertEqual(records[1]["prev_hash"], records[0]["hash"])

    def test_tampered_record_detected(self) -> None:
        path = self.data / "ledger.jsonl"
        for i in range(3):
            ledger.append_record(path, {"scan_summary": {"n": i}})
        lines = path.read_text().splitlines()
        import json as _json

        record = _json.loads(lines[1])
        record["scan_summary"]["n"] = 999  # rewrite history
        lines[1] = _json.dumps(record, sort_keys=True)
        path.write_text("\n".join(lines) + "\n")
        ok, problems = ledger.verify_ledger(path)
        self.assertFalse(ok)
        self.assertTrue(any("hash mismatch" in p for p in problems))

    def test_gap_detected(self) -> None:
        path = self.data / "ledger.jsonl"
        for i in range(3):
            ledger.append_record(path, {"scan_summary": {"n": i}})
        lines = path.read_text().splitlines()
        del lines[1]  # rip out record #2
        path.write_text("\n".join(lines) + "\n")
        ok, problems = ledger.verify_ledger(path)
        self.assertFalse(ok)
        self.assertTrue(any("seq" in p for p in problems))

    def test_empty_ledger_is_fine(self) -> None:
        self.assertTrue(ledger.verify_ledger(self.data / "missing.jsonl")[0])

    def test_latest_hash_and_anchor_verification(self) -> None:
        path = self.data / "ledger.jsonl"
        self.assertIsNone(ledger.latest_hash(path))            # missing ledger
        sealed = ledger.append_record(path, {"scan_summary": {"n": 1}})
        self.assertEqual(ledger.latest_hash(path), sealed["hash"])
        ok, actual = ledger.verify_anchor(sealed["hash"], path)
        self.assertTrue(ok)
        self.assertEqual(actual, sealed["hash"])
        # Hex is hex: case must not matter when checking a published anchor.
        ok, _actual = ledger.verify_anchor(sealed["hash"].upper(), path)
        self.assertTrue(ok)
        ok, actual = ledger.verify_anchor("e" * 64, path)
        self.assertFalse(ok)
        self.assertEqual(actual, sealed["hash"])
        # Empty ledger can never satisfy an anchor check.
        self.assertEqual(ledger.verify_anchor(sealed["hash"], self.data / "missing.jsonl"), (False, None))

    def test_latest_hash_returns_none_for_corrupt_tail(self) -> None:
        path = self.data / "ledger.jsonl"
        sealed = ledger.append_record(path, {"scan_summary": {}})
        with path.open("a", encoding="utf-8") as fh:
            fh.write("this line is not JSON at all\n")
        self.assertIsNone(ledger.latest_hash(path))
        # An anchor against a ledger whose tail is corrupt must fail closed.
        self.assertEqual(ledger.verify_anchor(sealed["hash"], path), (False, None))


# ---------------------------------------------------------------- honeyfiles


class HoneyfileTests(BaseScenario):
    def test_deploy_creates_valid_decoys(self) -> None:
        records = self.deploy_honey()
        self.assertEqual(len(records), len(honeyfile.HONEY_DECOYS))
        for name, _builder, kind in honeyfile.HONEY_DECOYS:
            target = self.root / name
            self.assertTrue(target.exists(), name)
            if kind in ("xlsx", "docx"):
                with zipfile.ZipFile(target) as zf:  # structurally valid OOXML
                    self.assertIsNone(zf.testzip())
                    self.assertIn("[Content_Types].xml", zf.namelist())
        self.assertTrue((self.root / "Q4_budget_draft.xlsx").stat().st_size > 0)

    def test_clean_decoys_raise_no_alerts(self) -> None:
        self.deploy_honey()
        baseline = self.make_baseline()
        self.assertEqual(honeyfile.check_honeyfiles(self.root, baseline), [])

    def test_deletion_alerts(self) -> None:
        self.deploy_honey()
        baseline = self.make_baseline()
        (self.root / "salary_adjustments_2026.csv").unlink()
        alerts = honeyfile.check_honeyfiles(self.root, baseline)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event, "DELETED")

    def test_rewrite_alerts(self) -> None:
        self.deploy_honey()
        baseline = self.make_baseline()
        (self.root / "staging_credentials.txt").write_bytes(b"attacker was here\n")
        alerts = honeyfile.check_honeyfiles(self.root, baseline)
        self.assertEqual(len(alerts), 1)
        self.assertIn("content hash changed", "; ".join(alerts[0].reasons))

    def test_touch_alerts(self) -> None:
        self.deploy_honey()
        baseline = self.make_baseline()
        target = self.root / "Q4_budget_draft.xlsx"
        os.utime(target, ns=(target.stat().st_atime_ns, target.stat().st_mtime_ns + 1))
        alerts = honeyfile.check_honeyfiles(self.root, baseline)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].event, "TOUCHED")

    def test_default_deploy_backward_compatible(self) -> None:
        # No names/subdir arguments: exactly the built-in decoys, at the root,
        # keyed by bare file name (the pre-customisation behaviour).
        records = honeyfile.deploy_honeyfiles(self.root)
        self.assertEqual(set(records), {f for f, _b, _k in honeyfile.HONEY_DECOYS})
        for rel, record in records.items():
            self.assertEqual(record["path"], rel)
            self.assertNotIn("/", rel)

    def test_custom_names_and_subdir_deploy_and_detect(self) -> None:
        # Custom names + custom subdirectory: deployed under root/decoys with
        # root-relative record keys, baselined, and detected on modification.
        records = honeyfile.deploy_honeyfiles(
            self.root,
            registry_path=self.data / baseline_mod.HONEY_REGISTRY_NAME,
            names=["trap.txt", "bait.log", "Q4_budget_draft.xlsx"],
            subdir="decoys",
        )
        self.assertEqual(set(records), {"decoys/trap.txt", "decoys/bait.log", "decoys/Q4_budget_draft.xlsx"})
        self.assertEqual(records["decoys/trap.txt"]["kind"], "canary")
        # Known decoy names keep their realistic builder + kind.
        self.assertEqual(records["decoys/Q4_budget_draft.xlsx"]["kind"], "xlsx")
        self.assertTrue((self.root / "decoys" / "trap.txt").exists())
        self.assertTrue((self.root / "decoys" / "Q4_budget_draft.xlsx").exists())
        # Custom canary content is deterministic for a given name.
        again = honeyfile.deploy_honeyfiles(self.root, names=["trap.txt"], subdir="decoys")
        self.assertEqual(again["decoys/trap.txt"]["sha256"], records["decoys/trap.txt"]["sha256"])
        self.assertIn("canary_token", (self.root / "decoys" / "trap.txt").read_text())

        baseline = self.make_baseline()
        self.assertIn("decoys/trap.txt", baseline["honey_baseline"])
        # A rewrite inside the subdirectory raises the CRITICAL alert.
        (self.root / "decoys" / "trap.txt").write_bytes(b"stolen\n")
        alerts = honeyfile.check_honeyfiles(self.root, baseline)
        self.assertEqual([a.path for a in alerts], ["decoys/trap.txt"])
        self.assertEqual(alerts[0].event, "MODIFIED")

    def test_custom_names_and_subdir_scanned_as_honeyfiles(self) -> None:
        honeyfile.deploy_honeyfiles(
            self.root,
            registry_path=self.data / baseline_mod.HONEY_REGISTRY_NAME,
            names=["alarm.log"],
            subdir="decoys",
        )
        baseline = self.make_baseline()
        (self.root / "decoys" / "alarm.log").write_bytes(b"tampered\n")
        result = scan(self.root, baseline, self.options())
        self.assertEqual(result.summary["honey_alerts"], 1)
        self.assertEqual(result.results["decoys/alarm.log"].status, "MODIFIED")
        self.assertTrue(result.results["decoys/alarm.log"].honeyfile)

    def test_honey_name_and_subdir_validation_rejects_escapes(self) -> None:
        with self.assertRaises(ValueError):
            honeyfile.deploy_honeyfiles(self.root, names=["../escape.txt"])
        with self.assertRaises(ValueError):
            honeyfile.deploy_honeyfiles(self.root, names=["sub/thing.txt"])
        with self.assertRaises(ValueError):
            honeyfile.deploy_honeyfiles(self.root, subdir="../outside")
        with self.assertRaises(ValueError):
            honeyfile.deploy_honeyfiles(self.root, subdir="/etc")
        with self.assertRaises(ValueError):
            honeyfile.deploy_honeyfiles(self.root, names=[""])
        # Nothing was written anywhere by the rejected calls.
        self.assertEqual(list(self.root.iterdir()), [])


# ------------------------------------------------------------------ baseline


class BaselineTests(BaseScenario):
    def test_create_load_round_trip(self) -> None:
        (self.root / "a.txt").write_text("alpha")
        (self.root / "sub").mkdir()
        (self.root / "sub" / "b.txt").write_text("beta")
        baseline = self.make_baseline()
        loaded = baseline_mod.load_baseline(self.data / "baseline.json", b"test-key")
        self.assertEqual(set(loaded["files"]), {"a.txt", "sub/b.txt"})
        self.assertEqual(loaded["root"], str(self.root.resolve()))
        for record in loaded["files"].values():
            self.assertIn("merkle_root", record)
            self.assertIn("leaves", record)
        self.assertEqual(baseline["files"]["a.txt"]["sha256"],
                         hasher.sha256_bytes(b"alpha"))

    def test_tampered_baseline_rejected(self) -> None:
        (self.root / "a.txt").write_text("alpha")
        self.make_baseline()
        path = self.data / "baseline.json"
        import json as _json

        blob = _json.loads(path.read_text())
        blob["files"]["a.txt"]["sha256"] = "f" * 64  # tamper without re-signing
        path.write_text(_json.dumps(blob, indent=2))
        with self.assertRaises(BaselineTamperedError):
            baseline_mod.load_baseline(path, b"test-key")

    def test_single_payload_bit_flip_rejected_with_signature_intact(self) -> None:
        # The nastier case: one character of the *payload* is flipped while
        # the signature field stays byte-identical. The HMAC covers the whole
        # canonical payload, so even this one-character edit must be rejected.
        (self.root / "a.txt").write_text("alpha")
        self.make_baseline()
        path = self.data / "baseline.json"
        original = path.read_text(encoding="utf-8")
        blob = json.loads(original)
        sha = blob["files"]["a.txt"]["sha256"]
        # The same digest also appears as merkle_root / leaf[0] for a
        # single-block file, so target the sha256 field explicitly.
        needle = f'"sha256": "{sha}"'
        self.assertEqual(original.count(needle), 1)
        head = sha[0]
        if head in "abcdef":
            flipped_head = chr(ord(head) ^ 0x20)  # literal single-bit flip: 'a' -> 'A'
        elif head != "9":
            flipped_head = str(int(head) + 1)     # digit increment, still one character
        else:
            flipped_head = "8"
        tampered_text = original.replace(
            needle, f'"sha256": "{flipped_head}{sha[1:]}"', 1
        )
        self.assertNotEqual(tampered_text, original)
        path.write_text(tampered_text, encoding="utf-8")
        # Signature field survived untouched.
        reloaded = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(reloaded["signature"], blob["signature"])
        with self.assertRaises(BaselineTamperedError):
            baseline_mod.load_baseline(path, b"test-key")

    def test_wrong_key_rejected(self) -> None:
        (self.root / "a.txt").write_text("alpha")
        self.make_baseline()
        with self.assertRaises(BaselineTamperedError):
            baseline_mod.load_baseline(self.data / "baseline.json", b"wrong-key")

    def test_generated_key_file_has_0600(self) -> None:
        with self.no_env_key():
            key, key_path = baseline_mod.resolve_key(self.root, data_dir=self.data)
        self.assertTrue(key_path.exists())
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        self.assertEqual(len(key), 32)
        # resolving again must reuse the same key, not generate a new one
        with self.no_env_key():
            key2, _ = baseline_mod.resolve_key(self.root, data_dir=self.data)
        self.assertEqual(key, key2)

    def test_key_inside_root_rejected(self) -> None:
        key_path = self.root / "fim.key"
        key_path.write_bytes(b"x" * 32)
        with self.no_env_key(), self.assertRaises(baseline_mod.BaselineError):
            baseline_mod.resolve_key(self.root, keyfile=key_path, data_dir=self.data)

    def test_symlinks_not_followed(self) -> None:
        (self.root / "real.txt").write_text("real")
        outside = self.data / "outside.txt"
        outside.write_text("secret")
        (self.root / "link.txt").symlink_to(outside)
        baseline = self.make_baseline()
        self.assertNotIn("link.txt", baseline["files"])
        result = scan(self.root, baseline, self.options())
        self.assertEqual(result.results["link.txt"].status, "ERROR")
        self.assertIn("symlink", result.results["link.txt"].reason)

    def test_bloom_persisted_and_loaded(self) -> None:
        (self.root / "a.txt").write_text("alpha")
        self.make_baseline()
        bloom_path = self.data / "bloom.bin"
        self.assertTrue(bloom_path.exists())
        bloom = BloomFilter.load(bloom_path)
        loaded = baseline_mod.load_baseline(self.data / "baseline.json", b"test-key")
        self.assertTrue(bloom.maybe_contains(loaded["files"]["a.txt"]["sha256"]))

    def test_bloom_covers_metadata_fingerprints_and_streams(self) -> None:
        # The streamed build (iter_bloom_items) must cover exactly what the
        # scan-time queries probe: every record's content hash AND its
        # metadata fingerprint. Honeyfiles legitimately appear in BOTH the
        # files section and the honey_baseline section, so each contributes
        # two items per section it lives in.
        self.deploy_honey()
        baseline = self.make_baseline()
        bloom = BloomFilter.load(self.data / "bloom.bin")
        items = list(baseline_mod.iter_bloom_items(baseline))
        n_records = len(baseline["files"]) + len(baseline.get("honey_baseline", {}))
        self.assertEqual(len(items), 2 * n_records)
        for rel, record in baseline["files"].items():
            fingerprint = hasher.metadata_fingerprint(record["size"], record["mtime_ns"], record["ino"])
            self.assertTrue(bloom.maybe_contains(fingerprint), rel)
            self.assertTrue(bloom.maybe_contains(record["sha256"]), rel)
        # Sizing identical to a hypothetical list-based build (2 items per record).
        self.assertEqual(bloom.m_bits, max(1024, 16 * 2 * max(1, n_records)))


# -------------------------------------------------------------------- scanner


class ScannerTests(BaseScenario):
    def setUp(self) -> None:
        super().setUp()
        # Standard scenario: two stable files, one doomed file, one honeyfile set.
        (self.root / "notes.txt").write_text("unchanged content\n" * 10)
        (self.root / "config.ini").write_text("[main]\nmode = normal\n")
        (self.root / "old.log").write_text("to be deleted\n")
        self.deploy_honey()
        self.baseline = self.make_baseline()

    def _mutate_scenario(self) -> None:
        (self.root / "old.log").unlink()                       # DELETED
        (self.root / "notes.txt").write_text("vandalised!\n")  # MODIFIED (bloom shortcut)
        (self.root / "new.bin").write_bytes(os.urandom(2048))  # ADDED (normal entropy? random ⇒ high)
        (self.root / "config.ini").write_text("[main]\nmode = changed\n")

    def test_five_statuses_via_bloom_shortcut(self) -> None:
        self._mutate_scenario()
        result = scan(self.root, self.baseline, self.options())
        statuses = {p: r.status for p, r in result.results.items()}
        self.assertEqual(statuses["old.log"], "DELETED")
        self.assertEqual(statuses["notes.txt"], "MODIFIED")
        self.assertEqual(statuses["new.bin"], "ADDED")
        self.assertEqual(statuses["config.ini"], "MODIFIED")
        for name, _b, _k in honeyfile.HONEY_DECOYS:
            self.assertEqual(statuses[name], "UNCHANGED")
        summary = result.summary
        self.assertEqual(summary["UNCHANGED"], len(honeyfile.HONEY_DECOYS))
        self.assertEqual(summary["DELETED"], 1)
        self.assertEqual(summary["ADDED"], 1)
        self.assertEqual(summary["MODIFIED"], 2)
        self.assertEqual(summary["ERROR"], 0)
        report = print_report(result)
        for word in ("UNCHANGED", "MODIFIED", "ADDED", "DELETED", "ERROR", "ledger"):
            self.assertIn(word, report)

    def test_added_high_entropy_flagged(self) -> None:
        (self.root / "encrypted.bin").write_bytes(os.urandom(128 * 1024))
        result = scan(self.root, self.baseline, self.options())
        flagged = result.results["encrypted.bin"]
        self.assertEqual(flagged.status, "ADDED")
        self.assertTrue(flagged.high_entropy)
        self.assertGreater(flagged.entropy or 0.0, 7.5)

    def test_unchanged_high_entropy_flagged_even_if_hash_matches(self) -> None:
        # Spec E literal: a file whose hash matches the baseline is STILL flagged
        # when its (cached) entropy exceeds the threshold.
        (self.root / "archive.enc").write_bytes(os.urandom(64 * 1024))
        self.baseline = self.make_baseline()
        result = scan(self.root, self.baseline, self.options())
        flagged = result.results["archive.enc"]
        self.assertEqual(flagged.status, "UNCHANGED")
        self.assertTrue(flagged.high_entropy)

    def test_metadata_drift_with_identical_content_full_verify(self) -> None:
        # Same bytes, new mtime: with the Bloom shortcut disabled the honest
        # path runs and reports UNCHANGED (metadata drift only).
        target = self.root / "notes.txt"
        os.utime(target, ns=(target.stat().st_atime_ns, target.stat().st_mtime_ns + 12345))
        result = scan(self.root, self.baseline, self.options(bloom_shortcut=False))
        self.assertEqual(result.results["notes.txt"].status, "UNCHANGED")
        self.assertIn("metadata drifted", result.results["notes.txt"].reason)

    def test_in_place_rewrite_detected_by_merkle_diff(self) -> None:
        # Same size, different bytes, mtime touched: Merkle leaf diff wins.
        target = self.root / "notes.txt"
        data = bytearray(target.read_bytes())
        data[0] ^= 0xFF
        target.write_bytes(bytes(data))
        os.utime(target, ns=(target.stat().st_atime_ns, target.stat().st_mtime_ns + 5))
        result = scan(self.root, self.baseline, self.options(bloom_shortcut=False))
        verdict = result.results["notes.txt"]
        self.assertEqual(verdict.status, "MODIFIED")
        self.assertTrue(verdict.changed_blocks)
        self.assertIn("update_leaf", verdict.reason)

    def test_large_file_sampling_escalation(self) -> None:
        big = self.root / "big.bin"
        big.write_bytes(os.urandom(12 * 1024 * 1024))  # > 10 MiB ⇒ sampling path
        self.baseline = self.make_baseline()
        record = self.baseline["files"]["big.bin"]
        self.assertIsNone(record["leaves"])
        self.assertIsNotNone(record["sampled_blocks"])
        # Tamper with a block that IS in the stored sample → must escalate → MODIFIED.
        pick = record["sampled_blocks"][0]
        offset = pick["index"] * 4096
        with big.open("r+b") as fh:
            fh.seek(offset)
            block = bytearray(fh.read(4096))
            block[0] ^= 0xFF
            fh.seek(offset)
            fh.write(bytes(block))
        result = scan(self.root, self.baseline, self.options(bloom_shortcut=False))
        verdict = result.results["big.bin"]
        self.assertEqual(verdict.status, "MODIFIED")
        self.assertIn("escalated", verdict.reason)
        self.assertIn(pick["index"], verdict.changed_blocks)

    def test_large_file_sampling_can_miss_outside_blocks(self) -> None:
        # Deliberately absurd part (spec B): a block that was NOT sampled is not
        # noticed this scan. Honest documentation beats fake certainty.
        big = self.root / "big2.bin"
        big.write_bytes(os.urandom(11 * 1024 * 1024))
        self.baseline = self.make_baseline()
        record = self.baseline["files"]["big2.bin"]
        sampled = {b["index"] for b in record["sampled_blocks"]}
        n_blocks = record["n_blocks"]
        victim = next(i for i in range(n_blocks) if i not in sampled)
        with big.open("r+b") as fh:
            fh.seek(victim * 4096)
            block = bytearray(fh.read(4096))
            block[10] ^= 0xFF
            fh.seek(victim * 4096)
            fh.write(bytes(block))
        result = scan(self.root, self.baseline, self.options(bloom_shortcut=False))
        verdict = result.results["big2.bin"]
        self.assertEqual(verdict.status, "UNCHANGED")
        self.assertTrue(verdict.probabilistic)

    def test_sampled_mismatch_escalates_to_full_sha256_verdict(self) -> None:
        # The full escalation chain of spec B, asserted step by step:
        # sampled block mismatch -> full SHA-256 verify -> correct verdict.
        big = self.root / "escalation.bin"
        big.write_bytes(os.urandom(11 * 1024 * 1024))
        self.baseline = self.make_baseline()
        record = self.baseline["files"]["escalation.bin"]
        pick = record["sampled_blocks"][0]
        offset = pick["index"] * 4096
        with big.open("r+b") as fh:
            fh.seek(offset)
            block = bytearray(fh.read(4096))
            block[123] ^= 0xFF
            fh.seek(offset)
            fh.write(bytes(block))
        result = scan(self.root, self.baseline, self.options(bloom_shortcut=False))
        verdict = result.results["escalation.bin"]
        self.assertEqual(verdict.status, "MODIFIED")            # correct verdict
        self.assertFalse(verdict.probabilistic)                  # settled by the full hash
        self.assertIn(pick["index"], verdict.changed_blocks)     # step 1: sampled mismatch
        self.assertIn("escalated to full SHA-256 verify", verdict.reason)  # step 2
        self.assertIn("digest differs", verdict.reason)          # step 3: full hash disagrees
        self.assertIn(record["sha256"][:12], verdict.reason)     # baseline digest named
        self.assertIn(hasher.sha256_file(big)[:12], verdict.reason)  # tampered digest named

    def test_no_fast_path_defeats_metadata_spoofing(self) -> None:
        # In-place rewrite with identical size + restored mtime (inode never
        # changes): the spec-D fast path trusts the stat triple and is fooled;
        # trust_fast_path=False re-reads the content and catches the change.
        target = self.root / "notes.txt"
        record = self.baseline["files"]["notes.txt"]
        st = target.stat()
        target.write_bytes(b"S" * record["size"])  # same size, new content
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
        spoofed = target.stat()
        self.assertEqual(
            (spoofed.st_size, spoofed.st_mtime_ns, spoofed.st_ino),
            (record["size"], record["mtime_ns"], record["ino"]),
        )
        default = scan(self.root, self.baseline, self.options())
        self.assertEqual(default.results["notes.txt"].status, "UNCHANGED")
        self.assertIn("fast path", default.results["notes.txt"].reason)
        paranoid = scan(self.root, self.baseline, self.options(trust_fast_path=False))
        verdict = paranoid.results["notes.txt"]
        self.assertEqual(verdict.status, "MODIFIED")
        self.assertTrue(verdict.changed_blocks)
        self.assertNotIn("fast path", verdict.reason)

    def test_strict_defeats_metadata_spoofing_default_does_not(self) -> None:
        # The task-4 pair: identical spoofed metadata, two scan modes.
        # Default (fast path): UNCHANGED — it trusts size/mtime/inode.
        # --strict: MODIFIED — it re-reads and re-hashes every byte.
        target = self.root / "notes.txt"
        record = self.baseline["files"]["notes.txt"]
        st = target.stat()
        target.write_bytes(b"X" * record["size"])  # same size, hostile content
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))  # spoof mtime back
        spoofed = target.stat()
        self.assertEqual(
            (spoofed.st_size, spoofed.st_mtime_ns, spoofed.st_ino),
            (record["size"], record["mtime_ns"], record["ino"]),
        )
        default = scan(self.root, self.baseline, self.options())
        self.assertEqual(default.results["notes.txt"].status, "UNCHANGED")
        self.assertIn("fast path", default.results["notes.txt"].reason)
        strict = scan(self.root, self.baseline, self.options(strict=True))
        verdict = strict.results["notes.txt"]
        self.assertEqual(verdict.status, "MODIFIED")
        self.assertNotIn("fast path", verdict.reason)
        # Small files go through the Merkle leaf diff under strict (it already
        # reads every block and pinpoints the change); large files get the
        # dedicated strict full-SHA-256 wording (asserted in the sampling test).
        self.assertTrue(
            "update_leaf" in verdict.reason or "strict mode" in verdict.reason,
            verdict.reason,
        )

    def test_strict_options_force_the_full_coverage_invariants(self) -> None:
        # The implications are enforced by ScanOptions itself, in one place.
        opts = self.options(strict=True, sample_rate=0.1, trust_fast_path=True,
                            bloom_shortcut=True, paranoid_entropy=False)
        self.assertFalse(opts.trust_fast_path)
        self.assertFalse(opts.bloom_shortcut)
        self.assertTrue(opts.paranoid_entropy)
        self.assertEqual(opts.sample_rate, 1.0)
        # Non-strict options are left untouched (backward compatibility).
        plain = self.options()
        self.assertTrue(plain.trust_fast_path)
        self.assertTrue(plain.bloom_shortcut)
        self.assertEqual(plain.sample_rate, 1.0)

    def test_strict_replaces_sampling_with_full_sha256(self) -> None:
        # A tampered block that random sampling did NOT pick is honestly missed
        # by the default large-file path — and provably caught by --strict,
        # which refuses to sample at all.
        big = self.root / "big.bin"
        big.write_bytes(os.urandom(12 * 1024 * 1024))  # > 10 MiB ⇒ sampling path
        self.baseline = self.make_baseline()
        record = self.baseline["files"]["big.bin"]
        sampled = {b["index"] for b in record["sampled_blocks"]}
        victim = next(i for i in range(record["n_blocks"]) if i not in sampled)
        with big.open("r+b") as fh:
            fh.seek(victim * 4096)
            block = bytearray(fh.read(4096))
            block[100] ^= 0xFF
            fh.seek(victim * 4096)
            fh.write(bytes(block))
        # Default (sampling): the unsampled tampered block is missed this scan.
        default = scan(self.root, self.baseline, self.options(bloom_shortcut=False))
        self.assertEqual(default.results["big.bin"].status, "UNCHANGED")
        self.assertTrue(default.results["big.bin"].probabilistic)
        # Strict: full SHA-256 of every byte → MODIFIED, no probabilistic label.
        strict = scan(self.root, self.baseline, self.options(strict=True))
        verdict = strict.results["big.bin"]
        self.assertEqual(verdict.status, "MODIFIED")
        self.assertFalse(verdict.probabilistic)
        self.assertIn("strict mode: full SHA-256 of every byte differs", verdict.reason)

    def test_parallel_workers_match_sequential_and_order(self) -> None:
        # Threads must never change a verdict or the report order: workers=1,
        # 4 and 8 produce identical results mappings, key-for-key.
        self._mutate_scenario()
        runs = [scan(self.root, self.baseline, self.options(workers=w)) for w in (1, 4, 8)]
        reference = runs[0]
        for run in runs[1:]:
            self.assertEqual(list(reference.results.keys()), list(run.results.keys()))
            for key, first in reference.results.items():
                other = run.results[key]
                self.assertEqual(
                    (first.status, first.reason, first.size, first.entropy,
                     first.high_entropy, first.changed_blocks, first.honeyfile),
                    (other.status, other.reason, other.size, other.entropy,
                     other.high_entropy, other.changed_blocks, other.honeyfile),
                    key,
                )
            self.assertEqual(reference.summary, run.summary)

    def test_sample_rate_skips_and_logs(self) -> None:
        # The 8 new files join the baseline first, so they count as common files
        # subject to --sample-rate selection.
        for i in range(8):
            (self.root / f"f{i}.txt").write_text(f"data {i}\n")
        self.baseline = self.make_baseline()
        for i in range(8):
            target = self.root / f"f{i}.txt"
            os.utime(target, ns=(target.stat().st_atime_ns, target.stat().st_mtime_ns + 1000 + i))
        common = 11  # notes.txt, config.ini, old.log + f0..f7 (honeyfiles excluded)
        result = scan(self.root, self.baseline, self.options(sample_rate=0.5, selection_seed=7))
        self.assertEqual(len(result.skipped), common - round(common * 0.5))
        # All 8 drifters end up MODIFIED — 4 via Bloom/full verify, the rest via
        # the skip branch; neither can mislabel a changed file as UNCHANGED.
        self.assertEqual(result.summary["MODIFIED"], 8)
        skipped_log = self.data / "skipped.log"
        self.assertTrue(skipped_log.exists())
        self.assertIn(f"skipped={len(result.skipped)}", skipped_log.read_text())

    def test_honeyfile_disturbance_is_critical(self) -> None:
        (self.root / "Q4_budget_draft.xlsx").write_bytes(b"not an xlsx anymore")
        result = scan(self.root, self.baseline, self.options())
        self.assertEqual(result.summary["honey_alerts"], 1)
        self.assertIn("CRITICAL", result.alerts[0])
        self.assertEqual(result.results["Q4_budget_draft.xlsx"].honeyfile, True)
        self.assertEqual(result.results["Q4_budget_draft.xlsx"].status, "MODIFIED")

    def test_deleted_honeyfile_is_critical(self) -> None:
        (self.root / "staging_credentials.txt").unlink()
        result = scan(self.root, self.baseline, self.options())
        self.assertEqual(result.summary["honey_alerts"], 1)
        self.assertIn("DELETED", result.alerts[0])

    def test_ledger_written_and_verified(self) -> None:
        self._mutate_scenario()
        result = scan(self.root, self.baseline, self.options())
        self.assertIsNotNone(result.ledger_seq)
        ok, problems = ledger.verify_ledger(self.data / "ledger.jsonl")
        self.assertTrue(ok, problems)
        second = scan(self.root, self.baseline, self.options())
        self.assertEqual(second.ledger_seq, result.ledger_seq + 1)

    def test_permission_error_is_error_status_not_crash(self) -> None:
        target = self.root / "locked.bin"
        target.write_bytes(b"read me if you can")
        self.baseline = self.make_baseline()
        target.write_bytes(b"tampered, then locked")  # force a content read at scan time
        os.chmod(target, 0o000)
        try:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                self.skipTest("running as root: chmod 000 does not block reads")
            result = scan(self.root, self.baseline, self.options())
            self.assertEqual(result.results["locked.bin"].status, "ERROR")
        finally:
            os.chmod(target, 0o644)

    def test_scan_root_missing_files_never_crashes(self) -> None:
        # A baseline pointing at files that vanished plus an unreadable dir.
        (self.root / "gone.txt").write_text("bye")
        self.baseline = self.make_baseline()
        (self.root / "gone.txt").unlink()
        result = scan(self.root, self.baseline, self.options())
        self.assertEqual(result.results["gone.txt"].status, "DELETED")


# ------------------------------------------------------------------ honeyfile watcher


class WatcherTests(BaseScenario):
    """HoneyWatcher: backend selection + live tamper detection."""

    def setUp(self) -> None:
        super().setUp()
        self.deploy_honey()
        self.baseline = self.make_baseline()

    def test_backend_selection_is_honest(self) -> None:
        # auto: inotify on Linux, poll anywhere else — reported truthfully.
        watcher = honeyfile.HoneyWatcher(self.root, self.baseline, lambda msg: None)
        expected = "inotify" if honeyfile.inotify_available() else "poll"
        self.assertEqual(watcher.backend, expected)
        # Forcing poll must be respected, an unknown backend must be refused.
        forced = honeyfile.HoneyWatcher(self.root, self.baseline, lambda msg: None, backend="poll")
        self.assertEqual(forced.backend, "poll")
        with self.assertRaises(ValueError):
            honeyfile.HoneyWatcher(self.root, self.baseline, lambda msg: None, backend="carrier-pigeon")

    def test_watcher_reports_tamper_whatever_the_backend(self) -> None:
        backends = ["auto", "poll"]
        if not honeyfile.inotify_available():
            backends = ["poll"]  # auto degrades to poll off-Linux; still must alert
        for backend in backends:
            with self.subTest(backend=backend):
                alerts: list[str] = []
                got_alert = threading.Event()

                def callback(msg: str) -> None:
                    alerts.append(msg)
                    got_alert.set()

                watcher = honeyfile.HoneyWatcher(
                    self.root, self.baseline, callback, interval=0.1, backend=backend
                )
                watcher.start()
                try:
                    (self.root / "staging_credentials.txt").write_bytes(b"attacker was here\n")
                    self.assertTrue(
                        got_alert.wait(5.0), f"no CRITICAL alert (requested={backend}, actual={watcher.backend})"
                    )
                    self.assertIn("*** CRITICAL ***", alerts[0])
                    self.assertIn("HONEYFILE", alerts[0])
                finally:
                    watcher.stop()
                    watcher.join(timeout=3.0)
                self.assertFalse(watcher.is_alive())


# ------------------------------------------------------------------ joke mode


class JokeModeTests(BaseScenario):
    def test_uuids_assigned_without_reading(self) -> None:
        (self.root / "x.txt").write_text("data")
        pairs = joke.joke_checksums(self.root)
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0][0], "x.txt")
        self.assertEqual(len(pairs[0][1].split("-")), 5)  # uuid shape
        other = joke.joke_checksums(self.root)
        self.assertNotEqual(pairs[0][1], other[0][1])  # fresh randomness every run

    def test_warning_present(self) -> None:
        self.assertIn("integrity guarantees are disabled", joke.JOKE_WARNING)


class JokeAliasTests(BaseScenario):
    """--demo-checksumless is an alias for --joke-mode (same dest, same guard)."""

    def _cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main_mod.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_alias_runs_the_same_joke(self) -> None:
        (self.root / "x.txt").write_text("data")
        code, out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data), "--demo-checksumless"
        )
        self.assertEqual(code, 0)
        self.assertIn("integrity guarantees are disabled", out)  # the demonstration warning
        self.assertIn("'checksum'", out)

    def test_alias_cannot_combine_with_real_operations(self) -> None:
        code, out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data),
            "--demo-checksumless", "--scan",
        )
        self.assertEqual(code, 1)
        self.assertIn("cannot be combined", out)

    def test_old_flag_still_works(self) -> None:
        (self.root / "x.txt").write_text("data")
        code, out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data), "--joke-mode"
        )
        self.assertEqual(code, 0)
        self.assertIn("'checksum'", out)


# ------------------------------------------------------------------- CLI wiring


class CliTests(BaseScenario):
    """End-to-end CLI wiring: --verify-ledger, --watch-honey guard, scan flags."""

    def _cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main_mod.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def _baseline_via_cli(self, *extra: str) -> None:
        code, out, err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data), *extra
        )
        self.assertEqual(code, 0, err or out)

    def test_verify_ledger_clean_tampered_and_missing(self) -> None:
        # Missing ledger: nothing to verify, still a clean exit.
        code, out, _err = self._cli("--verify-ledger", "--data-dir", str(self.data))
        self.assertEqual(code, 0)
        self.assertIn("records       : 0", out)

        self._baseline_via_cli("--deploy-honey", "--create-baseline")
        self._baseline_via_cli("--scan")
        code, out, _err = self._cli("--verify-ledger", "--data-dir", str(self.data))
        self.assertEqual(code, 0)
        self.assertIn("ledger intact : True", out)

        # Rewrite one record's summary without rehashing the chain.
        path = self.data / "ledger.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["scan_summary"]["files_seen"] = 999_999
        lines[0] = json.dumps(record, sort_keys=True, ensure_ascii=False)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        code, out, _err = self._cli("--verify-ledger", "--data-dir", str(self.data))
        self.assertEqual(code, 1)
        self.assertIn("ledger intact : False", out)
        self.assertIn("hash mismatch", out)

    def test_watch_honey_requires_baselines_honeyfiles(self) -> None:
        (self.root / "plain.txt").write_text("no decoys were deployed")
        self._baseline_via_cli("--create-baseline")  # no --deploy-honey
        code, _out, err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data), "--watch-honey"
        )
        self.assertEqual(code, 1)
        self.assertIn("no honeyfiles", err)

    def test_scan_flags_no_fast_path_and_jobs(self) -> None:
        (self.root / "drift.txt").write_text("stable\n")
        self._baseline_via_cli("--deploy-honey", "--create-baseline")
        target = self.root / "drift.txt"
        st = target.stat()
        target.write_bytes(b"UNSTABL")  # exactly 7 bytes like b"stable\n"
        os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
        # --no-bloom-shortcut too: otherwise the Bloom pre-filter correctly
        # flags drift.txt without hashing content (its fingerprint differs),
        # and we would not exercise the full-verify path this test targets.
        code, out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data),
            "--scan", "--no-fast-path", "--no-bloom-shortcut", "--jobs", "4",
        )
        self.assertEqual(code, 2)  # changes detected, no CRITICAL (decoys intact)
        self.assertIn("[MODIFIED ] drift.txt", out)
        self.assertIn("update_leaf", out)  # full content verification ran
        self.assertNotIn("fast path: size + mtime_ns + inode", out)

    # -- honeyfile customisation through the CLI ------------------------------

    def test_honey_customization_cli_end_to_end(self) -> None:
        # --honey-names + --honey-dir flow through deploy → baseline → scan,
        # and a modified custom decoy is exit 3 (CRITICAL) exactly like the
        # built-in ones.
        self._baseline_via_cli(
            "--deploy-honey", "--honey-names", "trap.txt,alarm.log",
            "--honey-dir", "decoys", "--create-baseline",
        )
        self.assertTrue((self.root / "decoys" / "trap.txt").exists())
        self.assertTrue((self.root / "decoys" / "alarm.log").exists())
        # Default decoys were NOT deployed (custom names replace them).
        self.assertFalse((self.root / "staging_credentials.txt").exists())

        code, out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data), "--scan"
        )
        self.assertEqual(code, 0, out)

        (self.root / "decoys" / "trap.txt").write_bytes(b"stolen\n")
        code, out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data), "--scan"
        )
        self.assertEqual(code, 3)
        self.assertIn("decoys/trap.txt", out)
        self.assertIn("CRITICAL", out)

    def test_honey_dir_escape_is_exit_1(self) -> None:
        code, _out, err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data),
            "--deploy-honey", "--honey-dir", "../outside",
        )
        self.assertEqual(code, 1)
        self.assertIn("inside the monitored root", err)
        self.assertFalse((self.root.parent / "outside").exists())

    # -- anchoring (external ledger hash publication) ------------------------

    def test_anchor_write_check_pass_and_check_fail(self) -> None:
        # Nothing anchored yet: an anchor request with no ledger is exit 1.
        code, out, _err = self._cli("--anchor-ledger", "-", "--data-dir", str(self.data))
        self.assertEqual(code, 1)
        self.assertIn("no ledger records", out)

        self._baseline_via_cli("--deploy-honey", "--create-baseline")
        self._baseline_via_cli("--scan")

        # Write the anchor to a file: it must be the latest record's hash.
        anchor_file = self.data / "published_anchor.txt"
        code, out, _err = self._cli(
            "--anchor-ledger", str(anchor_file), "--data-dir", str(self.data)
        )
        self.assertEqual(code, 0, out)
        self.assertIn("ledger anchor  :", out)
        anchored = anchor_file.read_text(encoding="utf-8").strip()
        records = ledger.read_records(self.data / "ledger.jsonl")
        self.assertEqual(anchored, records[-1]["hash"])

        # DEST '-' prints the bare hash (machine-readable, last stdout line).
        code, out, _err = self._cli("--anchor-ledger", "-", "--data-dir", str(self.data))
        self.assertEqual(code, 0)
        self.assertTrue(out.rstrip().endswith(anchored))

        # --verify-ledger + anchoring ride together after the chain audit.
        code, out, _err = self._cli("--verify-ledger", "--anchor-ledger", "-", "--data-dir", str(self.data))
        self.assertEqual(code, 0)
        self.assertIn("ledger intact : True", out)
        self.assertTrue(out.rstrip().endswith(anchored))

        # Check pass (standalone), including case-insensitive hex.
        code, out, _err = self._cli("--check-anchor", anchored.upper(), "--data-dir", str(self.data))
        self.assertEqual(code, 0)
        self.assertIn("anchor check   : OK", out)

        # Check fail: any other 64-hex value mismatches → exit 1.
        code, out, _err = self._cli("--check-anchor", "e" * 64, "--data-dir", str(self.data))
        self.assertEqual(code, 1)
        self.assertIn("MISMATCH", out)
        self.assertIn(anchored[:12], out)  # the actual latest hash is printed

    def test_anchor_with_scan_checks_pre_scan_chain(self) -> None:
        (self.root / "quiet.txt").write_text("quiet\n")
        self._baseline_via_cli("--deploy-honey", "--create-baseline")
        self._baseline_via_cli("--scan")

        # Scan 2 anchors the ledger after appending its own record.
        anchor_file = self.data / "anchor.txt"
        code, _out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data),
            "--scan", "--anchor-ledger", str(anchor_file),
        )
        self.assertEqual(code, 0)
        anchored = anchor_file.read_text(encoding="utf-8").strip()

        # Scan 3 with --check-anchor: the OLD anchor is checked against the
        # pre-scan chain head (which matches), then the scan appends a new
        # record — which necessarily has a different hash.
        code, out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data),
            "--scan", "--check-anchor", anchored,
        )
        self.assertEqual(code, 0, out)
        self.assertIn("anchor check   : OK", out)
        self.assertIn("re-anchor afterwards", out)
        records = ledger.read_records(self.data / "ledger.jsonl")
        self.assertNotEqual(records[-1]["hash"], anchored)

        # Scan 4 with the now-stale anchor: mismatch → exit 1, scan refused
        # (a rewritten chain must not be silently extended).
        code, out, _err = self._cli(
            "--root", str(self.root), "--data-dir", str(self.data),
            "--scan", "--check-anchor", anchored,
        )
        self.assertEqual(code, 1)
        self.assertIn("MISMATCH", out)
        records = ledger.read_records(self.data / "ledger.jsonl")
        self.assertEqual(len(records), 3)  # scan 4 appended nothing


# --------------------------------------------------------------- GUI import


class GuiImportTests(unittest.TestCase):
    def test_gui_module_imports_headlessly(self) -> None:
        """The GUI module must import (and thus compile) without a display."""
        import gui.app  # noqa: F401


if __name__ == "__main__":
    unittest.main(verbosity=2)
