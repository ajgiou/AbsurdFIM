#!/usr/bin/env python3
"""AbsurdFIM — CLI entry point (Python 3.10+, standard library only).

Examples
--------
    export ABSURDFIM_KEY='…'            # or let a 0600 key file be generated
    python main.py --root /srv/data --create-baseline
    python main.py --root /srv/data --scan
    python main.py --root /srv/data --scan --sample-rate 0.5
    python main.py --root /srv/data --scan --no-fast-path --jobs 8
    python main.py --root /srv/data --verify-ledger
    python main.py --root /srv/data --scan --anchor-ledger anchor.txt
    python main.py --root /srv/data --check-anchor $(cat anchor.txt)
    python main.py --root /srv/data --watch-honey
    python main.py --root /srv/data --deploy-honey
    python main.py --root /srv/data --joke-mode
    python main.py --root /srv/data --demo-checksumless   # alias for --joke-mode
    python main.py --gui

Exit codes: 0 = clean, 2 = changes detected, 3 = CRITICAL honeyfile alert,
1 = operational error (or --verify-ledger found a broken chain).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # allow running from anywhere

from core import APP_NAME, __version__  # noqa: E402
from core import baseline as baseline_mod  # noqa: E402
from core import joke, ledger as ledger_mod, sampler, scanner  # noqa: E402
from core.baseline import BaselineError  # noqa: E402
from core.scanner import ScanOptions  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    """Define the CLI surface (spec flags plus a few operational extras)."""
    parser = argparse.ArgumentParser(
        prog="absurdfim",
        description=f"{APP_NAME} {__version__} — absurd but honest file integrity monitoring",
    )
    parser.add_argument("--root", type=Path, help="monitored directory")
    parser.add_argument("--gui", action="store_true", help="launch the Tkinter GUI")
    parser.add_argument("--create-baseline", action="store_true", help="create + sign a new baseline")
    parser.add_argument("--scan", action="store_true", help="scan --root against the verified baseline")
    parser.add_argument("--deploy-honey", action="store_true", help="deploy canary honeyfiles into --root")
    parser.add_argument("--honey-names", metavar="NAME1,NAME2,...", default=None,
                        help="comma-separated custom honeyfile names instead of the built-in "
                             "decoy set (known decoy names keep their realistic content; other "
                             "names get a plain-text canary). Applies to --deploy-honey")
    parser.add_argument("--honey-dir", metavar="SUBDIR", default=None,
                        help="subdirectory (relative to --root) to deploy honeyfiles into "
                             "instead of --root itself (created as needed; must not escape "
                             "the root). Applies to --deploy-honey")
    parser.add_argument("--joke-mode", action="store_true",
                        help="checksum-free demonstration (spec H) — writes nothing; cannot "
                             "combine with real operations")
    parser.add_argument("--demo-checksumless", dest="joke_mode", action="store_true",
                        help="alias for --joke-mode (same demonstration, friendlier name): "
                             "writes nothing; cannot combine with real operations")
    parser.add_argument("--sample-rate", type=float, default=1.0,
                        help="fraction of files fully verified per scan (default 1.0, spec I)")
    parser.add_argument("--sample-blocks", type=int, default=None,
                        help="blocks sampled per large file (spec B k; default 8)")
    parser.add_argument("--sample-strategy", choices=sampler.STRATEGIES, default="random",
                        help="large-file block sampling strategy, applied when --create-baseline "
                             "stores the baseline: 'random' = classic seeded uniform sampling "
                             "(default); 'edges' = first + last block always sampled plus random "
                             "middle blocks (tampered file edges are always caught); 'hybrid' = "
                             "first + last always sampled plus the classic random picks (up to "
                             "k+2 blocks). Scans re-use the strategy recorded in the baseline "
                             "record, so changing the strategy requires re-baselining")
    parser.add_argument("--entropy-threshold", type=float, default=None,
                        help="entropy threshold for baseline creation (default 7.5, spec E)")
    parser.add_argument("--no-bloom-shortcut", action="store_true",
                        help="disable the spec-C 'definitely absent' shortcut (slower, more nuance)")
    parser.add_argument("--paranoid-entropy", action="store_true",
                        help="read 1 MiB of EVERY file for the entropy heuristic (spec E literal mode)")
    parser.add_argument("--no-fast-path", action="store_true",
                        help="never trust the size/mtime/inode fast path; re-read and hash every "
                             "common file's content each scan. Defeats stat-spoofing; costs full "
                             "I/O per scan. Note: stat-then-read is still a TOCTOU window — this "
                             "narrows it, it does not close it (README section D)")
    parser.add_argument("--strict", action="store_true",
                        help="the paranoid mode: implies --no-fast-path, --no-bloom-shortcut, "
                             "--paranoid-entropy and --sample-rate 1.0, and replaces large-file "
                             "block sampling with a full SHA-256 of EVERY file. The only mode "
                             "that proves content integrity for every file in one scan — it "
                             "costs full I/O on every byte, every scan")
    parser.add_argument("--jobs", type=int, default=0, metavar="N",
                        help="worker threads for per-file hashing during scans "
                             "(default 0 = auto, capped at 8; 1 = sequential). "
                             "Result order is deterministic either way")
    parser.add_argument("--verify-ledger", action="store_true",
                        help="verify the data/ledger.jsonl hash chain (seq gaps, broken links, "
                             "edited records) and exit: 0 intact, 1 broken")
    parser.add_argument("--anchor-ledger", metavar="DEST", default=None,
                        help="print the latest ledger record's hash and write it to DEST "
                             "(a file path, or '-' for stdout). Runs after a --scan, with "
                             "--verify-ledger, or standalone. Publish that hash somewhere an "
                             "attacker cannot rewrite it — it is the anchor that catches a "
                             "wholesale ledger rebuild")
    parser.add_argument("--check-anchor", metavar="HASH", default=None,
                        help="verify the latest ledger hash matches HASH; exit 1 on mismatch. "
                             "Standalone (or with --verify-ledger) it checks the current latest "
                             "record; with --scan it checks the ledger BEFORE the scan appends, "
                             "so you can confirm the chain survived since the anchored scan")
    parser.add_argument("--watch-honey", action="store_true",
                        help="watch deployed honeyfiles and print CRITICAL alerts the moment "
                             "they are disturbed (Linux: ctypes inotify; elsewhere/otherwise: "
                             "2 s polling). Ctrl-C to stop. Requires an existing baseline with "
                             "honeyfiles (--deploy-honey + --create-baseline first)")
    parser.add_argument("--data-dir", type=Path, default=None,
                        help="where baseline.json / bloom.bin / ledger.jsonl live (default: ./data)")
    parser.add_argument("--keyfile", type=Path, default=None,
                        help="HMAC key file (must be outside --root; else $ABSURDFIM_KEY)")
    parser.add_argument("--json", action="store_true", help="print scan results as JSON too")
    return parser


def _default_data_dir() -> Path:
    return Path(__file__).resolve().parent / "data"


def _require_root(args: argparse.Namespace) -> Path:
    if args.root is None:
        raise BaselineError("--root is required for this action")
    root = args.root.resolve()
    if not root.is_dir():
        raise BaselineError(f"--root {root} is not a directory")
    return root


def _load_or_fail(data_dir: Path, root: Path, keyfile: Path | None) -> tuple[dict, bytes]:
    """Load the baseline with mandatory startup HMAC verification."""
    key, _ = baseline_mod.resolve_key(root, keyfile=keyfile, data_dir=data_dir, allow_generate=False)
    baseline = baseline_mod.load_baseline(data_dir / baseline_mod.BASELINE_NAME, key)
    return baseline, key


def _handle_anchor(
    args: argparse.Namespace,
    data_dir: Path,
    latest: str | None = None,
    anchor_write: bool = True,
) -> int:
    """Print/write the latest ledger hash and/or check it against --check-anchor.

    *latest* overrides the ledger read (used after a scan, when the just-appended
    record is the newest). *anchor_write=False* restricts the call to the
    --check-anchor verification only (used before a scan appends a record).
    Returns the exit code: 1 on a mismatch or when there is no well-formed
    latest hash — an anchor request with nothing to anchor is an operational
    error, not a success.
    """
    actual = latest if latest is not None else ledger_mod.latest_hash(data_dir / "ledger.jsonl")
    if actual is None:
        print("ERROR: no ledger records to anchor — run --scan first (nothing to check or write).")
        return 1
    if args.check_anchor:
        if actual.lower() == args.check_anchor.lower():
            print(f"anchor check   : OK (latest hash {actual[:16]}… matches)")
        else:
            print("anchor check   : MISMATCH — the ledger was rewritten or replaced since the anchor was captured")
            print(f"  expected     : {args.check_anchor}")
            print(f"  actual latest: {actual}")
            return 1
    if anchor_write and args.anchor_ledger:
        print(f"ledger anchor  : {actual}")
        dest = args.anchor_ledger
        if dest == "-":
            print(actual)  # machine-readable: hash alone on stdout
        else:
            dest_path = Path(dest)
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            dest_path.write_text(actual + "\n", encoding="utf-8")
            print(f"  written to   : {dest_path}")
    return 0


def run(args: argparse.Namespace) -> int:
    """Execute the requested actions in a sane order; return the exit code."""
    data_dir = args.data_dir.resolve() if args.data_dir else _default_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)

    # JOKE MODE (spec H): standalone, opt-in, never touches real state.
    if args.joke_mode:
        if args.create_baseline or args.scan or args.deploy_honey:
            print("JOKE MODE cannot be combined with real integrity operations.")
            return 1
        root = _require_root(args)
        print("=" * 72)
        print(joke.JOKE_WARNING)
        print("=" * 72)
        pairs = joke.joke_checksums(root)
        for rel, fake in pairs:
            print(f"  'checksum' {fake}  <-  {rel}")
        print(f"  ({len(pairs)} files 'verified' without reading a single byte)")
        return 0

    if not (
        args.create_baseline
        or args.scan
        or args.deploy_honey
        or args.gui
        or args.verify_ledger
        or args.watch_honey
        or args.anchor_ledger
        or args.check_anchor
    ):
        build_parser().print_help()
        return 0

    # --verify-ledger (spec G): standalone audit of the hash chain; needs no
    # --root and no key, because verify_ledger only recomputes public hashes.
    if args.verify_ledger:
        ledger_path = data_dir / "ledger.jsonl"
        records = ledger_mod.read_records(ledger_path)
        ok, problems = ledger_mod.verify_ledger(ledger_path)
        print(f"ledger        : {ledger_path}")
        print(f"records       : {len(records)}")
        print(f"ledger intact : {ok}")
        for problem in problems:
            print(f"  - {problem}")
        if not records:
            print("  (no ledger yet — run a --scan first; nothing to verify)")
        # Anchoring rides along with --verify-ledger: publish the hash after the
        # chain audit, or check a previously published one. An anchor mismatch
        # is exit 1 (same as a broken chain — both are operational errors).
        if args.anchor_ledger or args.check_anchor:
            return _handle_anchor(args, data_dir)
        return 0 if ok else 1

    # Standalone anchoring: publish the latest hash to a file/stdout, or verify
    # a published one. Needs no --root and no key — only the public ledger.
    # (--scan handles anchoring itself: pre-scan check, post-scan write.)
    if (args.anchor_ledger or args.check_anchor) and not args.scan:
        return _handle_anchor(args, data_dir)

    if args.gui:
        from gui.app import launch  # deferred so the CLI works without tkinter

        launch(root_dir=args.root.resolve() if args.root else None,
               data_dir=data_dir if args.data_dir else None)
        return 0

    root = _require_root(args)
    exit_code = 0

    # 1) deploy honeyfiles (creates the registry consumed by baseline creation)
    if args.deploy_honey:
        from core import honeyfile

        try:
            names = (
                [n.strip() for n in args.honey_names.split(",") if n.strip()]
                if args.honey_names else None
            )
            records = honeyfile.deploy_honeyfiles(
                root,
                registry_path=data_dir / baseline_mod.HONEY_REGISTRY_NAME,
                names=names,
                subdir=args.honey_dir,
            )
        except ValueError as exc:
            raise BaselineError(str(exc)) from None
        print(f"Deployed {len(records)} honeyfiles into {root}:")
        for rel, rec in records.items():
            print(f"  + {rel}  ({rec['kind']}, {rec['size']} bytes)")
        baseline_path = data_dir / baseline_mod.BASELINE_NAME
        if baseline_path.exists():
            baseline, key = _load_or_fail(data_dir, root, args.keyfile)
            baseline_mod.merge_honey_records(
                baseline, records, root, bloom_path=data_dir / baseline_mod.BLOOM_NAME
            )
            baseline_mod.save_baseline(baseline, baseline_path, key)
            print("  honey_baseline section merged and baseline re-signed.")

    # 2) create + sign baseline (also writes data/bloom.bin)
    if args.create_baseline:
        key, key_path = baseline_mod.resolve_key(root, keyfile=args.keyfile, data_dir=data_dir)
        if key_path:
            print(f"Secret key: {key_path} (mode 0600; value never printed)")
        else:
            print("Secret key: taken from $ABSURDFIM_KEY (value never printed)")
        from core import honeyfile

        registry = data_dir / baseline_mod.HONEY_REGISTRY_NAME
        honey_records: dict = {}
        if registry.exists():
            honey_records = json.loads(registry.read_text(encoding="utf-8"))
        baseline = baseline_mod.create_baseline(
            root,
            key,
            data_dir=data_dir,
            sample_k=args.sample_blocks or 8,
            sample_strategy=args.sample_strategy,
            entropy_threshold=args.entropy_threshold
            if args.entropy_threshold is not None
            else baseline_mod.DEFAULT_ENTROPY_THRESHOLD,
            honey_records=honey_records,
            progress=lambda rel: print(f"  hashed {rel}", flush=True),
        )
        print(f"Baseline signed and saved: {data_dir / baseline_mod.BASELINE_NAME} "
              f"({len(baseline['files'])} files, {len(baseline['honey_baseline'])} honeyfiles)")

    # 3) scan
    if args.scan:
        if args.strict and args.sample_rate != 1.0:
            print("note: --strict forces --sample-rate 1.0 (strict mode verifies every file; "
                  "partial coverage would be its opposite)")
            args.sample_rate = 1.0
        # With --check-anchor the pre-scan ledger state is what gets checked:
        # every scan appends a new record, so an anchor captured after the
        # previous scan can only match BEFORE this scan appends. On mismatch
        # the chain is already untrustworthy — refuse to extend it.
        if args.check_anchor:
            pre_check = _handle_anchor(args, data_dir, anchor_write=False)
            if pre_check != 0:
                return pre_check
            args.check_anchor = None  # consumed pre-scan; the new record must not re-match the old anchor
            print("(anchor verified — continuing scan; this scan will append a new, "
                  "different record; re-anchor afterwards)")
        baseline, _key = _load_or_fail(data_dir, root, args.keyfile)
        options = ScanOptions(
            data_dir=data_dir,
            sample_rate=args.sample_rate,
            bloom_shortcut=not args.no_bloom_shortcut,
            paranoid_entropy=args.paranoid_entropy,
            trust_fast_path=not args.no_fast_path,
            workers=args.jobs,
            strict=args.strict,
        )
        result = scanner.scan(root, baseline, options)
        print(scanner.print_report(result))
        if args.json:
            payload = {
                "summary": result.summary,
                "alerts": result.alerts,
                "skipped": result.skipped,
                "files": {p: {"status": r.status, "reason": r.reason, "entropy": r.entropy,
                              "high_entropy": r.high_entropy, "changed_blocks": r.changed_blocks}
                          for p, r in result.results.items()},
                "ledger_seq": result.ledger_seq,
                "ledger_hash": result.ledger_hash,
            }
            print(json.dumps(payload, indent=2, sort_keys=True))
        if result.alerts:
            exit_code = 3
        elif (result.summary["MODIFIED"] or result.summary["ADDED"]
              or result.summary["DELETED"] or result.summary["ERROR"]):
            exit_code = 2

        # Post-scan anchoring: the just-appended record is the newest, so the
        # anchor written here covers THIS scan. A CRITICAL alert (3) keeps
        # precedence; an anchor mismatch (1) overrides only 0/2 — a rewritten
        # ledger is an operational error.
        if args.anchor_ledger or args.check_anchor:
            anchor_rc = _handle_anchor(args, data_dir, latest=result.ledger_hash)
            if anchor_rc != 0 and exit_code != 3:
                exit_code = anchor_rc

    # 4) watch honeyfiles between scan cycles (spec F, early-warning variant)
    if args.watch_honey:
        from core import honeyfile

        baseline, _key = _load_or_fail(data_dir, root, args.keyfile)
        honey_section = baseline.get("honey_baseline", {})
        if not honey_section:
            print("ERROR: no honeyfiles in the baseline; run --deploy-honey and "
                  "--create-baseline first.", file=sys.stderr)
            return 1
        watcher = honeyfile.HoneyWatcher(
            root, baseline, callback=lambda msg: print(msg, flush=True)
        )
        watcher.start()
        backend_note = {
            "inotify": "ctypes inotify (Linux)",
            "poll": f"polling every {watcher.interval:g}s",
        }[watcher.backend]
        print(f"Watching {len(honey_section)} honeyfile(s) [{backend_note}] — Ctrl-C to stop.")
        try:
            while watcher.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass
        finally:
            watcher.stop()
            watcher.join(timeout=5.0)
            print("Watch stopped.")

    return exit_code


def main(argv: list[str] | None = None) -> int:
    """Entry point; converts domain errors into exit code 1 with a clear message."""
    args = build_parser().parse_args(argv)
    try:
        return run(args)
    except BaselineError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
