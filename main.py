#!/usr/bin/env python3
"""AbsurdFIM — CLI entry point (Python 3.10+, standard library only).

Examples
--------
    export ABSURDFIM_KEY='…'            # or let a 0600 key file be generated
    python main.py --root /srv/data --create-baseline
    python main.py --root /srv/data --scan
    python main.py --root /srv/data --scan --sample-rate 0.5
    python main.py --root /srv/data --deploy-honey
    python main.py --root /srv/data --joke-mode
    python main.py --gui

Exit codes: 0 = clean, 2 = changes detected, 3 = CRITICAL honeyfile alert,
1 = operational error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # allow running from anywhere

from core import APP_NAME, __version__  # noqa: E402
from core import baseline as baseline_mod  # noqa: E402
from core import joke, scanner  # noqa: E402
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
    parser.add_argument("--joke-mode", action="store_true", help="checksum-free linting (spec H) — NOT a real check")
    parser.add_argument("--sample-rate", type=float, default=1.0,
                        help="fraction of files fully verified per scan (default 1.0, spec I)")
    parser.add_argument("--sample-blocks", type=int, default=None,
                        help="blocks sampled per large file (spec B k; default 8)")
    parser.add_argument("--entropy-threshold", type=float, default=None,
                        help="entropy threshold for baseline creation (default 7.5, spec E)")
    parser.add_argument("--no-bloom-shortcut", action="store_true",
                        help="disable the spec-C 'definitely absent' shortcut (slower, more nuance)")
    parser.add_argument("--paranoid-entropy", action="store_true",
                        help="read 1 MiB of EVERY file for the entropy heuristic (spec E literal mode)")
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

    if not (args.create_baseline or args.scan or args.deploy_honey or args.gui):
        build_parser().print_help()
        return 0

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

        records = honeyfile.deploy_honeyfiles(root, registry_path=data_dir / baseline_mod.HONEY_REGISTRY_NAME)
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
        baseline, _key = _load_or_fail(data_dir, root, args.keyfile)
        options = ScanOptions(
            data_dir=data_dir,
            sample_rate=args.sample_rate,
            bloom_shortcut=not args.no_bloom_shortcut,
            paranoid_entropy=args.paranoid_entropy,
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
