# AbsurdFIM

**A file integrity monitor built from deliberately weird — but technically solid — parts.**

AbsurdFIM takes an HMAC-signed snapshot ("baseline") of a folder, then reports every file that changed, appeared, or vanished — with a tamper-evident scan ledger, bait honeyfiles that raise CRITICAL alerts, and some honestly-documented absurd optimizations: Merkle trees, seeded block sampling, a Bloom pre-filter, an entropy heuristic. Pure Python 3.10+, standard library only, no pip installs. The absurdity is the exercise; the trade-offs are documented, not hidden.

## When to use / when not to use

| You want … | Use AbsurdFIM? |
| --- | --- |
| Integrity monitoring of one local directory (signed baseline + audit ledger) | Yes |
| Honeyfile tripwires and a ransomware entropy heuristic | Yes — alerts, never verdicts |
| Proof that every file is intact in one scan | Yes — `--strict` (costs full I/O) |
| Multi-host / central-server monitoring; compliance-grade FIM | No — use AIDE, osquery, Wazuh, … |
| Probabilistic modes as compliance evidence | **No** — see [SECURITY.md](SECURITY.md) |

More cases and flag pairings: [TECHNICAL.md](TECHNICAL.md).

## Quick start

```bash
export ABSURDFIM_KEY='a long random secret'              # or let it generate <data-dir>/fim.key (0600)
python main.py --root /srv/important --deploy-honey --create-baseline
python main.py --root /srv/important --scan              # exit 0 clean / 2 changed / 3 CRITICAL
python main.py --root /srv/important --scan --strict     # full proof of every byte, full I/O
python main.py --root /srv/important --scan --anchor-ledger anchor.txt
python main.py --root /srv/important --check-anchor "$(cat anchor.txt)"
python main.py --root /srv/important --verify-ledger     # audit the hash chain
python main.py --root /srv/important --watch-honey       # Ctrl-C to stop
python main.py --root /srv/important --demo-checksumless # the joke (a.k.a. --joke-mode)
```

## Artifacts (in `--data-dir`, default `./data`)

| File | Purpose |
| --- | --- |
| `baseline.json` | HMAC-SHA256-signed baseline (files + honeyfiles) |
| `bloom.bin` | persisted Bloom filter over baseline hashes/fingerprints |
| `ledger.jsonl` | tamper-evident scan history (hash chain) |
| `skipped.log` | which files `--sample-rate` skipped, per scan |
| `fim.key` | generated secret key, mode 0600 (never logged) |

## GUI vs CLI

The GUI (`python main.py --gui`) covers the core loop only; everything else is CLI:

| Capability | GUI | CLI |
| --- | --- | --- |
| Create baseline, scan (default options), deploy honeyfiles | Yes | Yes |
| CRITICAL honeyfile alerts between scans | Yes (2 s poll watchdog) | Yes (`--watch-honey`, inotify on Linux) |
| `--jobs`, `--verify-ledger`, `--joke-mode` / `--demo-checksumless` | No | Yes |
| `--strict` (full re-read of every file) | Yes — "Strict Scan" checkbox | Yes |
| `--anchor-ledger`, `--check-anchor`, `--honey-names`, `--honey-dir`, `--sample-strategy` | **Not wired into the GUI** | Yes |
| `--sample-rate`, `--sample-blocks`, `--entropy-threshold`, `--no-bloom-shortcut`, `--paranoid-entropy`, `--no-fast-path`, `--data-dir`, `--keyfile`, `--json` | No | Yes |

## Tests

```bash
python test_absurd_fim.py -v          # 81 tests (stdlib unittest)
xvfb-run -a python gui_smoke_test.py  # drives the real Tkinter window headlessly
```

## Where the deep stuff lives

- [TECHNICAL.md](TECHNICAL.md) — scan pipeline, techniques A–I, sampling math, performance trade-offs, security model, known limitations.
- [example_scan_output.txt](example_scan_output.txt) — a captured session of real runs.
- [SECURITY.md](SECURITY.md) — supported versions, scope, reporting; why probabilistic modes are not for compliance.
- [CHANGELOG.md](CHANGELOG.md) — what changed and when.
