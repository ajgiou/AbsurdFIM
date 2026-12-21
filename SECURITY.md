# Security Policy

Read this with the right expectations: **AbsurdFIM is a toy/learning project with
honest trade-offs, not production-hardened security software.** The absurdity is
the exercise; the guarantees are documented, never implied.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.0 | security-relevant fixes only (this is a learning project, not an SLA) |
| < 0.1.0 | n/a — there are none |

## Reporting a vulnerability

Open a [GitHub issue](https://github.com/ajgiou/AbsurdFIM/issues) (or a PR with a
fix and a regression test — preferred). There is no private disclosure channel,
no bug bounty, and no response-time promise: treat anything you send as public.
Please include a minimal reproduction (commands + directory layout + observed vs
expected verdict/exit code).

## Scope — what this project is

- A single-node, single-user file-integrity monitor for **one local directory**.
- A teaching artifact: every technique (Merkle trees, block sampling, Bloom
  filters, entropy heuristics, honeyfiles, hash-chain ledgers) is implemented
  honestly and its trade-offs documented in [TECHNICAL.md](TECHNICAL.md).

## Scope — what this project is not

- **Not production-hardened.** Do not use it to protect real systems. No
  hardening review, no fuzzing, no threat model beyond "curious human with shell
  access to the same machine".
- **Not compliance-grade.** It will not satisfy PCI-DSS FIM, HIPAA, SOC 2, or
  any other control framework. Use AIDE, osquery, Wazuh, Samhain, or a
  commercial product for anything an auditor will look at.
- **Not a remote/central solution.** No network listeners, no central server,
  no multi-host story. That is by design.

## Probabilistic modes are not suitable for compliance

Unambiguous statement, as required by the project's honesty policy:

- `--sample-strategy random`, `edges`, and `hybrid` hash **a subset of blocks**
  of large files. A tampered block outside the sample is not detected that scan
  (per-scan detection for one tampered block is ≈ k/n — see the sampling math in
  [TECHNICAL.md](TECHNICAL.md)). A control that provably misses tampering is not
  a compensating control anywhere.
- `--sample-rate < 1.0` skips full verification of a random fraction of files.
- Only `--strict` verifies the full content of every file in one scan, and even
  it remains subject to the stat/read TOCTOU window and to an attacker who
  re-baselines with the key. "UNHANGED under `--strict`" is evidence, not
  attestation.

## Known accepted risks (documented, not fixed)

- The baseline is only as trustworthy as its HMAC key and the machine it lives
  on; an attacker with the key can re-sign a fake baseline.
- The ledger detects incremental tampering; wholesale rewrites are only caught
  if you anchored the latest hash externally (`--anchor-ledger`) and kept that
  anchor somewhere an attacker cannot edit.
- The fast path trusts stat metadata unless disabled (`--strict` implies
  `--no-fast-path`); stat-then-read remains a TOCTOU window on every mode.
- The inotify honeyfile watcher is Linux-only and event-triggered, not atomic.
- Honeyfiles are decoys with fixed, knowable names — a careful attacker who
  knows they exist can avoid tripping them.

If any of these is a deal-breaker for your use case, it is the project politely
telling you it is the wrong tool.
