"""Tamper-evident append-only ledger (spec G).

Every scan appends one line to ``data/ledger.jsonl``::

    {"seq": 3, "timestamp": "...", "scan_summary": {...},
     "prev_hash": "<64 hex>", "hash": "<64 hex>"}

* ``hash``      = SHA-256 over the canonical JSON of the record **without** the
  ``hash`` field (``sort_keys=True``, compact separators).
* ``prev_hash`` = the previous record's ``hash``; the first record uses 64 zeros.
* ``seq``       = 1-based sequence number; ``verify_ledger`` flags gaps.

Deleting, reordering or editing any line breaks the chain and is detected.
What the ledger does *not* protect against: an attacker who rewrites the whole
file (rebuilding the chain) — that requires an external anchor (e.g. publishing
the latest ``hash`` elsewhere) and is documented in the README.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

#: ``prev_hash`` of the very first record (spec G: 64 zeros).
GENESIS_HASH = "0" * 64

#: A well-formed record hash: 64 lowercase-or-uppercase hex characters.
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def canonical_json(obj: Any) -> str:
    """Deterministic JSON serialisation used for all hashing/signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _record_hash(record_without_hash: dict[str, Any]) -> str:
    from core import hasher  # local import avoids a cycle at module load

    return hasher.sha256_bytes(canonical_json(record_without_hash).encode("utf-8"))


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def read_records(ledger_path: Path) -> list[dict[str, Any]]:
    """Parse the ledger file into records; a missing file yields ``[]``.

    Lines that fail to parse are returned as ``{"corrupt_line": "..."}``
    placeholders so verification can report them precisely.
    """
    ledger_path = Path(ledger_path)
    if not ledger_path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in ledger_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            records.append({"corrupt_line": line[:200]})
    return records


def append_record(ledger_path: Path, record: dict[str, Any]) -> dict[str, Any]:
    """Append one sealed record to the ledger and return the sealed form.

    *record* must contain ``scan_summary``; ``seq``, ``timestamp``,
    ``prev_hash`` and ``hash`` are filled in here. The caller's dict is not
    mutated. The parent directory is created if needed.
    """
    ledger_path = Path(ledger_path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    previous = read_records(ledger_path)
    last = previous[-1] if previous else None
    seq = (last["seq"] + 1) if last and isinstance(last.get("seq"), int) else len(previous) + 1
    prev_hash = last["hash"] if last and isinstance(last.get("hash"), str) else GENESIS_HASH

    sealed: dict[str, Any] = {
        "seq": seq,
        "timestamp": _utc_now_iso(),
        "scan_summary": record["scan_summary"],
        "prev_hash": prev_hash,
    }
    sealed["hash"] = _record_hash(sealed)

    with ledger_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(sealed, sort_keys=True, ensure_ascii=False) + "\n")
    return sealed


def verify_ledger(ledger_path: Path) -> tuple[bool, list[str]]:
    """Verify the whole chain; return ``(ok, problems)`` (spec G).

    Detects: corrupt/unparseable lines, sequence gaps or restarts, broken
    ``prev_hash`` links, and any record whose ``hash`` does not match a
    recomputation over its canonical form.
    """
    problems: list[str] = []
    records = read_records(ledger_path)
    if not records:
        return True, []
    previous_hash = GENESIS_HASH
    expected_seq = 1
    for position, rec in enumerate(records, start=1):
        where = f"line {position}"
        if "corrupt_line" in rec:
            problems.append(f"{where}: unparseable JSON")
            continue
        if rec.get("seq") != expected_seq:
            problems.append(f"{where}: seq is {rec.get('seq')!r}, expected {expected_seq}")
        if rec.get("prev_hash") != previous_hash:
            problems.append(f"{where}: prev_hash mismatch (expected {previous_hash[:12]}…)")
        stored = rec.get("hash")
        if not isinstance(stored, str):
            problems.append(f"{where}: missing hash")
        else:
            recomputed = _record_hash({k: v for k, v in rec.items() if k != "hash"})
            if stored != recomputed:
                problems.append(f"{where}: hash mismatch (record was modified)")
        previous_hash = stored if isinstance(stored, str) else previous_hash
        expected_seq += 1
    return (not problems), problems


def is_valid_hash_format(value: Any) -> bool:
    """True when *value* looks like a 64-hex-character record hash."""
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def latest_hash(ledger_path: Path) -> str | None:
    """Return the most recent record's ``hash``, or ``None`` if there is none.

    ``None`` covers three honest cases: the ledger file does not exist yet,
    it contains no records, or the newest line is unparseable / carries no
    well-formed hash. External anchoring (README "ledger" section) means
    publishing this value somewhere an attacker cannot rewrite it: a whole-file
    rewrite can rebuild a *self-consistent* chain, but it cannot forge a match
    against a hash you stored elsewhere.
    """
    records = read_records(ledger_path)
    if not records:
        return None
    last = records[-1]
    stored = last.get("hash")
    return stored if is_valid_hash_format(stored) else None


def verify_anchor(expected: str, ledger_path: Path) -> tuple[bool, str | None]:
    """Check the latest ledger hash against an externally stored *expected*.

    Returns ``(ok, actual)``. Comparison is case-insensitive (hashes are hex).
    ``actual`` is ``None`` when there is no well-formed latest hash — in which
    case the check fails: you cannot prove an anchor against an empty or
    unreadable ledger, and pretending otherwise would be the one dishonest
    thing in a project that is otherwise entirely about honesty.
    """
    actual = latest_hash(ledger_path)
    if actual is None:
        return False, None
    return actual.lower() == expected.lower(), actual
