"""Honeyfile / canary decoys (spec F).

``deploy_honeyfiles`` writes realistic decoys — a structurally valid minimal
.xlsx, a .docx, a salary CSV and a "credentials" canary — built from raw OOXML
parts using :mod:`zipfile` and :mod:`xml.sax.saxutils` (no third-party libs).
Their stat triple + SHA-256 are recorded in the baseline's separate
``honey_baseline`` section.

``check_honeyfiles`` treats *any* deviation — deletion, content change, size
change or even a timestamp touch — as a CRITICAL alert. The
:class:`HoneyWatchdog` thread polls the decoys every couple of seconds so the
GUI raises the alert immediately, independent of the normal scan cycle.
"""

from __future__ import annotations

import csv
import io
import json
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from xml.sax.saxutils import escape

from core import hasher, walk

#: Poll interval of the GUI watchdog (seconds).
WATCHDOG_INTERVAL = 2.0

# Fixed zip timestamps keep deployed bytes deterministic (nice for tests).
_ZIP_DATE = (2026, 1, 1, 0, 0, 0)

OOXML_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '{overrides}</Types>'
)
OOXML_ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/officeDocument" Target="{doc_target}"/></Relationships>'
)


def _zip_bytes(entries: list[tuple[str, str]]) -> bytes:
    """Assemble a deterministic OOXML zip from ``(arcname, xml_text)`` parts."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for arcname, text in entries:
            info = zipfile.ZipInfo(arcname, date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, text.encode("utf-8"))
    return buf.getvalue()


def _build_xlsx() -> bytes:
    """A minimal but structurally valid .xlsx (workbook + one inline-string sheet)."""
    rows = [
        ("Department", "Headcount", "Q4 Budget", "Notes"),
        ("Engineering", "42", "1250000", "uncommitted headcount x2"),
        ("Sales", "18", "640000", "commission restructure draft"),
        ("G&A", "7", "180000", "confidential — do not circulate"),
    ]
    sheet_rows = []
    for r, row in enumerate(rows, start=1):
        cells = []
        for c, value in enumerate(row):
            ref = f"{chr(ord('A') + c)}{r}"
            cells.append(
                f'<c r="{ref}" t="inlineStr"><is><t>{escape(value)}</t></is></c>'
            )
        sheet_rows.append(f'<row r="{r}">{"".join(cells)}</row>')
    content_types = OOXML_CONTENT_TYPES.format(
        overrides=(
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.'
            'openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.'
            'openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        )
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="Q4 Budget (DRAFT)" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    sheet = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f'<sheetData>{"".join(sheet_rows)}</sheetData></worksheet>'
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", OOXML_ROOT_RELS.format(doc_target="xl/workbook.xml")),
            ("xl/workbook.xml", workbook),
            ("xl/worksheets/sheet1.xml", sheet),
        ]
    )


def _build_docx() -> bytes:
    """A minimal but structurally valid .docx with a few paragraphs."""
    paragraphs = [
        "Performance review notes — CONFIDENTIAL DRAFT",
        "Subject: mid-level engineer, H2 cycle.",
        "Exceeds expectations on the storage pipeline rewrite; needs coaching on code review tone.",
        "Do not distribute until calibration is complete.",
    ]
    body = "".join(f"<w:p><w:r><w:t>{escape(p)}</w:t></w:r></w:p>" for p in paragraphs)
    content_types = OOXML_CONTENT_TYPES.format(
        overrides=(
            '<Override PartName="/word/document.xml" ContentType="application/vnd.'
            'openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        )
    )
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f'<w:body>{body}</w:body></w:document>'
    )
    return _zip_bytes(
        [
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", OOXML_ROOT_RELS.format(doc_target="word/document.xml")),
            ("word/document.xml", document),
        ]
    )


def _build_csv() -> bytes:
    """A convincing salary-adjustment CSV (classic bait, plain text)."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["employee_id", "name", "current_salary", "proposed_salary", "effective_date"])
    writer.writerow(["E-1042", "A. Novak", 88000, 96500, "2026-04-01"])
    writer.writerow(["E-1188", "B. Achebe", 91000, 101000, "2026-04-01"])
    writer.writerow(["E-1207", "C. Lindqvist", 76500, 84000, "2026-04-01"])
    writer.writerow(["# pending HR approval — internal only"])
    return buf.getvalue().encode("utf-8")


def _build_credentials() -> bytes:
    """The classic canary: fake credentials that should never legitimately change."""
    return (
        "# staging service credentials — synced by ops scripts, DO NOT EDIT\n"
        "staging_admin = svc-stg-admin\n"
        "staging_password = c@nary-0110-not-a-real-secret\n"
        "metrics_token = tok-9911-canary-placeholder\n"
    ).encode("utf-8")


#: (filename, builder, kind) — the deployed decoy set.
HONEY_DECOYS: list[tuple[str, Any, str]] = [
    ("Q4_budget_draft.xlsx", _build_xlsx, "xlsx"),
    ("performance_review_notes.docx", _build_docx, "docx"),
    ("salary_adjustments_2026.csv", _build_csv, "csv"),
    ("staging_credentials.txt", _build_credentials, "credentials"),
]


@dataclass
class HoneyAlert:
    """One CRITICAL decoy alert (any deviation is CRITICAL per spec F)."""

    path: str            # path relative to monitored root
    event: str           # DELETED | MODIFIED | TOUCHED
    reasons: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        return f"HONEYFILE {self.event}: {self.path} — {'; '.join(self.reasons)}"


def deploy_honeyfiles(
    root: Path,
    registry_path: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Write the decoy set into *root* and return ``{relpath: record}``.

    Records contain ``size``/``mtime_ns``/``ino``/``sha256``/``kind`` exactly
    what :func:`check_honeyfiles` and the scanner need. Existing decoys are
    left untouched (deploy is idempotent). If *registry_path* is given the
    records are persisted there so a later baseline picks them up.
    """
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    records: dict[str, dict[str, Any]] = {}
    for filename, builder, kind in HONEY_DECOYS:
        target = root / filename
        if not target.exists():
            target.write_bytes(builder())
        st = walk.lstat(target)
        records[filename] = {
            "path": filename,
            "kind": kind,
            "size": st.st_size,
            "mtime_ns": st.st_mtime_ns,
            "ino": st.st_ino,
            "sha256": hasher.sha256_file(target),
        }
    if registry_path is not None:
        registry_path = Path(registry_path)
        registry_path.parent.mkdir(parents=True, exist_ok=True)
        registry_path.write_text(json.dumps(records, indent=2, sort_keys=True), encoding="utf-8")
    return records


def check_honeyfiles(root: Path, baseline: dict[str, Any]) -> list[HoneyAlert]:
    """Compare every decoy against the honey_baseline section (spec F).

    Returns one :class:`HoneyAlert` per disturbed decoy; an empty list means
    all canaries are pristine. The check is deliberately stricter than the
    normal pipeline: a mere ``mtime`` change (a "touch") is already an alert.
    """
    root = Path(root)
    alerts: list[HoneyAlert] = []
    for rel, record in baseline.get("honey_baseline", {}).items():
        path = root / rel
        if not path.exists():
            alerts.append(HoneyAlert(rel, "DELETED", ["decoy file is missing from disk"]))
            continue
        try:
            st = walk.lstat(path)
        except OSError as exc:
            alerts.append(HoneyAlert(rel, "ERROR", [f"cannot stat decoy: {exc}"]))
            continue
        reasons: list[str] = []
        if st.st_mtime_ns != record["mtime_ns"]:
            reasons.append(f"mtime changed ({record['mtime_ns']} -> {st.st_mtime_ns})")
        if st.st_size != record["size"]:
            reasons.append(f"size changed ({record['size']} -> {st.st_size})")
        if st.st_ino != record["ino"]:
            reasons.append(f"inode changed ({record['ino']} -> {st.st_ino})")
        try:
            current_hash = hasher.sha256_file(path)
        except OSError as exc:
            alerts.append(HoneyAlert(rel, "ERROR", [f"cannot read decoy: {exc}"]))
            continue
        if current_hash != record["sha256"]:
            reasons.append(f"content hash changed ({record['sha256'][:12]}… -> {current_hash[:12]}…)")
        if reasons:
            event = "TOUCHED" if len(reasons) == 1 and "mtime" in reasons[0] else "MODIFIED"
            alerts.append(HoneyAlert(rel, event, reasons))
    return alerts


class HoneyWatchdog(threading.Thread):
    """Background poller that fires CRITICAL alerts between scans (spec F).

    Runs as a daemon thread (GUI owns its lifetime). Metadata is compared
    every :data:`WATCHDOG_INTERVAL` seconds; content is hashed only when the
    metadata differs, so idle polling costs four ``lstat`` calls.
    """

    def __init__(
        self,
        root: Path,
        baseline: dict[str, Any],
        callback: Callable[[str], None],
        interval: float = WATCHDOG_INTERVAL,
    ) -> None:
        super().__init__(daemon=True, name="honey-watchdog")
        self.root = Path(root)
        self.baseline = baseline
        self.callback = callback
        self.interval = interval
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                for alert in check_honeyfiles(self.root, self.baseline):
                    self.callback(f"*** CRITICAL *** {alert}")
            except Exception as exc:  # never let the watchdog die silently
                self.callback(f"watchdog error: {type(exc).__name__}: {exc}")
                time.sleep(self.interval)
