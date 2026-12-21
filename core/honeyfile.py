"""Honeyfile / canary decoys (spec F).

``deploy_honeyfiles`` writes realistic decoys — a structurally valid minimal
.xlsx, a .docx, a salary CSV and a "credentials" canary — built from raw OOXML
parts using :mod:`zipfile` and :mod:`xml.sax.saxutils` (no third-party libs).
Their stat triple + SHA-256 are recorded in the baseline's separate
``honey_baseline`` section. Deploys can be customised: ``names=[...]`` picks
the decoy file names (unknown names get a deterministic plain-text canary) and
``subdir="..."`` places them in a subdirectory of the monitored root; records
always use root-relative paths, so verification is unaffected.

``check_honeyfiles`` treats *any* deviation — deletion, content change, size
change or even a timestamp touch — as a CRITICAL alert. Two watchers fire that
check between scan cycles: :class:`HoneyWatchdog` polls every couple of seconds
(portable, used by the GUI), and :class:`HoneyWatcher` additionally uses
Linux inotify through :mod:`ctypes` (the stdlib has no inotify binding, and
this project refuses third-party dependencies) so a decoy disturbance raises
the alert in milliseconds instead of one poll interval. inotify is optional:
wherever it is unavailable or fails to set up, ``HoneyWatcher`` degrades to the
same polling loop — later alert, identical wording, no behavior change.
"""

from __future__ import annotations

import csv
import ctypes
import io
import json
import os
import select
import sys
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from xml.sax.saxutils import escape

from core import hasher, walk

#: Poll interval of the GUI watchdog and the polling-fallback watcher (seconds).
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


def _build_generic_canary(name: str) -> bytes:
    """Deterministic plain-text canary for custom honeyfile names.

    Custom names have no realistic OOXML backstory, so they get the honest
    version instead: a file that says what it is. Same bytes for the same
    name on every deploy, so re-deploys are idempotent and baseline hashes
    stay stable.
    """
    return (
        f"# canary decoy: {name}\n"
        "# AbsurdFIM honeyfile — editing, moving, renaming, deleting or even\n"
        "# merely touching (mtime) this file raises a CRITICAL alert.\n"
        "# This file exists to be stolen. Please steal it.\n"
        f"canary_token = {name}-0110-not-a-real-secret\n"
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


def _validate_honey_name(name: str) -> str:
    """Custom honeyfile names must be plain file names, never paths."""
    if (
        not name
        or "/" in name
        or "\\" in name
        or name in (".", "..")
        or Path(name).is_absolute()
    ):
        raise ValueError(
            f"honeyfile names must be plain file names (no path separators), got {name!r}"
        )
    return name


def _validate_honey_subdir(subdir: str) -> str:
    """Custom honeyfile directories must stay inside the monitored root."""
    if not subdir or "\\" in subdir:
        raise ValueError(
            f"honeyfile subdirectory must be a non-empty relative path, got {subdir!r}"
        )
    path = Path(subdir)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(
            f"honeyfile subdirectory must stay inside the monitored root "
            f"(no absolute paths, no '..'), got {subdir!r}"
        )
    return path.as_posix()


def deploy_honeyfiles(
    root: Path,
    registry_path: Path | None = None,
    names: list[str] | None = None,
    subdir: str | None = None,
) -> dict[str, dict[str, Any]]:
    """Write the decoy set into *root* and return ``{relpath: record}``.

    Records contain ``size``/``mtime_ns``/``ino``/``sha256``/``kind`` exactly
    what :func:`check_honeyfiles` and the scanner need. Existing decoys are
    left untouched (deploy is idempotent). If *registry_path* is given the
    records are persisted there so a later baseline picks them up.

    Customisation (both optional, both backward compatible):

    * *names* — deploy exactly these file names instead of the built-in decoy
      set. A name that matches a built-in decoy keeps its realistic content
      and ``kind``; any other name gets a deterministic plain-text canary with
      ``kind="canary"``. Omitted (the default) means the classic four decoys.
    * *subdir* — deploy into ``root/<subdir>`` (created as needed) instead of
      ``root`` itself. Records are keyed by the path *relative to root*
      (``"subdir/name"``), so baseline verification, the scanner and the
      watchers work unchanged.

    Raises ``ValueError`` for path-escaping names or subdirectories — the CLI
    turns that into exit code 1, library callers should handle it themselves.
    """
    root = Path(root)
    if subdir is not None:
        subdir = _validate_honey_subdir(subdir)
    target_dir = root / subdir if subdir else root
    decoy_map = {filename: (builder, kind) for filename, builder, kind in HONEY_DECOYS}
    selected = [_validate_honey_name(n) for n in names] if names is not None else [
        filename for filename, _builder, _kind in HONEY_DECOYS
    ]
    root.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)
    records: dict[str, dict[str, Any]] = {}
    for name in selected:
        builder, kind = decoy_map.get(name, (lambda n=name: _build_generic_canary(n), "canary"))
        rel = f"{subdir}/{name}" if subdir else name
        target = target_dir / name
        if not target.exists():
            target.write_bytes(builder())
        st = walk.lstat(target)
        records[rel] = {
            "path": rel,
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

    #: Watcher backend identifier (see HoneyWatcher).
    backend = "poll"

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
        # NB: NOT named ``_stop`` — that would shadow threading.Thread._stop()
        # and break join(). (Latent bug in earlier revisions, hit by join().)
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.wait(self.interval):
            try:
                for alert in check_honeyfiles(self.root, self.baseline):
                    self.callback(f"*** CRITICAL *** {alert}")
            except Exception as exc:  # never let the watchdog die silently
                self.callback(f"watchdog error: {type(exc).__name__}: {exc}")
                time.sleep(self.interval)


# ------------------------------------------------------------- inotify backend


# Linux inotify, driven through ctypes because the standard library ships no
# inotify binding. Event mask: writes (IN_MODIFY / IN_CLOSE_WRITE), metadata
# touches (IN_ATTRIB), and disappearance/rename of the watched decoy itself
# (IN_DELETE_SELF / IN_MOVE_SELF). Reads are deliberately NOT watched: a
# curious `cat salary_adjustments_2026.csv` is exactly the access decoys are
# meant to invite, and alerting on reads would drown the real signals.
_IN_MODIFY = 0x00000002
_IN_CLOSE_WRITE = 0x00000008
_IN_ATTRIB = 0x00000040
_IN_DELETE_SELF = 0x00000400
_IN_MOVE_SELF = 0x00000800
_IN_NONBLOCK = 0o4000  # == O_NONBLOCK

HONEY_WATCH_MASK = (
    _IN_MODIFY | _IN_CLOSE_WRITE | _IN_ATTRIB | _IN_DELETE_SELF | _IN_MOVE_SELF
)


def _load_libc() -> "ctypes.CDLL | None":
    """Load the process C library for the inotify calls; None if unavailable."""
    try:
        return ctypes.CDLL(None, use_errno=True)
    except (OSError, ImportError):
        return None


def inotify_available() -> bool:
    """True when this platform can drive the ctypes inotify watcher (Linux)."""
    if sys.platform != "linux":
        return False
    libc = _load_libc()
    return bool(
        libc
        and hasattr(libc, "inotify_init1")
        and hasattr(libc, "inotify_add_watch")
        and hasattr(libc, "inotify_rm_watch")
    )


class _InotifyWatchThread(threading.Thread):
    """inotify-backed watcher thread; polls as a degraded mode when needed.

    Events do NOT decide verdicts. Any watched event merely triggers the
    authoritative :func:`check_honeyfiles` stat+hash comparison after a short
    settle delay (so a burst of writes finishes before we hash a half-written
    decoy); only that comparison can raise an alert. This keeps the event
    plumbing dumb — no event parsing, no missed-edge semantics — and the
    alert text byte-identical to the polling watchdog's.

    Backend setup (inotify_init/add_watch) happens in the constructor so
    :attr:`backend` is final before ``start()``; ``run()`` only drives the
    already-armed loop or the polling fallback.
    """

    def __init__(
        self,
        root: Path,
        baseline: dict[str, Any],
        callback: Callable[[str], None],
        interval: float = WATCHDOG_INTERVAL,
        settle: float = 0.25,
    ) -> None:
        super().__init__(daemon=True, name="honey-inotify")
        self.root = Path(root)
        self.baseline = baseline
        self.callback = callback
        self.interval = interval
        self.settle = settle
        self.backend = "poll"  # flipped to "inotify" by _setup_inotify on success
        self._stop_event = threading.Event()
        self._fd: int | None = None
        self._armed = False
        self._setup_inotify()

    def stop(self) -> None:
        self._stop_event.set()
        if self._fd is not None:
            try:
                os.close(self._fd)  # unblocks select() in run()
            except OSError:
                pass
            self._fd = None

    def run(self) -> None:
        if not self._armed:
            self._poll_loop()  # graceful degradation: same alerts, poll cadence
            return
        while not self._stop_event.is_set():
            try:
                ready, _, _ = select.select([self._fd], [], [], self.interval)
            except (OSError, ValueError):
                break  # fd closed by stop()
            if not ready:
                continue
            try:
                data = os.read(self._fd, 1 << 16)
            except OSError:
                break
            if not data:
                continue
            time.sleep(self.settle)
            self._emit_alerts()

    # -- internals ----------------------------------------------------------

    def _setup_inotify(self) -> bool:
        """Register one watch per decoy; False forces the polling fallback."""
        if not inotify_available():
            return False
        libc = _load_libc()
        if libc is None:
            return False
        try:
            libc.inotify_init1.argtypes = [ctypes.c_int]
            libc.inotify_init1.restype = ctypes.c_int
            libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
            libc.inotify_add_watch.restype = ctypes.c_int
        except AttributeError:
            return False
        fd = libc.inotify_init1(_IN_NONBLOCK)
        if fd < 0:
            return False
        self._fd = fd
        watches = 0
        for rel in self.baseline.get("honey_baseline", {}):
            path = os.fsencode(str(self.root / rel))
            if libc.inotify_add_watch(fd, path, HONEY_WATCH_MASK) >= 0:
                watches += 1
        if not watches:
            # No decoy could be watched (e.g. all already deleted before we
            # started): fall back to polling so deletions still alert.
            try:
                os.close(fd)
            except OSError:
                pass
            self._fd = None
            return False
        self._armed = True
        self.backend = "inotify"  # honest before start(): constructor decides
        return True

    def _emit_alerts(self) -> None:
        try:
            alerts = check_honeyfiles(self.root, self.baseline)
        except Exception as exc:  # never let the watcher die silently
            self.callback(f"watcher error: {type(exc).__name__}: {exc}")
            return
        for alert in alerts:
            self.callback(f"*** CRITICAL *** {alert}")

    def _poll_loop(self) -> None:
        while not self._stop_event.wait(self.interval):
            self._emit_alerts()


class HoneyWatcher:
    """Honeyfile early-warning watcher: ctypes inotify on Linux, poll elsewhere.

    Backend selection (``backend=`` argument):

    * ``"auto"``   — inotify when available (Linux + working libc), else poll.
    * ``"inotify"`` — force inotify; still degrades to polling if watch
      registration fails for every decoy (see :attr:`backend` after init).
    * ``"poll"``   — force the :class:`HoneyWatchdog` polling loop.

    The backend is decided (and inotify watches armed) in the constructor, so
    :attr:`backend` is reliable before ``start()``. inotify closes most of the
    polling blind window but is Linux-only and still not atomic: a writer that
    replaces the decoy between our event and the stat+hash check is caught by
    the check itself, not by the event — which is why the check, not the
    event, is the authority.
    """

    def __init__(
        self,
        root: Path,
        baseline: dict[str, Any],
        callback: Callable[[str], None],
        interval: float = WATCHDOG_INTERVAL,
        backend: str = "auto",
        settle: float = 0.25,
    ) -> None:
        if backend not in ("auto", "inotify", "poll"):
            raise ValueError(f"unknown watcher backend: {backend!r}")
        if backend == "poll" or (backend == "auto" and not inotify_available()):
            self._thread: HoneyWatchdog | _InotifyWatchThread = HoneyWatchdog(
                root, baseline, callback, interval
            )
        else:
            # _InotifyWatchThread's constructor arms the watches immediately;
            # if that fails it keeps backend="poll" and its run() polls.
            self._thread = _InotifyWatchThread(root, baseline, callback, interval, settle)

    @property
    def backend(self) -> str:
        """Selected backend (final after construction): ``"inotify"`` or ``"poll"``."""
        return self._thread.backend

    @property
    def interval(self) -> float:
        """Poll interval of the underlying loop (also the inotify idle timeout)."""
        return self._thread.interval

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._thread.stop()

    def is_alive(self) -> bool:
        return self._thread.is_alive()

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)
