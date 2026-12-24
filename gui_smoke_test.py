#!/usr/bin/env python3
"""Headless smoke test for the AbsurdFIM Tkinter GUI.

Drives the real window through Create Baseline → Deploy Honeyfiles → Scan Now
using the app's own queue pump, asserts the Treeview is populated with correct
statuses, the honeyfile watchdog arms, and a CRITICAL alert fires.

Needs a display; on a headless box run it under Xvfb:

    xvfb-run -a python gui_smoke_test.py        # or:
    Xvfb :99 -screen 0 1280x800x24 & DISPLAY=:99 python gui_smoke_test.py
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

PROJ = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJ))
os.environ["ABSURDFIM_KEY"] = "gui-smoke-test-key"

import tkinter as tk  # noqa: E402
from tkinter import messagebox  # noqa: E402

from core import scanner  # noqa: E402
from gui.app import AbsurdFIMApp  # noqa: E402

ERRORS: list[str] = []
ALERTS: list[str] = []

# No modal dialogs in a headless run: record them instead.
messagebox.showerror = lambda *a, **k: ERRORS.append(str(a)) or print("ERROR-DIALOG:", a)
messagebox.showwarning = lambda *a, **k: ALERTS.append(str(a[0] if a else "")) or print("WARNING-DIALOG:", a[0] if a else "")
messagebox.showinfo = lambda *a, **k: None


def drain(app: AbsurdFIMApp, timeout: float = 20.0) -> None:
    """Let the app's real queue pump run until the worker reports done."""
    deadline = time.monotonic() + timeout
    while app.busy:
        if time.monotonic() > deadline:
            raise SystemExit("GUI worker did not finish in time")
        app.master.update()
        time.sleep(0.01)
    app.master.update()  # flush trailing log/result messages


def main() -> int:
    tmp = tempfile.TemporaryDirectory(prefix="absurdfim-gui-")
    root_dir = Path(tmp.name) / "monitored"
    data_dir = Path(tmp.name) / "data"
    root_dir.mkdir()
    data_dir.mkdir()
    (root_dir / "doc.txt").write_text("hello\n")
    (root_dir / "blob.bin").write_bytes(os.urandom(2048))

    # Metadata-spoof canary, created BEFORE the baseline so its hash and stat
    # triple (size / mtime_ns / ino) are recorded as-is.
    spoof = root_dir / "spoofme.txt"
    spoof.write_text("A" * 64)
    spoof_stat = os.stat(spoof)

    master = tk.Tk()
    app = AbsurdFIMApp(master, root_dir=root_dir, data_dir=data_dir)
    app.root_var.set(str(root_dir))

    # New: the Strict Scan checkbox must start off.
    assert not app.strict_var.get(), "Strict Scan must be off at startup"

    app.create_baseline()
    drain(app)
    assert app.baseline is not None, "baseline not created"

    app.deploy_honey()
    drain(app)
    assert app.watchdog is not None and app.watchdog.is_alive(), "watchdog not armed"

    (root_dir / "doc.txt").write_text("vandalised\n")                  # MODIFIED
    (root_dir / "Q4_budget_draft.xlsx").write_bytes(b"dead canary")    # CRITICAL

    # Metadata spoof: rewrite the canary's content IN PLACE (same inode, same
    # size) and restore its stat times, so the default fast path sees an
    # identical size + mtime_ns + ino triple.
    with open(spoof, "r+b") as fh:                                     # in-place: keeps the inode
        fh.write(b"B" * 64)
    os.utime(spoof, ns=(spoof_stat.st_atime_ns, spoof_stat.st_mtime_ns))
    now = os.stat(spoof)
    assert now.st_ino == spoof_stat.st_ino, "inode changed — spoof test setup is invalid"
    assert now.st_size == spoof_stat.st_size, "size changed — spoof test setup is invalid"

    app.scan_now()
    drain(app)

    rows = app.tree.get_children()
    assert rows, "Treeview not populated"
    texts = {app.tree.item(row, "text"): app.tree.item(row, "values") for row in rows}
    assert texts["doc.txt"][0] == scanner.MODIFIED, texts["doc.txt"]
    assert texts["Q4_budget_draft.xlsx"][0] == scanner.MODIFIED
    assert texts["blob.bin"][0] == scanner.UNCHANGED
    # New: the default fast path is fooled by the spoofed stat triple.
    assert texts["spoofme.txt"][0] == scanner.UNCHANGED, texts["spoofme.txt"]
    # New: the mode label shows the mode of the displayed results.
    assert app.mode_var.get() == "Scan mode: Default", app.mode_var.get()
    assert [row for row in rows if "critical" in app.tree.item(row, "tags")], "no critical tag"
    assert ALERTS and "CRITICAL" in ALERTS[0], ALERTS
    assert not ERRORS, ERRORS
    print(f"GUI smoke test OK: {len(rows)} rows, {len(ALERTS)} CRITICAL alert(s):")

    # New: toggling the checkbox must not start a scan or change the mode label.
    app.strict_var.set(True)
    master.update()
    assert not app.busy, "toggling the Strict Scan checkbox started an operation"
    assert app.mode_var.get() == "Scan mode: Default", app.mode_var.get()

    # New: a strict scan re-reads every byte and catches the spoofed canary.
    app.scan_now()
    # New: the checkbox is disabled while an operation runs, enabled after.
    assert app.chk_strict.instate(["disabled"]), "checkbox not disabled during a scan"
    drain(app)
    assert app.chk_strict.instate(["!disabled"]), "checkbox not re-enabled after the scan"

    rows_strict = app.tree.get_children()
    texts_strict = {app.tree.item(row, "text"): app.tree.item(row, "values") for row in rows_strict}
    assert texts_strict["spoofme.txt"][0] == scanner.MODIFIED, texts_strict["spoofme.txt"]
    assert texts_strict["doc.txt"][0] == scanner.MODIFIED, texts_strict["doc.txt"]
    assert texts_strict["Q4_budget_draft.xlsx"][0] == scanner.MODIFIED, texts_strict["Q4_budget_draft.xlsx"]
    assert [row for row in rows_strict if "critical" in app.tree.item(row, "tags")], "no critical tag in strict scan"
    assert app.mode_var.get() == "Scan mode: Strict", app.mode_var.get()
    assert not ERRORS, ERRORS
    print(f"Strict scan OK: spoofme.txt caught as MODIFIED, mode label = {app.mode_var.get()!r}")
    # Print from the captured value dicts: the Treeview was repopulated by the
    # strict scan, so the default scan's row ids are stale by now.
    for path, values in texts.items():
        print(f"  {values[0]:<9} {path}  [{values[3][:60]}]")

    app.watchdog.stop()
    master.destroy()
    tmp.cleanup()
    return 0


if __name__ == "__main__":
    sys.exit(main())
