"""Tkinter GUI for AbsurdFIM.

Responsiveness contract (spec): every blocking operation — baseline creation,
scanning, honeyfile deployment — runs in a ``threading.Thread`` worker and
reports back through a ``queue.Queue`` that the Tk main loop drains with
``after()``. The main thread only ever touches widgets; workers only ever put
messages on the queue. A :class:`core.honeyfile.HoneyWatchdog` daemon thread
raises CRITICAL decoy alerts between scans.

Launch with ``python main.py --gui``.
"""

from __future__ import annotations

import queue
import threading
import traceback
from pathlib import Path
from tkinter import Tk, StringVar, BooleanVar, messagebox, filedialog
from tkinter import ttk
from typing import Any, Callable

from core import APP_NAME
from core import baseline as baseline_mod
from core import honeyfile, scanner
from core.scanner import ScanOptions, ScanResult

STATUS_TAGS = {
    scanner.UNCHANGED: ("unchanged",),
    scanner.MODIFIED: ("modified",),
    scanner.ADDED: ("added",),
    scanner.DELETED: ("deleted",),
    scanner.ERROR: ("error",),
}


class AbsurdFIMApp:
    """Main application window; owns the worker/queue plumbing."""

    def __init__(self, master: Tk, root_dir: Path | None = None, data_dir: Path | None = None) -> None:
        self.master = master
        self.q: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.busy = False
        self.baseline: dict[str, Any] | None = None
        self.key: bytes | None = None
        self.watchdog: honeyfile.HoneyWatchdog | None = None
        self.monitored_root: Path | None = None

        project_dir = Path(__file__).resolve().parent.parent
        self.data_dir = Path(data_dir) if data_dir else project_dir / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)

        master.title(f"{APP_NAME} — File Integrity Monitor")
        master.geometry("980x560")
        self._build_widgets()

        self.root_var.set(str(root_dir) if root_dir else "")
        self._log("Welcome. Pick a monitored directory, then create a baseline.")
        self._try_load_baseline()

    # ------------------------------------------------------------- widgets

    def _build_widgets(self) -> None:
        self.root_var = StringVar()
        top = ttk.Frame(self.master, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="Monitored directory:").pack(side="left")
        ttk.Entry(top, textvariable=self.root_var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(top, text="Browse…", command=self.pick_folder).pack(side="left")

        buttons = ttk.Frame(self.master, padding=(8, 0))
        buttons.pack(fill="x")
        self.btn_baseline = ttk.Button(buttons, text="Create Baseline", command=self.create_baseline)
        self.btn_scan = ttk.Button(buttons, text="Scan Now", command=self.scan_now)
        self.btn_honey = ttk.Button(buttons, text="Deploy Honeyfiles", command=self.deploy_honey)
        self.btn_baseline.pack(side="left", padx=2)
        self.btn_scan.pack(side="left", padx=2)
        self.btn_honey.pack(side="left", padx=2)
        self.progress_var = StringVar(value="idle")
        ttk.Label(buttons, textvariable=self.progress_var).pack(side="right", padx=6)
        # Persistent scan-mode label: shows the mode of the *displayed* results
        # ("Scan mode: Default" / "Scan mode: Strict"). Deliberately not the
        # bottom log bar (CRITICAL alerts overwrite its text) and not the
        # progress label (it does not reset after a scan).
        self.mode_var = StringVar(value="")
        ttk.Label(buttons, textvariable=self.mode_var).pack(side="right", padx=6)

        # Strict Scan row, directly below the scan buttons. The BooleanVar is
        # only ever read on the Tk main thread (scan_now); the worker thread
        # receives a plain bool. No command callback: toggling must not start
        # a scan or touch the mode label.
        self.strict_var = BooleanVar(value=False)  # off by default
        options = ttk.Frame(self.master, padding=(8, 0))
        options.pack(fill="x")
        self.chk_strict = ttk.Checkbutton(options, text="Strict Scan", variable=self.strict_var)
        self.chk_strict.pack(side="left")
        ttk.Label(
            options,
            text="Strict scans read every byte of every file and may take longer.",
        ).pack(side="left", padx=6)

        columns = ("status", "size", "entropy", "note")
        self.tree = ttk.Treeview(self.master, columns=columns, show="tree headings", height=18)
        self.tree.heading("#0", text="File")
        self.tree.column("#0", width=330, stretch=True)
        for col, label, width in (
            ("status", "Status", 100),
            ("size", "Size", 90),
            ("entropy", "Entropy", 80),
            ("note", "Reason / note", 330),
        ):
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, stretch=(col == "note"))
        self.tree.tag_configure("unchanged", foreground="#1b5e20")
        self.tree.tag_configure("modified", foreground="#e65100", background="#fff3e0")
        self.tree.tag_configure("added", foreground="#0d47a1", background="#e3f2fd")
        self.tree.tag_configure("deleted", foreground="#616161", background="#eeeeee")
        self.tree.tag_configure("error", foreground="#b71c1c", background="#ffebee")
        self.tree.tag_configure("critical", foreground="#ffffff", background="#b71c1c")
        self.tree.pack(fill="both", expand=True, padx=8, pady=6)

        self.logbox = ttk.Label(self.master, text="", anchor="w", relief="sunken", padding=(6, 3))
        self.logbox.pack(fill="x", padx=8, pady=(0, 8))
        self.master.after(100, self._poll_queue)

    # ---------------------------------------------------------- queue pump

    def _poll_queue(self) -> None:
        """Drain worker messages on the Tk thread; keeps the GUI responsive."""
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self._log(str(payload))
                elif kind == "progress":
                    self.progress_var.set(str(payload))
                elif kind == "result":
                    result, strict = payload
                    self._show_result(result, strict)
                elif kind == "alert":
                    self._critical(payload)
                elif kind == "start_watchdog":
                    self._start_watchdog()  # main thread only: it touches widgets
                elif kind == "error":
                    messagebox.showerror(APP_NAME, str(payload))
                    self._log(f"ERROR: {payload}")
                elif kind == "done":
                    self.busy = False
                    self._set_buttons(True)
        except queue.Empty:
            pass
        self.master.after(100, self._poll_queue)

    def _log(self, text: str) -> None:
        self.logbox.config(text=text)

    def _critical(self, text: str) -> None:
        self._log(text)
        messagebox.showwarning(f"{APP_NAME} — CRITICAL ALERT", text)

    def _set_buttons(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        for btn in (self.btn_baseline, self.btn_scan, self.btn_honey):
            btn.config(state=state)
        self.chk_strict.config(state=state)  # also disabled while an operation runs

    # ------------------------------------------------------------- workers

    def _spawn(self, work: Callable[[], None], progress: str) -> None:
        """Run *work* in a daemon thread; the queue carries all results back.

        *work* must be a closure that already captured everything it needs:
        Tk variables and widgets may only be touched on the Tk main thread.
        """
        if self.busy:
            messagebox.showinfo(APP_NAME, "Another operation is already running.")
            return
        self.busy = True
        self._set_buttons(False)
        self.progress_var.set(progress)

        def runner() -> None:
            try:
                work()
            except Exception as exc:  # surface any failure in the GUI, never crash
                self.q.put(("error", f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=3)}"))
            finally:
                self.q.put(("done", None))

        threading.Thread(target=runner, daemon=True).start()

    def _checked_root(self) -> Path | None:
        """Read + validate the monitored directory (main thread only)."""
        raw = self.root_var.get().strip()
        if not raw:
            messagebox.showwarning(APP_NAME, "Pick a monitored directory first.")
            return None
        root = Path(raw)
        if not root.is_dir():
            messagebox.showwarning(APP_NAME, f"{root} is not a directory.")
            return None
        self.monitored_root = root
        return root

    # ------------------------------------------------------------- actions

    def pick_folder(self) -> None:
        chosen = filedialog.askdirectory(title="Choose the directory to monitor")
        if chosen:
            self.root_var.set(chosen)
            self.monitored_root = Path(chosen)
            self._log(f"Monitored directory set to {chosen}")

    def _resolve_key(self, root: Path) -> bytes:
        key, _ = baseline_mod.resolve_key(root, data_dir=self.data_dir)
        return key

    def _try_load_baseline(self) -> None:
        path = self.data_dir / baseline_mod.BASELINE_NAME
        if not path.exists():
            return
        try:
            key = self._resolve_key(self.monitored_root or self.data_dir)
            self.baseline = baseline_mod.load_baseline(path, key)
            self.key = key
            self._log(f"Baseline loaded and HMAC-verified ({len(self.baseline['files'])} files).")
            self._start_watchdog()
        except Exception as exc:
            self._log(f"Baseline NOT loaded: {exc}")

    def create_baseline(self) -> None:
        root = self._checked_root()
        if root is not None:
            self._spawn(lambda: self._create_baseline(root), "creating baseline…")

    def _create_baseline(self, root: Path) -> None:
        key = self._resolve_key(root)
        registry = self.data_dir / baseline_mod.HONEY_REGISTRY_NAME
        honey_records: dict[str, dict[str, Any]] = {}
        if registry.exists():
            import json

            honey_records = json.loads(registry.read_text(encoding="utf-8"))
        self.q.put(("progress", "hashing files…"))
        baseline = baseline_mod.create_baseline(
            root,
            key,
            data_dir=self.data_dir,
            honey_records=honey_records,
            progress=lambda rel: self.q.put(("progress", f"hashed {rel}")),
        )
        self.baseline = baseline
        self.key = key
        self.q.put(("log", f"Baseline created and signed: {len(baseline['files'])} files."))
        self.q.put(("start_watchdog", None))

    def scan_now(self) -> None:
        root = self._checked_root()
        if root is None:
            return
        if self.baseline is None:
            self._try_load_baseline()  # main thread; may touch widgets
        if self.baseline is None:
            messagebox.showwarning(APP_NAME, "No verified baseline — create one first.")
            return
        strict = bool(self.strict_var.get())  # read on the Tk main thread only
        self._spawn(lambda: self._scan_now(root, strict), "scanning…")

    def _scan_now(self, root: Path, strict: bool = False) -> None:
        """Worker-side scan; *strict* is a plain bool captured by scan_now()."""
        baseline = self.baseline
        if baseline is None:
            raise RuntimeError("No verified baseline — create one first.")
        options = ScanOptions(data_dir=self.data_dir, strict=strict)
        result = scanner.scan(root, baseline, options)
        self.q.put(("result", (result, strict)))

    def deploy_honey(self) -> None:
        root = self._checked_root()
        if root is not None:
            self._spawn(lambda: self._deploy_honey(root), "deploying honeyfiles…")

    def _deploy_honey(self, root: Path) -> None:
        records = honeyfile.deploy_honeyfiles(root, registry_path=self.data_dir / baseline_mod.HONEY_REGISTRY_NAME)
        self.q.put(("log", f"Deployed {len(records)} honeyfiles."))
        if self.baseline is not None and self.key is not None:
            baseline_mod.merge_honey_records(
                self.baseline, records, root, bloom_path=self.data_dir / baseline_mod.BLOOM_NAME
            )
            baseline_mod.save_baseline(self.baseline, self.data_dir / baseline_mod.BASELINE_NAME, self.key)
            self.q.put(("log", "honey_baseline section updated and re-signed."))
        self.q.put(("start_watchdog", None))

    # ------------------------------------------------------------ watchdog

    def _start_watchdog(self) -> None:
        """CRITICAL alerts fire between scans (spec F: independent of scan cycle)."""
        if self.watchdog is not None:
            self.watchdog.stop()
        if self.baseline is None or self.monitored_root is None:
            return
        self.watchdog = honeyfile.HoneyWatchdog(
            self.monitored_root,
            self.baseline,
            callback=lambda text: self.q.put(("alert", text)),
        )
        self.watchdog.start()
        self._log("Honeyfile watchdog armed (polls every 2s, independent of scans).")

    # -------------------------------------------------------------- results

    def _show_result(self, result: ScanResult, strict: bool = False) -> None:
        """Populate the Treeview from a ScanResult (main thread only)."""
        self.tree.delete(*self.tree.get_children())
        ordered = sorted(result.results.values(), key=lambda r: (scanner._STATUS_ORDER[r.status], r.path))
        for item in ordered:
            tags = list(STATUS_TAGS.get(item.status, ()))
            if item.honeyfile and item.status != scanner.UNCHANGED:
                tags = ["critical"]
            elif item.high_entropy:
                tags.append("modified")  # yellow-ish emphasis for entropy flags
            self.tree.insert(
                "",
                "end",
                text=item.path,
                values=(
                    item.status,
                    self._fmt_size(item.size),
                    f"{item.entropy:.3f}" if item.entropy is not None else "",
                    item.reason,
                ),
                tags=tags,
            )
        # The mode of the results just displayed — not the checkbox's current
        # state (which the user may already have flipped for the next scan).
        self.mode_var.set(f"Scan mode: {'Strict' if strict else 'Default'}")
        s = result.summary
        self._log(
            f"Scan done: {s['UNCHANGED']} unchanged, {s['MODIFIED']} modified, {s['ADDED']} added, "
            f"{s['DELETED']} deleted, {s['ERROR']} error; {s['entropy_flagged']} entropy flags, "
            f"{s['honey_alerts']} CRITICAL honeyfile alerts."
        )
        for alert in result.alerts:
            self.q.put(("alert", alert))

    @staticmethod
    def _fmt_size(size: int | None) -> str:
        """Human-readable byte size for the Treeview column."""
        if size is None:
            return ""
        for unit in ("B", "KiB", "MiB", "GiB"):
            if abs(size) < 1024.0:
                return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
            size = int(size / 1024.0)
        return f"{size} TiB"


def launch(root_dir: Path | None = None, data_dir: Path | None = None) -> None:
    """Create the Tk root, run the app, and block in ``mainloop``."""
    master = Tk()
    AbsurdFIMApp(master, root_dir=root_dir, data_dir=data_dir)
    master.mainloop()
