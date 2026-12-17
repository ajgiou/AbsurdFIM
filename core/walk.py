"""Symlink-aware directory traversal built on ``os.scandir`` + ``pathlib``.

Security policy (spec: "Do not follow symlinks outside the monitored root"):
symlinks are *never* followed — not for directories, not for files. A symlink
entry is reported to the caller so it can be surfaced as an ERROR result with
an explanatory reason; this is strictly safer than resolving targets and
comparing prefixes (which is racy and TOCTOU-prone).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import NamedTuple


class TreeWalk(NamedTuple):
    """Outcome of one traversal of the monitored root."""

    files: list[Path]        # regular files (symlinks excluded), relative not applied
    symlinks: list[Path]     # symlink entries that were deliberately not followed
    dir_errors: list[tuple[Path, str]]  # directories that could not be listed: (path, reason)


def lstat(path: Path) -> os.stat_result:
    """``stat`` without following symlinks (pathlib wrapper, no-follow policy)."""
    return Path(path).stat(follow_symlinks=False)


def iter_tree(root: Path) -> TreeWalk:
    """Walk *root* without following any symlink; never raise on permission errors.

    Directories are traversed iteratively (no recursion depth limit). Any
    ``OSError`` while listing a directory is recorded in ``dir_errors`` as
    ``(path, reason)`` so the scanner can report an ERROR entry instead of
    crashing (spec: "Handle permission errors gracefully").
    """
    root = Path(root)
    files: list[Path] = []
    symlinks: list[Path] = []
    dir_errors: list[tuple[Path, str]] = []
    stack: list[Path] = [root]
    seen_dirs: set[Path] = {root}
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError as exc:
            if current != root:  # an unreadable sub-directory, not the root itself
                dir_errors.append((current, f"{type(exc).__name__}: {exc.strerror or exc}"))
            continue
        for entry in entries:
            path = Path(entry.path)
            try:
                if entry.is_symlink():
                    symlinks.append(path)
                elif entry.is_dir(follow_symlinks=False):
                    if path not in seen_dirs:  # normal files cannot loop; dirs can via hardlink tricks
                        seen_dirs.add(path)
                        stack.append(path)
                elif entry.is_file(follow_symlinks=False):
                    files.append(path)
            except OSError as exc:  # stat failed on the entry itself
                dir_errors.append((path, f"{type(exc).__name__}: {exc.strerror or exc}"))
    return TreeWalk(files=sorted(files), symlinks=sorted(symlinks), dir_errors=dir_errors)
