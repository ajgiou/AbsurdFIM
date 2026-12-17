"""JOKE MODE — checksum-free linting (spec H).

Assigns a random UUIDv4 as the "checksum" of every file without reading a
single byte. This is, of course, not an integrity check at all: it verifies
nothing, detects nothing, and exists purely to demonstrate what an absurd
"optimisation" looks like when taken to its logical extreme.

Safety rails:

* it is opt-in only (``--joke-mode``) and can never be combined with
  baseline creation or scanning in the same invocation;
* it never writes a baseline, a signature, or anything else to disk;
* the output is clearly marked as garbage.
"""

from __future__ import annotations

import uuid
from pathlib import Path

JOKE_WARNING = (
    "JOKE MODE: integrity guarantees are disabled; this exists only to "
    "demonstrate absurd optimisation."
)


def joke_checksums(root: Path) -> list[tuple[str, str]]:
    """Return ``(relpath, random_uuid)`` pairs for every file under *root*.

    Files are enumerated (metadata only) but never opened — the "checksum" is
    fresh entropy each run, which is exactly as useful as it sounds.
    """
    from core import walk  # local import keeps module import graph flat

    root = Path(root)
    results: list[tuple[str, str]] = []
    treewalk = walk.iter_tree(root)
    for path in treewalk.files:
        results.append((path.relative_to(root).as_posix(), str(uuid.uuid4())))
    return results
