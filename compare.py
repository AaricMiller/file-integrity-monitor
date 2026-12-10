"""Compare a new scan against the baseline and describe every difference."""

from __future__ import annotations

import stat
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable

from .rules import classify, rank
from .scanner import FileRecord


@dataclass
class Change:
    kind: str  # "added", "removed", "modified" (content), "metadata" or "moved"
    path: str
    severity: str = "low"
    details: list[str] = field(default_factory=list)  # what changed
    findings: list[str] = field(default_factory=list)  # why it matters
    old_path: str | None = None  # for moves

    @property
    def rank(self) -> int:
        return rank(self.severity)


def mode_string(record: FileRecord) -> str:
    """Permissions as `ls -l` shows them, e.g. -rwsr-xr-x."""
    file_type = stat.S_IFLNK if record.kind == "symlink" else stat.S_IFREG
    return stat.filemode(record.mode | file_type)


def _short(digest: str | None) -> str:
    return f"{digest[:12]}…" if digest else "unreadable"


def describe(record: FileRecord) -> str:
    if record.kind == "symlink":
        return f"symlink → {record.link_target}"
    return (f"{record.size:,} bytes, {mode_string(record)}, owner {record.uid}:{record.gid}, "
            f"hash {_short(record.hash)}")


def differences(old: FileRecord, new: FileRecord, algorithm: str = "sha256") -> list[str]:
    found = []
    if old.kind != new.kind:
        found.append(f"type changed: {old.kind} → {new.kind}")
    if old.hash != new.hash:
        if new.error and not new.hash:
            found.append(f"can no longer be read ({new.error})")
        else:
            found.append(f"content changed ({algorithm} {_short(old.hash)} → {_short(new.hash)})")
    if old.size != new.size:
        found.append(f"size {old.size:,} → {new.size:,} bytes")
    if old.link_target != new.link_target:
        found.append(f"symlink target {old.link_target} → {new.link_target}")
    if old.mode != new.mode:
        found.append(f"permissions {mode_string(old)} → {mode_string(new)}")
    if (old.uid, old.gid) != (new.uid, new.gid):
        found.append(f"owner {old.uid}:{old.gid} → {new.uid}:{new.gid}")
    # A changed modification time on its own isn't reported: what matters is
    # whether the content or permissions changed, and the hash tells us that.
    return found


def compare(old: dict[str, FileRecord], new: dict[str, FileRecord],
            algorithm: str = "sha256", critical_patterns: Iterable[str] = ()) -> list[Change]:
    """Every difference between two scans, most serious first."""
    changes: list[Change] = []
    removed = {p: old[p] for p in old.keys() - new.keys()}
    added = {p: new[p] for p in new.keys() - old.keys()}

    # A file that disappeared in one place and appeared with the same hash
    # somewhere else was moved or renamed.
    added_by_hash: dict[str, list[str]] = defaultdict(list)
    for path, record in added.items():
        if record.hash:
            added_by_hash[record.hash].append(path)
    for path in sorted(removed):
        candidates = added_by_hash.get(removed[path].hash or "")
        if candidates and len(candidates) == 1:
            target = candidates.pop()
            details = [f"moved from {path}"] + [
                d for d in differences(removed[path], added[target], algorithm)]
            changes.append(Change("moved", target, details=details, old_path=path))
            del added[target], removed[path]

    for path, record in removed.items():
        changes.append(Change("removed", path, details=[f"was {describe(record)}"]))
    for path, record in added.items():
        changes.append(Change("added", path, details=[describe(record)]))
    for path in old.keys() & new.keys():
        details = differences(old[path], new[path], algorithm)
        if not details:
            continue
        o, n = old[path], new[path]
        content = o.hash != n.hash or o.link_target != n.link_target or o.kind != n.kind
        changes.append(Change("modified" if content else "metadata", path, details=details))

    for change in changes:
        before = old.get(change.old_path or change.path)
        classify(change, before, new.get(change.path), critical_patterns)
    return sorted(changes, key=lambda c: (c.rank, c.path))
