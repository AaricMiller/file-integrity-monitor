"""Walk directories and record a fingerprint of every file.

For each file we store its cryptographic hash (to detect content changes) and
its metadata: size, permissions, owner and modification time. Symlinks are
recorded with their target and never followed, so a link can't trick the
scanner into hashing files outside the monitored folders.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import stat
from dataclasses import dataclass, field
from typing import Iterable

DEFAULT_EXCLUDES = ["*.swp", "*.tmp", "*~", "*/.git/*", "*/__pycache__/*"]
CHUNK_SIZE = 1024 * 1024  # hash large files 1 MB at a time instead of loading them whole


@dataclass
class FileRecord:
    path: str
    kind: str  # "file" or "symlink"
    size: int
    mode: int  # permission bits, including setuid / setgid / sticky
    uid: int
    gid: int
    mtime_ns: int
    hash: str | None = None  # None for symlinks and unreadable files
    link_target: str | None = None
    error: str | None = None  # why the file couldn't be read, if it couldn't


@dataclass
class ScanResult:
    records: dict[str, FileRecord] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    skipped: int = 0  # excluded paths and special files (sockets, devices...)
    reused_hashes: int = 0  # files not re-hashed in quick mode


def normalize(path: str) -> str:
    """Absolute path with forward slashes, so patterns work the same everywhere."""
    return os.path.abspath(path).replace(os.sep, "/")


def is_excluded(path: str, patterns: Iterable[str]) -> bool:
    """True if a path matches a pattern, either in full or by its file name."""
    name = path.rstrip("/").rsplit("/", 1)[-1]
    return any(fnmatch.fnmatchcase(path, p) or fnmatch.fnmatchcase(name, p) for p in patterns)


def hash_file(path: str, algorithm: str = "sha256") -> str:
    digest = hashlib.new(algorithm)
    with open(path, "rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def make_record(path: str, algorithm: str = "sha256",
                previous: FileRecord | None = None) -> FileRecord | None:
    """Fingerprint one path. Returns None for things we don't track (devices, sockets...).

    If ``previous`` is given (quick mode) and the size and modification time are
    unchanged, its hash is reused instead of reading the file again. That's much
    faster, but an attacker who resets the modification time would get past it.
    """
    st = os.lstat(path)  # lstat: look at the link itself, don't follow it
    common = dict(path=normalize(path), size=st.st_size, mode=stat.S_IMODE(st.st_mode),
                  uid=st.st_uid, gid=st.st_gid, mtime_ns=st.st_mtime_ns)
    if stat.S_ISLNK(st.st_mode):
        return FileRecord(kind="symlink", link_target=os.readlink(path), **common)
    if not stat.S_ISREG(st.st_mode):
        return None

    record = FileRecord(kind="file", **common)
    if (previous is not None and previous.kind == "file" and previous.hash
            and previous.size == record.size and previous.mtime_ns == record.mtime_ns):
        record.hash = previous.hash
        return record
    try:
        record.hash = hash_file(path, algorithm)
    except OSError as exc:
        record.error = exc.strerror or str(exc)
    return record


def scan(roots: Iterable[str], excludes: Iterable[str] = (), algorithm: str = "sha256",
         previous: dict[str, FileRecord] | None = None,
         skip_paths: Iterable[str] = ()) -> ScanResult:
    """Fingerprint every file under the given roots."""
    excludes = list(excludes)
    skip = {normalize(p) for p in skip_paths}
    result = ScanResult()

    def visit(path: str) -> None:
        key = normalize(path)
        if key in skip or is_excluded(key, excludes):
            result.skipped += 1
            return
        old = previous.get(key) if previous else None
        try:
            record = make_record(path, algorithm, old)
        except OSError as exc:
            result.errors.append(f"{key}: {exc.strerror or exc}")
            return
        if record is None:
            result.skipped += 1
            return
        if old is not None and record.hash is old.hash and record.kind == "file":
            result.reused_hashes += 1
        result.records[key] = record

    def on_error(exc: OSError) -> None:
        result.errors.append(f"{normalize(exc.filename)}: {exc.strerror or exc}")

    for root in roots:
        if not os.path.lexists(root):
            result.errors.append(f"{normalize(root)}: does not exist")
            continue
        if not os.path.isdir(root) or os.path.islink(root):
            visit(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root, onerror=on_error):
            kept = []
            for d in sorted(dirnames):
                full = os.path.join(dirpath, d)
                if os.path.islink(full):
                    visit(full)  # record the link itself; os.walk won't descend into it
                elif is_excluded(normalize(full), excludes) or is_excluded(normalize(full) + "/", excludes):
                    result.skipped += 1
                else:
                    kept.append(d)
            dirnames[:] = kept
            for name in sorted(filenames):
                visit(os.path.join(dirpath, name))

    result.records = dict(sorted(result.records.items()))
    return result
