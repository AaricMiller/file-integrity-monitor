"""High-level operations used by the CLI: create, check and update a baseline."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime

from .baseline import Baseline, BaselineError, load, save
from .compare import Change, compare
from .scanner import DEFAULT_EXCLUDES, normalize, scan


@dataclass
class CheckResult:
    baseline: Baseline
    baseline_path: str
    changes: list[Change]
    files_scanned: int
    errors: list[str] = field(default_factory=list)
    seconds: float = 0.0
    quick: bool = False
    checked_at: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))


def create_baseline(roots: list[str], db_path: str, key: bytes | None = None,
                    excludes: list[str] | None = None, use_default_excludes: bool = True,
                    algorithm: str = "sha256", critical_patterns: list[str] | None = None):
    all_excludes = (DEFAULT_EXCLUDES if use_default_excludes else []) + (excludes or [])
    result = scan(roots, all_excludes, algorithm, skip_paths=[db_path, db_path + ".tmp"])
    baseline = Baseline(roots=[normalize(r) for r in roots], excludes=all_excludes,
                        algorithm=algorithm, critical_patterns=critical_patterns or [],
                        files=result.records)
    save(baseline, db_path, key)
    return baseline, result


def run_check(db_path: str, key: bytes | None = None, quick: bool = False) -> CheckResult:
    baseline = load(db_path, key)
    started = time.perf_counter()
    result = scan(baseline.roots, baseline.excludes, baseline.algorithm,
                  previous=baseline.files if quick else None,
                  skip_paths=[db_path, db_path + ".tmp"])
    changes = compare(baseline.files, result.records, baseline.algorithm, baseline.critical_patterns)
    return CheckResult(baseline=baseline, baseline_path=db_path, changes=changes,
                       files_scanned=len(result.records), errors=result.errors,
                       seconds=time.perf_counter() - started, quick=quick)


def _under(path: str, prefixes: list[str]) -> bool:
    return any(path == p or path.startswith(p.rstrip("/") + "/") for p in prefixes)


def update_baseline(db_path: str, key: bytes | None = None,
                    only: list[str] | None = None, confirm=None) -> tuple[list[Change], bool]:
    """Accept the current state of the files as the new "known good".

    With ``only``, accept changes under those paths and keep the rest of the
    baseline as it was. ``confirm`` is called with the changes and must return
    True for anything to be saved.
    """
    baseline = load(db_path, key)
    if baseline.signature_status == "unverified":
        # Saving without the key would silently drop the signature.
        raise BaselineError("this baseline is signed: provide the key (FIM_KEY or --key-file) to update it")
    result = scan(baseline.roots, baseline.excludes, baseline.algorithm,
                  skip_paths=[db_path, db_path + ".tmp"])
    if only:
        prefixes = [normalize(p) for p in only]
        merged = {p: r for p, r in baseline.files.items() if not _under(p, prefixes)}
        merged.update({p: r for p, r in result.records.items() if _under(p, prefixes)})
        new_files = dict(sorted(merged.items()))
    else:
        new_files = result.records

    changes = compare(baseline.files, new_files, baseline.algorithm, baseline.critical_patterns)
    if not changes or (confirm is not None and not confirm(changes)):
        return changes, False
    baseline.files = new_files
    baseline.updated = datetime.now().isoformat(timespec="seconds")
    save(baseline, db_path, key)
    return changes, True
