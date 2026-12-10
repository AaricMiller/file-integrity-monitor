"""Render check results for people (text) and for other tools (JSON)."""

from __future__ import annotations

import json
import socket
import textwrap
from collections import Counter
from dataclasses import asdict
from datetime import datetime

from .compare import Change
from .monitor import CheckResult
from .rules import SEVERITIES

STYLES = {"critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[93m",
          "low": "\033[96m", "dim": "\033[2m", "bold": "\033[1m", "ok": "\033[92m"}
RESET = "\033[0m"
SIGNATURE_TEXT = {
    "verified": "signature verified ✓",
    "unsigned": "unsigned (set FIM_KEY to detect tampering with the baseline)",
    "unverified": "signed, but NOT verified (no key provided)",
}


def display_path(path: str, roots: list[str]) -> str:
    """Show paths relative to the monitored folder when there's only one."""
    if len(roots) == 1:
        root = roots[0].rstrip("/")
        if path.startswith(root + "/"):
            return path[len(root) + 1:]
    return path


def severity_counts(changes: list[Change]) -> dict[str, int]:
    counts = Counter(c.severity for c in changes)
    return {s: counts.get(s, 0) for s in SEVERITIES}


def render_text(result: CheckResult, color: bool = True) -> str:
    def c(text: str, style: str) -> str:
        return f"{STYLES[style]}{text}{RESET}" if color else text

    b = result.baseline
    rule = "═" * 72
    mode = "quick mode, unchanged files not re-hashed" if result.quick else f"full {b.algorithm} hash"
    out = [
        rule, c("  FILE INTEGRITY CHECK", "bold"), rule,
        f"  Baseline:    {result.baseline_path} (created {b.created.replace('T', ' ')}"
        + (f", updated {b.updated.replace('T', ' ')}" if b.updated else "") + f", host {b.host})",
        f"  Signature:   {SIGNATURE_TEXT[b.signature_status]}",
        f"  Monitoring:  {', '.join(b.roots)}",
        f"  Scanned:     {result.files_scanned:,} files in {result.seconds:.2f}s ({mode})",
    ]
    if result.errors:
        out.append(f"  Errors:      {len(result.errors)} path(s) couldn't be read")
    out.append("")

    if not result.changes:
        out += [c("  ✓ No changes since the baseline.", "ok"), "", rule]
        return "\n".join(out)

    counts = severity_counts(result.changes)
    kinds = Counter(ch.kind for ch in result.changes)
    out.append(c(f"  ⚠ {len(result.changes)} change{'s' if len(result.changes) != 1 else ''}", "bold")
               + "   " + " · ".join(c(f"{n} {s}", s) if n else f"{n} {s}" for s, n in counts.items()))
    out.append("    " + " · ".join(f"{n} {k}" for k, n in kinds.most_common()))
    out.append("")

    for ch in result.changes:
        tag = f"[{ch.severity.upper()}]".ljust(11)
        out.append(f"  {c(tag, ch.severity)}{ch.kind.upper():<10}{c(display_path(ch.path, b.roots), 'bold')}")
        for finding in ch.findings:
            out.extend(textwrap.wrap(finding, width=88, initial_indent=" " * 13 + "▸ ",
                                     subsequent_indent=" " * 15))
        for detail in ch.details:
            out.append(" " * 15 + c(display_path(detail, b.roots) if detail.startswith("moved")
                                    else detail, "dim"))
        out.append("")

    for error in result.errors[:10]:
        out.append(c(f"  ! {error}", "dim"))
    out.append(rule)
    return "\n".join(out)


def render_json(result: CheckResult) -> str:
    data = {
        "checked_at": result.checked_at,
        "baseline": {"path": result.baseline_path, "created": result.baseline.created,
                     "updated": result.baseline.updated, "host": result.baseline.host,
                     "signature": result.baseline.signature_status, "roots": result.baseline.roots},
        "files_scanned": result.files_scanned,
        "seconds": round(result.seconds, 3),
        "quick": result.quick,
        "severity_counts": severity_counts(result.changes),
        "changes": [asdict(c) for c in result.changes],
        "errors": result.errors,
    }
    return json.dumps(data, indent=2)


def alert_lines(changes: list[Change]) -> list[str]:
    """One JSON object per line: the format log collectors and SIEMs ingest easily."""
    now = datetime.now().astimezone().isoformat(timespec="seconds")
    host = socket.gethostname()
    return [json.dumps({"timestamp": now, "host": host, "source": "fim", **asdict(c)})
            for c in changes]
