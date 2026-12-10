"""Command-line interface.

    fim init /etc /home /var/www      record the baseline
    fim check                         compare the files against it
    fim update                        accept the current state as the new baseline
    fim watch --interval 60           keep checking, report new changes as they happen
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from datetime import datetime

from .baseline import BaselineError, TamperedBaselineError, load_key
from .compare import compare
from .monitor import create_baseline, run_check, update_baseline
from .report import alert_lines, display_path, render_json, render_text
from .rules import SEVERITIES
from .scanner import scan

DEFAULT_DB = "fim-baseline.json"
EXIT_OK, EXIT_CHANGES, EXIT_ERROR, EXIT_TAMPERED = 0, 1, 2, 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fim", description="File integrity monitor: detect unauthorised changes to files.")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=DEFAULT_DB,
                        help=f"baseline file (default: {DEFAULT_DB})")
    common.add_argument("--key-file", help="file containing the secret key used to sign the "
                                           "baseline (default: the FIM_KEY environment variable)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", parents=[common], help="scan folders and record the baseline")
    p.add_argument("paths", nargs="+", help="files or folders to monitor")
    p.add_argument("-e", "--exclude", action="append", default=[], metavar="PATTERN",
                   help="skip matching paths, e.g. '*.log' or '*/cache/*' (repeatable)")
    p.add_argument("--no-default-excludes", action="store_true",
                   help="don't skip editor swap files, .git and __pycache__ folders")
    p.add_argument("--critical", action="append", default=[], metavar="PATTERN",
                   help="treat any change to matching paths as critical (repeatable)")
    p.add_argument("--algorithm", default="sha256", choices=["sha256", "sha512", "blake2b", "sha3_256"])
    p.add_argument("--force", action="store_true", help="overwrite an existing baseline")

    p = sub.add_parser("check", parents=[common], help="compare files against the baseline")
    p.add_argument("--quick", action="store_true",
                   help="don't re-hash files whose size and modification time are unchanged "
                        "(faster, but misses timestamp-faking attackers)")
    p.add_argument("-f", "--format", choices=["text", "json"], default="text")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="only show changes at this severity or above")
    p.add_argument("--fail-on", choices=SEVERITIES, default="low",
                   help="exit with status 1 if a change at this severity or above is found (default: low)")
    p.add_argument("--log", metavar="FILE", help="also append each change as a JSON line to FILE")
    p.add_argument("--no-color", action="store_true")

    p = sub.add_parser("update", parents=[common],
                       help="accept the current files as the new baseline (after reviewing changes!)")
    p.add_argument("--path", action="append", default=[],
                   help="only accept changes under this path (repeatable)")
    p.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")

    p = sub.add_parser("watch", parents=[common], help="check repeatedly and report new changes")
    p.add_argument("--interval", type=float, default=60, help="seconds between checks (default: 60)")
    p.add_argument("--quick", action="store_true", help="see 'check --quick'")
    p.add_argument("--log", metavar="FILE", help="append each new change as a JSON line to FILE")
    p.add_argument("--no-color", action="store_true")
    return parser


def _append_log(path: str, changes) -> None:
    if changes:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(alert_lines(changes)) + "\n")


def cmd_init(args, key) -> int:
    if os.path.exists(args.db) and not args.force:
        print(f"error: {args.db} already exists. Use 'fim update' to accept changes, or --force "
              "to replace it.", file=sys.stderr)
        return EXIT_ERROR
    baseline, result = create_baseline(
        args.paths, args.db, key, excludes=args.exclude,
        use_default_excludes=not args.no_default_excludes, algorithm=args.algorithm,
        critical_patterns=args.critical)
    print(f"Baseline saved to {args.db}: {len(baseline.files):,} files from {', '.join(baseline.roots)}")
    if result.errors:
        print(f"Warning: {len(result.errors)} path(s) couldn't be read:", file=sys.stderr)
        for error in result.errors[:10]:
            print(f"  {error}", file=sys.stderr)
    if key:
        print("The baseline is signed. Keep the key somewhere the monitored machine can't reach.")
    else:
        print("Note: the baseline is NOT signed, so an attacker could edit it to hide changes.\n"
              "      Set FIM_KEY (or use --key-file) to sign it.")
    return EXIT_OK


def cmd_check(args, key) -> int:
    result = run_check(args.db, key, quick=args.quick)
    if args.log:
        _append_log(args.log, result.changes)
    all_changes = result.changes
    cutoff = SEVERITIES.index(args.min_severity)
    result.changes = [c for c in all_changes if c.rank <= cutoff]
    if args.format == "json":
        print(render_json(result))
    else:
        print(render_text(result, color=sys.stdout.isatty() and not args.no_color))
    limit = SEVERITIES.index(args.fail_on)
    return EXIT_CHANGES if any(c.rank <= limit for c in all_changes) else EXIT_OK


def cmd_update(args, key) -> int:
    def confirm(changes) -> bool:
        print(f"{len(changes)} change(s) will be accepted into the baseline:")
        for change in changes[:30]:
            print(f"  [{change.severity}] {change.kind:<9} {change.path}")
        if len(changes) > 30:
            print(f"  ... and {len(changes) - 30} more")
        if args.yes:
            return True
        if not sys.stdin.isatty():
            print("Not running interactively: re-run with --yes to confirm.", file=sys.stderr)
            return False
        return input("Accept these changes? [y/N] ").strip().lower() in ("y", "yes")

    changes, saved = update_baseline(args.db, key, only=args.path or None, confirm=confirm)
    if not changes:
        print("Nothing to update: the files match the baseline.")
    elif saved:
        print(f"Baseline updated ({len(changes)} change(s) accepted).")
    else:
        print("Baseline left unchanged.")
    return EXIT_OK


def cmd_watch(args, key, max_rounds: int | None = None) -> int:
    first = run_check(args.db, key, quick=args.quick)
    baseline = first.baseline
    color = sys.stdout.isatty() and not args.no_color
    print(f"Watching {', '.join(baseline.roots)} every {args.interval:g}s "
          f"({first.files_scanned:,} files). Press Ctrl+C to stop.\n", flush=True)
    known: dict[tuple, object] = {}
    rounds = 0
    try:
        changes = first.changes
        while True:
            current = {(c.kind, c.path, tuple(c.details)): c for c in changes}
            new = [c for k, c in current.items() if k not in known]
            for change in new:
                stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                severity = change.severity.upper()
                if color:
                    from .report import RESET, STYLES
                    severity = f"{STYLES[change.severity]}{severity}{RESET}"
                why = f" - {change.findings[0]}" if change.findings else ""
                print(f"{stamp}  {severity:<8} {change.kind:<9} "
                      f"{display_path(change.path, baseline.roots)}{why}", flush=True)
            if args.log:
                _append_log(args.log, new)
            known = current  # a change that is undone and happens again is reported again
            rounds += 1
            if max_rounds is not None and rounds >= max_rounds:
                return EXIT_OK
            time.sleep(args.interval)
            result = scan(baseline.roots, baseline.excludes, baseline.algorithm,
                          previous=baseline.files if args.quick else None,
                          skip_paths=[args.db, args.db + ".tmp"])
            changes = compare(baseline.files, result.records, baseline.algorithm,
                              baseline.critical_patterns)
    except KeyboardInterrupt:
        print("\nStopped.")
        return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        key = load_key(args.key_file)
        handler = {"init": cmd_init, "check": cmd_check, "update": cmd_update, "watch": cmd_watch}
        return handler[args.command](args, key)
    except TamperedBaselineError as exc:
        print(f"ALERT: BASELINE INTEGRITY FAILURE - {exc}\n"
              "Do not trust any results until you know why. Restore the baseline from a "
              "trusted copy.", file=sys.stderr)
        return EXIT_TAMPERED
    except (BaselineError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
