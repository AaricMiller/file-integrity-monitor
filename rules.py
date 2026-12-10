"""Decide how serious a change is.

Changing a web page is routine. Changing /etc/sudoers or adding an SSH key is
how attackers keep access to a machine. These rules encode that knowledge, and
map each finding to the MITRE ATT&CK technique it is evidence of.
"""

from __future__ import annotations

import fnmatch
import stat
from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterable

from .scanner import FileRecord

if TYPE_CHECKING:
    from .compare import Change

SEVERITIES = ["critical", "high", "medium", "low"]

# How serious each kind of change is before any rule looks at it.
BASE_SEVERITY = {"added": "low", "removed": "medium", "modified": "medium",
                 "metadata": "medium", "moved": "low"}


@dataclass(frozen=True)
class PathRule:
    patterns: tuple[str, ...]
    severity: str
    label: str
    mitre: str


SENSITIVE_PATHS = [
    PathRule(("*/etc/passwd", "*/etc/shadow", "*/etc/group", "*/etc/gshadow"), "critical",
             "User account database", "T1136.001 Create Account: Local Account"),
    PathRule(("*/etc/sudoers", "*/etc/sudoers.d/*"), "critical",
             "Sudo permissions", "T1548.003 Abuse Elevation Control Mechanism: Sudo"),
    PathRule(("*/.ssh/authorized_keys", "*/.ssh/authorized_keys2"), "critical",
             "SSH authorized keys", "T1098.004 Account Manipulation: SSH Authorized Keys"),
    PathRule(("*/etc/pam.d/*", "*/lib/security/*", "*/lib/*/security/*"), "critical",
             "PAM authentication modules", "T1556.003 Modify Authentication Process: PAM"),
    PathRule(("*/etc/ld.so.preload",), "critical",
             "Dynamic linker preload", "T1574.006 Hijack Execution Flow: Dynamic Linker Hijacking"),
    PathRule(("*/etc/ssh/sshd_config", "*/etc/ssh/sshd_config.d/*"), "high",
             "SSH server configuration", "T1556 Modify Authentication Process"),
    PathRule(("*/etc/crontab", "*/etc/cron.d/*", "*/etc/cron.hourly/*", "*/etc/cron.daily/*",
              "*/etc/cron.weekly/*", "*/etc/cron.monthly/*", "*/var/spool/cron/*"), "high",
             "Scheduled task (cron)", "T1053.003 Scheduled Task/Job: Cron"),
    PathRule(("*/etc/systemd/system/*", "*/lib/systemd/system/*", "*/.config/systemd/user/*"), "high",
             "Systemd service", "T1543.002 Create or Modify System Process: Systemd Service"),
    PathRule(("*/.bashrc", "*/.bash_profile", "*/.profile", "*/.zshrc", "*/etc/profile",
              "*/etc/profile.d/*", "*/etc/bash.bashrc"), "high",
             "Shell startup file", "T1546.004 Event Triggered Execution: Unix Shell Configuration"),
    PathRule(("*/bin/*", "*/sbin/*", "*/lib/*.so", "*/lib/*.so.*"), "high",
             "System binary or library", "T1554 Compromise Host Software Binary"),
    PathRule(("*/etc/hosts", "*/etc/resolv.conf"), "medium",
             "Name resolution", "T1565.001 Data Manipulation: Stored Data Manipulation"),
]

WEB_SCRIPT_EXTENSIONS = (".php", ".phtml", ".php5", ".jsp", ".jspx", ".asp", ".aspx", ".cgi")
LOG_NAMES = ("wtmp", "btmp", "lastlog", "utmp", ".bash_history", ".zsh_history")


def rank(severity: str) -> int:
    return SEVERITIES.index(severity)


def _matches(path: str, patterns: Iterable[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, p) for p in patterns)


def _is_log(path: str) -> bool:
    name = path.rsplit("/", 1)[-1]
    return (name.endswith(".log") or ".log." in name or name in LOG_NAMES
            or "/var/log/" in path or "/logs/" in path)


def classify(change: Change, old: FileRecord | None, new: FileRecord | None,
             critical_patterns: Iterable[str] = ()) -> None:
    """Set change.severity and explain the reasons in change.findings."""
    severity = BASE_SEVERITY[change.kind]
    findings: list[str] = []

    def flag(level: str, reason: str) -> None:
        nonlocal severity
        findings.append(reason)
        if rank(level) < rank(severity):
            severity = level

    paths = [p for p in (change.path, change.old_path) if p]

    # 1. Where is it? Some files are far more sensitive than others.
    for rule in SENSITIVE_PATHS:
        if any(_matches(p, rule.patterns) for p in paths):
            flag(rule.severity, f"{rule.label} ({rule.mitre})")
    for pattern in critical_patterns:
        if any(_matches(p, [pattern]) for p in paths):
            flag("critical", f"Matches your critical pattern '{pattern}'")

    # 2. What happened to it?
    if new is not None and change.kind != "removed":
        old_mode = old.mode if old is not None and change.kind != "added" else 0
        gained = new.mode & ~old_mode
        if new.kind == "file" and gained & (stat.S_ISUID | stat.S_ISGID):
            flag("critical", "setuid/setgid bit set: anyone who runs this file gets its owner's "
                             "privileges (T1548.001 Abuse Elevation Control Mechanism: Setuid and Setgid)")
        if new.kind == "file" and gained & stat.S_IWOTH:
            flag("high", "now writable by every user on the system "
                         "(T1222.002 File and Directory Permissions Modification)")
        if change.kind == "added":
            if change.path.lower().endswith(WEB_SCRIPT_EXTENSIONS):
                flag("high", "new server-side script: possible web shell "
                             "(T1505.003 Server Software Component: Web Shell)")
            elif new.kind == "file" and new.mode & 0o111:
                flag("medium", "new executable file")
        if (change.kind == "modified" and old is not None and old.hash and new.hash
                and old.hash != new.hash and old.mtime_ns == new.mtime_ns):
            flag("high", "content changed but the modification time did not: the timestamp was "
                         "probably reset to hide the edit (T1070.006 Indicator Removal: Timestomp)")

    if change.kind == "removed" and _is_log(change.path):
        flag("high", "log file deleted: possible removal of evidence "
                     "(T1070.002 Indicator Removal: Clear Linux or Mac System Logs)")

    change.severity = severity
    change.findings = findings
