# 🔍 File Integrity Monitor

![Tests](https://github.com/YOUR-USERNAME/file-integrity-monitor/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A file integrity monitor (FIM) that records a cryptographic fingerprint of your files, then tells you exactly what changed: content, permissions or ownership. It also tells you **why each change matters**. A new SSH key or a setuid bit is rated critical, and an updated web page is not. Every finding is mapped to MITRE ATT&CK.

It's a small version of tools like Tripwire, AIDE, OSSEC and Wazuh's syscheck. File integrity monitoring is required by compliance standards such as PCI DSS (requirement 11.5).

## See it catch an intrusion

```bash
python demo/simulate_attack.py
```

The demo builds a fake Linux server in a temporary folder, records a signed baseline, then plays the attacker:

```
  ⚠ 10 changes   3 critical · 6 high · 1 medium · 0 low
    5 modified · 2 metadata · 2 added · 1 removed

  [CRITICAL] MODIFIED  etc/passwd
             ▸ User account database (T1136.001 Create Account: Local Account)
               content changed (sha256 a3d6180e8329… → 051319555cef…)
               size 131 → 161 bytes

  [CRITICAL] MODIFIED  home/alice/.ssh/authorized_keys
             ▸ SSH authorized keys (T1098.004 Account Manipulation: SSH Authorized Keys)
               content changed (sha256 c558c6731b6a… → ff035c04685e…)

  [CRITICAL] METADATA  usr/bin/backup-tool
             ▸ setuid/setgid bit set: anyone who runs this file gets its owner's
               privileges (T1548.001 Abuse Elevation Control Mechanism: Setuid and Setgid)
               permissions -rwxr-xr-x → -rwsr-xr-x

  [HIGH]     MODIFIED  usr/bin/ls
             ▸ System binary or library (T1554 Compromise Host Software Binary)
             ▸ content changed but the modification time did not: the timestamp was
               probably reset to hide the edit (T1070.006 Indicator Removal: Timestomp)

  [HIGH]     ADDED     var/www/html/uploads/avatar.php
             ▸ new server-side script: possible web shell (T1505.003 Server Software Component: Web Shell)

  [HIGH]     REMOVED   var/log/auth.log
             ▸ log file deleted: possible removal of evidence (T1070.002 Indicator Removal: ...)
  ...
  [MEDIUM]   MODIFIED  var/www/html/index.html        ← the one legitimate change
```

It catches all 9 attacker actions, and rates the legitimate change lowest. Then the attacker edits the baseline to hide their SSH key, and the check refuses to run:

```
ALERT: BASELINE INTEGRITY FAILURE - the signature on baseline.json does not match.
```

## Usage

```bash
export FIM_KEY="a long random secret"        # signs the baseline (recommended)

fim init /etc /home /usr/bin /var/www        # record the "known good" state
fim check                                    # what changed since then?
fim update --path /var/www                   # accept a deploy you've reviewed
fim watch --interval 60 --log alerts.jsonl   # keep watching, log new changes
```

No dependencies: only the Python standard library. Run `pip install .` to get the `fim` command, or use `python -m fim` without installing.

| Command | What it does |
|---|---|
| `init PATHS` | Scans and saves the baseline. `--exclude '*.log'` skips files, `--critical '*/settings.py'` adds your own critical files, `--algorithm sha512` picks the hash. Refuses to overwrite an existing baseline without `--force`. |
| `check` | Compares the files with the baseline. `--format json`, `--min-severity high`, `--log FILE`, `--quick`. |
| `update` | Accepts the current state as the new baseline, after showing you what will change and asking for confirmation. `--path` limits it to specific folders. |
| `watch` | Checks every `--interval` seconds and prints each change once, as it appears. |

**Exit codes**, so it can run from cron or CI: `0` = no changes, `1` = changes at or above `--fail-on` (default `low`), `2` = error, `3` = **the baseline has been tampered with**.

```bash
# cron: check every hour and email only when something high or critical changes
0 * * * * fim check --db /root/fim.json --fail-on high > /tmp/fim.txt || mail -s "FIM alert" you@example.com < /tmp/fim.txt
```

## How it rates changes

Every change starts with a base severity (added = low, modified/removed/permissions = medium). Rules then raise it based on **where** the file is and **what** happened to it:

| Finding | Severity | MITRE ATT&CK |
|---|---|---|
| `/etc/passwd`, `shadow`, `group` changed | 🔴 Critical | T1136.001 Create Account |
| `/etc/sudoers`, `sudoers.d/*` changed | 🔴 Critical | T1548.003 Sudo |
| `~/.ssh/authorized_keys` changed | 🔴 Critical | T1098.004 SSH Authorized Keys |
| PAM modules, `/etc/ld.so.preload` changed | 🔴 Critical | T1556.003, T1574.006 |
| **setuid/setgid bit added** | 🔴 Critical | T1548.001 Setuid and Setgid |
| `sshd_config`, cron jobs, systemd services, shell startup files | 🟠 High | T1556, T1053.003, T1543.002, T1546.004 |
| System binaries and libraries (`*/bin/*`, `*.so`) | 🟠 High | T1554 Compromise Host Software Binary |
| New `.php` / `.jsp` / `.aspx` file (possible web shell) | 🟠 High | T1505.003 Web Shell |
| Content changed but modification time didn't (timestomping) | 🟠 High | T1070.006 Timestomp |
| Log file deleted | 🟠 High | T1070.002 Clear Linux System Logs |
| File becomes world-writable | 🟠 High | T1222.002 Permissions Modification |
| New executable file | 🟡 Medium | |

Removed-then-added files with identical hashes are reported as **moved**, not as two separate changes.

## Design decisions

**Why hash every file, every time?** Checking the modification time is much faster, and `--quick` does exactly that. But attackers routinely reset timestamps to make changes invisible: `touch -r /bin/cat /bin/ls` takes one second. A full hash can't be fooled that way. The demo trojans `ls` and fakes its timestamp, and there's a test proving that full scans catch it and quick scans don't. Quick mode is a deliberate, documented trade-off.

**Why sign the baseline?** An attacker with root can edit any file, including the baseline, and then every check would come back clean. The baseline is signed with HMAC-SHA256 using a key that never sits next to it. Changing a single byte, or deleting the signature, makes the check fail loudly with exit code 3. For real deployments, also keep a copy of the baseline off the server (read-only media, or a separate machine).

**Other details:**
- Symlinks are recorded, never followed, so a planted link can't make the scanner read files outside the monitored folders.
- Files are hashed in 1 MB chunks, so huge files don't fill up memory.
- The baseline is written atomically (to a temp file, then renamed), with `0600` permissions.
- `fim init` won't silently overwrite an existing baseline, since resetting it is exactly what an attacker would want.
- `--log` writes JSON lines, the format log collectors like Filebeat, Splunk and Wazuh ingest directly.

## Running the tests

```bash
python -m unittest -v
```

53 tests cover hashing, excludes, symlinks, signing and every way of tampering with the baseline, each risk rule (including changes that *shouldn't* escalate), the timestomping trade-off, every CLI command and exit code, and the full demo. GitHub Actions runs them on Python 3.9–3.13.

## Limitations

- It detects changes *after* they happen. Real-time tools use kernel events (inotify, auditd, eBPF) to see changes as they happen, and to record *which process* made them.
- A root-level attacker who also steals the signing key, or replaces the `fim` program itself, can defeat it. That's why serious deployments run the checker from read-only media or a separate machine.
- Directory permissions aren't tracked, only files and symlinks.
- The sensitive-path rules are Linux-focused.

**Ideas for extending it:** inotify-based real-time mode, directory tracking, Windows registry run keys, Slack/email alerts, a Wazuh-compatible output format.

## What I learned

- How attackers keep access to Linux systems (SSH keys, cron, setuid, web shells, backdoor accounts), and where that leaves traces
- Cryptographic hashes vs. HMACs, and why integrity data needs its own integrity protection
- The speed-vs-security trade-off of trusting file metadata
- MITRE ATT&CK persistence, privilege escalation and defense evasion techniques
- Writing safe file-handling code: atomic writes, not following symlinks, streaming large files

## License

[MIT](LICENSE)
