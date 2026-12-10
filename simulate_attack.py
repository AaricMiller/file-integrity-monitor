"""Simulate an intrusion on a fake Linux system and watch FIM catch it.

    python demo/simulate_attack.py            # runs in a temporary folder
    python demo/simulate_attack.py --keep     # leave the folder behind to explore

Nothing outside the temporary folder is touched. The "malicious" files are
harmless placeholders: they only look like what an attacker would leave.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fim.cli import main as fim  # noqa: E402

FAKE_SYSTEM = {
    "etc/passwd": ("root:x:0:0:root:/root:/bin/bash\n"
                   "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
                   "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n", 0o644),
    "etc/shadow": ("root:$y$j9T$placeholder:19800:0:99999:7:::\n", 0o640),
    "etc/sudoers": ("root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n", 0o440),
    "etc/ssh/sshd_config": ("PermitRootLogin no\nPasswordAuthentication no\n", 0o644),
    "etc/crontab": ("17 * * * * root cd / && run-parts --report /etc/cron.hourly\n", 0o644),
    "etc/hosts": ("127.0.0.1 localhost\n", 0o644),
    "home/alice/.bashrc": ("export PATH=$HOME/bin:$PATH\nalias ll='ls -l'\n", 0o644),
    "home/alice/.ssh/authorized_keys": ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAlice alice@laptop\n", 0o600),
    "usr/bin/backup-tool": ("#!/bin/sh\necho 'backing up...'\n", 0o755),
    "usr/bin/ls": ("\x7fELF placeholder for the real ls binary\n", 0o755),
    "var/www/html/index.html": ("<h1>Welcome to Example Shop</h1>\n", 0o644),
    "var/www/html/uploads/cat.jpg": ("placeholder image\n", 0o644),
    "var/log/auth.log": ("Mar 14 02:14:03 web01 sshd[1]: Failed password for root from 203.0.113.45\n", 0o640),
    "opt/shop/config.yml": ("database: shop\nuser: shop_app\n", 0o640),
}


def step(text: str) -> None:
    print(f"\n\033[1m▶ {text}\033[0m" if sys.stdout.isatty() else f"\n> {text}")


def build_system(root: Path) -> None:
    for rel, (content, mode) in FAKE_SYSTEM.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        os.chmod(path, mode)


def attack(root: Path) -> None:
    """What an attacker might do after breaking in, step by step."""
    def append(rel: str, text: str) -> None:
        with open(root / rel, "a") as handle:
            handle.write(text)

    # Persistence: add their own SSH key so they can come back any time.
    append("home/alice/.ssh/authorized_keys",
           "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEvil attacker@203.0.113.45\n")
    # Backdoor account with user ID 0 - a second "root".
    append("etc/passwd", "sysadm:x:0:0::/root:/bin/bash\n")
    # Weaken SSH so they can log in as root with a password.
    (root / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\nPasswordAuthentication yes\n")
    # A cron job that re-downloads their tools every 5 minutes (placeholder).
    (root / "etc/cron.d").mkdir(exist_ok=True)
    (root / "etc/cron.d/sys-update").write_text(
        "# simulated malicious cron job\n*/5 * * * * root /tmp/.cache/update.sh\n")
    # A web shell disguised as an upload (placeholder, does nothing).
    (root / "var/www/html/uploads/avatar.php").write_text("<?php /* simulated web shell */ ?>\n")
    # Privilege escalation: setuid on a binary means it always runs as its owner.
    os.chmod(root / "usr/bin/backup-tool", 0o4755)
    # Trojan a system binary, then reset its timestamp so `ls -l` looks normal.
    ls = root / "usr/bin/ls"
    before = ls.stat()
    ls.write_text("\x7fELF placeholder for a TROJANED ls binary\n")
    os.utime(ls, ns=(before.st_atime_ns, before.st_mtime_ns))
    # Make a config file world-writable.
    os.chmod(root / "opt/shop/config.yml", 0o666)
    # Cover their tracks.
    (root / "var/log/auth.log").unlink()
    # ...and one legitimate change, for contrast: a developer updates the home page.
    (root / "var/www/html/index.html").write_text("<h1>Welcome to Example Shop - Winter Sale!</h1>\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--keep", action="store_true", help="don't delete the demo folder")
    args = parser.parse_args()

    workdir = Path(tempfile.mkdtemp(prefix="fim-demo-"))
    root = workdir / "server"
    db = str(workdir / "baseline.json")
    os.environ["FIM_KEY"] = "demo-secret-key"  # in real use, keep this off the server
    try:
        step("1. Building a fake server and recording a signed baseline")
        build_system(root)
        fim(["init", str(root), "--db", db])

        step("2. Checking straight away: nothing has changed yet")
        fim(["check", "--db", db, "--min-severity", "critical"])

        step("3. An attacker breaks in and gets to work...")
        attack(root)
        print("   (adds an SSH key, creates a backdoor account, weakens SSH, plants a cron job "
              "and a web shell,\n    sets a setuid bit, trojans /usr/bin/ls and fakes its timestamp, "
              "deletes a log file)")

        step("4. Running the integrity check")
        code = fim(["check", "--db", db])
        print(f"   exit code {code} (1 = changes found)")

        step("5. The attacker edits the baseline to hide their SSH key")
        text = Path(db).read_text()
        current = (root / "home/alice/.ssh/authorized_keys").read_bytes()
        new_hash = hashlib.sha256(current).hexdigest()
        key_path = (root / "home/alice/.ssh/authorized_keys").as_posix()
        data = json.loads(text)
        data["files"][key_path]["hash"] = new_hash
        data["files"][key_path]["size"] = len(current)
        Path(db).write_text(json.dumps(data, indent=1))
        code = fim(["check", "--db", db])
        print(f"   exit code {code} (3 = baseline tampered with)")
    finally:
        if args.keep:
            print(f"\nDemo files kept in {workdir}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
