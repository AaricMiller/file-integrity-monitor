"""Save and load the baseline: the "known good" snapshot that scans are compared to.

An attacker who can change your files can probably change the baseline too,
and then every check would come back clean. To catch that, the baseline can be
signed with an HMAC (a keyed hash). Without the secret key nobody can produce a
valid signature, so any edit to the baseline is detected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
from dataclasses import asdict, dataclass, field
from datetime import datetime

from .scanner import FileRecord

FORMAT = "fim-baseline"
VERSION = 1


class BaselineError(Exception):
    """The baseline is missing or unreadable."""


class TamperedBaselineError(BaselineError):
    """The baseline's signature doesn't match: someone may have edited it."""


@dataclass
class Baseline:
    roots: list[str]
    excludes: list[str]
    algorithm: str = "sha256"
    critical_patterns: list[str] = field(default_factory=list)
    files: dict[str, FileRecord] = field(default_factory=dict)
    created: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))
    updated: str | None = None
    host: str = field(default_factory=socket.gethostname)
    signature_status: str = "unsigned"  # "verified", "unsigned" or "unverified" (signed, no key given)


def _canonical(data: dict) -> bytes:
    """A stable byte representation of everything except the signature itself."""
    body = {k: v for k, v in data.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(data: dict, key: bytes) -> str:
    return hmac.new(key, _canonical(data), hashlib.sha256).hexdigest()


def to_dict(baseline: Baseline) -> dict:
    return {
        "format": FORMAT, "version": VERSION,
        "created": baseline.created, "updated": baseline.updated, "host": baseline.host,
        "roots": baseline.roots, "excludes": baseline.excludes, "algorithm": baseline.algorithm,
        "critical_patterns": baseline.critical_patterns,
        "files": {path: asdict(rec) for path, rec in sorted(baseline.files.items())},
    }


def save(baseline: Baseline, path: str, key: bytes | None = None) -> None:
    data = to_dict(baseline)
    if key:
        data["signature"] = sign(data, key)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=1)
    try:
        os.chmod(tmp, 0o600)  # only the owner should be able to read or change it
    except OSError:
        pass
    os.replace(tmp, path)  # atomic: a crash can't leave a half-written baseline


def load(path: str, key: bytes | None = None) -> Baseline:
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        raise BaselineError(f"no baseline at {path} - create one with 'fim init <folders>'") from None
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"can't read baseline {path}: {exc}") from None
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise BaselineError(f"{path} is not a fim baseline")

    signature = data.get("signature")
    if signature and key:
        if not hmac.compare_digest(signature, sign(data, key)):
            raise TamperedBaselineError(
                f"the signature on {path} does not match. The baseline has been modified "
                "since it was signed, or the wrong key was used.")
        status = "verified"
    elif signature:
        status = "unverified"
    elif key:
        raise TamperedBaselineError(
            f"{path} is not signed, but a key was provided. If it was created with a key, "
            "the signature has been removed.")
    else:
        status = "unsigned"

    try:
        files = {p: FileRecord(**rec) for p, rec in data["files"].items()}
        return Baseline(
            roots=data["roots"], excludes=data["excludes"], algorithm=data["algorithm"],
            critical_patterns=data.get("critical_patterns", []), files=files,
            created=data["created"], updated=data.get("updated"), host=data.get("host", "?"),
            signature_status=status,
        )
    except (KeyError, TypeError) as exc:
        raise BaselineError(f"{path} is damaged: {exc}") from None


def load_key(key_file: str | None) -> bytes | None:
    """The signing key comes from --key-file, or else the FIM_KEY environment variable."""
    if key_file:
        with open(key_file, "rb") as handle:
            key = handle.read().strip()
        if not key:
            raise BaselineError(f"key file {key_file} is empty")
        return key
    env = os.environ.get("FIM_KEY")
    return env.encode("utf-8") if env else None
