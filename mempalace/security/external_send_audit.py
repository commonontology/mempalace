"""Redacted audit logging for external sends and policy denials."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

SCHEMA_VERSION = 1
AUDIT_DIR = Path.home() / ".mempalace" / "audit"
EXTERNAL_SEND_LOG = AUDIT_DIR / "external_send.jsonl"
POLICY_DENIAL_LOG = AUDIT_DIR / "policy_denied.jsonl"
MAX_LOG_BYTES = 10 * 1024 * 1024
MAX_LOG_AGE_SECONDS = 30 * 24 * 60 * 60
ROTATED_FILES_TO_KEEP = 6

_WINDOWS_ABS_PATH = re.compile(r"\b[A-Za-z]:\\[^\s\"']+")
_POSIX_ABS_PATH = re.compile(r"(?<![\w.-])/(?:Users|home|var|tmp|private|mnt)/[^\s\"']+")
_TOKENISH = re.compile(r"(?i)(api[_-]?key|token|authorization|bearer)\s*[:=]\s*[^\s,;]+")


def audit_external_send(
    *,
    client_id: str = "unknown",
    profile: str = "unknown",
    operation: str,
    destination_kind: str,
    destination_host: str,
    provider: Optional[str] = None,
    consent_source: Optional[str] = None,
    payload: Any = None,
    result: str = "sent",
    error: Optional[str] = None,
    log_path: Optional[os.PathLike[str] | str] = None,
) -> dict[str, Any]:
    payload_bytes, payload_hash = _payload_metadata(payload)
    entry: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "client_id": client_id,
        "profile": profile,
        "operation": operation,
        "destination_kind": destination_kind,
        "destination_host": _redact_destination(destination_host),
        "provider": provider if isinstance(provider, str) or provider is None else str(provider),
        "consent_source": (
            consent_source
            if isinstance(consent_source, str) or consent_source is None
            else str(consent_source)
        ),
        "payload_bytes": payload_bytes,
        "payload_sha256": payload_hash,
        "payload_excerpt": None,
        "redaction": "no verbatim payload logged",
        "result": result,
    }
    if error:
        entry["error"] = _scrub_error(error)
    _append_jsonl(Path(log_path) if log_path else EXTERNAL_SEND_LOG, entry)
    return entry


def audit_policy_denial(
    *,
    client_id: str,
    profile: str,
    tool: str,
    required_capability: str,
    reason: str,
    log_path: Optional[os.PathLike[str] | str] = None,
) -> dict[str, Any]:
    entry = {
        "schema_version": SCHEMA_VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "client_id": client_id,
        "profile": profile,
        "tool": tool,
        "required_capability": required_capability,
        "result": "denied",
        "reason": _scrub_error(reason),
        "redaction": "no tool arguments or private payload logged",
    }
    _append_jsonl(Path(log_path) if log_path else POLICY_DENIAL_LOG, entry)
    return entry


def host_from_url(url: Optional[str]) -> str:
    if not url or not isinstance(url, str):
        return "unknown"
    parsed = urlparse(url)
    if parsed.hostname:
        return parsed.hostname
    return "unknown"


def _payload_metadata(payload: Any) -> tuple[int, str]:
    if payload is None:
        data = b""
    elif isinstance(payload, bytes):
        data = payload
    elif isinstance(payload, str):
        data = payload.encode("utf-8", errors="replace")
    else:
        data = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
    return len(data), hashlib.sha256(data).hexdigest()


def _append_jsonl(path: Path, entry: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    _chmod_best_effort(path.parent, 0o700)
    _rotate_if_needed(path)
    fd = os.open(str(path), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
    _chmod_best_effort(path, 0o600)


def _rotate_if_needed(path: Path) -> None:
    try:
        stat = path.stat()
    except OSError:
        return
    too_large = stat.st_size >= MAX_LOG_BYTES
    too_old = (time.time() - stat.st_mtime) >= MAX_LOG_AGE_SECONDS
    if not too_large and not too_old:
        return
    oldest = path.with_name(f"{path.name}.{ROTATED_FILES_TO_KEEP}")
    if oldest.exists():
        oldest.unlink()
    for index in range(ROTATED_FILES_TO_KEEP - 1, 0, -1):
        src = path.with_name(f"{path.name}.{index}")
        dst = path.with_name(f"{path.name}.{index + 1}")
        if src.exists():
            src.replace(dst)
    path.replace(path.with_name(f"{path.name}.1"))


def _redact_destination(destination: str) -> str:
    parsed = urlparse(destination)
    if parsed.hostname:
        return parsed.hostname
    if "@" in destination:
        return destination.rsplit("@", 1)[-1]
    return destination


def _scrub_error(value: str) -> str:
    scrubbed = _TOKENISH.sub(r"\1=[REDACTED]", value)
    scrubbed = _WINDOWS_ABS_PATH.sub("[REDACTED_PATH]", scrubbed)
    scrubbed = _POSIX_ABS_PATH.sub("[REDACTED_PATH]", scrubbed)
    return scrubbed[:500]


def _chmod_best_effort(path: Path, mode: int) -> None:
    try:
        path.chmod(mode)
    except (OSError, NotImplementedError):
        pass
