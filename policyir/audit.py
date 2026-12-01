from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from fcntl import LOCK_EX, LOCK_SH, flock


GENESIS_HASH = "0" * 64


def _event_hash(payload: dict) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _verify_chain(lines) -> str:
    previous_hash = GENESIS_HASH
    for number, line in enumerate(lines, start=1):
        try:
            payload = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"Invalid audit JSONL at line {number}") from exc
        if not isinstance(payload, dict) or payload.get("previous_hash") != previous_hash:
            raise ValueError(f"Invalid audit chain link at line {number}")
        stored_hash = payload.pop("hash", None)
        if stored_hash != _event_hash(payload):
            raise ValueError(f"Invalid audit hash at line {number}")
        previous_hash = stored_hash
    return previous_hash


def verify_audit_log(path: str | Path, expected_hash: str | None = None) -> str:
    with Path(path).open("r", encoding="utf-8") as handle:
        flock(handle, LOCK_SH)
        final_hash = _verify_chain(handle)
    if expected_hash is not None and final_hash != expected_hash:
        raise ValueError("The final hash does not match the reference hash")
    return final_hash


def append_event(path: str | Path, event: dict) -> dict:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("a+", encoding="utf-8") as handle:
        flock(handle, LOCK_EX)
        handle.seek(0)
        payload = {
            **event,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "previous_hash": _verify_chain(handle),
        }
        payload.pop("hash", None)
        payload["hash"] = _event_hash(payload)
        handle.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
    return payload
