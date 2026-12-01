from __future__ import annotations

import hashlib
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

from .versioning import canonical_bytes


def text_key(text: str, answers: dict[str, str] | None = None) -> str:
    data = canonical_bytes({"text": text, "answers": answers}) if answers else text.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def record_response(
    directory: str | Path, text: str, result: dict, metadata: dict | None = None, *,
    answers: dict[str, str] | None = None,
) -> Path:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    key = text_key(text, answers)
    path = directory / f"{key[:16]}.json"
    payload = {"text_hash": key, "metadata": metadata or {}, "result": result}
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)
    return path


def load_recording(directory: str | Path, text: str, answers: dict[str, str] | None = None) -> dict | None:
    key = text_key(text, answers)
    path = Path(directory) / f"{key[:16]}.json"
    if not path.exists():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("text_hash") != key:
        raise ValueError("The recording does not match the input")
    return payload


def replay_response(directory: str | Path, text: str) -> dict | None:
    payload = load_recording(directory, text)
    return payload.get("result") if payload else None
