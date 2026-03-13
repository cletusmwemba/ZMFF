from __future__ import annotations
from pathlib import Path
import hashlib
import platform
from typing import Optional

def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()

def make_candidate_id(path: str, sha256: Optional[str]) -> str:
    payload = f"{path.lower()}::{sha256 or ''}"
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()

def is_windows() -> bool:
    return platform.system().lower().startswith("win")
