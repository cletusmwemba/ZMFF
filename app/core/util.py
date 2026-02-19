from __future__ import annotations
from pathlib import Path
import hashlib
import platform

def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()

def is_windows() -> bool:
    return platform.system().lower().startswith("win")
