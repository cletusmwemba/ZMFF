import shutil
import uuid
from pathlib import Path

from app.services.db import JsonDB


def _workspace_tmp(name: str) -> Path:
    path = Path("C:/Projects/ZMFF/.tmp/tests") / f"{name}_{uuid.uuid4().hex}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_db_initialization_seeds_runtime_copy_from_bundled_database():
    root = _workspace_tmp("db_runtime_seed")
    db = JsonDB(root / "database")

    db.ensure_initialized()

    users = db.read("users.json")
    rules = db.read("yara_rules.json")
    config = db.read("config.json")

    assert users.get("users")
    assert rules.get("rules")
    assert config.get("project") == "ZMFF"
