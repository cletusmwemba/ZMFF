import shutil
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.services.discovery import should_include_file


def _workspace_tmp(name: str) -> Path:
    path = Path("C:/Projects/ZMFF/.tmp/tests") / f"{name}_{uuid.uuid4().hex}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_should_include_file_filters_by_extension():
    tmp_path = _workspace_tmp("discovery_ext")
    f = tmp_path / "a.txt"
    f.write_text("test", encoding="utf-8")
    now = datetime.now(timezone.utc)
    assert should_include_file(f, now=now, extensions={".exe"}, time_range_days=7) is False


def test_should_include_file_filters_by_time():
    tmp_path = _workspace_tmp("discovery_time")
    f = tmp_path / "a.exe"
    f.write_bytes(b"MZ")
    now = datetime.now(timezone.utc)
    assert should_include_file(f, now=now, extensions={".exe"}, time_range_days=7) is True

    old_now = now + timedelta(days=20)
    assert should_include_file(f, now=old_now, extensions={".exe"}, time_range_days=7) is False
