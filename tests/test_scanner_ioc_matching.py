import shutil
import uuid
from pathlib import Path

from app.core.util import sha256_file
from app.services.db import JsonDB
from app.services.scanner import StaticScanner


def _workspace_tmp(name: str) -> Path:
    path = Path("C:/Projects/ZMFF/.tmp/tests") / f"{name}_{uuid.uuid4().hex}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_static_scanner_matches_ioc_by_sha256_and_content_for_moved_file():
    root = _workspace_tmp("scanner_ioc_hash_content")
    db = JsonDB(root / "db")
    db.ensure_initialized()

    scan_dir = root / "incoming"
    scan_dir.mkdir(parents=True, exist_ok=True)
    moved_file = scan_dir / "renamed_evidence.txt"
    moved_file.write_text("safe payload ZMFF_SCANNER_MARKER_456", encoding="utf-8")
    digest = sha256_file(moved_file)

    iocs = db.read("iocs.json")
    iocs["file_iocs"] = [
        {
            "sample_id": "SIM-LOCAL-001",
            "path_contains": "samples\\static_sample\\original_name.txt",
            "sha256": digest,
            "content_contains": "ZMFF_SCANNER_MARKER_456",
            "type": "training_artifact",
        }
    ]
    db.write("iocs.json", iocs)

    scanner = StaticScanner(db)
    result = scanner.scan(scan_dir)

    assert result["stats"]["scanned_files"] == 1
    assert result["stats"]["ioc_hits"] == 1
