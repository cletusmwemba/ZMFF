import shutil
import uuid
from pathlib import Path

from app.core.util import sha256_file
from app.services.db import JsonDB
from app.services.scanner import ScanCancelledError, StaticScanner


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


def test_static_scanner_accepts_single_file_target_without_known_extension():
    root = _workspace_tmp("scanner_single_file")
    db = JsonDB(root / "db")
    db.ensure_initialized()

    sample = root / "incoming" / "specimen"
    sample.parent.mkdir(parents=True, exist_ok=True)
    sample.write_text("WanaCrypt0r @WanaDecryptor@.exe", encoding="utf-8")

    rules = db.read("yara_rules.json")
    rules["rules"] = [
        {
            "rule_id": "YARA-PUBLIC-WANNACRY-001",
            "name": "ZMFF_WANNACRY_PUBLIC_INDICATORS",
            "severity": "high",
            "strict": False,
            "yara_source": (
                "rule ZMFF_WANNACRY_PUBLIC_INDICATORS\n"
                "{\n"
                "  meta:\n"
                "    malware_type = \"ransomware\"\n"
                "    family_label = \"WANNACRY\"\n"
                "  strings:\n"
                "    $a = \"WanaCrypt0r\" ascii nocase\n"
                "    $b = \"@WanaDecryptor@.exe\" ascii nocase\n"
                "  condition:\n"
                "    all of them\n"
                "}"
            ),
        }
    ]
    db.write("yara_rules.json", rules)

    profiles = db.read("malware_profiles.json")
    profiles["profiles"] = [
        {
            "name": "WannaCry Ransomware",
            "classification": "ransomware",
            "family_label": "WANNACRY",
        }
    ]
    db.write("malware_profiles.json", profiles)

    scanner = StaticScanner(db)
    result = scanner.scan(sample)

    assert result["stats"]["scanned_files"] == 1
    assert result["stats"]["yara_hits"] == 1
    classification = result["findings"][0]["evidence"]["classification"]
    assert classification["malware_type"] == "ransomware"
    assert classification["family_label"] == "WANNACRY"


def test_static_scanner_supports_operator_cancellation():
    root = _workspace_tmp("scanner_cancel")
    db = JsonDB(root / "db")
    db.ensure_initialized()

    scan_dir = root / "incoming"
    scan_dir.mkdir(parents=True, exist_ok=True)
    sample = scan_dir / "candidate.bin"
    sample.write_text("harmless content", encoding="utf-8")

    scanner = StaticScanner(db)

    try:
        scanner.scan_with_progress(scan_dir, should_stop=lambda: True)
    except ScanCancelledError as ex:
        assert "canceled" in str(ex).lower()
    else:
        raise AssertionError("Expected scan cancellation to raise ScanCancelledError")
