import shutil
import uuid
from pathlib import Path

from app.core.util import sha256_file
from app.services.ioc_engine import IocEngine


def _workspace_tmp(name: str) -> Path:
    path = Path("C:/Projects/ZMFF/.tmp/tests") / f"{name}_{uuid.uuid4().hex}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_match_paths_supports_sha256_indicator():
    tmp = _workspace_tmp("ioc_sha256")
    sample = tmp / "renamed_sample.bin"
    sample.write_text("marker payload", encoding="utf-8")
    digest = sha256_file(sample)

    engine = IocEngine(
        {
            "file_iocs": [
                {
                    "sample_id": "SIM-TEST-001",
                    "sha256": digest,
                    "type": "hash_artifact",
                }
            ]
        }
    )

    hits = engine.match_paths(sample, sha256=digest)
    assert len(hits) == 1
    assert "sha256" in hits[0]["evidence"]["matched_on"]


def test_match_paths_supports_content_contains_indicator():
    tmp = _workspace_tmp("ioc_content")
    sample = tmp / "moved_payload.txt"
    sample.write_text("hello ZMFF_UNIQUE_CONTENT_MARKER_123", encoding="utf-8")

    engine = IocEngine(
        {
            "file_iocs": [
                {
                    "sample_id": "SIM-TEST-002",
                    "content_contains": "ZMFF_UNIQUE_CONTENT_MARKER_123",
                    "type": "content_artifact",
                }
            ]
        }
    )

    hits = engine.match_paths(sample)
    assert len(hits) == 1
    assert "content_contains" in hits[0]["evidence"]["matched_on"]


def test_match_paths_keeps_legacy_path_matching_with_filename_fallback():
    sample = Path("C:/tmp/any/location/sim_static_001.txt")
    engine = IocEngine(
        {
            "file_iocs": [
                {
                    "sample_id": "SIM-STATIC-001",
                    "path_contains": "samples\\static_sample\\sim_static_001.txt",
                    "type": "static_sample_file",
                }
            ]
        }
    )

    hits = engine.match_paths(sample)
    assert len(hits) == 1
    assert "path" in hits[0]["evidence"]["matched_on"]
