import shutil
import uuid
from pathlib import Path

from app.core.paths import RUNTIME_HOME
from app.services.cases import CaseService


def _workspace_tmp(name: str) -> Path:
    path = Path("C:/Projects/ZMFF/.tmp/tests") / f"{name}_{uuid.uuid4().hex}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_create_case_writes_expected_bundle_files():
    root = _workspace_tmp("cases_bundle")
    service = CaseService(root / "cases")

    triage_report = {
        "summary": {"high_risk": 1, "scored_findings": 1},
        "persistence": {"run_keys": [], "scheduled_tasks": [], "services": []},
        "findings": [
            {
                "candidate": {
                    "id": "cand-1",
                    "path": "C:/evidence/sample.exe",
                    "sha256": "abc123",
                },
                "score": {"score": 85, "label": "High"},
            }
        ],
    }

    out = service.create_case(
        case_name="demo_case",
        examiner="analyst",
        scan_config={"mode": "full", "time_range_days": 30},
        triage_report=triage_report,
    )

    case_dir = Path(out["case_path"])
    assert case_dir.exists()
    assert (case_dir / "config.json").exists()
    assert (case_dir / "report.json").exists()
    assert (case_dir / "hashes.csv").exists()
    assert (case_dir / "persistence.json").exists()
    assert out["case_id"].startswith("CASE-")


def test_create_case_hashes_csv_contains_path_hash_and_score():
    root = _workspace_tmp("cases_hashes")
    service = CaseService(root / "cases")

    triage_report = {
        "summary": {"high_risk": 0, "scored_findings": 1},
        "persistence": {},
        "findings": [
            {
                "candidate": {
                    "id": "cand-2",
                    "path": "C:/samples/demo.ps1",
                    "sha256": "deadbeef",
                },
                "score": {"score": 40, "label": "Medium"},
            }
        ],
    }

    out = service.create_case(
        case_name="hash_case",
        examiner="analyst",
        scan_config={"mode": "quick"},
        triage_report=triage_report,
    )

    csv_text = Path(out["hashes_csv"]).read_text(encoding="utf-8")
    assert "path,sha256,score,label" in csv_text
    assert "C:/samples/demo.ps1,deadbeef,40,Medium" in csv_text


def test_list_cases_returns_summary_from_saved_report():
    root = _workspace_tmp("cases_list")
    service = CaseService(root / "cases")

    out = service.create_case(
        case_name="summary_case",
        examiner="examiner",
        scan_config={"mode": "quick"},
        triage_report={
            "summary": {"high_risk": 2, "scored_findings": 3},
            "persistence": {},
            "findings": [],
        },
    )

    listed = service.list_cases(limit=10)

    assert listed
    assert listed[0]["case_id"] == out["case_id"]
    assert listed[0]["summary"]["high_risk"] == 2
    assert listed[0]["summary"]["scored_findings"] == 3


def test_create_case_assigns_distinctive_incrementing_case_ids():
    root = _workspace_tmp("cases_sequence")
    service = CaseService(root / "cases")

    common_report = {
        "summary": {"high_risk": 0, "scored_findings": 0},
        "persistence": {},
        "findings": [],
    }

    first = service.create_case(
        case_name="alpha",
        examiner="examiner",
        scan_config={"mode": "quick"},
        triage_report=common_report,
    )
    second = service.create_case(
        case_name="beta",
        examiner="examiner",
        scan_config={"mode": "quick"},
        triage_report=common_report,
    )

    assert first["case_id"].startswith("CASE-")
    assert second["case_id"].startswith("CASE-")
    assert first["case_id"] != second["case_id"]
    assert first["case_id"].split("_", 1)[0].endswith("-001")
    assert second["case_id"].split("_", 1)[0].endswith("-002")


def test_delete_case_removes_case_directory():
    root = RUNTIME_HOME / "test_cases_delete" / uuid.uuid4().hex
    service = CaseService(root / "cases")

    try:
        created = service.create_case(
            case_name="to_delete",
            examiner="examiner",
            scan_config={"mode": "quick"},
            triage_report={"summary": {}, "persistence": {}, "findings": []},
        )

        case_dir = Path(created["case_path"])
        assert case_dir.exists()
        assert service.delete_case(created["case_id"]) is True
        assert case_dir.exists()
        assert service.load_case_report(created["case_id"]) is None
        assert all(item["case_id"] != created["case_id"] for item in service.list_cases(limit=10))
        assert service.delete_case(created["case_id"]) is False
    finally:
        shutil.rmtree(root, ignore_errors=True)
