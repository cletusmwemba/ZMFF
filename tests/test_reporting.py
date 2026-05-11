import shutil
import uuid
from pathlib import Path

from openpyxl import load_workbook

from app.services.db import JsonDB
from app.services.reporting import ReportService


def _workspace_tmp(name: str) -> Path:
    path = Path("C:/Projects/ZMFF/.tmp/tests") / f"{name}_{uuid.uuid4().hex}"
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_export_html_escapes_untrusted_fields():
    root = _workspace_tmp("reporting")
    db_dir = root / "db"
    db = JsonDB(db_dir)
    db.ensure_initialized()
    service = ReportService(db)
    out_path = root / "report.html"

    scan = {
        "scan_id": "SCAN-1",
        "mode": "static",
        "risk_score": 90,
        "time_utc": "2026-03-13T00:00:00+00:00",
        "actor": "<admin>",
        "target": "<script>alert(1)</script>",
        "findings": [
            {
                "severity": "high",
                "kind": "yara",
                "title": "<img src=x onerror=alert(1)>",
                "message": "<b>bad</b>",
                "evidence": {
                    "raw": "<script>alert(2)</script>",
                    "classification": {
                        "malware_type": "ransomware",
                        "family_label": "RANSOMWARE_SIMULATION",
                        "confidence": "high",
                        "confidence_score": 92,
                    },
                },
                "recommendation": "<script>alert(3)</script>",
            }
        ],
    }

    service._export_html(scan, out_path)
    html = out_path.read_text(encoding="utf-8")

    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "&lt;b&gt;bad&lt;/b&gt;" in html
    assert "ransomware" in html
    assert "RANSOMWARE_SIMULATION" in html
    assert "Mitigation" in html


def test_export_xlsx_includes_classification_columns():
    root = _workspace_tmp("reporting_xlsx")
    db = JsonDB(root / "db")
    db.ensure_initialized()
    service = ReportService(db)
    out_path = root / "report.xlsx"

    scan = {
        "scan_id": "SCAN-2",
        "mode": "static",
        "risk_score": 80,
        "time_utc": "2026-03-13T00:00:00+00:00",
        "actor": "admin",
        "target": "samples/static_sample/sim_static_002.ps1",
        "findings": [
            {
                "severity": "high",
                "kind": "yara",
                "title": "YARA match",
                "message": "classified sample",
                "evidence": {
                    "classification": {
                        "malware_type": "ransomware",
                        "family_label": "RANSOMWARE_SIMULATION",
                        "confidence": "high",
                        "confidence_score": 92,
                    }
                },
                "recommendation": "review",
            }
        ],
    }

    service._export_xlsx(scan, out_path)
    wb = load_workbook(out_path)
    ws = wb["Findings"]

    header = [ws.cell(row=8, column=idx).value for idx in range(1, 12)]
    row = [ws.cell(row=9, column=idx).value for idx in range(1, 12)]

    assert header == ["Severity", "Kind", "Type", "Family", "Confidence", "Confidence Score", "Title", "Message", "Evidence", "Recommendation", "Mitigation"]
    assert row[2] == "ransomware"
    assert row[3] == "RANSOMWARE_SIMULATION"
    assert row[4] == "high"
    assert row[5] == 92
    assert "Restore from known-good offline backups" in row[10]
