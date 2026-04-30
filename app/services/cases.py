from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import csv
import json
import platform
import shutil
import socket

from app.core.paths import RUNTIME_CASES_DIR, ensure_runtime_layout

CASES_DIR = RUNTIME_CASES_DIR


@dataclass
class CaseInfo:
    id: str
    name: str
    examiner: str
    created_at: str
    path: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class CaseService:
    def __init__(self, base_dir: Path = CASES_DIR):
        self.base_dir = base_dir
        self.deleted_index_path = self.base_dir / ".deleted_cases.json"
        ensure_runtime_layout()
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def _next_case_id(self) -> str:
        day_stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        prefix = f"CASE-{day_stamp}-"
        seq = 1
        if self.base_dir.exists():
            for item in self.base_dir.iterdir():
                if not item.is_dir():
                    continue
                name = item.name
                if not name.startswith(prefix):
                    continue
                suffix = name[len(prefix):]
                seq_part = suffix.split("_", 1)[0]
                try:
                    seq = max(seq, int(seq_part) + 1)
                except ValueError:
                    continue
        return f"{prefix}{seq:03d}"

    def _case_dir(self, case_name: str) -> Path:
        # Case directories use a visible sequence so operators can reference them easily.
        case_id = self._next_case_id()
        safe_name = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in case_name).strip("_") or "case"
        return self.base_dir / f"{case_id}_{safe_name}"

    def create_case(
        self,
        *,
        case_name: str,
        examiner: str,
        scan_config: Dict[str, Any],
        triage_report: Dict[str, Any],
        quarantine: bool = False,
        quarantine_min_score: int = 70,
    ) -> Dict[str, Any]:
        # A case bundle is the portable output of triage: metadata, findings, persistence, hashes,
        # and optionally copies of high-scoring files.
        case_dir = self._case_dir(case_name)
        case_dir.mkdir(parents=True, exist_ok=True)
        quarantine_dir = case_dir / "quarantine"
        if quarantine:
            quarantine_dir.mkdir(parents=True, exist_ok=True)

        created_at = datetime.now(timezone.utc).isoformat()
        case_info = CaseInfo(
            id=case_dir.name,
            name=case_name,
            examiner=examiner,
            created_at=created_at,
            path=str(case_dir),
        )
        env = {
            "hostname": socket.gethostname(),
            "os": platform.system(),
            "os_version": platform.version(),
            "platform": platform.platform(),
        }

        report = {
            "case": case_info.to_dict(),
            "environment": env,
            "scan_config": scan_config,
            "triage": triage_report,
        }
        # Save both machine-readable JSON and a simple hash summary for later review.
        (case_dir / "config.json").write_text(json.dumps(scan_config, indent=2, ensure_ascii=False), encoding="utf-8")
        (case_dir / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        (case_dir / "persistence.json").write_text(
            json.dumps(triage_report.get("persistence", {}), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        self._write_hashes_csv(case_dir / "hashes.csv", triage_report.get("findings", []))

        quarantine_meta: List[Dict[str, Any]] = []
        if quarantine:
            quarantine_meta = self._quarantine_files(
                triage_report.get("findings", []), quarantine_dir, min_score=quarantine_min_score
            )
            (case_dir / "quarantine_manifest.json").write_text(
                json.dumps(quarantine_meta, indent=2, ensure_ascii=False), encoding="utf-8"
            )

        return {
            "case_id": case_info.id,
            "case_path": str(case_dir),
            "report_json": str(case_dir / "report.json"),
            "hashes_csv": str(case_dir / "hashes.csv"),
            "persistence_json": str(case_dir / "persistence.json"),
            "quarantine_manifest": str(case_dir / "quarantine_manifest.json") if quarantine else None,
            "quarantined_count": len(quarantine_meta),
        }

    def _deleted_case_ids(self) -> set[str]:
        if not self.deleted_index_path.exists():
            return set()
        try:
            payload = json.loads(self.deleted_index_path.read_text(encoding="utf-8"))
        except Exception:
            return set()
        return set(str(item).strip() for item in payload.get("deleted_case_ids", []) if str(item).strip())

    def _write_deleted_case_ids(self, case_ids: set[str]) -> None:
        self.deleted_index_path.write_text(
            json.dumps({"deleted_case_ids": sorted(case_ids)}, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )

    def list_cases(self, limit: int = 100) -> List[Dict[str, Any]]:
        # The UI uses this to build the case list without reading every file in detail.
        items: List[Dict[str, Any]] = []
        deleted_case_ids = self._deleted_case_ids()
        if not self.base_dir.exists():
            return []
        for d in sorted(self.base_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
            if not d.is_dir():
                continue
            if d.name in deleted_case_ids:
                continue
            report = d / "report.json"
            if not report.exists():
                continue
            try:
                payload = json.loads(report.read_text(encoding="utf-8"))
            except Exception:
                continue
            triage = payload.get("triage", {})
            summary = triage.get("summary", {})
            items.append(
                {
                    "case_id": d.name,
                    "name": payload.get("case", {}).get("name", d.name),
                    "examiner": payload.get("case", {}).get("examiner", ""),
                    "created_at": payload.get("case", {}).get("created_at", ""),
                    "path": str(d),
                    "summary": summary,
                }
            )
            if len(items) >= limit:
                break
        return items

    def load_case_report(self, case_id: str) -> Optional[Dict[str, Any]]:
        # Load the full saved case bundle for the reports viewer.
        if case_id in self._deleted_case_ids():
            return None
        p = self.base_dir / case_id / "report.json"
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None

    def delete_case(self, case_id: str) -> bool:
        deleted_case_ids = self._deleted_case_ids()
        if case_id in deleted_case_ids:
            return False
        case_dir = self.base_dir / case_id
        try:
            base = self.base_dir.resolve()
            target = case_dir.resolve()
        except Exception:
            return False
        if target.parent != base or not target.exists() or not target.is_dir():
            return False
        try:
            shutil.rmtree(target)
        except OSError:
            deleted_case_ids.add(case_id)
            self._write_deleted_case_ids(deleted_case_ids)
        return True

    @staticmethod
    def _write_hashes_csv(path: Path, findings: List[Dict[str, Any]]) -> None:
        # This CSV gives a quick analyst-friendly export of paths, hashes, and scores.
        with path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["path", "sha256", "score", "label"])
            for item in findings:
                c = item.get("candidate", {})
                s = item.get("score", {})
                writer.writerow([c.get("path", ""), c.get("sha256", ""), s.get("score", 0), s.get("label", "")])

    @staticmethod
    def _quarantine_files(findings: List[Dict[str, Any]], quarantine_dir: Path, min_score: int) -> List[Dict[str, Any]]:
        # Quarantine copies the original file rather than moving it, so source evidence remains intact.
        out: List[Dict[str, Any]] = []
        for item in findings:
            cand = item.get("candidate", {})
            score = int(item.get("score", {}).get("score", 0))
            src = Path(str(cand.get("path", "")))
            if score < min_score or not src.exists() or not src.is_file():
                continue
            dst = quarantine_dir / f"{cand.get('id','sample')}_{src.name}"
            try:
                shutil.copy2(src, dst)
                out.append({"source_path": str(src), "quarantine_path": str(dst), "score": score})
            except Exception as ex:
                out.append({"source_path": str(src), "error": str(ex), "score": score})
        return out
