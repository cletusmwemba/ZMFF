from __future__ import annotations
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Dict, Any
from datetime import datetime, timezone
import os
import uuid

from app.services.db import JsonDB
from app.core.util import sha256_file
from app.services.classification import MalwareClassifier
from app.services.yara_engine import YaraEngine
from app.services.ioc_engine import IocEngine

@dataclass
class Finding:
    kind: str
    severity: str
    title: str
    message: str
    evidence: Dict[str, Any]
    recommendation: str


class ScanCancelledError(RuntimeError):
    pass


def make_scan_id() -> str:
    return f"{datetime.now(timezone.utc).strftime('SCAN-%Y%m%d-%H%M%S-%f')}-{uuid.uuid4().hex[:6].upper()}"

def severity_score(sev: str) -> int:
    # A simple severity-to-score mapping used for the overall scan summary.
    return {"low": 20, "medium": 55, "high": 85}.get(sev, 10)

class StaticScanner:
    def __init__(self, db: JsonDB):
        self.db = db
        cfg = db.read("config.json")
        scan_cfg = cfg.get("scan", {})
        selected_extensions = scan_cfg.get(
            "selected_extensions",
            [".exe", ".dll", ".sys", ".scr", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".msi", ".docm", ".xlsm", ".pptm", ".pdf", ".html", ".htm", ".lnk", ".txt", ".json", ".yar", ".yara"],
        )
        self.exts = set(str(x).lower() for x in selected_extensions)
        self.max_bytes = int(scan_cfg.get("max_file_mb", 25)) * 1024 * 1024
        self.exclude_dirs = set(str(x) for x in scan_cfg.get("exclude_dirs", []))
        rules = db.read("yara_rules.json").get("rules", [])
        sources = [r.get("yara_source","") for r in rules if r.get("yara_source")]
        # Static scanning combines three evidence sources:
        # YARA rules, IOC matching, and malware-family classification.
        self.yara = YaraEngine(sources)
        self.iocs = IocEngine(db.read("iocs.json"))
        self.classifier = MalwareClassifier(db.read("malware_profiles.json").get("profiles", []))

    def _should_scan(self, path: Path) -> bool:
        if path.suffix.lower() not in self.exts:
            return False
        try:
            return path.stat().st_size <= self.max_bytes
        except Exception:
            return False

    def _collect_files_to_scan(self, target: Path) -> List[Path]:
        # Support either a single file target or a directory tree.
        files_to_scan: List[Path] = []
        if target.is_file():
            try:
                if target.stat().st_size <= self.max_bytes:
                    return [target]
            except Exception:
                return []
            if self._should_scan(target):
                return [target]
            return []
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in self.exclude_dirs]
            for fn in files:
                p = Path(root) / fn
                if self._should_scan(p):
                    files_to_scan.append(p)
        return files_to_scan

    def scan_with_progress(self, target: Path, progress_cb=None, should_stop=None) -> Dict[str, Any]:
        findings: List[Finding] = []
        scanned = 0
        yara_hits = 0
        ioc_hits = 0

        if not target.exists():
            findings.append(Finding("error","low","Target not found","The target path does not exist.",{"target": str(target)},"Check the path and try again."))
            return {"findings":[asdict(f) for f in findings], "stats":{"scanned_files":0,"yara_hits":0,"ioc_hits":0}, "risk_score": 10}

        files_to_scan = self._collect_files_to_scan(target)
        if not files_to_scan:
            findings.append(Finding(
                "info",
                "low",
                "No supported files found",
                "The selected target did not contain any files that matched the configured static scan filters.",
                {"target": str(target), "allowed_extensions": sorted(self.exts)},
                "Choose a supported file or directory and try again.",
            ))
            return {"findings":[asdict(f) for f in findings], "stats":{"scanned_files":0,"yara_hits":0,"ioc_hits":0}, "risk_score": 10}
        total = len(files_to_scan)

        for done, p in enumerate(files_to_scan, start=1):
            if should_stop and should_stop():
                raise ScanCancelledError("Scan canceled by operator.")
            # The optional callback lets the web UI show file-by-file progress.
            if progress_cb:
                try:
                    progress_cb(done, total, str(p))
                except Exception:
                    pass
            scanned += 1
            try:
                h = sha256_file(p)
            except Exception:
                h = None
            if should_stop and should_stop():
                raise ScanCancelledError("Scan canceled by operator.")

            for hit in self.iocs.match_paths(p, sha256=h):
                if should_stop and should_stop():
                    raise ScanCancelledError("Scan canceled by operator.")
                ioc_hits += 1
                # IOC-only classification still helps the user understand what family
                # the matched artifact is most likely related to.
                classification = self.classifier.classify(path=p, ioc_hits=[hit]).to_dict()
                findings.append(Finding(
                    "ioc","medium","IOC path match",
                    f"File path matched a known IOC pattern. Classified as {classification['malware_type']} / {classification['family_label']}.",
                    {"path": str(p), "sha256": h, "ioc": hit.get("match",{}), "classification": classification},
                    "Confirm whether this artifact belongs to a known profile; isolate and review provenance."
                ))

            try:
                if should_stop and should_stop():
                    raise ScanCancelledError("Scan canceled by operator.")
                matches = self.yara.scan_file(p)
            except Exception:
                matches = []
            if matches:
                yara_hits += len(matches)
                # YARA matches are treated as stronger evidence and classified separately.
                classification = self.classifier.classify(path=p, yara_matches=matches).to_dict()
                findings.append(Finding(
                    "yara","high","YARA match",
                    f"Matched {len(matches)} rule(s) on {p.name}. Classified as {classification['malware_type']} / {classification['family_label']}.",
                    {"path": str(p), "sha256": h, "matches": matches, "classification": classification},
                    "Quarantine artifact and correlate with other static evidence for higher confidence."
                ))

        findings.append(Finding("info","low","Static scan complete",
            f"Scanned {scanned} selected files. YARA hits: {yara_hits}. IOC hits: {ioc_hits}.",
            {"target": str(target)}, "Export report for documentation."
        ))
        risk = min(100, max([severity_score(f.severity) for f in findings] + [0]))
        return {"findings":[asdict(f) for f in findings], "stats":{"scanned_files":scanned,"yara_hits":yara_hits,"ioc_hits":ioc_hits}, "risk_score": risk}

    def scan(self, target: Path, should_stop=None) -> Dict[str, Any]:
        return self.scan_with_progress(target, progress_cb=None, should_stop=should_stop)

class Scanner:
    def __init__(self, db: JsonDB):
        self.db = db
        self.static = StaticScanner(db)

    def run_static(self, target: Path, actor: str) -> Dict[str, Any]:
        # Wrap raw static scan results in a stored scan record for reporting/history.
        scan_id = make_scan_id()
        result = self.static.scan(target)
        rec = {
            "scan_id": scan_id,
            "time_utc": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "mode": "static",
            "target": str(target),
            "risk_score": result.get("risk_score",0),
            "stats": result.get("stats",{}),
            "findings": result.get("findings",[]),
        }
        self.db.append_scan(rec)
        return rec

    def run_static_with_progress(self, target: Path, actor: str, progress_cb, scan_id: str, should_stop=None) -> Dict[str, Any]:
        # The web UI supplies the scan ID up front so it can poll status while work runs.
        result = self.static.scan_with_progress(target, progress_cb=progress_cb, should_stop=should_stop)
        rec = {
            "scan_id": scan_id,
            "time_utc": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "mode": "static",
            "target": str(target),
            "risk_score": result.get("risk_score",0),
            "stats": result.get("stats",{}),
            "findings": result.get("findings",[]),
        }
        self.db.append_scan(rec)
        return rec
