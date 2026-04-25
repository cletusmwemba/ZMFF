from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional
import math
import os

from app.core.util import make_candidate_id
from app.services.classification import MalwareClassifier
from app.services.db import JsonDB
from app.services.discovery import (
    INTERESTING_EXTENSIONS,
    Candidate,
    PersistenceFinding,
    PersistenceFindings,
    discover_common_drop_locations,
    discover_persistence,
    discover_running_process_binaries,
    get_authenticode_status,
    is_user_writable_location,
)
from app.services.ioc_engine import IocEngine
from app.services.scoring import ScoreResult, score_candidate, summarize_scores
from app.services.yara_engine import YaraEngine


SUSPICIOUS_TERMS = [
    b"powershell",
    b"wininet",
    b"urlmon",
    b"virtualalloc",
    b"createremotethread",
    b"openprocess",
    b"createtoolhelp32snapshot",
    b"writeprocessmemory",
    b"frombase64string",
    b"invoke-expression",
    b"downloadstring",
    b"downloadfile",
    b"new-object net.webclient",
    b"vssadmin delete shadows",
    b"bcdedit /set {default} recoveryenabled no",
    b"wbadmin delete catalog",
]

PACKER_TERMS = {
    b"upx!": "packer_upx",
    b"upx0": "packer_upx",
    b"upx1": "packer_upx",
    b"mpress1": "packer_mpress",
    b"mpress2": "packer_mpress",
    b".aspack": "packer_aspack",
    b"aspack": "packer_aspack",
}

OBFUSCATION_TERMS = {
    b"frombase64string": "obfuscation_base64",
    b"invoke-expression": "obfuscation_iex",
    b" -enc ": "obfuscation_encoded_command",
    b"downloadstring": "obfuscation_webclient",
    b"new-object net.webclient": "obfuscation_webclient",
}


@dataclass
class AnalysisResult:
    candidate_id: str
    yara_matches: List[Dict[str, Any]] = field(default_factory=list)
    ioc_hits: List[Dict[str, Any]] = field(default_factory=list)
    classification: Dict[str, Any] = field(default_factory=dict)
    suspicious_indicators: List[str] = field(default_factory=list)
    packer_signals: List[str] = field(default_factory=list)
    obfuscation_signals: List[str] = field(default_factory=list)
    entropy: Optional[float] = None
    imports: List[str] = field(default_factory=list)
    sections: List[str] = field(default_factory=list)
    signature_status: str = "unknown"
    path_user_writable: bool = False
    is_running_process: bool = False
    persistence_links: List[Dict[str, Any]] = field(default_factory=list)
    recent_within_days: bool = False
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TriageFinding:
    candidate: Dict[str, Any]
    analysis: Dict[str, Any]
    score: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TriageResult:
    mode: str
    started_at: str
    finished_at: str
    config: Dict[str, Any]
    findings: List[Dict[str, Any]]
    persistence: Dict[str, Any]
    summary: Dict[str, Any]
    errors: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class TriageCancelledError(RuntimeError):
    pass


def _load_yara_sources(db: JsonDB) -> List[str]:
    rules = db.read("yara_rules.json").get("rules", [])
    return [r.get("yara_source", "") for r in rules if r.get("yara_source")]


def _entropy(data: bytes) -> Optional[float]:
    # Higher entropy can suggest packing, compression, or obfuscation.
    if not data:
        return None
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    e = 0.0
    for c in counts:
        if c == 0:
            continue
        p = c / total
        e -= p * math.log2(p)
    return round(e, 4)


def _is_recent(candidate: Candidate, days: int) -> bool:
    if days <= 0:
        return False
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    for ts in (candidate.created_at, candidate.modified_at):
        if not ts:
            continue
        try:
            dt = datetime.fromisoformat(ts)
            if dt >= cutoff:
                return True
        except Exception:
            continue
    return False


def _analyze_binary(path: Path, ioc_engine: IocEngine) -> Dict[str, Any]:
    # This is a lightweight binary/text inspection pass, not a full disassembler.
    out: Dict[str, Any] = {
        "imports": [],
        "sections": [],
        "suspicious_indicators": [],
        "packer_signals": [],
        "obfuscation_signals": [],
        "entropy": None,
        "ioc_hits": [],
    }
    try:
        with path.open("rb") as handle:
            sample = handle.read(4 * 1024 * 1024)
    except Exception as ex:
        out["errors"] = [f"read_error: {ex}"]
        return out

    out["entropy"] = _entropy(sample)
    lower = sample.lower()
    suspicious: List[str] = []
    for term in SUSPICIOUS_TERMS:
        if term in lower:
            suspicious.append(term.decode("ascii"))
    packer_signals: List[str] = []
    for needle, label in PACKER_TERMS.items():
        if needle in lower:
            packer_signals.append(label)
            suspicious.append(label)
    obfuscation_signals: List[str] = []
    for needle, label in OBFUSCATION_TERMS.items():
        if needle in lower:
            obfuscation_signals.append(label)
            suspicious.append(label)
    text_hits = ioc_engine.match_text(lower.decode("latin-1", errors="ignore"))
    out["ioc_hits"] = text_hits
    for hit in text_hits:
        indicator = str(hit.get("match", {}).get("indicator", "")).strip()
        if indicator:
            suspicious.append(indicator.lower())
    out["suspicious_indicators"] = list(dict.fromkeys(suspicious))
    out["packer_signals"] = list(dict.fromkeys(packer_signals))
    out["obfuscation_signals"] = list(dict.fromkeys(obfuscation_signals))

    if sample[:2] == b"MZ":
        out["sections"] = [".pe"]
        out["imports"] = out["suspicious_indicators"][:]

    return out


def _candidate_key(c: Candidate) -> str:
    path = (c.path or "").lower()
    if not path and not c.sha256:
        return c.id or f"missing::{id(c)}"
    return f"{path}::{c.sha256 or ''}"


def _dedupe(candidates: Iterable[Candidate]) -> List[Candidate]:
    # The same file can be found through multiple discovery paths
    # (for example process + persistence + drop location).
    merged: Dict[str, Candidate] = {}
    for c in candidates:
        key = _candidate_key(c)
        if key not in merged:
            merged[key] = c
            continue
        existing = merged[key]
        existing.source = list(dict.fromkeys(existing.source + c.source))
        existing.initial_flags = list(dict.fromkeys(existing.initial_flags + c.initial_flags))
        for k, v in c.context.items():
            if k not in existing.context:
                existing.context[k] = v
    return list(merged.values())


def _path_excluded(path: str, exclusions: Iterable[str]) -> bool:
    p = path.lower()
    for ex in exclusions:
        if ex and p.startswith(ex.lower()):
            return True
    return False


def _scan_directory(
    base_dir: Path,
    *,
    time_range_days: int,
    extensions: Iterable[str],
    max_files_per_dir: int,
) -> List[Candidate]:
    from app.core.util import sha256_file

    # Full triage can add user-selected folders on top of the default discovery sources.
    exts = {e.lower() for e in extensions}
    cutoff = datetime.now(timezone.utc) - timedelta(days=time_range_days) if time_range_days > 0 else None
    out: List[Candidate] = []
    if not base_dir.exists():
        return out
    for root, _, files in os.walk(base_dir):
        if max_files_per_dir > 0:
            files = files[:max_files_per_dir]
        for name in files:
            p = Path(root) / name
            if p.suffix.lower() not in exts:
                continue
            try:
                st = p.stat()
            except Exception:
                continue
            if cutoff is not None:
                created = datetime.fromtimestamp(st.st_ctime, tz=timezone.utc)
                modified = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
                if created < cutoff and modified < cutoff:
                    continue
            sha = None
            flags: List[str] = []
            try:
                sha = sha256_file(p)
            except Exception:
                flags.append("hash_failed")
            out.append(
                Candidate(
                    id=make_candidate_id(str(p), sha),
                    type="file",
                    path=str(p),
                    sha256=sha,
                    size=int(st.st_size),
                    created_at=datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat(),
                    modified_at=datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                    source=["drop_location", "custom_directory"],
                    context={"base_directory": str(base_dir)},
                    initial_flags=flags,
                )
            )
    return out


class TriageService:
    def __init__(self, db: JsonDB):
        self.db = db
        # Triage combines endpoint discovery, YARA, IOC correlation, scoring, and classification.
        self.yara = YaraEngine(_load_yara_sources(db))
        self.ioc_engine = IocEngine(db.read("iocs.json"))
        self.classifier = MalwareClassifier(db.read("malware_profiles.json").get("profiles", []))

    def run_quick_triage(
        self,
        config: Optional[Dict[str, Any]] = None,
        progress_cb: Optional[Callable[[float, str], None]] = None,
        should_stop: Optional[Callable[[], bool]] = None,
    ) -> TriageResult:
        cfg = {
            "mode": "quick",
            "time_range_days": 7,
            "extensions": sorted(INTERESTING_EXTENSIONS),
            "max_files_per_dir": 200,
            "workers": max(2, min(8, (os.cpu_count() or 4))),
            "exclusions": [],
            "include_drop_locations": True,
            "directories": [],
            "check_signatures": False,
        }
        if config:
            cfg.update(config)
        return self._run(mode="quick", config=cfg, progress_cb=progress_cb, should_stop=should_stop)

    def run_full_scan(
        self,
        config: Optional[Dict[str, Any]] = None,
        progress_cb: Optional[Callable[[float, str], None]] = None,
        should_stop: Optional[Callable[[], bool]] = None,
    ) -> TriageResult:
        cfg = {
            "mode": "full",
            "time_range_days": int((config or {}).get("time_range_days", 30)),
            "extensions": sorted(INTERESTING_EXTENSIONS),
            "max_files_per_dir": int((config or {}).get("max_files_per_dir", 500)),
            "workers": max(2, min(12, (os.cpu_count() or 4))),
            "directories": list((config or {}).get("directories", [])),
            "exclusions": list((config or {}).get("exclusions", [r"c:\windows", r"c:\program files", r"c:\program files (x86)"])),
            "include_drop_locations": True,
            "check_signatures": bool((config or {}).get("check_signatures", False)),
        }
        if config:
            cfg.update(config)
        return self._run(mode="full", config=cfg, progress_cb=progress_cb, should_stop=should_stop)

    def _run(
        self,
        *,
        mode: str,
        config: Dict[str, Any],
        progress_cb: Optional[Callable[[float, str], None]],
        should_stop: Optional[Callable[[], bool]],
    ) -> TriageResult:
        started = datetime.now(timezone.utc).isoformat()
        errors: List[Dict[str, Any]] = []

        def check_cancel() -> None:
            if should_stop and should_stop():
                raise TriageCancelledError("Triage canceled by operator.")

        # Phase 1: collect candidates from the live system and persistence locations.
        check_cancel()
        if progress_cb:
            progress_cb(0.02, "Discovering running processes")
        try:
            process_candidates = discover_running_process_binaries(
                enable_signature_check=bool(config.get("check_signatures", False))
            )
        except Exception as ex:
            process_candidates = []
            errors.append({"item": "discover_running_process_binaries", "error": str(ex)})

        check_cancel()
        if progress_cb:
            progress_cb(0.15, "Discovering persistence artifacts")
        try:
            persistence = discover_persistence()
        except Exception as ex:
            persistence = PersistenceFindings()
            errors.append({"item": "discover_persistence", "error": str(ex)})

        persistence_path_map: Dict[str, List[Dict[str, Any]]] = {}
        for bucket, entries in (
            ("registry_run", persistence.run_keys),
            ("task", persistence.scheduled_tasks),
            ("service", persistence.services),
        ):
            for entry in entries:
                for p in entry.resolved_paths:
                    if not p:
                        continue
                    persistence_path_map.setdefault(p.lower(), []).append(
                        {"source": bucket, "name": entry.name, "location": entry.location, "command": entry.command}
                    )

        linked_candidates: List[Candidate] = []
        # Turn persistence references into candidate files that can be scored like anything else.
        for raw_path, links in persistence_path_map.items():
            path = str(Path(raw_path))
            p_obj = Path(path)
            created = modified = None
            size = None
            sha = None
            flags: List[str] = ["persistence_linked"]
            if p_obj.exists():
                st = p_obj.stat()
                size = int(st.st_size)
                created = datetime.fromtimestamp(st.st_ctime, tz=timezone.utc).isoformat()
                modified = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()
                try:
                    from app.core.util import sha256_file

                    sha = sha256_file(p_obj)
                except Exception:
                    flags.append("hash_failed")
            else:
                flags.append("path_missing")
            linked_candidates.append(
                Candidate(
                    id=make_candidate_id(path, sha),
                    type="persistence",
                    path=path,
                    sha256=sha,
                    size=size,
                    created_at=created,
                    modified_at=modified,
                    source=[l["source"] for l in links],
                    context={"persistence_links": links},
                    initial_flags=flags,
                )
            )

        drop_candidates: List[Candidate] = []
        if config.get("include_drop_locations", True):
            # Phase 2: add recently created/modified files from common suspicious locations.
            check_cancel()
            if progress_cb:
                progress_cb(0.28, "Scanning common drop locations")
            try:
                drop_candidates = discover_common_drop_locations(
                    time_range_days=int(config.get("time_range_days", 7)),
                    extensions=config.get("extensions", INTERESTING_EXTENSIONS),
                    max_files_per_dir=int(config.get("max_files_per_dir", 200)),
                )
            except Exception as ex:
                errors.append({"item": "discover_common_drop_locations", "error": str(ex)})

        custom_candidates: List[Candidate] = []
        for d in config.get("directories", []) or []:
            check_cancel()
            p = Path(d)
            if not p.exists():
                continue
            try:
                custom_candidates.extend(
                    _scan_directory(
                        p,
                        time_range_days=int(config.get("time_range_days", 30)),
                        extensions=config.get("extensions", INTERESTING_EXTENSIONS),
                        max_files_per_dir=int(config.get("max_files_per_dir", 500)),
                    )
                )
            except Exception as ex:
                errors.append({"item": f"directory_scan:{d}", "error": str(ex)})

        all_candidates = _dedupe(process_candidates + linked_candidates + drop_candidates + custom_candidates)
        exclusions = config.get("exclusions", [])
        if exclusions:
            all_candidates = [c for c in all_candidates if not _path_excluded(c.path, exclusions)]

        findings: List[TriageFinding] = []
        total = len(all_candidates)
        workers = int(config.get("workers", 4))

        def analyze_candidate(candidate: Candidate) -> TriageFinding:
            # Phase 3: inspect one candidate and turn all evidence into a scored finding.
            check_cancel()
            analysis = AnalysisResult(candidate_id=candidate.id or "")
            analysis.path_user_writable = is_user_writable_location(candidate.path)
            analysis.is_running_process = "process" in candidate.source
            analysis.signature_status = str(candidate.context.get("signature_status", "unknown"))
            analysis.recent_within_days = _is_recent(candidate, int(config.get("time_range_days", 7)))
            analysis.persistence_links = candidate.context.get("persistence_links", []) or persistence_path_map.get(candidate.path.lower(), [])
            analysis.ioc_hits = (
                self.ioc_engine.match_paths(
                    Path(candidate.path),
                    sha256=candidate.sha256,
                )
                if candidate.path
                else []
            )

            p = Path(candidate.path) if candidate.path else None
            if p and p.exists() and p.is_file():
                if bool(config.get("check_signatures", False)) and analysis.signature_status == "unknown":
                    try:
                        analysis.signature_status = get_authenticode_status(str(p))
                    except Exception:
                        analysis.signature_status = "unknown"
                try:
                    analysis.yara_matches = self.yara.scan_file(p)
                except Exception as ex:
                    analysis.errors.append(f"yara_error: {ex}")
                try:
                    pe = _analyze_binary(p, self.ioc_engine)
                    analysis.imports = pe.get("imports", [])
                    analysis.sections = pe.get("sections", [])
                    analysis.entropy = pe.get("entropy")
                    analysis.ioc_hits.extend(pe.get("ioc_hits", []))
                    analysis.suspicious_indicators = pe.get("suspicious_indicators", [])
                    analysis.packer_signals = pe.get("packer_signals", [])
                    analysis.obfuscation_signals = pe.get("obfuscation_signals", [])
                    analysis.errors.extend(pe.get("errors", []))
                except Exception as ex:
                    analysis.errors.append(f"binary_analysis_error: {ex}")
            else:
                analysis.errors.append("file_not_accessible")

            analysis.classification = self.classifier.classify(
                path=candidate.path,
                yara_matches=analysis.yara_matches,
                ioc_hits=analysis.ioc_hits,
                suspicious_indicators=analysis.suspicious_indicators,
            ).to_dict()

            score: ScoreResult = score_candidate(
                candidate.to_dict(),
                analysis.to_dict(),
                time_range_days=int(config.get("time_range_days", 7)),
            )
            check_cancel()
            return TriageFinding(candidate=candidate.to_dict(), analysis=analysis.to_dict(), score=score.to_dict())

        if progress_cb:
            progress_cb(0.35, f"Analyzing {total} candidate(s)")
        if total:
            # Candidate analysis is parallelized because files can be inspected independently.
            pool = ThreadPoolExecutor(max_workers=workers)
            try:
                futures = [pool.submit(analyze_candidate, c) for c in all_candidates]
                done = 0
                for fut in as_completed(futures):
                    check_cancel()
                    done += 1
                    try:
                        findings.append(fut.result())
                    except Exception as ex:
                        errors.append({"item": "analysis", "error": str(ex)})
                    if progress_cb:
                        progress = 0.35 + (0.6 * (done / total))
                        progress_cb(progress, f"Analyzed {done}/{total}")
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

        findings.sort(key=lambda x: (x.score.get("score", 0), x.candidate.get("path", "")), reverse=True)
        finished = datetime.now(timezone.utc).isoformat()
        score_tuples = [(f.candidate, f.analysis, ScoreResult(**f.score)) for f in findings]
        summary = {
            # The summary is what the UI and report viewer use for top-level metrics.
            "total_candidates": len(all_candidates),
            "scored_findings": len(findings),
            "labels": summarize_scores(score_tuples),
            "high_risk": len([f for f in findings if f.score.get("label") == "High"]),
            "malware_types": _summarize_malware_types(findings),
        }
        if progress_cb:
            progress_cb(1.0, "Triage complete")

        return TriageResult(
            mode=mode,
            started_at=started,
            finished_at=finished,
            config=config,
            findings=[f.to_dict() for f in findings],
            persistence=persistence.to_dict(),
            summary=summary,
            errors=errors,
        )


def _summarize_malware_types(findings: List[TriageFinding]) -> Dict[str, int]:
    # Count the final malware-type labels so case reports can show a family breakdown.
    out: Dict[str, int] = {}
    for finding in findings:
        classification = finding.analysis.get("classification", {}) if isinstance(finding.analysis, dict) else {}
        malware_type = str(classification.get("malware_type", "unknown")).strip().lower() or "unknown"
        out[malware_type] = out.get(malware_type, 0) + 1
    return out
