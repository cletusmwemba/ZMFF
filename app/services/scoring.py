from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Tuple


DEFAULT_SCORING = {
    "high_threshold": 70,
    "medium_threshold": 40,
    "yara_match": 40,
    "unsigned_user_writable_running": 25,
    "persistence_link": 15,
    "suspicious_imports_or_strings": 10,
    "high_entropy_or_packer": 10,
    "recent_file": 5,
}


@dataclass
class ScoreResult:
    score: int
    label: str
    reasons: List[str]
    rule_hits: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _label_for_score(score: int, cfg: Dict[str, int]) -> str:
    if score >= cfg["high_threshold"]:
        return "High"
    if score >= cfg["medium_threshold"]:
        return "Medium"
    return "Low"


def score_candidate(
    candidate: Dict[str, Any],
    analysis: Dict[str, Any],
    *,
    time_range_days: int = 7,
    scoring_config: Dict[str, int] | None = None,
) -> ScoreResult:
    cfg = dict(DEFAULT_SCORING)
    if scoring_config:
        cfg.update(scoring_config)

    score = 0
    reasons: List[str] = []
    hits: List[Dict[str, Any]] = []

    yara_matches = analysis.get("yara_matches", []) or []
    if yara_matches:
        points = cfg["yara_match"]
        score += points
        reasons.append(f"YARA matched {len(yara_matches)} rule(s) (+{points})")
        hits.append({"rule": "yara_match", "points": points, "count": len(yara_matches)})

    sig = str(analysis.get("signature_status", "unknown")).lower()
    user_writable = bool(analysis.get("path_user_writable", False))
    running = bool(analysis.get("is_running_process", False))
    if sig in {"unknown", "unsigned"} and user_writable and running:
        points = cfg["unsigned_user_writable_running"]
        score += points
        reasons.append("Running binary from user-writable path with unsigned/unknown signature (+25)")
        hits.append({"rule": "unsigned_user_writable_running", "points": points})

    persistence_refs = analysis.get("persistence_links", []) or []
    if persistence_refs:
        points = cfg["persistence_link"]
        score += points
        reasons.append(f"Referenced by persistence artifact(s): {len(persistence_refs)} (+{points})")
        hits.append({"rule": "persistence_link", "points": points, "count": len(persistence_refs)})

    suspicious = analysis.get("suspicious_indicators", []) or []
    if suspicious:
        points = cfg["suspicious_imports_or_strings"]
        score += points
        reasons.append(f"Suspicious imports/strings found ({', '.join(sorted(set(suspicious))[:6])}) (+{points})")
        hits.append({"rule": "suspicious_imports_or_strings", "points": points, "indicators": suspicious[:20]})

    entropy = analysis.get("entropy")
    if isinstance(entropy, (float, int)) and entropy >= 7.2:
        points = cfg["high_entropy_or_packer"]
        score += points
        reasons.append(f"High entropy ({float(entropy):.2f}) suggests packing/obfuscation (+{points})")
        hits.append({"rule": "high_entropy_or_packer", "points": points, "entropy": float(entropy)})

    recent = bool(analysis.get("recent_within_days", False))
    if recent and time_range_days > 0:
        points = cfg["recent_file"]
        score += points
        reasons.append(f"Artifact modified/created within last {time_range_days} day(s) (+{points})")
        hits.append({"rule": "recent_file", "points": points, "days": time_range_days})

    score = min(100, max(0, score))
    return ScoreResult(score=score, label=_label_for_score(score, cfg), reasons=reasons, rule_hits=hits)


def summarize_scores(findings: List[Tuple[Dict[str, Any], Dict[str, Any], ScoreResult]]) -> Dict[str, int]:
    out = {"High": 0, "Medium": 0, "Low": 0}
    for _, _, s in findings:
        out[s.label] = out.get(s.label, 0) + 1
    return out

