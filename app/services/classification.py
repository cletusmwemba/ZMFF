from __future__ import annotations

from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
import re


MALWARE_TYPE_KEYWORDS = {
    # Fallback keywords used when no exact profile match is available.
    "ransomware": ("ransomware", "encrypt", "ransom", "shadow copy"),
    "trojan": ("trojan", "downloader", "dropper", "loader", "stager"),
    "worm": ("worm", "spread", "lateral movement", "removable media"),
    "spyware": ("spyware", "stealer", "credential", "keylog", "exfil"),
    "virus": ("virus", "file infector", "append stub", "infection"),
}


@dataclass
class ClassificationResult:
    malware_type: str
    family_label: str
    profile_name: Optional[str]
    sample_ids: List[str]
    confidence: str
    confidence_score: int
    matched_iocs: List[Dict[str, Any]]
    matched_rules: List[str]
    rationale: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MalwareClassifier:
    def __init__(self, profiles: Iterable[Dict[str, Any]]):
        self.profiles = list(profiles)
        # Fast lookup so rule/IOC evidence can resolve to a profile quickly.
        self.by_sample_id = {
            str(profile.get("sample_id", "")).strip(): profile
            for profile in self.profiles
            if str(profile.get("sample_id", "")).strip()
        }
        self.by_family_label = {}
        for profile in self.profiles:
            family = self._profile_family_label(profile)
            if family:
                self.by_family_label[family] = profile

    def classify(
        self,
        *,
        path: str | Path,
        yara_matches: Iterable[Dict[str, Any]] | None = None,
        ioc_hits: Iterable[Dict[str, Any]] | None = None,
        suspicious_indicators: Iterable[str] | None = None,
    ) -> ClassificationResult:
        # Normalize all incoming evidence into plain lists so the classifier can treat
        # static scan results and triage results the same way.
        yara_matches = list(yara_matches or [])
        ioc_hits = list(ioc_hits or [])
        suspicious_indicators = [str(item) for item in (suspicious_indicators or []) if str(item).strip()]

        sample_ids: List[str] = []
        matched_rules: List[str] = []
        rationale: List[str] = []
        family_hints: List[str] = []
        malware_type_hints: List[str] = []

        for match in yara_matches:
            rule_name = str(match.get("rule", "")).strip()
            if rule_name:
                matched_rules.append(rule_name)
            meta = match.get("meta", {}) or {}
            sample_id = str(meta.get("sample_id", "")).strip()
            if sample_id:
                sample_ids.append(sample_id)
                rationale.append(f"YARA rule {rule_name or 'unknown'} matched sample {sample_id}")
            family_hint = self._normalize_family_label(
                meta.get("family_label")
                or meta.get("family")
                or meta.get("malware_family")
            )
            if family_hint:
                family_hints.append(family_hint)
                rationale.append(f"YARA rule {rule_name or 'unknown'} identified family {family_hint}")
            malware_type_hint = self._normalize_malware_type(meta.get("malware_type"))
            if malware_type_hint:
                malware_type_hints.append(malware_type_hint)

        matched_iocs: List[Dict[str, Any]] = []
        for hit in ioc_hits:
            match = hit.get("match", {}) or {}
            sample_id = str(match.get("sample_id", "")).strip()
            if sample_id:
                sample_ids.append(sample_id)
                indicator = (
                    match.get("indicator")
                    or match.get("path_contains")
                    or match.get("sha256")
                    or match.get("content_contains")
                    or match.get("type")
                    or sample_id
                )
                rationale.append(f"IOC correlated with sample {sample_id}: {indicator}")
            family_hint = self._normalize_family_label(
                match.get("family_label")
                or match.get("family")
                or match.get("malware_family")
            )
            if family_hint:
                family_hints.append(family_hint)
                rationale.append(f"IOC metadata identified family {family_hint}")
            malware_type_hint = self._normalize_malware_type(match.get("malware_type"))
            if malware_type_hint:
                malware_type_hints.append(malware_type_hint)
            matched_iocs.append(
                {
                    "type": hit.get("type", ""),
                    "sample_id": sample_id,
                    "indicator": (
                        match.get("indicator")
                        or match.get("path_contains")
                        or match.get("sha256")
                        or match.get("content_contains")
                        or ""
                    ),
                    "ioc_type": match.get("type", ""),
                    "family_label": family_hint or "",
                    "malware_type": malware_type_hint or "",
                }
            )

        deduped_sample_ids = list(dict.fromkeys(sample_ids))
        deduped_family_hints = list(dict.fromkeys(family_hints))
        deduped_type_hints = list(dict.fromkeys(malware_type_hints))
        # Prefer an exact malware profile if any YARA/IOC evidence points to a known sample or family.
        profile = self._select_profile(deduped_sample_ids, deduped_family_hints)
        malware_type = (
            self._profile_type(profile)
            or (deduped_type_hints[0] if deduped_type_hints else None)
            or self._infer_type(
                path=path,
                yara_matches=yara_matches,
                suspicious_indicators=suspicious_indicators,
            )
        )
        family_label = self._family_label(profile, malware_type, deduped_family_hints)
        confidence = self._confidence(
            profile=profile,
            yara_matches=yara_matches,
            ioc_hits=ioc_hits,
            malware_type=malware_type,
            family_hints=deduped_family_hints,
            malware_type_hints=deduped_type_hints,
        )
        confidence_score = self._confidence_score(
            profile=profile,
            yara_matches=yara_matches,
            ioc_hits=ioc_hits,
            malware_type=malware_type,
            family_hints=deduped_family_hints,
            malware_type_hints=deduped_type_hints,
        )

        if profile and not rationale:
            rationale.append(f"Matched malware profile {profile.get('name', profile.get('sample_id', 'unknown'))}")
        if not rationale and malware_type != "unknown":
            rationale.append(f"Inferred {malware_type} from rule names, profile text, or suspicious indicators")
        if not rationale:
            rationale.append("No high-confidence malware family classification evidence was found")

        return ClassificationResult(
            malware_type=malware_type,
            family_label=family_label,
            profile_name=str(profile.get("name", "")).strip() or None if profile else None,
            sample_ids=deduped_sample_ids,
            confidence=confidence,
            confidence_score=confidence_score,
            matched_iocs=matched_iocs,
            matched_rules=list(dict.fromkeys(matched_rules)),
            rationale=list(dict.fromkeys(rationale)),
        )

    def _select_profile(self, sample_ids: Iterable[str], family_hints: Iterable[str]) -> Optional[Dict[str, Any]]:
        for sample_id in sample_ids:
            profile = self.by_sample_id.get(sample_id)
            if profile:
                return profile
        for family_hint in family_hints:
            profile = self.by_family_label.get(family_hint)
            if profile:
                return profile
        return None

    def _profile_family_label(self, profile: Dict[str, Any]) -> str:
        return self._normalize_family_label(
            profile.get("family_label")
            or profile.get("family")
            or profile.get("name")
        ) or ""

    def _profile_type(self, profile: Optional[Dict[str, Any]]) -> Optional[str]:
        if not profile:
            return None
        # Use an explicit classification first, then fall back to text-based inference.
        explicit = str(profile.get("classification", "")).strip().lower()
        if explicit in MALWARE_TYPE_KEYWORDS:
            return explicit
        haystacks = [
            str(profile.get("family_label", "")),
            str(profile.get("name", "")),
            str(profile.get("notes", "")),
            " ".join(str(x) for x in profile.get("simulated_behaviors", []) or []),
        ]
        inferred = self._infer_from_text(" ".join(haystacks))
        return inferred if inferred != "unknown" else None

    def _infer_type(
        self,
        *,
        path: str | Path,
        yara_matches: Iterable[Dict[str, Any]],
        suspicious_indicators: Iterable[str],
    ) -> str:
        # If no profile is known, infer from whatever human-readable evidence is available.
        text_parts = [str(path)]
        for match in yara_matches:
            text_parts.append(str(match.get("rule", "")))
            meta = match.get("meta", {}) or {}
            text_parts.append(str(meta.get("description", "")))
            text_parts.append(" ".join(str(tag) for tag in match.get("tags", []) or []))
        text_parts.extend(suspicious_indicators)
        return self._infer_from_text(" ".join(text_parts))

    def _infer_from_text(self, text: str) -> str:
        haystack = str(text or "").lower()
        for malware_type, keywords in MALWARE_TYPE_KEYWORDS.items():
            if any(keyword in haystack for keyword in keywords):
                return malware_type
        return "unknown"

    def _family_label(self, profile: Optional[Dict[str, Any]], malware_type: str, family_hints: Iterable[str]) -> str:
        if profile:
            family_label = str(profile.get("family_label", "")).strip()
            if family_label:
                return family_label
            name = str(profile.get("name", "")).strip()
            if name:
                normalized = re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")
                if normalized:
                    return normalized
        for family_hint in family_hints:
            normalized = self._normalize_family_label(family_hint)
            if normalized:
                return normalized
        if malware_type != "unknown":
            return f"GENERIC_{malware_type.upper()}"
        return "UNCLASSIFIED"

    def _confidence(
        self,
        *,
        profile: Optional[Dict[str, Any]],
        yara_matches: Iterable[Dict[str, Any]],
        ioc_hits: Iterable[Dict[str, Any]],
        malware_type: str,
        family_hints: Iterable[str],
        malware_type_hints: Iterable[str],
    ) -> str:
        # Confidence is highest when a known profile is supported by YARA,
        # lower when the result comes from IOC-only or keyword-only inference.
        score = self._confidence_score(
            profile=profile,
            yara_matches=yara_matches,
            ioc_hits=ioc_hits,
            malware_type=malware_type,
            family_hints=family_hints,
            malware_type_hints=malware_type_hints,
        )
        if score >= 80:
            return "high"
        if score >= 55:
            return "medium"
        if score >= 25:
            return "low"
        return "unknown"

    def _confidence_score(
        self,
        *,
        profile: Optional[Dict[str, Any]],
        yara_matches: Iterable[Dict[str, Any]],
        ioc_hits: Iterable[Dict[str, Any]],
        malware_type: str,
        family_hints: Iterable[str],
        malware_type_hints: Iterable[str],
    ) -> int:
        score = 0
        yara_matches = list(yara_matches)
        ioc_hits = list(ioc_hits)
        family_hints = list(family_hints)
        malware_type_hints = list(malware_type_hints)
        if profile and list(yara_matches):
            score = max(score, 90)
        if profile and list(ioc_hits):
            score = max(score, 75)
        if list(yara_matches) and (list(malware_type_hints) or list(family_hints)):
            score = max(score, 85)
        if list(ioc_hits) and (list(malware_type_hints) or list(family_hints)):
            score = max(score, 70)
        if malware_type != "unknown":
            score = max(score, 35)
        if len(yara_matches) > 1:
            score += 5
        if yara_matches and ioc_hits:
            score += 10
        return min(100, score)

    @staticmethod
    def _normalize_family_label(value: Any) -> Optional[str]:
        text = str(value or "").strip()
        if not text:
            return None
        normalized = re.sub(r"[^A-Z0-9]+", "_", text.upper()).strip("_")
        return normalized or None

    @staticmethod
    def _normalize_malware_type(value: Any) -> Optional[str]:
        text = str(value or "").strip().lower()
        return text if text in MALWARE_TYPE_KEYWORDS else None
