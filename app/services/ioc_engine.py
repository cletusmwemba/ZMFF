from __future__ import annotations
from pathlib import Path
from typing import Dict, Any, List

class IocEngine:
    def __init__(self, iocs: Dict[str, Any]):
        self.iocs = iocs

    def match_paths(
        self,
        target: Path,
        *,
        sha256: str | None = None,
        file_text: str | None = None,
    ) -> List[Dict[str, Any]]:
        hits = []
        t = self._normalize_path(str(target))
        target_name = Path(str(target)).name.lower()
        provided_sha256 = str(sha256 or "").strip().lower()
        normalized_text = file_text.lower() if isinstance(file_text, str) else None
        needs_sha_lookup = False
        needs_content_lookup = False
        for item in self.iocs.get("file_iocs", []):
            if str(item.get("sha256", "")).strip():
                needs_sha_lookup = True
            if str(item.get("content_contains", "")).strip():
                needs_content_lookup = True

        if not provided_sha256 and needs_sha_lookup and target.exists() and target.is_file():
            try:
                from app.core.util import sha256_file

                provided_sha256 = sha256_file(target).lower()
            except Exception:
                provided_sha256 = ""

        if normalized_text is None and needs_content_lookup and target.exists() and target.is_file():
            try:
                data = target.read_bytes()
                normalized_text = data.decode("latin-1", errors="ignore").lower()
            except Exception:
                normalized_text = ""

        for item in self.iocs.get("file_iocs", []):
            needle = self._normalize_path(str(item.get("path_contains", "")))
            sha_ioc = str(item.get("sha256", "")).strip().lower()
            content_contains = str(item.get("content_contains", "")).strip().lower()
            needle_name = Path(needle).name.lower() if needle else ""

            matched_on: List[str] = []
            if needle:
                path_match = needle in t
                filename_fallback_match = bool(needle_name and needle_name == target_name)
                if path_match or filename_fallback_match:
                    matched_on.append("path")
            if sha_ioc and provided_sha256 and sha_ioc == provided_sha256:
                matched_on.append("sha256")
            if content_contains and normalized_text and content_contains in normalized_text:
                matched_on.append("content_contains")

            if not matched_on:
                continue

            hits.append(
                {
                    "type": "file_ioc",
                    "match": item,
                    "evidence": {
                        "path": str(target),
                        "sha256": provided_sha256 or None,
                        "matched_on": matched_on,
                    },
                }
            )
        return hits

    def match_text(self, text: str) -> List[Dict[str, Any]]:
        hits = []
        tl = text.lower()
        for item in self.iocs.get("network_iocs", []):
            ind = str(item.get("indicator","")).lower()
            if ind and ind in tl:
                hits.append({"type":"network_ioc", "match": item})
        return hits

    @staticmethod
    def _normalize_path(value: str) -> str:
        # Path IOCs are often authored with Windows separators; normalize so
        # matching still works if files are copied to a different location.
        return value.strip().lower().replace("\\", "/")
