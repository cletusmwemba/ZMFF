from __future__ import annotations
from pathlib import Path
from typing import Dict, Any, List

class IocEngine:
    def __init__(self, iocs: Dict[str, Any]):
        self.iocs = iocs

    def match_paths(self, target: Path) -> List[Dict[str, Any]]:
        hits = []
        t = str(target).lower()
        for item in self.iocs.get("file_iocs", []):
            needle = str(item.get("path_contains","")).lower()
            if needle and needle in t:
                hits.append({"type":"file_ioc", "match": item, "evidence": {"path": str(target)}})
        return hits

    def match_text(self, text: str) -> List[Dict[str, Any]]:
        hits = []
        tl = text.lower()
        for item in self.iocs.get("network_iocs", []):
            ind = str(item.get("indicator","")).lower()
            if ind and ind in tl:
                hits.append({"type":"network_ioc", "match": item})
        return hits
