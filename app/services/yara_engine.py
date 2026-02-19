from __future__ import annotations
from pathlib import Path
from typing import List, Dict, Any
import yara

class YaraEngine:
    def __init__(self, rules_sources: List[str]):
        self.rules = yara.compile(source="\n\n".join(rules_sources)) if rules_sources else None

    def scan_file(self, file_path: Path) -> List[Dict[str, Any]]:
        if not self.rules:
            return []
        matches = self.rules.match(str(file_path))
        out = []
        for m in matches:
            out.append({
                "rule": m.rule,
                "tags": list(m.tags),
                "meta": dict(m.meta),
                "strings": [{"identifier": s.identifier, "offset": (s.instances[0].offset if s.instances else None)} for s in m.strings[:20]]
            })
        return out
