from collections import deque
import json
from pathlib import Path
from datetime import datetime, timezone
from typing import Any, Dict, List

from app.core.paths import RUNTIME_LOGS_DIR, ensure_runtime_layout

LOG_DIR = RUNTIME_LOGS_DIR
AUDIT_LOG = LOG_DIR / "audit.jsonl"

class AuditLogger:
    def __init__(self):
        ensure_runtime_layout()
        LOG_DIR.mkdir(parents=True, exist_ok=True)

    def log_event(self, actor: str, action: str, details: Dict[str, Any]) -> None:
        entry = {
            "time": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "action": action,
            "details": details,
        }
        with AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def tail(self, n: int = 10) -> List[Dict[str, Any]]:
        if not AUDIT_LOG.exists():
            return []
        out = []
        with AUDIT_LOG.open("r", encoding="utf-8") as handle:
            lines = deque(handle, maxlen=max(0, n))
        for line in lines:
            try:
                out.append(json.loads(line))
            except Exception:
                continue
        return out
