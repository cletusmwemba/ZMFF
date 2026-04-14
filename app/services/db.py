import json
from pathlib import Path
from typing import Any, Dict, Optional, List

from app.core.paths import BUNDLED_DB_DIR, RUNTIME_DB_DIR, ensure_runtime_layout

DEFAULT_FILES = {
    "users.json": {"users": []},
    "yara_rules.json": {"rules": []},
    "iocs.json": {"file_iocs": [], "registry_iocs": [], "network_iocs": [], "process_iocs": []},
    "scan_logs.json": {"scans": []},
    "malware_profiles.json": {"profiles": []},
    "config.json": {
  "project": "ZMFF",
  "version": "0.2.0",
  "scan": {
    "selected_extensions": [
      ".exe",
      ".dll",
      ".sys",
      ".scr",
      ".ps1",
      ".bat",
      ".cmd",
      ".vbs",
      ".js",
      ".hta",
      ".msi",
      ".docm",
      ".xlsm",
      ".pptm",
      ".lnk",
      ".txt",
      ".json",
      ".yar",
      ".yara",
      ".bin",
      ".dat"
    ],
    "max_file_mb": 25,
    "exclude_dirs": [
      ".venv",
      "__pycache__",
      "node_modules",
      ".git",
      "reports",
      "logs"
    ]
  },
  "auth": {
    "session_secret": "",
    "session_max_age_seconds": 43200,
    "reset_token_max_age_seconds": 900
  },
  "ui": {
    "primary_blue": "#1E5EFF",
    "primary_blue_dark": "#1239C7",
    "accent": "#2DD4BF"
  }
}
}

class JsonDB:
    def __init__(self, db_dir: Path | None = None):
        self.db_dir = db_dir or RUNTIME_DB_DIR

    def ensure_initialized(self) -> None:
        ensure_runtime_layout()
        self.db_dir.mkdir(parents=True, exist_ok=True)
        for fname, content in DEFAULT_FILES.items():
            path = self.db_dir / fname
            if not path.exists():
                bundled = BUNDLED_DB_DIR / fname
                if bundled.exists() and bundled.is_file():
                    path.write_text(bundled.read_text(encoding="utf-8"), encoding="utf-8")
                else:
                    self._write_json(path, content)

    def read(self, filename: str) -> Dict[str, Any]:
        return self._read_json(self.db_dir / filename)

    def write(self, filename: str, data: Dict[str, Any]) -> None:
        self._write_json(self.db_dir / filename, data)

    def append_scan(self, scan: Dict[str, Any]) -> None:
        data = self.read("scan_logs.json")
        scans = data.get("scans", [])
        scans.append(scan)
        data["scans"] = scans
        self.write("scan_logs.json", data)

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        for s in self.read("scan_logs.json").get("scans", []):
            if s.get("scan_id") == scan_id:
                return s
        return None

    def get_recent_scans(self, n: int = 10) -> List[Dict[str, Any]]:
        scans = self.read("scan_logs.json").get("scans", [])
        return list(reversed(scans[-n:]))

    def delete_scan(self, scan_id: str) -> bool:
        data = self.read("scan_logs.json")
        scans = data.get("scans", [])
        before = len(scans)
        scans = [s for s in scans if s.get("scan_id") != scan_id]
        if len(scans) == before:
            return False
        data["scans"] = scans
        self.write("scan_logs.json", data)
        return True

    def clear_scans(self) -> int:
        data = self.read("scan_logs.json")
        removed = len(data.get("scans", []))
        data["scans"] = []
        self.write("scan_logs.json", data)
        return removed

    def status_counts(self) -> Dict[str, int]:
        users = self.read("users.json").get("users", [])
        rules = self.read("yara_rules.json").get("rules", [])
        iocs = self.read("iocs.json")
        scans = self.read("scan_logs.json").get("scans", [])
        return {
            "users": len(users),
            "rules": len(rules),
            "iocs": sum(len(v) for v in iocs.values() if isinstance(v, list)),
            "scans": len(scans),
        }

    @staticmethod
    def _read_json(path: Path) -> Dict[str, Any]:
        if not path.exists():
            return {}
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def _write_json(path: Path, data: Dict[str, Any]) -> None:
        with path.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
