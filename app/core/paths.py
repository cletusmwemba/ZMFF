from __future__ import annotations

import os
import sys
from pathlib import Path


APP_NAME = "ZMFF"


def _bundled_root() -> Path:
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)  # type: ignore[attr-defined]
    return Path(__file__).resolve().parents[2]


BUNDLED_ROOT = _bundled_root()


def _default_runtime_home() -> Path:
    override = os.environ.get("ZMFF_RUNTIME_HOME", "").strip()
    if override:
        return Path(override).expanduser()

    if getattr(sys, "frozen", False) and os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if base:
            return Path(base) / APP_NAME

    if getattr(sys, "frozen", False):
        return Path.home() / f".{APP_NAME.lower()}"

    return BUNDLED_ROOT / ".runtime"


RUNTIME_HOME = _default_runtime_home()
RUNTIME_DB_DIR = RUNTIME_HOME / "database"
RUNTIME_REPORTS_DIR = RUNTIME_HOME / "reports"
RUNTIME_LOGS_DIR = RUNTIME_HOME / "logs"
RUNTIME_CASES_DIR = RUNTIME_HOME / "cases"

BUNDLED_DB_DIR = BUNDLED_ROOT / "database"
BUNDLED_RULES_DIR = BUNDLED_ROOT / "rules"
BUNDLED_SAMPLES_DIR = BUNDLED_ROOT / "samples"
BUNDLED_TEMPLATES_DIR = BUNDLED_ROOT / "app" / "web" / "templates"
BUNDLED_STATIC_DIR = BUNDLED_ROOT / "app" / "web" / "static"


def ensure_runtime_layout() -> None:
    for path in (RUNTIME_HOME, RUNTIME_DB_DIR, RUNTIME_REPORTS_DIR, RUNTIME_LOGS_DIR, RUNTIME_CASES_DIR):
        path.mkdir(parents=True, exist_ok=True)
