from __future__ import annotations

from dataclasses import dataclass, asdict, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
import csv
import hashlib
import json
import os
import re
import subprocess
from functools import lru_cache

from app.core.util import make_candidate_id, sha256_file


INTERESTING_EXTENSIONS = {".exe", ".dll", ".sys", ".ps1", ".vbs", ".js", ".bat", ".lnk", ".scr"}


@dataclass
class Candidate:
    id: str
    type: str
    path: str
    sha256: Optional[str]
    size: Optional[int]
    created_at: Optional[str]
    modified_at: Optional[str]
    source: List[str]
    context: Dict[str, Any] = field(default_factory=dict)
    initial_flags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PersistenceFinding:
    category: str
    name: str
    location: str
    command: str
    resolved_paths: List[str]
    context: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PersistenceFindings:
    run_keys: List[PersistenceFinding] = field(default_factory=list)
    scheduled_tasks: List[PersistenceFinding] = field(default_factory=list)
    services: List[PersistenceFinding] = field(default_factory=list)
    linked_candidate_paths: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_keys": [x.to_dict() for x in self.run_keys],
            "scheduled_tasks": [x.to_dict() for x in self.scheduled_tasks],
            "services": [x.to_dict() for x in self.services],
            "linked_candidate_paths": self.linked_candidate_paths,
        }


def _utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _get_env_path(name: str) -> Optional[Path]:
    value = os.environ.get(name)
    if not value:
        return None
    try:
        return Path(value).expanduser()
    except Exception:
        return None


def user_writable_prefixes() -> List[Path]:
    # Files launched from user-controlled locations are generally more suspicious than system paths.
    paths = [
        _get_env_path("APPDATA"),
        _get_env_path("LOCALAPPDATA"),
        _get_env_path("TEMP"),
        _get_env_path("TMP"),
        _get_env_path("PUBLIC"),
        _get_env_path("USERPROFILE"),
    ]
    user_profile = _get_env_path("USERPROFILE")
    if user_profile:
        paths.extend([user_profile / "Downloads", user_profile / "Desktop"])
    return [p for p in paths if p]


def is_user_writable_location(path: str | Path) -> bool:
    try:
        p = Path(path).resolve()
    except Exception:
        return False
    for prefix in user_writable_prefixes():
        try:
            if p.is_relative_to(prefix.resolve()):
                return True
        except Exception:
            continue
    return False


def _run_powershell_json(script: str) -> List[Dict[str, Any]]:
    # Discovery uses PowerShell as a simple bridge into Windows system inventory commands.
    cmd = ["powershell", "-NoProfile", "-Command", script]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=35)
    if proc.returncode != 0:
        return []
    raw = proc.stdout.strip()
    if not raw:
        return []
    try:
        payload = json.loads(raw)
    except Exception:
        return []
    if isinstance(payload, list):
        return [x for x in payload if isinstance(x, dict)]
    if isinstance(payload, dict):
        return [payload]
    return []


@lru_cache(maxsize=4096)
def get_authenticode_status(path: str) -> str:
    # Cache signature lookups because the same file can appear through multiple discovery paths.
    if not path:
        return "unknown"
    escaped = path.replace("'", "''")
    script = (
        f"$sig = Get-AuthenticodeSignature -LiteralPath '{escaped}' -ErrorAction SilentlyContinue; "
        "if ($null -eq $sig) { @{ Status = 'Unknown' } | ConvertTo-Json } "
        "else { @{ Status = [string]$sig.Status } | ConvertTo-Json }"
    )
    rows = _run_powershell_json(script)
    if not rows:
        return "unknown"
    status = str(rows[0].get("Status", "")).strip().lower()
    if status == "valid":
        return "signed"
    if status in {"notsigned", "hashmismatch", "nottrusted", "unknownerror"}:
        return "unsigned"
    return "unknown"


def _safe_stat(path: Path) -> Dict[str, Any]:
    try:
        st = path.stat()
        return {
            "size": int(st.st_size),
            "created_at": _utc_iso(st.st_ctime),
            "modified_at": _utc_iso(st.st_mtime),
        }
    except Exception:
        return {"size": None, "created_at": None, "modified_at": None}


def _extract_paths(command: str) -> List[str]:
    # Pull executable/script paths out of registry, task, and service command strings.
    if not command:
        return []
    parts = re.findall(r'"([^"]+\.(?:exe|dll|sys|scr|bat|cmd|ps1|vbs|js|lnk))"|([A-Za-z]:\\[^"\s]+\.(?:exe|dll|sys|scr|bat|cmd|ps1|vbs|js|lnk))', command, flags=re.IGNORECASE)
    paths: List[str] = []
    for a, b in parts:
        candidate = a or b
        if candidate:
            paths.append(candidate.strip())
    return list(dict.fromkeys(paths))


def discover_running_process_binaries(enable_signature_check: bool = False) -> List[Candidate]:
    # Build process candidates from live Windows process information.
    rows = _run_powershell_json(
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Depth 3"
    )
    by_pid = {int(r.get("ProcessId")): str(r.get("Name", "")) for r in rows if r.get("ProcessId") is not None}
    out: List[Candidate] = []

    for row in rows:
        pid = row.get("ProcessId")
        ppid = row.get("ParentProcessId")
        path = row.get("ExecutablePath")
        name = str(row.get("Name", ""))
        cmd = str(row.get("CommandLine", "") or "")
        flags: List[str] = []
        sha = None
        size = None
        created_at = None
        modified_at = None

        if not path:
            flags.append("missing_executable_path")
            path = ""
        p_obj = Path(path) if path else None
        signature_status = "unknown"
        if p_obj and p_obj.exists():
            meta = _safe_stat(p_obj)
            size = meta["size"]
            created_at = meta["created_at"]
            modified_at = meta["modified_at"]
            try:
                sha = sha256_file(p_obj)
            except Exception:
                flags.append("hash_failed")
            if enable_signature_check:
                try:
                    signature_status = get_authenticode_status(str(p_obj))
                except Exception:
                    signature_status = "unknown"
        elif path:
            flags.append("inaccessible_or_missing_file")

        if path and is_user_writable_location(path):
            flags.append("user_writable_location")
        if path and Path(path).suffix.lower() not in INTERESTING_EXTENSIONS and Path(path).suffix:
            flags.append("unusual_executable_extension")

        out.append(
            Candidate(
                id=make_candidate_id(path, sha),
                type="process",
                path=path,
                sha256=sha,
                size=size,
                created_at=created_at,
                modified_at=modified_at,
                source=["process"],
                context={
                    "pid": pid,
                    "process_name": name,
                    "ppid": ppid,
                    "parent_name": by_pid.get(int(ppid), "") if isinstance(ppid, int) else "",
                    "command_line": cmd,
                    "signature_status": signature_status,
                },
                initial_flags=flags,
            )
        )
    return out


def _discover_scheduled_tasks_powershell() -> List[PersistenceFinding]:
    rows = _run_powershell_json(
        "Get-ScheduledTask -ErrorAction SilentlyContinue | "
        "ForEach-Object { "
        "$actions = @(); if ($_.Actions) { $actions = $_.Actions | ForEach-Object { [string]$_.Execute + ' ' + [string]$_.Arguments } }; "
        "$triggers = @(); if ($_.Triggers) { $triggers = $_.Triggers | ForEach-Object { [string]$_.ToString() } }; "
        "[PSCustomObject]@{ "
        "TaskName=[string]$_.TaskName; "
        "TaskPath=[string]$_.TaskPath; "
        "TaskToRun=($actions -join ' | '); "
        "Triggers=($triggers -join ' | '); "
        "State=[string]$_.State "
        "} "
        "} | ConvertTo-Json -Depth 5"
    )
    out: List[PersistenceFinding] = []
    for row in rows:
        task_name = str(row.get("TaskName", "")).strip()
        task_path = str(row.get("TaskPath", "")).strip()
        task_to_run = str(row.get("TaskToRun", "")).strip()
        paths = _extract_paths(task_to_run)
        out.append(
            PersistenceFinding(
                category="task",
                name=task_name,
                location=f"{task_path}{task_name}",
                command=task_to_run,
                resolved_paths=paths,
                context={"triggers": row.get("Triggers", ""), "status": row.get("State", "")},
            )
        )
    return out


def _discover_scheduled_tasks_schtasks_csv() -> List[PersistenceFinding]:
    out: List[PersistenceFinding] = []
    try:
        proc = subprocess.run(
            ["schtasks", "/query", "/fo", "csv", "/v"],
            capture_output=True,
            text=True,
            timeout=35,
        )
    except Exception:
        return out
    if proc.returncode != 0 or not proc.stdout:
        return out
    reader = csv.DictReader(proc.stdout.splitlines())
    for row in reader:
        keys = {str(k).strip().lower(): k for k in row.keys() if k}
        task_name_key = keys.get("taskname") or keys.get("task name")
        run_key = keys.get("task to run") or keys.get("actions")
        sched_key = keys.get("schedule") or keys.get("schedule type")
        status_key = keys.get("status")
        task_name = str(row.get(task_name_key, "")).strip() if task_name_key else ""
        task_to_run = str(row.get(run_key, "")).strip() if run_key else ""
        paths = _extract_paths(task_to_run)
        out.append(
            PersistenceFinding(
                category="task",
                name=task_name,
                location=task_name,
                command=task_to_run,
                resolved_paths=paths,
                context={
                    "schedule": str(row.get(sched_key, "")).strip() if sched_key else "",
                    "status": str(row.get(status_key, "")).strip() if status_key else "",
                },
            )
        )
    return out


def _discover_scheduled_tasks() -> List[PersistenceFinding]:
    # Prefer PowerShell task discovery, with schtasks.exe as a fallback.
    tasks = _discover_scheduled_tasks_powershell()
    if tasks:
        return tasks
    return _discover_scheduled_tasks_schtasks_csv()


def discover_persistence() -> PersistenceFindings:
    # Persistence discovery collects the main Windows auto-start mechanisms used by malware.
    import winreg

    result = PersistenceFindings()
    run_locations = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
    ]

    for hive, subkey, hive_name in run_locations:
        try:
            key = winreg.OpenKey(hive, subkey)
        except Exception:
            continue
        idx = 0
        while True:
            try:
                value_name, value_data, _ = winreg.EnumValue(key, idx)
                idx += 1
            except OSError:
                break
            command = str(value_data or "")
            paths = _extract_paths(command)
            result.run_keys.append(
                PersistenceFinding(
                    category="registry_run",
                    name=value_name,
                    location=f"{hive_name}\\{subkey}",
                    command=command,
                    resolved_paths=paths,
                )
            )
            result.linked_candidate_paths.extend(paths)
        try:
            winreg.CloseKey(key)
        except Exception:
            pass

    for task in _discover_scheduled_tasks():
        result.scheduled_tasks.append(task)
        result.linked_candidate_paths.extend(task.resolved_paths)

    rows = _run_powershell_json(
        "Get-CimInstance Win32_Service | "
        "Select-Object Name,DisplayName,StartMode,PathName,State | ConvertTo-Json -Depth 3"
    )
    for row in rows:
        path_name = str(row.get("PathName", "") or "")
        paths = _extract_paths(path_name)
        result.services.append(
            PersistenceFinding(
                category="service",
                name=str(row.get("Name", "")).strip(),
                location=str(row.get("DisplayName", "")).strip(),
                command=path_name,
                resolved_paths=paths,
                context={"start_mode": row.get("StartMode", ""), "state": row.get("State", "")},
            )
        )
        result.linked_candidate_paths.extend(paths)

    result.linked_candidate_paths = list(dict.fromkeys(p for p in result.linked_candidate_paths if p))
    return result


def _interesting_default_dirs() -> List[Path]:
    # These are common locations where staged payloads or dropped artifacts are often found.
    dirs: List[Path] = []
    for key in ("APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "TEMP", "PUBLIC"):
        p = _get_env_path(key)
        if p:
            dirs.append(p)
    user_profile = _get_env_path("USERPROFILE")
    if user_profile:
        dirs.extend(
            [
                user_profile / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
                user_profile / "Desktop",
                user_profile / "Downloads",
            ]
        )
    program_data = _get_env_path("PROGRAMDATA")
    if program_data:
        dirs.append(program_data / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    return [d for d in dirs if d.exists()]


def should_include_file(
    path: Path,
    *,
    now: datetime,
    extensions: Iterable[str],
    time_range_days: int,
) -> bool:
    # File selection is intentionally simple: extension + optional recent activity window.
    ext_set = {e.lower() for e in extensions}
    if path.suffix.lower() not in ext_set:
        return False
    try:
        st = path.stat()
    except Exception:
        return False
    if time_range_days <= 0:
        return True
    cutoff = now - timedelta(days=time_range_days)
    created = datetime.fromtimestamp(st.st_ctime, tz=timezone.utc)
    modified = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc)
    return created >= cutoff or modified >= cutoff


def discover_common_drop_locations(
    time_range_days: int = 7,
    extensions: Iterable[str] | None = None,
    max_files_per_dir: int = 300,
) -> List[Candidate]:
    # This walk is the "drop location" half of triage: find recently touched executable/script artifacts.
    exts = list(extensions or INTERESTING_EXTENSIONS)
    now = datetime.now(timezone.utc)
    out: List[Candidate] = []

    for base in _interesting_default_dirs():
        for root, _, files in os.walk(base):
            if max_files_per_dir > 0:
                files = files[:max_files_per_dir]
            for name in files:
                p = Path(root) / name
                if not should_include_file(p, now=now, extensions=exts, time_range_days=time_range_days):
                    continue
                meta = _safe_stat(p)
                flags: List[str] = []
                if is_user_writable_location(p):
                    flags.append("user_writable_location")
                sha = None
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
                        size=meta["size"],
                        created_at=meta["created_at"],
                        modified_at=meta["modified_at"],
                        source=["drop_location"],
                        context={"base_directory": str(base)},
                        initial_flags=flags,
                    )
                )
    return out
