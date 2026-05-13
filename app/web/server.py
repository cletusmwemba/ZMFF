from __future__ import annotations

import os
import re
import secrets
import threading
import webbrowser
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.core.paths import (
    BUNDLED_ROOT,
    BUNDLED_SAMPLES_DIR,
    BUNDLED_STATIC_DIR,
    BUNDLED_TEMPLATES_DIR,
    RUNTIME_CASES_DIR,
    RUNTIME_HOME,
    RUNTIME_REPORTS_DIR,
)
from app.services.db import JsonDB
from app.services.auth import AuthService
from app.services.logger import AuditLogger
from app.services.scanner import ScanCancelledError, Scanner, make_scan_id
from app.services.reporting import ReportService
from app.services.triage import TriageCancelledError, TriageService
from app.services.cases import CaseService

ROOT = BUNDLED_ROOT
DEMO_REFERENCE_TARGET = BUNDLED_SAMPLES_DIR / "reference_evidence"
WEB_HOST = "127.0.0.1"
WEB_PORT = 8000
templates = Jinja2Templates(directory=str(BUNDLED_TEMPLATES_DIR))

app = FastAPI(title="ZMFF")
app.mount("/static", StaticFiles(directory=str(BUNDLED_STATIC_DIR)), name="static")

# These shared service instances are created once and reused by incoming requests.
db = JsonDB()
db.ensure_initialized()
auth = AuthService(db)
logger = AuditLogger()
scanner = Scanner(db)
reporter = ReportService(db)
triage = TriageService(db)
cases = CaseService()
SCAN_PROGRESS: Dict[str, Dict[str, Any]] = {}
TRIAGE_PROGRESS: Dict[str, Dict[str, Any]] = {}
IOC_SECTIONS = {"file_iocs", "registry_iocs", "network_iocs", "process_iocs"}


def _asset_version() -> str:
    js_path = BUNDLED_STATIC_DIR / "js" / "app.js"
    css_path = BUNDLED_STATIC_DIR / "css" / "style.css"
    latest = 0.0
    for path in (js_path, css_path):
        try:
            latest = max(latest, path.stat().st_mtime)
        except OSError:
            continue
    return str(int(latest or datetime.now(timezone.utc).timestamp()))

def _ensure_auth_config() -> Dict[str, Any]:
    # Persist auth defaults in config.json so sessions survive restarts consistently.
    config = db.read("config.json")
    auth_cfg = config.get("auth", {})
    changed = False
    if not auth_cfg.get("session_secret"):
        auth_cfg["session_secret"] = secrets.token_urlsafe(32)
        changed = True
    if "session_max_age_seconds" not in auth_cfg:
        auth_cfg["session_max_age_seconds"] = 43200
        changed = True
    if "reset_token_max_age_seconds" not in auth_cfg:
        auth_cfg["reset_token_max_age_seconds"] = 900
        changed = True
    if changed:
        config["auth"] = auth_cfg
        db.write("config.json", config)
    return auth_cfg


AUTH_CONFIG = _ensure_auth_config()
SECRET_KEY = os.environ.get("ZMFF_SESSION_SECRET", AUTH_CONFIG["session_secret"])
SESSION_MAX_AGE = int(AUTH_CONFIG.get("session_max_age_seconds", 43200))
RESET_TOKEN_MAX_AGE = int(AUTH_CONFIG.get("reset_token_max_age_seconds", 900))
SESSION_SERIALIZER = URLSafeTimedSerializer(SECRET_KEY, salt="zmff-auth")
RESET_SERIALIZER = URLSafeTimedSerializer(SECRET_KEY, salt="zmff-reset")


def _render_login(
    request: Request,
    *,
    error: Optional[str] = None,
    message: Optional[str] = None,
    reset_required: bool = False,
    reset_token: str = "",
    username: str = "",
) -> HTMLResponse:
    return templates.TemplateResponse(
        "login.html",
        {
            "request": request,
            "error": error,
            "message": message,
            "reset_required": reset_required,
            "reset_token": reset_token,
            "username": username,
            "user": None,
            "role": None,
            "runtime_home": str(RUNTIME_HOME),
            "asset_version": _asset_version(),
            "active_nav": "login",
        },
    )


def _build_workspace_context(request: Request, user: Dict[str, Any], active_view: str) -> Dict[str, Any]:
    # Gather the dashboard data that multiple workspace pages need.
    status = db.status_counts()
    recent_scans = db.get_recent_scans(10)
    recent_cases = cases.list_cases(limit=100)
    yara_rules = db.read("yara_rules.json").get("rules", [])
    config = db.read("config.json")

    total_findings = sum(int((case.get("summary") or {}).get("scored_findings", 0)) for case in recent_cases)
    total_high = sum(int((case.get("summary") or {}).get("high_risk", 0)) for case in recent_cases)

    return {
        "request": request,
        "user": user["username"],
        "role": user["role"],
        "csrf_token": user["csrf_token"],
        "status": status,
        "recent_scans": recent_scans,
        "recent_cases": recent_cases,
        "yara_rules": yara_rules,
        "config": config,
        "default_target": str(ROOT),
        "demo_reference_target": str(DEMO_REFERENCE_TARGET),
        "runtime_home": str(RUNTIME_HOME),
        "runtime_reports_dir": str(RUNTIME_REPORTS_DIR),
        "asset_version": _asset_version(),
        "active_view": active_view,
        "active_nav": "rules" if active_view == "rules" else active_view,
        "summary_metrics": {
            "total_scans": status["scans"],
            "total_rules": status["rules"],
            "total_iocs": status["iocs"],
            "total_findings": total_findings,
            "total_high": total_high,
            "total_cases": len(recent_cases),
        },
    }


def _render_workspace(request: Request, active_view: str = "dashboard") -> HTMLResponse:
    # All main screens share the same auth gate and context builder.
    user = get_user(request)
    if not user:
        return _render_login(request)
    template_map = {
        "dashboard": "dashboard_view.html",
        "scan": "scan_view.html",
        "cases": "cases_view.html",
        "reports": "reports_view.html",
        "iocs": "iocs_view.html",
        "settings": "settings_view.html",
    }
    template_name = template_map.get(active_view, "dashboard_view.html")
    return templates.TemplateResponse(template_name, _build_workspace_context(request, user, active_view))


def _build_session_payload(username: str, role: str) -> Dict[str, str]:
    return {
        "username": username,
        "role": role,
        "csrf_token": secrets.token_urlsafe(24),
    }


def _set_session_cookie(request: Request, response: RedirectResponse, username: str, role: str) -> None:
    token = SESSION_SERIALIZER.dumps(_build_session_payload(username, role))
    response.set_cookie(
        "zmff_session",
        token,
        httponly=True,
        samesite="lax",
        secure=request.url.scheme == "https",
        max_age=SESSION_MAX_AGE,
    )


def _clear_session_cookie(response: RedirectResponse) -> None:
    response.delete_cookie("zmff_session", httponly=True, samesite="lax")


def get_user(request: Request) -> Optional[Dict[str, Any]]:
    # Session cookies only identify users who are still active and not awaiting a password reset.
    token = request.cookies.get("zmff_session")
    if not token:
        return None
    try:
        payload = SESSION_SERIALIZER.loads(token, max_age=SESSION_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None

    username = str(payload.get("username", "")).strip()
    if not username:
        return None

    user = auth.get_user(username)
    if not user or not user.get("is_active", True) or user.get("password_reset_required", False):
        return None

    return {
        "username": username,
        "role": user.get("role", "user"),
        "csrf_token": str(payload.get("csrf_token", "")),
    }


def _csrf_valid(request: Request, user: Dict[str, Any]) -> bool:
    token = request.headers.get("X-CSRF-Token", "")
    expected = str(user.get("csrf_token", ""))
    return bool(token and expected and secrets.compare_digest(token, expected))


def _require_auth_with_csrf(request: Request) -> Optional[JSONResponse]:
    # Mutation endpoints use both session auth and CSRF validation.
    user = get_user(request)
    if not user:
        return JSONResponse({"ok": False, "message": "Not authenticated"}, status_code=401)
    if not _csrf_valid(request, user):
        return JSONResponse({"ok": False, "message": "Invalid CSRF token"}, status_code=403)
    return None


def _require_auth(request: Request) -> Optional[JSONResponse]:
    if not get_user(request):
        return JSONResponse({"ok": False, "message": "Not authenticated"}, status_code=401)
    return None


def _require_admin_with_csrf(request: Request) -> Optional[JSONResponse]:
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    if not user or user.get("role") != "administrator":
        return JSONResponse({"ok": False, "message": "Administrator access required"}, status_code=403)
    return None


def _reload_analysis_services() -> None:
    global scanner, triage
    scanner = Scanner(db)
    triage = TriageService(db)


def _rule_name_from_source(source: str) -> str:
    match = re.search(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)", source)
    return match.group(1) if match else ""


def _validate_yara_source(source: str) -> Optional[str]:
    source = str(source or "").strip()
    if not source:
        return "YARA source is required"
    try:
        import yara

        yara.compile(source=source)
    except Exception as ex:
        return f"Invalid YARA source: {ex}"
    if not _rule_name_from_source(source):
        return "YARA source must contain a rule name"
    return None


def _write_rule_library(payload: Dict[str, Any]) -> None:
    db.write("yara_rules.json", payload)
    _reload_analysis_services()


def _write_ioc_library(payload: Dict[str, Any]) -> None:
    db.write("iocs.json", payload)
    _reload_analysis_services()

def _delete_report_files(scan_id: str) -> None:
    html_path = RUNTIME_REPORTS_DIR / f"scan_report_{scan_id}.html"
    xlsx_path = RUNTIME_REPORTS_DIR / f"scan_report_{scan_id}.xlsx"
    for path in (html_path, xlsx_path):
        try:
            if path.exists():
                path.unlink()
        except Exception:
            pass


def _report_files_exist(scan_id: str) -> bool:
    html_path = RUNTIME_REPORTS_DIR / f"scan_report_{scan_id}.html"
    xlsx_path = RUNTIME_REPORTS_DIR / f"scan_report_{scan_id}.xlsx"
    return html_path.exists() or xlsx_path.exists()

@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    return _render_workspace(request, "dashboard")


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard_view(request: Request):
    return _render_workspace(request, "dashboard")


@app.get("/scan", response_class=HTMLResponse)
def scan_view(request: Request):
    return _render_workspace(request, "scan")


@app.get("/cases-ui", response_class=HTMLResponse)
def cases_view(request: Request):
    return _render_workspace(request, "cases")


@app.get("/reports", response_class=HTMLResponse)
def reports_view(request: Request):
    return _render_workspace(request, "reports")


@app.get("/iocs", response_class=HTMLResponse)
def iocs_view(request: Request):
    user = get_user(request)
    if not user:
        return _render_login(request)
    ioc_data = db.read("iocs.json")
    sections = [
        ("File IOCs", "file_iocs", ioc_data.get("file_iocs", [])),
        ("Registry IOCs", "registry_iocs", ioc_data.get("registry_iocs", [])),
        ("Network IOCs", "network_iocs", ioc_data.get("network_iocs", [])),
        ("Process IOCs", "process_iocs", ioc_data.get("process_iocs", [])),
    ]
    return templates.TemplateResponse(
        "iocs_view.html",
        {
            **_build_workspace_context(request, user, "iocs"),
            "ioc_sections": sections,
            "active_nav": "iocs",
        },
    )


@app.get("/settings", response_class=HTMLResponse)
def settings_view(request: Request):
    return _render_workspace(request, "settings")

@app.post("/login")
def do_login(request: Request, username: str = Form(...), password: str = Form(...)):
    username = str(username or "").strip()
    res = auth.login(username, password)
    if not res.get("ok"):
        return _render_login(request, error=res.get("message", "Login failed"), username=username)
    if res.get("password_reset_required"):
        logger.log_event(actor=username, action="login_reset_required_web", details={})
        reset_token = RESET_SERIALIZER.dumps({"username": username})
        return _render_login(
            request,
            message="Password reset required before you can use the system.",
            reset_required=True,
            reset_token=reset_token,
            username=username,
        )
    logger.log_event(actor=username, action="login_web", details={"role": res["role"]})
    resp = RedirectResponse("/", status_code=303)
    _set_session_cookie(request, resp, username, str(res["role"]))
    return resp


@app.post("/forgot-password")
def forgot_password(request: Request, username: str = Form(...)):
    username = str(username or "").strip()
    logger.log_event(actor=username or "unknown", action="password_forgot_requested_web", details={"reset_issued": False})
    return _render_login(
        request,
        message="Password recovery requires an administrator to reset the account. No password reset token was issued.",
        username=username,
    )


@app.post("/reset-password")
def reset_password(
    request: Request,
    reset_token: str = Form(...),
    username: str = Form(""),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
):
    username = str(username or "").strip()
    if new_password != confirm_password:
        return _render_login(
            request,
            error="New password and confirmation do not match",
            reset_required=True,
            reset_token=reset_token,
            username=username,
        )
    try:
        payload = RESET_SERIALIZER.loads(reset_token, max_age=RESET_TOKEN_MAX_AGE)
    except SignatureExpired:
        return _render_login(
            request,
            error="Reset token expired. Sign in again to request a new reset token.",
            username=username,
        )
    except BadSignature:
        return _render_login(request, error="Invalid reset token. Sign in again.", username=username)

    token_username = str(payload.get("username", "")).strip()
    result = auth.reset_password(token_username, new_password)
    if not result.get("ok"):
        return _render_login(
            request,
            error=result.get("message", "Password reset failed"),
            reset_required=True,
            reset_token=reset_token,
            username=token_username or username,
        )

    logger.log_event(actor=token_username, action="password_reset_web", details={})
    resp = RedirectResponse("/", status_code=303)
    _set_session_cookie(request, resp, token_username, str(result["role"]))
    return resp

@app.get("/logout")
def logout():
    resp = RedirectResponse("/", status_code=303)
    _clear_session_cookie(resp)
    return resp

@app.post("/scan")
def scan(request: Request, target: str = Form(...), mode: str = Form("static")):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    actor = user["username"]
    p = Path(target).expanduser()

    if mode != "static":
        return JSONResponse({"ok": False, "message": "Only static scanning is enabled in this build"}, status_code=400)

    # Synchronous scan route used when the caller wants an immediate result.
    rec = scanner.run_static(p, actor=actor)
    reporter.export_scan(rec["scan_id"])
    logger.log_event(actor=actor, action="scan_static_web", details={"scan_id": rec["scan_id"], "target": target})
    return {"ok": True, "scan_id": rec["scan_id"], "findings_count": len(rec.get("findings",[])),
            "report_html": f"/report/html/{rec['scan_id']}", "report_xlsx": f"/report/xlsx/{rec['scan_id']}"}

@app.post("/browse/folder")
def browse_folder(request: Request):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error

    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askdirectory(title="Select folder to scan")
        root.destroy()
    except Exception as ex:
        return {"ok": False, "message": f"Folder picker failed: {ex}"}

    if not path:
        return {"ok": False, "message": "No folder selected"}
    return {"ok": True, "path": path}

@app.post("/browse/file")
def browse_file(request: Request):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error

    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(title="Select file to scan")
        root.destroy()
    except Exception as ex:
        return {"ok": False, "message": f"File picker failed: {ex}"}

    if not path:
        return {"ok": False, "message": "No file selected"}
    return {"ok": True, "path": path}

@app.post("/scan/start")
def scan_start(request: Request, target: str = Form(...), mode: str = Form("static")):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    actor = user["username"]
    p = Path(target).expanduser()
    if mode != "static":
        return JSONResponse({"ok": False, "message": "Only static scanning is enabled in this build"}, status_code=400)
    scan_id = make_scan_id()
    SCAN_PROGRESS[scan_id] = {
        "status": "queued",
        "progress": 0.0,
        "current_file": "",
        "done": False,
        "cancel_requested": False,
        "findings_count": 0,
        "report_html": None,
        "report_xlsx": None,
    }

    def worker():
        # Long-running scans are pushed to a background thread so the UI can poll progress.
        try:
            def progress_cb(done: int, total: int, current_file: str):
                SCAN_PROGRESS[scan_id].update({
                    "status": "running",
                    "progress": (done / total) if total else 1.0,
                    "current_file": current_file,
                })

            rec = scanner.run_static_with_progress(
                p,
                actor=actor,
                progress_cb=progress_cb,
                scan_id=scan_id,
                should_stop=lambda: bool(SCAN_PROGRESS.get(scan_id, {}).get("cancel_requested")),
            )
            reporter.export_scan(scan_id)
            logger.log_event(actor=actor, action="scan_static_web", details={"scan_id": scan_id, "target": target})
            SCAN_PROGRESS[scan_id].update({
                "status": "complete",
                "progress": 1.0,
                "current_file": "",
                "done": True,
                "findings_count": len(rec.get("findings", [])),
                "report_html": f"/report/html/{scan_id}",
                "report_xlsx": f"/report/xlsx/{scan_id}",
            })
            return
        except ScanCancelledError as ex:
            SCAN_PROGRESS[scan_id].update({
                "status": str(ex),
                "progress": 1.0,
                "current_file": "",
                "done": True,
            })
            logger.log_event(actor=actor, action="scan_static_canceled_web", details={"scan_id": scan_id, "target": target})
            return
        except Exception as ex:
            SCAN_PROGRESS[scan_id].update({
                "status": f"error: {ex}",
                "progress": 1.0,
                "done": True,
            })

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "scan_id": scan_id}

@app.get("/scan/progress/{scan_id}")
def scan_progress(request: Request, scan_id: str):
    auth_error = _require_auth(request)
    if auth_error:
        return auth_error
    state = SCAN_PROGRESS.get(scan_id)
    if not state:
        return JSONResponse({"ok": False, "message": "Scan not found"}, status_code=404)
    return state


@app.post("/scan/stop/{scan_id}")
def scan_stop(request: Request, scan_id: str):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    state = SCAN_PROGRESS.get(scan_id)
    if not state:
        return JSONResponse({"ok": False, "message": "Scan not found"}, status_code=404)
    if state.get("done"):
        return {"ok": False, "message": "Scan already finished", "scan_id": scan_id}
    state["cancel_requested"] = True
    state["status"] = "Cancel requested..."
    return {"ok": True, "scan_id": scan_id}


@app.post("/triage/start")
def triage_start(
    request: Request,
    mode: str = Form("quick"),
    case_name: str = Form("triage_case"),
    examiner: str = Form(""),
    days: int = Form(7),
    directories: str = Form(""),
    exclusions: str = Form(""),
    quarantine: bool = Form(False),
    check_signatures: bool = Form(False),
):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    actor = user["username"]
    triage_id = f"{datetime.now(timezone.utc).strftime('TRIAGE-%Y%m%d-%H%M%S-%f')}-{secrets.token_hex(3).upper()}"
    TRIAGE_PROGRESS[triage_id] = {
        "status": "queued",
        "progress": 0.0,
        "done": False,
        "cancel_requested": False,
        "case_id": None,
        "summary": {},
        "report_json": None,
        "hashes_csv": None,
        "persistence_json": None,
    }

    dir_list = [x.strip() for x in directories.split(";") if x.strip()]
    exclusion_list = [x.strip() for x in exclusions.split(";") if x.strip()]
    triage_config = {
        "mode": mode,
        "time_range_days": int(days or 0),
        "directories": dir_list,
        "exclusions": exclusion_list,
        "check_signatures": bool(check_signatures),
    }

    def worker():
        # Triage is also backgrounded because discovery and analysis can take longer than a normal scan.
        try:
            def progress_cb(progress: float, status: str):
                TRIAGE_PROGRESS[triage_id].update({"progress": progress, "status": status})

            TRIAGE_PROGRESS[triage_id].update({"status": "running", "progress": 0.01})
            if mode == "full":
                report = triage.run_full_scan(
                    config=triage_config,
                    progress_cb=progress_cb,
                    should_stop=lambda: bool(TRIAGE_PROGRESS.get(triage_id, {}).get("cancel_requested")),
                ).to_dict()
            else:
                report = triage.run_quick_triage(
                    config=triage_config,
                    progress_cb=progress_cb,
                    should_stop=lambda: bool(TRIAGE_PROGRESS.get(triage_id, {}).get("cancel_requested")),
                ).to_dict()

            case_out = cases.create_case(
                case_name=case_name or "triage_case",
                examiner=examiner or actor,
                scan_config=triage_config,
                triage_report=report,
                quarantine=bool(quarantine),
            )
            logger.log_event(
                actor=actor,
                action="triage_web",
                details={"triage_id": triage_id, "mode": mode, "case_id": case_out["case_id"]},
            )
            TRIAGE_PROGRESS[triage_id].update(
                {
                    "status": "complete",
                    "progress": 1.0,
                    "done": True,
                    "case_id": case_out["case_id"],
                    "summary": report.get("summary", {}),
                    "report_json": f"/cases/{case_out['case_id']}/file/report.json",
                    "hashes_csv": f"/cases/{case_out['case_id']}/file/hashes.csv",
                    "persistence_json": f"/cases/{case_out['case_id']}/file/persistence.json",
                }
            )
        except TriageCancelledError as ex:
            TRIAGE_PROGRESS[triage_id].update({"status": str(ex), "progress": 1.0, "done": True})
            logger.log_event(actor=actor, action="triage_canceled_web", details={"triage_id": triage_id, "mode": mode})
        except Exception as ex:
            TRIAGE_PROGRESS[triage_id].update({"status": f"error: {ex}", "progress": 1.0, "done": True})

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "triage_id": triage_id}


@app.get("/triage/progress/{triage_id}")
def triage_progress(request: Request, triage_id: str):
    auth_error = _require_auth(request)
    if auth_error:
        return auth_error
    state = TRIAGE_PROGRESS.get(triage_id)
    if not state:
        return JSONResponse({"ok": False, "message": "Triage not found"}, status_code=404)
    return state


@app.post("/triage/stop/{triage_id}")
def stop_triage(request: Request, triage_id: str):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    state = TRIAGE_PROGRESS.get(triage_id)
    if not state:
        return JSONResponse({"ok": False, "message": "Triage not found"}, status_code=404)
    if state.get("done"):
        return {"ok": False, "message": "Triage already finished", "triage_id": triage_id}
    state["cancel_requested"] = True
    state["status"] = "Cancel requested..."
    return {"ok": True, "triage_id": triage_id}


@app.get("/cases")
def list_cases(request: Request):
    user = get_user(request)
    if not user:
        return JSONResponse({"ok": False, "message": "Not authenticated"}, status_code=401)
    return {"ok": True, "cases": cases.list_cases(limit=100)}


@app.get("/cases/{case_id}/report")
def case_report(request: Request, case_id: str):
    user = get_user(request)
    if not user:
        return JSONResponse({"ok": False, "message": "Not authenticated"}, status_code=401)
    payload = cases.load_case_report(case_id)
    if not payload:
        return JSONResponse({"ok": False, "message": "Case not found"}, status_code=404)
    return {"ok": True, "report": payload}


@app.post("/cases/delete/{case_id}")
def delete_case(request: Request, case_id: str):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    try:
        deleted = cases.delete_case(case_id)
    except Exception as ex:
        return JSONResponse({"ok": False, "message": f"Could not delete case: {ex}"}, status_code=500)

    if not deleted:
        return JSONResponse({"ok": False, "message": "Case not found"}, status_code=404)

    logger.log_event(actor=user["username"], action="case_delete_web", details={"case_id": case_id})
    return {"ok": True, "case_id": case_id}


@app.get("/cases/{case_id}/file/{name}")
def case_file(request: Request, case_id: str, name: str):
    user = get_user(request)
    if not user:
        return JSONResponse({"ok": False, "message": "Not authenticated"}, status_code=401)
    allowed = {"report.json", "hashes.csv", "persistence.json", "config.json", "quarantine_manifest.json"}
    if name not in allowed:
        return JSONResponse({"ok": False, "message": "Unsupported file"}, status_code=400)
    path = RUNTIME_CASES_DIR / case_id / name
    if not path.exists():
        return JSONResponse({"ok": False, "message": "File not found"}, status_code=404)
    media = "application/json" if name.endswith(".json") else "text/csv"
    return FileResponse(str(path), media_type=media, filename=name)

@app.post("/scans/delete/{scan_id}")
def delete_scan(request: Request, scan_id: str):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    deleted = db.delete_scan(scan_id)
    if not deleted:
        return JSONResponse({"ok": False, "message": "Scan not found"}, status_code=404)

    _delete_report_files(scan_id)
    SCAN_PROGRESS.pop(scan_id, None)
    logger.log_event(actor=user["username"], action="scan_delete_web", details={"scan_id": scan_id})
    return {"ok": True, "scan_id": scan_id}


@app.post("/reports/delete/{scan_id}")
def delete_report_files(request: Request, scan_id: str):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    if not _report_files_exist(scan_id):
        return JSONResponse({"ok": False, "message": "Report files not found"}, status_code=404)
    _delete_report_files(scan_id)
    logger.log_event(actor=user["username"], action="report_delete_web", details={"scan_id": scan_id})
    return {"ok": True, "scan_id": scan_id}

@app.post("/scans/clear")
def clear_scans(request: Request):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    scan_ids = [s.get("scan_id") for s in db.read("scan_logs.json").get("scans", []) if s.get("scan_id")]
    removed = db.clear_scans()
    for scan_id in scan_ids:
        _delete_report_files(scan_id)
        SCAN_PROGRESS.pop(scan_id, None)

    logger.log_event(actor=user["username"], action="scan_clear_web", details={"removed": removed})
    return {"ok": True, "removed": removed}

@app.get("/report/html/{scan_id}")
def report_html(scan_id: str):
    path = RUNTIME_REPORTS_DIR / f"scan_report_{scan_id}.html"
    needs_refresh = not path.exists()
    if path.exists():
        try:
            needs_refresh = "Mitigation" not in path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            needs_refresh = True
    if needs_refresh:
        try:
            reporter.export_scan(scan_id)
        except ValueError:
            return JSONResponse({"ok": False, "message": "Report not found"}, status_code=404)
    return FileResponse(str(path), media_type="text/html")

@app.get("/report/xlsx/{scan_id}")
def report_xlsx(scan_id: str):
    path = RUNTIME_REPORTS_DIR / f"scan_report_{scan_id}.xlsx"
    if not path.exists():
        try:
            reporter.export_scan(scan_id)
        except ValueError:
            return JSONResponse({"ok": False, "message": "Report not found"}, status_code=404)
    return FileResponse(str(path), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@app.post("/rules/add")
def add_rule(
    request: Request,
    rule_id: str = Form(""),
    name: str = Form(""),
    family_label: str = Form(""),
    severity: str = Form("medium"),
    source_reference: str = Form(""),
    yara_source: str = Form(...),
):
    auth_error = _require_admin_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    validation_error = _validate_yara_source(yara_source)
    if validation_error:
        return JSONResponse({"ok": False, "message": validation_error}, status_code=400)

    payload = db.read("yara_rules.json")
    rules = payload.get("rules", [])
    generated_name = _rule_name_from_source(yara_source)
    final_rule_id = str(rule_id or f"YARA-CUSTOM-{secrets.token_hex(4).upper()}").strip()
    if any(str(item.get("rule_id", "")).lower() == final_rule_id.lower() for item in rules):
        return JSONResponse({"ok": False, "message": "Rule ID already exists"}, status_code=409)

    item = {
        "rule_id": final_rule_id,
        "name": str(name or generated_name or final_rule_id).strip(),
        "family_label": str(family_label or "CUSTOM").strip(),
        "severity": str(severity or "medium").strip().lower(),
        "strict": False,
        "source_name": "Operator import",
        "source_reference": str(source_reference or "").strip(),
        "yara_source": str(yara_source or "").strip(),
    }
    if item["severity"] not in {"low", "medium", "high"}:
        return JSONResponse({"ok": False, "message": "Severity must be low, medium, or high"}, status_code=400)

    rules.append(item)
    payload["rules"] = rules
    _write_rule_library(payload)
    logger.log_event(actor=user["username"], action="rule_add_web", details={"rule_id": final_rule_id})
    return {"ok": True, "rule": item}


@app.post("/rules/delete/{rule_id}")
def delete_rule(request: Request, rule_id: str):
    auth_error = _require_admin_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    payload = db.read("yara_rules.json")
    rules = payload.get("rules", [])
    before = len(rules)
    rules = [item for item in rules if str(item.get("rule_id", "")) != rule_id]
    if len(rules) == before:
        return JSONResponse({"ok": False, "message": "Rule not found"}, status_code=404)
    payload["rules"] = rules
    _write_rule_library(payload)
    logger.log_event(actor=user["username"], action="rule_delete_web", details={"rule_id": rule_id})
    return {"ok": True, "rule_id": rule_id}


@app.post("/iocs/add")
def add_ioc(
    request: Request,
    section: str = Form("file_iocs"),
    indicator: str = Form(""),
    sha256: str = Form(""),
    path_contains: str = Form(""),
    content_contains: str = Form(""),
    family_label: str = Form(""),
    malware_type: str = Form(""),
    ioc_type: str = Form("operator_indicator"),
    source_reference: str = Form(""),
):
    auth_error = _require_admin_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    section = str(section or "").strip()
    if section not in IOC_SECTIONS:
        return JSONResponse({"ok": False, "message": "Unsupported IOC section"}, status_code=400)

    item = {
        "family_label": str(family_label or "").strip(),
        "malware_type": str(malware_type or "").strip(),
        "type": str(ioc_type or "operator_indicator").strip(),
        "source_reference": str(source_reference or "").strip(),
    }
    for key, value in {
        "indicator": indicator,
        "sha256": sha256,
        "path_contains": path_contains,
        "content_contains": content_contains,
    }.items():
        value = str(value or "").strip()
        if value:
            item[key] = value
    if not any(item.get(key) for key in ("indicator", "sha256", "path_contains", "content_contains")):
        return JSONResponse({"ok": False, "message": "Provide at least one IOC value"}, status_code=400)
    if item.get("sha256") and not re.fullmatch(r"[A-Fa-f0-9]{64}", str(item["sha256"])):
        return JSONResponse({"ok": False, "message": "SHA256 must be 64 hex characters"}, status_code=400)

    payload = db.read("iocs.json")
    entries = payload.get(section, [])
    entries.append(item)
    payload[section] = entries
    _write_ioc_library(payload)
    logger.log_event(actor=user["username"], action="ioc_add_web", details={"section": section, "type": item.get("type")})
    return {"ok": True, "ioc": item}


@app.post("/iocs/delete")
def delete_ioc(request: Request, section: str = Form(...), index: int = Form(...)):
    auth_error = _require_admin_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    section = str(section or "").strip()
    if section not in IOC_SECTIONS:
        return JSONResponse({"ok": False, "message": "Unsupported IOC section"}, status_code=400)
    payload = db.read("iocs.json")
    entries = payload.get(section, [])
    if index < 0 or index >= len(entries):
        return JSONResponse({"ok": False, "message": "IOC not found"}, status_code=404)
    removed = entries.pop(index)
    payload[section] = entries
    _write_ioc_library(payload)
    logger.log_event(actor=user["username"], action="ioc_delete_web", details={"section": section, "index": index})
    return {"ok": True, "removed": removed}


@app.post("/users/temporary-password")
def set_temporary_password(
    request: Request,
    username: str = Form(...),
    temporary_password: str = Form(...),
):
    auth_error = _require_admin_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    username = str(username or "").strip()
    result = auth.set_temporary_password(username, temporary_password)
    if not result.get("ok"):
        return JSONResponse({"ok": False, "message": result.get("message", "Password reset failed")}, status_code=400)
    logger.log_event(actor=user["username"], action="temporary_password_set_web", details={"target_user": username})
    return {"ok": True, "username": username}

@app.get("/samples", response_class=HTMLResponse)
def samples(request: Request):
    user = get_user(request)
    if not user:
        return RedirectResponse("/", status_code=303)
    # This page exposes the offline threat-intelligence catalog stored in the malware profile database.
    prof = db.read("malware_profiles.json").get("profiles", [])
    display = []
    for p in prof:
        references = p.get("references", []) or []
        display.append(
            {
                "sample_id": p.get("family_label") or p.get("sample_id") or p.get("name"),
                "type": p.get("classification", "unknown"),
                "path": references[0] if references else "",
                "classification": p.get("classification", "unknown"),
                "family_label": p.get("family_label", ""),
                "name": p.get("name", p.get("family_label", "unknown")),
            }
        )
    return templates.TemplateResponse(
        "samples.html",
        {
            "request": request,
            "user": user["username"],
            "role": user["role"],
            "samples": display,
            "runtime_home": str(RUNTIME_HOME),
            "asset_version": _asset_version(),
            "active_nav": "samples",
        },
    )

@app.get("/rules", response_class=HTMLResponse)
def rules(request: Request):
    user = get_user(request)
    if not user:
        return RedirectResponse("/", status_code=303)
    rules = db.read("yara_rules.json").get("rules", [])
    return templates.TemplateResponse(
        "rules_workspace.html",
        {
            "request": request,
            "user": user["username"],
            "role": user["role"],
            "csrf_token": user["csrf_token"],
            "rules": rules,
            "runtime_home": str(RUNTIME_HOME),
            "asset_version": _asset_version(),
            "active_nav": "rules",
        },
    )

def _open_browser(url: str) -> None:
    try:
        webbrowser.open_new_tab(url)
    except Exception:
        pass


def main():
    import uvicorn
    url = f"http://{WEB_HOST}:{WEB_PORT}/"
    if os.environ.get("ZMFF_NO_BROWSER", "").strip().lower() not in {"1", "true", "yes"}:
        threading.Timer(1.0, _open_browser, args=(url,)).start()
    print(f"ZMFF web UI running at {url}")
    uvicorn.run(app, host=WEB_HOST, port=WEB_PORT, reload=False)

if __name__ == "__main__":
    main()
