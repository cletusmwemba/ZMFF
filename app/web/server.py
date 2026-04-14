from __future__ import annotations

import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.services.db import JsonDB
from app.services.auth import AuthService
from app.services.logger import AuditLogger
from app.services.scanner import Scanner
from app.services.reporting import ReportService
from app.services.dynamic import DynamicAnalyzer
from app.services.triage import TriageService
from app.services.cases import CaseService

ROOT = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(ROOT / "app" / "web" / "templates"))

app = FastAPI(title="ZMFF")
app.mount("/static", StaticFiles(directory=str(ROOT / "app" / "web" / "static")), name="static")

# These shared service instances are created once and reused by incoming requests.
db = JsonDB()
db.ensure_initialized()
auth = AuthService(db)
logger = AuditLogger()
scanner = Scanner(db)
reporter = ReportService(db)
dynamic = DynamicAnalyzer(db)
triage = TriageService(db)
cases = CaseService()
SCAN_PROGRESS: Dict[str, Dict[str, Any]] = {}
TRIAGE_PROGRESS: Dict[str, Dict[str, Any]] = {}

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

def _delete_report_files(scan_id: str) -> None:
    html_path = ROOT / "reports" / f"scan_report_{scan_id}.html"
    xlsx_path = ROOT / "reports" / f"scan_report_{scan_id}.xlsx"
    try:
        if html_path.exists():
            html_path.unlink()
    except Exception:
        pass
    try:
        if xlsx_path.exists():
            xlsx_path.unlink()
    except Exception:
        pass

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
    user = auth.get_user(username)
    if not user or not user.get("is_active", True):
        return _render_login(request, error="User not found or inactive", username=username or "admin")

    reset_token = RESET_SERIALIZER.dumps({"username": username})
    logger.log_event(actor=username, action="password_forgot_requested_web", details={})
    return _render_login(
        request,
        message="Password reset started. Set a new password below.",
        reset_required=True,
        reset_token=reset_token,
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

    if mode == "static":
        # Synchronous scan route used when the caller wants an immediate result.
        rec = scanner.run_static(p, actor=actor)
        reporter.export_scan(rec["scan_id"])
        logger.log_event(actor=actor, action="scan_static_web", details={"scan_id": rec["scan_id"], "target": target})
        return {"ok": True, "scan_id": rec["scan_id"], "findings_count": len(rec.get("findings",[])),
                "report_html": f"/report/html/{rec['scan_id']}", "report_xlsx": f"/report/xlsx/{rec['scan_id']}"}

    if mode == "dynamic_offline":
        result = dynamic.analyze_offline_evtx(p)
        scan_id = datetime.now(timezone.utc).strftime("SCAN-%Y%m%d-%H%M%S")
        record = {
            "scan_id": scan_id,
            "time_utc": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "mode": "dynamic_offline",
            "target": str(p),
            "risk_score": 60 if (result.get("ok") and result.get("events")) else 10,
            "stats": result.get("stats", {}),
            "findings": [{
                "kind": "info" if result.get("ok") else "error",
                "severity": "medium" if result.get("ok") else "low",
                "title": "Dynamic offline analysis",
                "message": result.get("message","Parsed EVTX") if not result.get("ok") else f"Events parsed: {len(result.get('events',[]))}",
                "evidence": {"events_sample": result.get("events",[])[:5]},
                "recommendation": "Export Sysmon EVTX and analyze offline; correlate IOC hits."
            }]
        }
        db.append_scan(record)
        reporter.export_scan(scan_id)
        return {"ok": True, "scan_id": scan_id, "findings_count": len(record["findings"]),
                "report_html": f"/report/html/{scan_id}", "report_xlsx": f"/report/xlsx/{scan_id}"}

    if mode == "dynamic_live":
        result = dynamic.monitor_live_sysmon(seconds=20)
        scan_id = datetime.now(timezone.utc).strftime("SCAN-%Y%m%d-%H%M%S")
        record = {
            "scan_id": scan_id,
            "time_utc": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "mode": "dynamic_live",
            "target": "Sysmon live window",
            "risk_score": 65 if (result.get("ok") and result.get("events")) else 10,
            "stats": result.get("stats", {}),
            "findings": [{
                "kind": "info" if result.get("ok") else "error",
                "severity": "medium" if result.get("ok") else "low",
                "title": "Dynamic live monitoring",
                "message": result.get("message","Live events captured") if not result.get("ok") else f"Events captured: {len(result.get('events',[]))}",
                "evidence": {"events_sample": result.get("events",[])[:8]},
                "recommendation": "Run Sysmon and capture endpoint telemetry; correlate with IOC markers."
            }]
        }
        db.append_scan(record)
        reporter.export_scan(scan_id)
        return {"ok": True, "scan_id": scan_id, "findings_count": len(record["findings"]),
                "report_html": f"/report/html/{scan_id}", "report_xlsx": f"/report/xlsx/{scan_id}"}

    return JSONResponse({"ok": False, "message": "Unknown mode"}, status_code=400)

@app.post("/browse")
def browse(request: Request):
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

@app.post("/scan/start")
def scan_start(request: Request, target: str = Form(...), mode: str = Form("static")):
    auth_error = _require_auth_with_csrf(request)
    if auth_error:
        return auth_error
    user = get_user(request)
    assert user is not None

    actor = user["username"]
    p = Path(target).expanduser()
    scan_id = datetime.now(timezone.utc).strftime("SCAN-%Y%m%d-%H%M%S")
    SCAN_PROGRESS[scan_id] = {
        "status": "queued",
        "progress": 0.0,
        "current_file": "",
        "done": False,
        "findings_count": 0,
        "report_html": None,
        "report_xlsx": None,
    }

    def worker():
        # Long-running scans are pushed to a background thread so the UI can poll progress.
        try:
            if mode == "static":
                def progress_cb(done: int, total: int, current_file: str):
                    SCAN_PROGRESS[scan_id].update({
                        "status": "running",
                        "progress": (done / total) if total else 1.0,
                        "current_file": current_file,
                    })

                rec = scanner.run_static_with_progress(p, actor=actor, progress_cb=progress_cb, scan_id=scan_id)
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

            if mode == "dynamic_offline":
                SCAN_PROGRESS[scan_id].update({"status": "running", "progress": 0.1, "current_file": str(p)})
                result = dynamic.analyze_offline_evtx(p)
                SCAN_PROGRESS[scan_id].update({"status": "running", "progress": 0.75, "current_file": str(p)})
                record = {
                    "scan_id": scan_id,
                    "time_utc": datetime.now(timezone.utc).isoformat(),
                    "actor": actor,
                    "mode": "dynamic_offline",
                    "target": str(p),
                    "risk_score": 60 if (result.get("ok") and result.get("events")) else 10,
                    "stats": result.get("stats", {}),
                    "findings": [{
                        "kind": "info" if result.get("ok") else "error",
                        "severity": "medium" if result.get("ok") else "low",
                        "title": "Dynamic offline analysis",
                        "message": result.get("message","Parsed EVTX") if not result.get("ok") else f"Events parsed: {len(result.get('events',[]))}",
                        "evidence": {"events_sample": result.get("events",[])[:5]},
                        "recommendation": "Export Sysmon EVTX and analyze offline; correlate IOC hits."
                    }]
                }
                db.append_scan(record)
                reporter.export_scan(scan_id)
                SCAN_PROGRESS[scan_id].update({
                    "status": "complete",
                    "progress": 1.0,
                    "current_file": "",
                    "done": True,
                    "findings_count": len(record["findings"]),
                    "report_html": f"/report/html/{scan_id}",
                    "report_xlsx": f"/report/xlsx/{scan_id}",
                })
                return

            if mode == "dynamic_live":
                SCAN_PROGRESS[scan_id].update({"status": "running", "progress": 0.1, "current_file": "Sysmon live window"})
                result = dynamic.monitor_live_sysmon(seconds=20)
                SCAN_PROGRESS[scan_id].update({"status": "running", "progress": 0.85, "current_file": "Sysmon live window"})
                record = {
                    "scan_id": scan_id,
                    "time_utc": datetime.now(timezone.utc).isoformat(),
                    "actor": actor,
                    "mode": "dynamic_live",
                    "target": "Sysmon live window",
                    "risk_score": 65 if (result.get("ok") and result.get("events")) else 10,
                    "stats": result.get("stats", {}),
                    "findings": [{
                        "kind": "info" if result.get("ok") else "error",
                        "severity": "medium" if result.get("ok") else "low",
                        "title": "Dynamic live monitoring",
                        "message": result.get("message","Live events captured") if not result.get("ok") else f"Events captured: {len(result.get('events',[]))}",
                        "evidence": {"events_sample": result.get("events",[])[:8]},
                        "recommendation": "Run Sysmon and capture endpoint telemetry; correlate with IOC markers."
                    }]
                }
                db.append_scan(record)
                reporter.export_scan(scan_id)
                SCAN_PROGRESS[scan_id].update({
                    "status": "complete",
                    "progress": 1.0,
                    "current_file": "",
                    "done": True,
                    "findings_count": len(record["findings"]),
                    "report_html": f"/report/html/{scan_id}",
                    "report_xlsx": f"/report/xlsx/{scan_id}",
                })
                return

            raise ValueError("Unknown mode")
        except Exception as ex:
            SCAN_PROGRESS[scan_id].update({
                "status": f"error: {ex}",
                "progress": 1.0,
                "done": True,
            })

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "scan_id": scan_id}

@app.get("/scan/progress/{scan_id}")
def scan_progress(scan_id: str):
    state = SCAN_PROGRESS.get(scan_id)
    if not state:
        return JSONResponse({"ok": False, "message": "Scan not found"}, status_code=404)
    return state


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
    triage_id = datetime.now(timezone.utc).strftime("TRIAGE-%Y%m%d-%H%M%S")
    TRIAGE_PROGRESS[triage_id] = {
        "status": "queued",
        "progress": 0.0,
        "done": False,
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
                report = triage.run_full_scan(config=triage_config, progress_cb=progress_cb).to_dict()
            else:
                report = triage.run_quick_triage(config=triage_config, progress_cb=progress_cb).to_dict()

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
        except Exception as ex:
            TRIAGE_PROGRESS[triage_id].update({"status": f"error: {ex}", "progress": 1.0, "done": True})

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "triage_id": triage_id}


@app.get("/triage/progress/{triage_id}")
def triage_progress(triage_id: str):
    state = TRIAGE_PROGRESS.get(triage_id)
    if not state:
        return JSONResponse({"ok": False, "message": "Triage not found"}, status_code=404)
    return state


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


@app.get("/cases/{case_id}/file/{name}")
def case_file(request: Request, case_id: str, name: str):
    user = get_user(request)
    if not user:
        return JSONResponse({"ok": False, "message": "Not authenticated"}, status_code=401)
    allowed = {"report.json", "hashes.csv", "persistence.json", "config.json", "quarantine_manifest.json"}
    if name not in allowed:
        return JSONResponse({"ok": False, "message": "Unsupported file"}, status_code=400)
    path = ROOT / "cases" / case_id / name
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
    path = (ROOT / "reports" / f"scan_report_{scan_id}.html")
    return FileResponse(str(path), media_type="text/html")

@app.get("/report/xlsx/{scan_id}")
def report_xlsx(scan_id: str):
    path = (ROOT / "reports" / f"scan_report_{scan_id}.xlsx")
    return FileResponse(str(path), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

@app.get("/samples", response_class=HTMLResponse)
def samples(request: Request):
    user = get_user(request)
    if not user:
        return RedirectResponse("/", status_code=303)
    # This page exposes the sample catalog stored in the malware profile database.
    prof = db.read("malware_profiles.json").get("profiles", [])
    display = []
    for p in prof:
        sid = p.get("sample_id")
        # Show the actual registered artifact path for each sample instead of a generic placeholder.
        expected_artifacts = p.get("expected_artifacts", []) or []
        display.append(
            {
                "sample_id": sid,
                "type": p.get("type", "unknown"),
                "path": expected_artifacts[0] if expected_artifacts else "",
                "classification": p.get("classification", "unknown"),
                "family_label": p.get("family_label", ""),
                "name": p.get("name", sid),
            }
        )
    return templates.TemplateResponse(
        "samples.html",
        {
            "request": request,
            "user": user["username"],
            "role": user["role"],
            "samples": display,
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
            "rules": rules,
            "active_nav": "rules",
        },
    )

def main():
    import uvicorn
    uvicorn.run("app.web.server:app", host="127.0.0.1", port=8000, reload=False)

if __name__ == "__main__":
    main()
