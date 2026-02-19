from __future__ import annotations
from pathlib import Path
from datetime import datetime, timezone
from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import URLSafeSerializer, BadSignature

from app.services.db import JsonDB
from app.services.auth import AuthService
from app.services.logger import AuditLogger
from app.services.scanner import Scanner
from app.services.reporting import ReportService
from app.services.dynamic import DynamicAnalyzer

ROOT = Path(__file__).resolve().parents[2]
templates = Jinja2Templates(directory=str(ROOT / "app" / "web" / "templates"))

app = FastAPI(title="ZMFF")
app.mount("/static", StaticFiles(directory=str(ROOT / "app" / "web" / "static")), name="static")

db = JsonDB(); db.ensure_initialized()
auth = AuthService(db)
logger = AuditLogger()
scanner = Scanner(db)
reporter = ReportService(db)
dynamic = DynamicAnalyzer(db)

secret = "zmff-local-dev-secret"
ser = URLSafeSerializer(secret, salt="zmff-auth")

def get_user(request: Request):
    token = request.cookies.get("zmff_session")
    if not token:
        return None
    try:
        return ser.loads(token)
    except BadSignature:
        return None

@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    user = get_user(request)
    if not user:
        return templates.TemplateResponse("login.html", {"request": request, "error": None, "user": None})
    status = db.status_counts()
    recent = db.get_recent_scans(10)
    return templates.TemplateResponse("dashboard.html", {
        "request": request,
        "user": user["username"],
        "role": user["role"],
        "status": status,
        "recent_scans": recent,
        "default_target": str(ROOT),
    })

@app.post("/login")
def do_login(request: Request, username: str = Form(...), password: str = Form(...)):
    res = auth.login(username, password)
    if not res.get("ok"):
        return templates.TemplateResponse("login.html", {"request": request, "error": res.get("message","Login failed"), "user": None})
    logger.log_event(actor=username, action="login_web", details={"role": res["role"]})
    token = ser.dumps({"username": username, "role": res["role"]})
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie("zmff_session", token, httponly=True)
    return resp

@app.get("/logout")
def logout():
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie("zmff_session")
    return resp

@app.post("/scan")
def scan(request: Request, target: str = Form(...), mode: str = Form("static")):
    user = get_user(request)
    if not user:
        return JSONResponse({"ok": False, "message": "Not authenticated"}, status_code=401)

    actor = user["username"]
    p = Path(target).expanduser()

    if mode == "static":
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
    prof = db.read("malware_profiles.json").get("profiles", [])
    display = []
    for p in prof:
        sid = p.get("sample_id")
        if p.get("type") == "static":
            display.append({"sample_id": sid, "type":"static", "path":"samples/static_sample/sim_static_001.txt"})
        else:
            display.append({"sample_id": sid, "type":"dynamic", "path":"samples/dynamic_sample/sim_dynamic_001.py"})
    return templates.TemplateResponse("samples.html", {"request": request, "user": user["username"], "role": user["role"], "samples": display})

@app.get("/rules", response_class=HTMLResponse)
def rules(request: Request):
    user = get_user(request)
    if not user:
        return RedirectResponse("/", status_code=303)
    rules = db.read("yara_rules.json").get("rules", [])
    return templates.TemplateResponse("rules.html", {"request": request, "user": user["username"], "role": user["role"], "rules": rules})

def main():
    import uvicorn
    uvicorn.run("app.web.server:app", host="127.0.0.1", port=8000, reload=False)

if __name__ == "__main__":
    main()
