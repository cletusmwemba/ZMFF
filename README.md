# ZMFF — Zambian Malware Forensics Framework (Offline)

Offline framework for **ethical, controlled simulation** and high-accuracy detection.

Features:
- Static: strict YARA scan on selected file types + IOC correlation
- Dynamic:
  - Mode 1 Live: Sysmon monitor (Windows + Sysmon + pywin32)
  - Mode 2 Offline: EVTX analysis (Windows + Sysmon + python-evtx)
- Reports: HTML + Excel
- Security: local login (bcrypt) + audit logging
- UI: interactive offline Web dashboard (blue) + CLI

## Install
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Optional Windows-only dynamic deps:
```powershell
pip install -r requirements-win.txt
```

## Run
CLI:
```powershell
python -m app.main
```

Web UI:
```powershell
python -m app.web.server
```

Default login: admin / admin123
