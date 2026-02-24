# ZMFF — Zambian Malware Forensics Framework (Offline)

Offline framework for **ethical, controlled simulation** and high-accuracy detection.

Features:
- Host Triage (offline endpoint hunting): discovery of running process binaries, persistence artifacts, and common drop locations
- Explainable risk scoring (0-100) with rule hits and human-readable reasons
- Case export bundle: `report.json`, `hashes.csv`, `persistence.json`, optional quarantine copies
- Static manual mode: strict YARA scan on selected file types + IOC correlation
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

## Triage Modes
- Quick Triage (Recommended): 7-day window, running processes + persistence + common drop locations.
- Full System Scan: broader file discovery with configurable directories, days, and exclusions.
- Scan Path/File: existing manual mode for targeted folder/file scans.

## CLI Triage
```powershell
python -m app.main triage --quick --case quick_case --examiner analyst
python -m app.main triage --full --days 30 --dir C:\Users\User\Downloads --case full_case --quarantine
```

## UI Workflow
1. Run `Quick Triage (Recommended)` or `Full System Scan`.
2. Review findings in `Reports Viewer` with risk/source/YARA/path filters.
3. Open finding details for score reasons, metadata, YARA hits, PE entropy, and persistence links.
4. Export `report.json`, `hashes.csv`, and `persistence.json` from the loaded case.

## Screenshots
- Placeholder: `docs/screenshots/quick-triage-dashboard.png`
- Placeholder: `docs/screenshots/reports-viewer.png`
