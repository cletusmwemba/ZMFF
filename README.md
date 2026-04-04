# ZMFF - Zambian Malware Forensics Framework (Offline)

Offline framework for **ethical, controlled simulation** and high-accuracy detection.

Features:
- Host Triage (offline endpoint hunting): discovery of running process binaries, persistence artifacts, and common drop locations
- Explainable risk scoring (0-100) with rule hits and human-readable reasons
- Malware-family classification using local profiles, YARA metadata, IOC correlation, and evidence keywords
- Case export bundle: `report.json`, `hashes.csv`, `persistence.json`, optional quarantine copies
- Static manual mode: strict YARA scan on selected file types + IOC correlation
- Dynamic:
  - Mode 1 Live: Sysmon monitor (Windows + Sysmon + pywin32)
  - Mode 2 Offline: EVTX analysis (Windows + Sysmon + python-evtx)
- Reports: HTML + Excel
- Security: local login (bcrypt) + audit logging
- UI: interactive offline Web dashboard + CLI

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
3. Open finding details for score reasons, metadata, YARA hits, classification, PE entropy, and persistence links.
4. Export `report.json`, `hashes.csv`, and `persistence.json` from the loaded case.

## Demo Scenario
1. Log in to the web UI and open the `Scan` workspace.
2. Run a static scan against `samples\static_sample` to show a strict YARA detection and malware-family classification.
3. Run a full triage scan and include `samples\dynamic_sample` in the extra directories field to show triage finding, scoring, and classification.
4. Open the generated case in `Reports`, review the selected finding details, and export the case bundle files.
5. Use the `Samples` page to show that the project stores classified simulation families and their registered artifact paths.

## Limitations
- Dynamic modes do not scan file content directly; they analyze Sysmon/EVTX telemetry and IOC text from event logs.
- `dynamic_live` requires Windows, Sysmon, and `pywin32`.
- `dynamic_offline` requires a Sysmon EVTX file and `python-evtx`.
- Strict YARA/sample detection depends on scanning the correct directories or files; moving a sample is fine for YARA, but path-based IOC hits may no longer match.
- Sample-family matches are designed for safe simulation and demonstration, not for production malware intelligence coverage.

## Screenshots
- Capture guide: `docs/screenshots/README.md`
