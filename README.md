# ZMFF - Zambian Malware Forensics Framework (Offline)

Offline framework for **static malware triage and explainable detection**.

Features:
- Host Triage (offline endpoint hunting): discovery of running process binaries, persistence artifacts, and common drop locations
- Explainable risk scoring (0-100) with rule hits and human-readable reasons
- Malware-family classification using local profiles, YARA metadata, IOC correlation, and evidence keywords
- Case export bundle: `report.json`, `hashes.csv`, `persistence.json`, optional quarantine copies
- Targeted static scan for a single file or an entire directory
- Curated malware-family classification using rule metadata, IOC correlation, and static indicators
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

## Build Windows Installer
Install the application dependencies and PyInstaller build dependency:
```powershell
pip install -r requirements.txt
pip install -r requirements-build.txt
```

To produce standalone executables:
```powershell
.\scripts\build_installer.ps1 -SkipInstaller
```

To produce `installer\output\ZMFF-Setup.exe`, install Inno Setup 6 and run:
```powershell
.\scripts\build_installer.ps1
```

The installer creates Start Menu shortcuts for the Web UI and CLI. Installed runtime data is stored in `%LOCALAPPDATA%\ZMFF`, so reports, cases, logs, and local database files remain writable outside the install directory.

## Triage Modes
- Quick Triage (Recommended): 7-day window, running processes + persistence + common drop locations.
- Full System Scan: broader file discovery with configurable directories, days, and exclusions.
- Targeted Static Scan: scan one file or a full directory with static detection only.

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
2. Run a static scan against a known sample or evidence folder to show a YARA detection and malware-family classification.
3. Run a full triage scan and include an evidence directory to show triage finding, scoring, and classification.
4. Open the generated case in `Reports`, review the selected finding details, and export the case bundle files.
5. Use the `Samples` page to show that the project stores classified simulation families and their registered artifact paths.

## Limitations
- IOC correlation supports `path_contains`, `sha256`, and `content_contains`; moved samples can still match when hash/content indicators are present.
- Detection coverage depends on the bundled offline rule and IOC library; unknown malware families may still require additional intelligence.

## Screenshots
- Capture guide: `docs/screenshots/README.md`
