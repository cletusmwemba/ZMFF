# ZMFF Architecture

## Presentation Layer
- Web UI (`FastAPI` + `Jinja2`) with workspace-style views for dashboard, scanning, cases, reports, rules, samples, and settings.
- CLI (`Rich`) for interactive login/menu use and direct `triage` subcommands.

## Analysis Layer
- Static scanner:
  - walks selected directories
  - filters by extension and size
  - runs strict YARA matches
  - correlates IOC matches using path, hash, and content indicators
  - adds malware-family classification to findings
- Endpoint triage service:
  - discovers running process binaries
  - resolves persistence artifacts from Run keys, scheduled tasks, and services
  - scans common drop locations and optional user-supplied directories
  - performs YARA, IOC, entropy, suspicious string, and optional signature analysis
  - scores and classifies candidates
- Dynamic analyzer:
  - `dynamic_live` reads live Sysmon telemetry on Windows
  - `dynamic_offline` parses saved EVTX logs

## Evidence and Classification
- YARA engine compiles strict rule content from the local rule database.
- IOC engine matches file paths, file hashes, file content snippets, and telemetry text against stored indicators.
- Malware classifier maps YARA/IOC evidence to local malware profiles and falls back to keyword inference where needed.
- Scoring service converts collected evidence into explainable `Low`, `Medium`, and `High` risk labels.

## Persistence and Outputs
- Offline JSON database stores:
  - users
  - config
  - YARA rules
  - IOCs
  - malware profiles
  - scan logs
- Reporting service exports HTML and Excel reports for scan results.
- Case service saves triage bundles as:
  - `report.json`
  - `hashes.csv`
  - `persistence.json`
  - optional quarantine copies and manifest

## Security Model
- Local login uses bcrypt-hashed passwords.
- Web sessions use signed cookies with CSRF validation for write operations.
- Password reset is enforced for first-use/default-admin flows.
