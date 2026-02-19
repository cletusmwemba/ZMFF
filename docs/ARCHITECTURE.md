# ZMFF Architecture

- Web UI (FastAPI + Jinja2) — interactive blue dashboard
- CLI (Rich) — quick actions
- Static scanner — selected extensions + strict YARA + IOC correlation
- Dynamic analyzer — Sysmon live + EVTX offline
- Offline JSON DB — users, rules, iocs, profiles, scan logs, config
- Reporting — HTML + Excel
