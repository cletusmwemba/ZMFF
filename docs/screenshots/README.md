# Screenshot Guide

Capture these from the running web UI after a clean demo run:

- `01-login-screen.png`
  - Show the sign-in page.
- `02-static-detection.png`
  - Show a static scan against `samples\static_sample` with a YARA/classification result visible.
- `03-triage-dashboard.png`
  - Show the dashboard or scan workspace after a successful triage run.
- `04-reports-viewer.png`
  - Show the report viewer with one selected finding, including score and classification details.
- `05-case-bundle-files.png`
  - Show the generated case folder with `report.json`, `hashes.csv`, and `persistence.json`.

Recommended demo path:
- Run a static scan against `samples\static_sample`.
- Run a full triage scan including `samples\dynamic_sample`.
- Open the resulting case in the `Reports` workspace.
- Capture the case files from the `cases` directory in File Explorer.
