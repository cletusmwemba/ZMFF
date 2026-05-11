from __future__ import annotations
import html
import json
from pathlib import Path
from typing import Dict, Any
from openpyxl import Workbook
from openpyxl.utils import get_column_letter
from app.core.paths import RUNTIME_REPORTS_DIR, ensure_runtime_layout
from app.services.db import JsonDB

REPORTS_DIR = RUNTIME_REPORTS_DIR

RECOMMENDATIONS = {
  "yara": [
    "Quarantine the matched file in a lab folder.",
    "Validate hash and compare with known sample baseline.",
    "Correlate with IOC hits and additional static evidence for confidence.",
  ],
  "ioc": [
    "Confirm whether the artifact matches a known profile (malware_profiles.json).",
    "Check creation time, user context, and source of the artifact.",
    "If unexpected, isolate and investigate.",
  ],
  "info": [
    "Maintain baseline scans and compare over time.",
    "Export reports for auditing and defense evidence.",
  ],
  "error": [
    "Verify the scan target and permissions.",
  ],
}

MITIGATIONS = {
  "ransomware": [
    "Immediately isolate the host from wired, wireless, and VPN networks.",
    "Preserve memory, logs, ransom notes, suspicious binaries, and encrypted-file samples before rebuilding.",
    "Disable exposed remote access, rotate privileged credentials, and check for lateral movement.",
    "Restore from known-good offline backups only after confirming the environment is clean.",
    "Patch the exploited entry point and add controls for shadow-copy deletion and mass file modification.",
  ],
  "trojan": [
    "Isolate the host and block related command-and-control indicators at DNS, proxy, firewall, and EDR layers.",
    "Terminate malicious processes, quarantine dropped files, and remove related persistence entries.",
    "Review recent logons, scheduled tasks, services, registry run keys, and startup folders for follow-on access.",
    "Rotate credentials used on the host, especially browser, email, VPN, and local administrator credentials.",
    "Reimage the host if privileged execution, loader behavior, or unknown payload delivery is confirmed.",
  ],
  "spyware": [
    "Disconnect the host and preserve evidence before removing credential-stealing artifacts.",
    "Reset affected user passwords, revoke active sessions, rotate tokens, and review MFA enrollment.",
    "Check browser credential stores, email rules, clipboard tools, screenshots, and exfiltration destinations.",
    "Monitor accounts for anomalous logins, mailbox access, and suspicious OAuth or API activity.",
    "Reimage the host if credential theft, keylogging, or unknown persistence is confirmed.",
  ],
  "worm": [
    "Quarantine the host from the network to stop propagation.",
    "Block propagation channels such as SMB, removable media autorun, weak shares, or exploited services.",
    "Patch vulnerable systems and scan neighboring hosts for the same indicators.",
    "Reset credentials exposed through shared local administrator accounts or network shares.",
    "Remove persistence and rebuild hosts that show reinfection or uncontrolled lateral movement.",
  ],
  "virus": [
    "Isolate the system and stop file-sharing paths that could spread infected files.",
    "Quarantine infected files and validate whether clean originals are available from trusted sources.",
    "Scan removable media, shared folders, developer workspaces, and backup sets for infected copies.",
    "Restore or rebuild affected applications and operating-system files from trusted media.",
    "Reimage the host if system files, executables, or scripts show broad infection.",
  ],
  "unknown": [
    "Isolate the host until the artifact is classified with higher confidence.",
    "Preserve the file, hashes, execution context, parent process, user, timestamps, and network telemetry.",
    "Submit the artifact to offline sandboxing or controlled reverse-engineering workflow.",
    "Block observed hashes, paths, domains, and persistence entries while triage continues.",
    "Reimage if the artifact executed with elevated privileges or persistence cannot be fully removed.",
  ],
}

class ReportService:
    def __init__(self, db: JsonDB):
        self.db = db
        ensure_runtime_layout()
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    def export_scan(self, scan_id: str) -> Dict[str, str]:
        scan = self.db.get_scan(scan_id)
        if not scan:
            raise ValueError(f"Scan not found: {scan_id}")
        html_path = REPORTS_DIR / f"scan_report_{scan_id}.html"
        xlsx_path = REPORTS_DIR / f"scan_report_{scan_id}.xlsx"
        self._export_html(scan, html_path)
        self._export_xlsx(scan, xlsx_path)
        return {"html_path": str(html_path), "xlsx_path": str(xlsx_path)}

    def _export_html(self, scan: Dict[str, Any], out_path: Path) -> None:
        rows = []
        for f in scan.get("findings", []):
            kind = f.get("kind","")
            rec = f.get("recommendation","") or " | ".join(RECOMMENDATIONS.get(kind, RECOMMENDATIONS["info"]))
            classification = self._classification_fields(f)
            mitigation = self._mitigation_for_type(classification["malware_type"])
            rows.append(f"""<tr class="finding-summary">
<td>{html.escape(str(f.get('severity', '')))}</td>
<td>{html.escape(str(kind))}</td>
<td>{html.escape(classification['malware_type'])}</td>
<td>{html.escape(classification['family_label'])}</td>
<td>{html.escape(classification['confidence'])}</td>
<td>{html.escape(str(classification['confidence_score']))}</td>
<td>{html.escape(str(f.get('title', '')))}</td>
<td>{html.escape(str(f.get('message', '')))}</td>
</tr>
<tr class="finding-detail">
<td colspan="8">
  <div class="detail-grid">
    <section class="detail-section evidence-section">
      <h3>Evidence</h3>
      <pre>{html.escape(self._safe_json(f.get('evidence', {})))}</pre>
    </section>
    <section class="detail-section">
      <h3>Recommendation</h3>
      {self._html_steps(rec)}
    </section>
    <section class="detail-section">
      <h3>Mitigation</h3>
      {self._html_steps(mitigation)}
    </section>
  </div>
</td>
</tr>""")

        html_doc = f"""<!doctype html><html><head><meta charset="utf-8"/>
<title>ZMFF Report {html.escape(str(scan.get('scan_id', '')))}</title>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<style>
:root {{ --blue:#1E5EFF; --blue2:#1239C7; --bg:#0b1220; --card:#101a33; --text:#e6f0ff; --muted:#9fb3d9; --border: rgba(255,255,255,0.10); }}
* {{ box-sizing: border-box; }}
body {{ font-family: Arial, sans-serif; background: var(--bg); color: var(--text); margin:0; padding:24px; overflow-x:hidden; }}
.header {{ width:100%; max-width:100%; background: linear-gradient(135deg, var(--blue), var(--blue2)); border-radius: 18px; padding: 18px; overflow:hidden; }}
.header-top {{ display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; }}
.report-actions {{ display:flex; gap:8px; flex-wrap:wrap; }}
.report-btn {{ appearance:none; border:1px solid var(--border); border-radius:10px; background:rgba(8,15,25,0.35); color:var(--text); padding:9px 12px; font:inherit; cursor:pointer; text-decoration:none; }}
.report-btn:hover {{ background:rgba(255,255,255,0.12); }}
.badge {{ display:inline-block; max-width:100%; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--border); color: rgba(255,255,255,0.92); margin:0 6px 6px 0; overflow-wrap:anywhere; }}
.meta-block {{ max-width:100%; overflow-wrap:anywhere; word-break:break-word; }}
.card {{ width:100%; max-width:100%; margin-top: 16px; border: 1px solid var(--border); background: rgba(16,26,51,0.72); border-radius: 18px; padding: 14px; overflow:hidden; }}
.table-wrap {{ width:100%; max-width:100%; border-radius:12px; overflow:hidden; }}
table {{ width: 100%; border-collapse: collapse; table-layout: fixed; }}
th, td {{ border-bottom: 1px solid var(--border); padding: 10px; vertical-align: top; overflow-wrap:anywhere; word-break:break-word; }}
th {{ text-align:left; color: var(--muted); }}
th:nth-child(1), .finding-summary td:nth-child(1) {{ width:88px; }}
th:nth-child(2), .finding-summary td:nth-child(2) {{ width:76px; }}
th:nth-child(3), .finding-summary td:nth-child(3) {{ width:92px; }}
th:nth-child(4), .finding-summary td:nth-child(4) {{ width:130px; }}
th:nth-child(5), .finding-summary td:nth-child(5) {{ width:106px; }}
th:nth-child(6), .finding-summary td:nth-child(6) {{ width:112px; }}
th:nth-child(7), .finding-summary td:nth-child(7) {{ width:100px; }}
th:nth-child(8), .finding-summary td:nth-child(8) {{ width:auto; }}
pre {{ max-width:100%; margin: 0; color: var(--muted); white-space:pre-wrap; overflow-wrap:anywhere; word-break:break-word; }}
.finding-summary td {{ background: rgba(8,15,25,0.22); }}
.finding-detail td {{ padding:0 10px 16px; background: rgba(8,15,25,0.14); }}
.detail-grid {{ display:grid; grid-template-columns:minmax(0,1.25fr) minmax(220px,0.85fr) minmax(240px,0.9fr); gap:12px; padding-top:12px; }}
.detail-section {{ min-width:0; border:1px solid var(--border); border-radius:12px; padding:12px; background: rgba(8,15,25,0.42); line-height:1.45; }}
.detail-section h3 {{ margin:0 0 8px; color:var(--muted); font-size:13px; text-transform:uppercase; letter-spacing:0.04em; }}
.detail-section ul {{ margin:0; padding-left:18px; }}
.detail-section li + li {{ margin-top:6px; }}
.evidence-section {{ font-size:12px; }}
@media (max-width: 720px) {{
  body {{ padding:12px; }}
  .header, .card {{ border-radius:14px; padding:12px; }}
  table, thead, tbody, tr, th, td {{ display:block; width:100%; }}
  thead {{ display:none; }}
  .finding-summary {{ padding:10px 0; border-bottom:1px solid var(--border); }}
  .finding-summary td {{ border-bottom:0; padding:6px 10px; }}
  .finding-summary td::before {{ display:block; color:var(--muted); font-size:12px; margin-bottom:2px; }}
  .finding-summary td:nth-child(1)::before {{ content:"Severity"; }}
  .finding-summary td:nth-child(2)::before {{ content:"Kind"; }}
  .finding-summary td:nth-child(3)::before {{ content:"Type"; }}
  .finding-summary td:nth-child(4)::before {{ content:"Family"; }}
  .finding-summary td:nth-child(5)::before {{ content:"Confidence"; }}
  .finding-summary td:nth-child(6)::before {{ content:"Confidence Score"; }}
  .finding-summary td:nth-child(7)::before {{ content:"Title"; }}
  .finding-summary td:nth-child(8)::before {{ content:"Message"; }}
  .finding-detail td {{ padding:0 0 16px; }}
  .detail-grid {{ grid-template-columns:1fr; }}
}}
</style></head><body>
<div class="header">
  <div class="header-top">
    <h1 style="margin:0;">ZMFF Scan Report</h1>
    <div class="report-actions">
      <button class="report-btn" type="button" onclick="history.length > 1 ? history.back() : window.location.assign('/')">Back</button>
      <button class="report-btn" type="button" onclick="exitReport()">Exit</button>
    </div>
  </div>
  <div style="margin-top:8px;">
    <span class="badge">Scan ID: {html.escape(str(scan.get('scan_id', '')))}</span>
    <span class="badge">Mode: {html.escape(str(scan.get('mode', '')))}</span>
    <span class="badge">Risk: {html.escape(str(scan.get('risk_score', 0)))}/100</span>
  </div>
  <div class="meta-block" style="margin-top:10px;">
    <b>Time (UTC):</b> {html.escape(str(scan.get('time_utc', '')))}<br/>
    <b>Actor:</b> {html.escape(str(scan.get('actor', '')))}<br/>
    <b>Target:</b> {html.escape(str(scan.get('target', '')))}
  </div>
</div>

<div class="card">
  <h2 style="margin:0 0 10px; color: var(--muted);">Findings</h2>
  <div class="table-wrap">
    <table><thead><tr><th>Severity</th><th>Kind</th><th>Type</th><th>Family</th><th>Confidence</th><th>Confidence Score</th><th>Title</th><th>Message</th></tr></thead>
    <tbody>{''.join(rows) if rows else '<tr><td colspan="8">No findings</td></tr>'}</tbody></table>
  </div>
</div>

<div style="margin-top:14px; color: var(--muted); font-size: 12px;">
Generated by ZMFF (offline). Static malware analysis workflow.
</div>
<script>
function exitReport() {{
  window.close();
  setTimeout(function() {{
    if (!window.closed) {{
      window.location.assign('/');
    }}
  }}, 120);
}}
</script>
</body></html>"""
        out_path.write_text(html_doc, encoding="utf-8")

    def _export_xlsx(self, scan: Dict[str, Any], out_path: Path) -> None:
        wb = Workbook()
        ws = wb.active
        ws.title = "Findings"
        ws.append(["Scan ID", scan.get("scan_id","")])
        ws.append(["Time (UTC)", scan.get("time_utc","")])
        ws.append(["Actor", scan.get("actor","")])
        ws.append(["Mode", scan.get("mode","")])
        ws.append(["Target", scan.get("target","")])
        ws.append(["Risk Score", scan.get("risk_score",0)])
        ws.append([])
        ws.append(["Severity","Kind","Type","Family","Confidence","Confidence Score","Title","Message","Evidence","Recommendation","Mitigation"])
        for f in scan.get("findings", []):
            kind = f.get("kind","")
            rec = f.get("recommendation","") or " | ".join(RECOMMENDATIONS.get(kind, RECOMMENDATIONS["info"]))
            classification = self._classification_fields(f)
            mitigation = self._mitigation_for_type(classification["malware_type"])
            ws.append([
                f.get("severity",""),
                kind,
                classification["malware_type"],
                classification["family_label"],
                classification["confidence"],
                classification["confidence_score"],
                f.get("title",""),
                f.get("message",""),
                self._safe_json(f.get("evidence",{})),
                rec,
                mitigation,
            ])

        for col in range(1, 12):
            max_len = 12
            for cell in ws[get_column_letter(col)]:
                if cell.value:
                    max_len = max(max_len, len(str(cell.value)[:120]))
            ws.column_dimensions[get_column_letter(col)].width = min(max_len + 2, 60)

        wb.save(out_path)

    @staticmethod
    def _safe_json(obj: Any) -> str:
        try:
            return json.dumps(obj, ensure_ascii=False, indent=2)
        except Exception:
            return str(obj)

    @staticmethod
    def _html_steps(text: str) -> str:
        steps = [part.strip() for part in str(text or "").split(" | ") if part.strip()]
        if not steps:
            return "<p>None provided.</p>"
        if len(steps) == 1:
            return f"<p>{html.escape(steps[0])}</p>"
        items = "".join(f"<li>{html.escape(step)}</li>" for step in steps)
        return f"<ul>{items}</ul>"

    @staticmethod
    def _classification_fields(finding: Dict[str, Any]) -> Dict[str, str]:
        evidence = finding.get("evidence", {}) if isinstance(finding, dict) else {}
        classification = evidence.get("classification", {}) if isinstance(evidence, dict) else {}
        malware_type = str(classification.get("malware_type", "unknown")).strip() or "unknown"
        family_label = str(classification.get("family_label", "UNCLASSIFIED")).strip() or "UNCLASSIFIED"
        confidence = str(classification.get("confidence", "unknown")).strip() or "unknown"
        confidence_score = int(classification.get("confidence_score", 0) or 0)
        return {
            "malware_type": malware_type,
            "family_label": family_label,
            "confidence": confidence,
            "confidence_score": confidence_score,
        }

    @staticmethod
    def _mitigation_for_type(malware_type: str) -> str:
        normalized = str(malware_type or "").strip().lower() or "unknown"
        measures = MITIGATIONS.get(normalized) or MITIGATIONS["unknown"]
        return " | ".join(measures)
