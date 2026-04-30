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
            rows.append(f"""<tr>
<td>{html.escape(str(f.get('severity', '')))}</td>
<td>{html.escape(str(kind))}</td>
<td>{html.escape(classification['malware_type'])}</td>
<td>{html.escape(classification['family_label'])}</td>
<td>{html.escape(classification['confidence'])}</td>
<td>{html.escape(str(classification['confidence_score']))}</td>
<td>{html.escape(str(f.get('title', '')))}</td>
<td>{html.escape(str(f.get('message', '')))}</td>
<td><pre style='white-space:pre-wrap'>{html.escape(self._safe_json(f.get('evidence', {})))}</pre></td>
<td>{html.escape(str(rec))}</td>
</tr>""")

        html_doc = f"""<!doctype html><html><head><meta charset="utf-8"/>
<title>ZMFF Report {html.escape(str(scan.get('scan_id', '')))}</title>
<style>
:root {{ --blue:#1E5EFF; --blue2:#1239C7; --bg:#0b1220; --card:#101a33; --text:#e6f0ff; --muted:#9fb3d9; --border: rgba(255,255,255,0.10); }}
body {{ font-family: Arial, sans-serif; background: var(--bg); color: var(--text); margin:0; padding:24px; }}
.header {{ background: linear-gradient(135deg, var(--blue), var(--blue2)); border-radius: 18px; padding: 18px; }}
.header-top {{ display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; }}
.report-actions {{ display:flex; gap:8px; flex-wrap:wrap; }}
.report-btn {{ appearance:none; border:1px solid var(--border); border-radius:10px; background:rgba(8,15,25,0.35); color:var(--text); padding:9px 12px; font:inherit; cursor:pointer; text-decoration:none; }}
.report-btn:hover {{ background:rgba(255,255,255,0.12); }}
.badge {{ display:inline-block; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--border); color: rgba(255,255,255,0.92); margin-right:6px; }}
.card {{ margin-top: 16px; border: 1px solid var(--border); background: rgba(16,26,51,0.72); border-radius: 18px; padding: 14px; }}
table {{ width: 100%; border-collapse: collapse; }}
th, td {{ border-bottom: 1px solid var(--border); padding: 10px; vertical-align: top; }}
th {{ text-align:left; color: var(--muted); }}
pre {{ margin: 0; color: var(--muted); }}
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
  <div style="margin-top:10px;">
    <b>Time (UTC):</b> {html.escape(str(scan.get('time_utc', '')))}<br/>
    <b>Actor:</b> {html.escape(str(scan.get('actor', '')))}<br/>
    <b>Target:</b> {html.escape(str(scan.get('target', '')))}
  </div>
</div>

<div class="card">
  <h2 style="margin:0 0 10px; color: var(--muted);">Findings</h2>
  <table><thead><tr><th>Severity</th><th>Kind</th><th>Type</th><th>Family</th><th>Confidence</th><th>Confidence Score</th><th>Title</th><th>Message</th><th>Evidence</th><th>Recommendation</th></tr></thead>
  <tbody>{''.join(rows) if rows else '<tr><td colspan="10">No findings</td></tr>'}</tbody></table>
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
        ws.append(["Severity","Kind","Type","Family","Confidence","Confidence Score","Title","Message","Evidence","Recommendation"])
        for f in scan.get("findings", []):
            kind = f.get("kind","")
            rec = f.get("recommendation","") or " | ".join(RECOMMENDATIONS.get(kind, RECOMMENDATIONS["info"]))
            classification = self._classification_fields(f)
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
            ])

        for col in range(1, 11):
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
