from __future__ import annotations

from pathlib import Path
from zipfile import ZIP_STORED, ZipFile

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter


OUT_DIR = Path("samples/defense_simulation_documents")


def _pdf_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def write_pdf(path: Path, title: str, malware_name: str, marker: str, body: list[str]) -> None:
    lines = [
        title,
        f"Malware name: {malware_name}",
        marker,
        "",
        *body,
        "",
        "Simulation status: inert defensive fixture. No embedded JavaScript, macro,",
        "network call, exploit, or executable payload is present.",
    ]
    commands = ["BT", "/F1 11 Tf", "72 742 Td", "14 TL"]
    for line in lines:
        commands.append(f"({_pdf_escape(line)}) Tj")
        commands.append("T*")
    commands.append("ET")
    stream = "\n".join(commands).encode("latin-1")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
    ]

    data = bytearray(b"%PDF-1.4\n% defense simulation document\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(data))
        data.extend(f"{index} 0 obj\n".encode("ascii"))
        data.extend(obj)
        data.extend(b"\nendobj\n")

    xref_offset = len(data)
    data.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    data.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    data.extend(
        f"trailer\n<< /Root 1 0 R /Size {len(objects) + 1} >>\nstartxref\n{xref_offset}\n%%EOF\n".encode(
            "ascii"
        )
    )
    path.write_bytes(data)


def write_html(path: Path, title: str, malware_name: str, marker: str, scenario: str, events: list[str]) -> None:
    event_items = "\n".join(f"        <li>{event}</li>" for event in events)
    path.write_text(
        f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
    body {{ margin: 0; font-family: Segoe UI, Arial, sans-serif; color: #1f2937; background: #eef2f7; }}
    .shell {{ max-width: 900px; margin: 36px auto; background: #fff; border: 1px solid #d9e2ef; border-radius: 8px; box-shadow: 0 18px 45px rgba(31,41,55,.12); overflow: hidden; }}
    header {{ background: #185abd; color: #fff; padding: 18px 24px; }}
    main {{ padding: 24px; display: grid; gap: 18px; }}
    h1 {{ margin: 0; font-size: 22px; }}
    .notice {{ border-left: 4px solid #d97706; background: #fff7ed; padding: 12px 14px; }}
    .panel {{ border: 1px solid #d9e2ef; border-radius: 6px; padding: 16px; }}
    label {{ display: block; font-size: 12px; color: #526173; margin-bottom: 5px; }}
    input {{ width: 100%; box-sizing: border-box; border: 1px solid #bdc8d8; border-radius: 4px; padding: 10px; background: #f8fafc; }}
    button {{ border: 0; border-radius: 4px; padding: 10px 14px; background: #185abd; color: white; font-weight: 600; }}
    button:disabled {{ background: #94a3b8; }}
    code {{ background: #f1f5f9; padding: 2px 4px; border-radius: 4px; }}
    .events {{ margin: 0; padding-left: 20px; font-family: Consolas, monospace; font-size: 13px; }}
  </style>
</head>
<body>
  <div class="shell">
    <header>
      <h1>{title}</h1>
      <div>Security verification required</div>
    </header>
    <main>
      <section class="notice">
        <strong>Scenario:</strong> {scenario}
      </section>
      <section class="panel">
        <label for="user">Account</label>
        <input id="user" value="analyst@example.org" readonly>
        <label for="pass">Password</label>
        <input id="pass" value="simulation-disabled" readonly>
        <p><button type="button" disabled>Continue</button></p>
      </section>
      <section class="panel">
        <strong>Local simulation event log</strong>
        <ul id="events" class="events">
{event_items}
        </ul>
      </section>
      <section class="panel">
        <div>Malware name: <code>{malware_name}</code></div>
        <div>Detection marker: <code>{marker}</code></div>
        <p>This page contains no credential submission, external network request, redirect, or storage logic.</p>
      </section>
    </main>
  </div>
  <script>
    const eventLog = document.getElementById('events');
    ['simulation: render lure', 'simulation: block outbound request', 'simulation: stop'].forEach((item) => {{
      const li = document.createElement('li');
      li.textContent = item;
      eventLog.appendChild(li);
    }});
  </script>
</body>
</html>
""",
        encoding="utf-8",
    )


def write_xlsm(path: Path, title: str, malware_name: str, marker: str, lure: str, rows: list[list[str]]) -> None:
    workbook = Workbook()
    ws = workbook.active
    ws.title = "Summary"
    ws["A1"] = title
    ws["A1"].font = Font(size=16, bold=True, color="FFFFFF")
    ws["A1"].fill = PatternFill("solid", fgColor="1F4E78")
    ws.merge_cells("A1:E1")
    ws.append(["Scenario", lure, "", "", ""])
    ws.append(["Malware name", malware_name, "", "", ""])
    ws.append(["Detection marker", marker, "", "", ""])
    ws.append([])
    ws.append(["Account", "Department", "Period", "Amount", "Status"])
    for row in rows:
        ws.append(row)
    for row in ws.iter_rows(min_row=6, max_row=6):
        for cell in row:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="5B677A")
    for col in range(1, 6):
        ws.column_dimensions[get_column_letter(col)].width = 22
    for row in ws.iter_rows():
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")

    macro = workbook.create_sheet("Disabled Macro Flow")
    macro.append(["Step", "Simulated action", "Status"])
    macro.append(["AutoOpen", "Check workbook open event", "Documented only"])
    macro.append(["Stage 1", "Decode embedded configuration marker", "Blocked"])
    macro.append(["Stage 2", "Prepare fake command string for analyst review", "Blocked"])
    macro.append(["Stage 3", "Stop before any network, filesystem, or process action", "Blocked"])
    macro.append([])
    macro.append(["Pseudo-VBA for briefing", "Sub Auto_Open(): Debug.Print \"simulation only\": End Sub", "Not executable"])
    for col in range(1, 4):
        macro.column_dimensions[get_column_letter(col)].width = 34

    workbook.save(path)

    simulation_note = (
        f"{marker}\n"
        f"{lure}\n"
        f"Malware name: {malware_name}\n"
        "This OOXML package is an inert defensive simulation. It contains no VBA project.\n"
    )
    with ZipFile(path, "a", compression=ZIP_STORED) as package:
        package.writestr("xl/defense_simulation_note.txt", simulation_note)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    write_pdf(
        OUT_DIR / "Quarterly_Invoice_Remittance_0426.pdf",
        "Quarterly invoice remittance verification",
        "Trojan.PDF.CrimsonLedger.A",
        "SIMULATION-ONLY:DEFENSE-SAMPLE:CRIMSONLEDGER-PDF-A",
        [
            "Invoice batch: Q2-0426",
            "Vendor account: Northwind Supply Consolidated",
            "Operator view: document-open lure with embedded analysis note.",
            "Simulated logic: confirm viewer launch, stage fake loader label, stop.",
        ],
    )
    write_pdf(
        OUT_DIR / "Secure_Document_Gateway_Notice.pdf",
        "Secure document gateway preview",
        "Trojan.PDF.NightHarbor.B",
        "SIMULATION-ONLY:DEFENSE-SAMPLE:NIGHTHARBOR-PDF-B",
        [
            "Gateway reference: NDG-SEC-7714",
            "Message: protected attachment requires document preview.",
            "Operator view: delivery notice lure with fake loader sequence.",
            "Simulated logic: parse lure metadata, record local event, stop.",
        ],
    )
    write_html(
        OUT_DIR / "M365_Document_Session_Expired.html",
        "Microsoft 365 document session expired",
        "Phish.HTML.AzureBait.A",
        "SIMULATION-ONLY:DEFENSE-SAMPLE:AZUREBAIT-HTML-A",
        "Credential-phishing lure simulation for a cloud document session timeout.",
        [
            "template: m365-session-expired",
            "collection: disabled",
            "network: blocked by design",
        ],
    )
    write_html(
        OUT_DIR / "Encrypted_File_Transfer_Portal.html",
        "Encrypted file transfer portal",
        "Trojan.HTML.GlassBridge.B",
        "SIMULATION-ONLY:DEFENSE-SAMPLE:GLASSBRIDGE-HTML-B",
        "HTML redirector lure simulation for a fake encrypted file-transfer portal.",
        [
            "template: transfer-portal",
            "redirect: disabled",
            "network: blocked by design",
        ],
    )
    write_xlsm(
        OUT_DIR / "Payroll_Reconciliation_May_2026.xlsm",
        "Payroll Reconciliation - May 2026",
        "Trojan.XLSM.CopperTrail.A",
        "SIMULATION-ONLY:DEFENSE-SAMPLE:COPPERTRAIL-XLSM-A",
        "auto_open workbook reconciliation",
        [
            ["AC-1042", "Finance", "May 2026", "18720.00", "Pending review"],
            ["AC-1188", "Operations", "May 2026", "9420.00", "Mismatch"],
            ["AC-1331", "Procurement", "May 2026", "12105.00", "Pending review"],
        ],
    )
    write_xlsm(
        OUT_DIR / "Supplier_Aging_Ledger_Update.xlsm",
        "Supplier Aging Ledger Update",
        "Trojan.XLSM.LedgerJack.B",
        "SIMULATION-ONLY:DEFENSE-SAMPLE:LEDGERJACK-XLSM-B",
        "supplier aging ledger macro update",
        [
            ["SUP-771", "Logistics", "30 days", "6200.00", "Open"],
            ["SUP-884", "Facilities", "60 days", "4810.00", "Review"],
            ["SUP-915", "IT Services", "90 days", "13900.00", "Escalated"],
        ],
    )


if __name__ == "__main__":
    main()
