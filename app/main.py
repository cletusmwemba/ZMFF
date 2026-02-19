from pathlib import Path
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from app.services.db import JsonDB
from app.services.auth import AuthService
from app.services.logger import AuditLogger
from app.services.scanner import Scanner
from app.services.reporting import ReportService

console = Console()

def banner():
    console.clear()
    console.print(Panel.fit("[bold cyan]ZMFF[/bold cyan]\n[dim]Zambian Malware Forensics Framework (Offline)[/dim]", title="Welcome"))

def menu(actor: str, role: str):
    db = JsonDB()
    scan = Scanner(db)
    rep = ReportService(db)
    log = AuditLogger()

    while True:
        console.print()
        t = Table(title=f"Main Menu — {actor} ({role})")
        t.add_column("Option", style="bold")
        t.add_column("Action")
        t.add_row("1", "Static scan (YARA + IOC)")
        t.add_row("2", "Export last scan report (HTML + Excel)")
        t.add_row("3", "Show DB status")
        t.add_row("4", "Web UI instructions")
        t.add_row("5", "Logout")
        console.print(t)
        c = Prompt.ask("Select", choices=["1","2","3","4","5"], default="1")
        if c == "1":
            target = Path(Prompt.ask("Target path", default=str(Path.cwd()))).expanduser()
            r = scan.run_static(target, actor=actor)
            log.log_event(actor=actor, action="scan_static", details={"scan_id": r["scan_id"], "target": str(target)})
            console.print(Panel.fit(f"Scan complete. Scan ID: [bold]{r['scan_id']}[/bold]\nRisk: {r.get('risk_score',0)}/100", title="OK"))
        elif c == "2":
            recent = db.get_recent_scans(1)
            if not recent:
                console.print("[yellow]No scans to export yet.[yellow]")
                continue
            sid = recent[0]["scan_id"]
            out = rep.export_scan(sid)
            log.log_event(actor=actor, action="export_report", details={"scan_id": sid, **out})
            console.print(Panel.fit(f"HTML: {out['html_path']}\nXLSX: {out['xlsx_path']}", title="Report"))
        elif c == "3":
            st = db.status_counts()
            console.print(Panel.fit(f"Users: {st['users']}\nRules: {st['rules']}\nIOCs: {st['iocs']}\nScans: {st['scans']}", title="DB Status"))
        elif c == "4":
            console.print(Panel.fit("Run web UI:\n[bold]python -m app.web.server[/bold]\nOpen http://127.0.0.1:8000", title="Web UI"))
        else:
            log.log_event(actor=actor, action="logout", details={})
            break

def run():
    banner()
    db = JsonDB()
    db.ensure_initialized()
    auth = AuthService(db)
    console.print("[bold]Login[/bold]")
    u = Prompt.ask("Username", default="admin")
    p = Prompt.ask("Password", password=True, default="admin123")
    res = auth.login(u,p)
    if not res.get("ok"):
        console.print(Panel.fit(f"[red]{res.get('message','Login failed')}[/red]", title="Denied"))
        return
    AuditLogger().log_event(actor=u, action="login_cli", details={"role": res["role"]})
    menu(u, res["role"])

if __name__ == "__main__":
    run()
