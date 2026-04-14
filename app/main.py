from pathlib import Path
import argparse
import json
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from app.core.paths import BUNDLED_ROOT, BUNDLED_SAMPLES_DIR, RUNTIME_HOME
from app.services.db import JsonDB
from app.services.auth import AuthService
from app.services.logger import AuditLogger
from app.services.scanner import Scanner
from app.services.reporting import ReportService
from app.services.triage import TriageService
from app.services.cases import CaseService

console = Console()
DEMO_REFERENCE_TARGET = BUNDLED_SAMPLES_DIR / "reference_evidence"

def banner():
    # Simple CLI splash screen shown before interactive login.
    console.clear()
    console.print(Panel.fit("[bold cyan]ZMFF[/bold cyan]\n[dim]Zambian Malware Forensics Framework (Offline)[/dim]", title="Welcome"))

def menu(actor: str, role: str):
    # The interactive CLI menu reuses the same services as the web app.
    db = JsonDB()
    scan = Scanner(db)
    rep = ReportService(db)
    log = AuditLogger()

    while True:
        console.print()
        t = Table(title=f"Main Menu - {actor} ({role})")
        t.add_column("Option", style="bold")
        t.add_column("Action")
        t.add_row("1", "Targeted static scan (file or directory)")
        t.add_row("2", "Run demo reference scan")
        t.add_row("3", "Export last scan report (HTML + Excel)")
        t.add_row("4", "Show DB status")
        t.add_row("5", "Web UI instructions")
        t.add_row("6", "Logout")
        console.print(t)
        c = Prompt.ask("Select", choices=["1","2","3","4","5","6"], default="1")
        if c == "1":
            target = Path(Prompt.ask("Target path", default=str(BUNDLED_ROOT))).expanduser()
            r = scan.run_static(target, actor=actor)
            log.log_event(actor=actor, action="scan_static", details={"scan_id": r["scan_id"], "target": str(target)})
            console.print(Panel.fit(f"Scan complete. Scan ID: [bold]{r['scan_id']}[/bold]\nRisk: {r.get('risk_score',0)}/100", title="OK"))
        elif c == "2":
            target = DEMO_REFERENCE_TARGET
            r = scan.run_static(target, actor=actor)
            log.log_event(actor=actor, action="scan_demo_reference", details={"scan_id": r["scan_id"], "target": str(target)})
            console.print(Panel.fit(
                f"Demo scan complete. Scan ID: [bold]{r['scan_id']}[/bold]\nTarget: {target}\nRisk: {r.get('risk_score',0)}/100",
                title="Demo OK",
            ))
        elif c == "3":
            recent = db.get_recent_scans(1)
            if not recent:
                console.print("[yellow]No scans to export yet.[yellow]")
                continue
            sid = recent[0]["scan_id"]
            out = rep.export_scan(sid)
            log.log_event(actor=actor, action="export_report", details={"scan_id": sid, **out})
            console.print(Panel.fit(f"HTML: {out['html_path']}\nXLSX: {out['xlsx_path']}", title="Report"))
        elif c == "4":
            st = db.status_counts()
            console.print(Panel.fit(f"Users: {st['users']}\nRules: {st['rules']}\nIOCs: {st['iocs']}\nScans: {st['scans']}", title="DB Status"))
        elif c == "5":
            console.print(
                Panel.fit(
                    "Run web UI:\n[bold]python -m app.web.server[/bold]\nOpen http://127.0.0.1:8000\n"
                    f"Runtime data: {RUNTIME_HOME}",
                    title="Web UI",
                )
            )
        else:
            log.log_event(actor=actor, action="logout", details={})
            break


def _ask_yes_no(prompt: str, default: str = "n") -> bool:
    choice = Prompt.ask(prompt, choices=["y", "n"], default=default)
    return choice == "y"


def _prompt_password(label: str, *, default: str | None = None) -> str:
    visible = _ask_yes_no(f"Show {label.lower()} while typing?", default="n")
    ask_kwargs = {"password": not visible}
    if default is not None:
        ask_kwargs["default"] = default
    return Prompt.ask(label, **ask_kwargs)


def _forgot_password_flow(auth: AuthService) -> None:
    console.print(Panel.fit("Forgot Password", title="Account Recovery"))
    username = Prompt.ask("Username", default="admin")
    new_password = _prompt_password("New password")
    confirm_password = _prompt_password("Confirm new password")
    if new_password != confirm_password:
        console.print("[red]Passwords do not match.[/red]")
        return
    reset_result = auth.reset_password(username, new_password)
    if reset_result.get("ok"):
        AuditLogger().log_event(actor=username, action="password_forgot_reset_cli", details={})
        console.print(Panel.fit("[green]Password updated. Please sign in with your new password.[/green]", title="Success"))
        return
    console.print(Panel.fit(f"[red]{reset_result.get('message', 'Password reset failed')}[/red]", title="Denied"))

def run():
    # The CLI supports two paths:
    # 1. `zmff triage ...` for direct command-line triage runs
    # 2. no subcommand -> interactive login + menu flow
    parser = argparse.ArgumentParser(prog="zmff", add_help=True)
    sub = parser.add_subparsers(dest="command")
    triage_cmd = sub.add_parser("triage")
    triage_cmd.add_argument("--quick", action="store_true")
    triage_cmd.add_argument("--full", action="store_true")
    triage_cmd.add_argument("--days", type=int, default=7)
    triage_cmd.add_argument("--dir", action="append", dest="dirs", default=[])
    triage_cmd.add_argument("--case", dest="case_name", default="cli_triage_case")
    triage_cmd.add_argument("--examiner", default="cli")
    triage_cmd.add_argument("--quarantine", action="store_true")
    triage_cmd.add_argument("--check-signatures", action="store_true")
    demo_scan_cmd = sub.add_parser("demo-scan")
    demo_scan_cmd.add_argument("--actor", default="demo_cli")
    args = parser.parse_args()

    if args.command == "triage":
        # Build a case directly from CLI arguments without entering the menu.
        db = JsonDB()
        db.ensure_initialized()
        triage = TriageService(db)
        case_service = CaseService()
        mode = "full" if args.full else "quick"
        cfg = {"time_range_days": args.days, "directories": args.dirs, "check_signatures": bool(args.check_signatures)}
        result = triage.run_full_scan(cfg) if mode == "full" else triage.run_quick_triage(cfg)
        out = case_service.create_case(
            case_name=args.case_name,
            examiner=args.examiner,
            scan_config={"mode": mode, **cfg},
            triage_report=result.to_dict(),
            quarantine=bool(args.quarantine),
        )
        console.print(Panel.fit(json.dumps(out, indent=2), title=f"Triage {mode} complete"))
        return

    if args.command == "demo-scan":
        db = JsonDB()
        db.ensure_initialized()
        scan = Scanner(db)
        result = scan.run_static(DEMO_REFERENCE_TARGET, actor=args.actor)
        console.print(Panel.fit(json.dumps(result, indent=2), title="Demo Reference Scan"))
        return

    banner()
    db = JsonDB()
    db.ensure_initialized()
    auth = AuthService(db)
    console.print("[bold]Login[/bold]")

    while True:
        console.print("1. Sign in")
        console.print("2. Forgot password")
        action = Prompt.ask(
            "Choose action",
            choices=["1", "2"],
            default="1",
        )
        if action == "2":
            _forgot_password_flow(auth)
            continue
        u = Prompt.ask("Username", default="admin")
        p = _prompt_password("Password", default="admin123")
        res = auth.login(u, p)
        break

    if not res.get("ok"):
        console.print(Panel.fit(f"[red]{res.get('message','Login failed')}[/red]", title="Denied"))
        return
    if res.get("password_reset_required"):
        # First-time or forced-reset users cannot continue until a new password is set.
        console.print(Panel.fit("Password reset is required before continuing.", title="Reset Required"))
        while True:
            new_password = _prompt_password("New password")
            confirm_password = _prompt_password("Confirm new password")
            if new_password != confirm_password:
                console.print("[red]Passwords do not match.[/red]")
                continue
            reset_result = auth.reset_password(u, new_password)
            if reset_result.get("ok"):
                res = {"ok": True, "role": reset_result["role"]}
                AuditLogger().log_event(actor=u, action="password_reset_cli", details={})
                break
            console.print(Panel.fit(f"[red]{reset_result.get('message', 'Password reset failed')}[/red]", title="Denied"))
    AuditLogger().log_event(actor=u, action="login_cli", details={"role": res["role"]})
    menu(u, res["role"])

if __name__ == "__main__":
    run()
