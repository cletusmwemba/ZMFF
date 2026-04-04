from __future__ import annotations
from pathlib import Path
from typing import Dict, Any, List
import platform
from app.services.db import JsonDB
from app.services.ioc_engine import IocEngine

class DynamicAnalyzer:
    def __init__(self, db: JsonDB):
        self.db = db
        self.iocs = IocEngine(db.read("iocs.json"))
        # Dynamic mode relies on Sysmon event configuration stored in config.json.
        cfg = db.read("config.json")["dynamic"]
        self.channel = cfg["sysmon_channel"]
        self.event_ids = set(cfg["event_ids"])
        self.poll = int(cfg["live_poll_seconds"])

    def analyze_offline_evtx(self, evtx_path: Path) -> Dict[str, Any]:
        # Offline mode reads a saved EVTX file instead of monitoring a live system.
        try:
            from Evtx.Evtx import Evtx  # type: ignore
            import xml.etree.ElementTree as ET
        except Exception:
            return {"ok": False, "message": "Offline EVTX parsing requires python-evtx (pip install -r requirements-win.txt).", "events": []}

        events: List[Dict[str, Any]] = []
        with Evtx(str(evtx_path)) as log:
            for rec in log.records():
                try:
                    # Keep only the Sysmon event IDs configured as relevant to malware analysis.
                    xml = rec.xml()
                    root = ET.fromstring(xml)
                    sys = root.find("./System")
                    eid = int(sys.find("EventID").text) if sys is not None and sys.find("EventID") is not None else None
                    if eid is None or eid not in self.event_ids:
                        continue
                    tnode = sys.find("TimeCreated") if sys is not None else None
                    t = tnode.attrib.get("SystemTime") if tnode is not None else None
                    data = {"event_id": eid, "time": t, "ioc_hits": self.iocs.match_text(xml)}
                    events.append(data)
                except Exception:
                    continue
        return {"ok": True, "events": events, "stats": {"events": len(events)}}

    def monitor_live_sysmon(self, seconds: int = 20) -> Dict[str, Any]:
        # Live mode polls the local Sysmon event channel for a short monitoring window.
        if not platform.system().lower().startswith("win"):
            return {"ok": False, "message": "Live Sysmon monitoring is Windows-only.", "events": []}
        try:
            import win32evtlog  # type: ignore
        except Exception:
            return {"ok": False, "message": "Live monitoring requires pywin32 (pip install -r requirements-win.txt).", "events": []}

        server = "localhost"
        hand = win32evtlog.OpenEventLog(server, self.channel)
        flags = win32evtlog.EVENTLOG_FORWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

        import time
        end = time.time() + seconds
        events: List[Dict[str, Any]] = []
        seen_records = set()

        while time.time() < end:
            try:
                recs = win32evtlog.ReadEventLog(hand, flags, 0)
            except Exception:
                recs = []
            for r in recs or []:
                # Deduplicate records because polling can surface the same event more than once.
                record_number = getattr(r, "RecordNumber", None)
                if record_number in seen_records:
                    continue
                if record_number is not None:
                    seen_records.add(record_number)
                eid = int(r.EventID & 0xFFFF)
                if eid not in self.event_ids:
                    continue
                msg = " ".join([str(x) for x in (r.StringInserts or [])])[:1500]
                events.append({"event_id": eid, "time": str(r.TimeGenerated), "message": msg, "ioc_hits": self.iocs.match_text(msg)})
            time.sleep(self.poll)

        return {"ok": True, "events": events, "stats": {"events": len(events)}}
