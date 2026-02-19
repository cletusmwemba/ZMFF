from __future__ import annotations
from pathlib import Path
from datetime import datetime, timezone
import json, base64, argparse

SAFE_SIMULATION_MODE = True
SAMPLE_ID = "SIM-DYNAMIC-001"
CAMPAIGN = "ZMB-TRAINING-CAMP-2026-B"
MARKERS = {
    "marker_alpha": "ZMFF_DYNAMIC_MARKER_ALPHA_61C2",
    "marker_beta": "ZMFF_DYNAMIC_MARKER_BETA_0A9E",
    "marker_gamma": "ZMFF_DYNAMIC_MARKER_GAMMA_8B11",
    "simulated_c2": "localhost:4444",
}

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def ensure_safe(base_dir: Path) -> None:
    if not SAFE_SIMULATION_MODE:
        raise SystemExit("SAFE_SIMULATION_MODE must be True.")
    base_dir = base_dir.resolve()
    root = Path(base_dir.anchor)
    if base_dir == root:
        raise SystemExit("Refusing to write to a root directory. Choose a folder like ZMFF_test_environment.")

def run_simulation(base_dir: Path) -> dict:
    ensure_safe(base_dir)
    base_dir.mkdir(parents=True, exist_ok=True)
    drop_dir = base_dir / "SimUpdater"
    drop_dir.mkdir(parents=True, exist_ok=True)

    payload_path = drop_dir / "updater.bin"
    payload_content = "\n".join([
        "=== ZMFF SAFE DYNAMIC ARTIFACT ===",
        f"SAMPLE_ID={SAMPLE_ID}",
        f"CAMPAIGN={CAMPAIGN}",
        f"CFG_C2={MARKERS['simulated_c2']}",
        MARKERS["marker_alpha"],
        MARKERS["marker_beta"],
        MARKERS["marker_gamma"],
        "B64_BLOB=" + base64.b64encode(b"SIM_PAYLOAD_BLOB_V1-2026-ZMFF-SAFE").decode("ascii"),
    ]) + "\n"
    payload_path.write_text(payload_content, encoding="utf-8")

    beacon_log = base_dir / "beacon.log"
    beacon_log.write_text(f"{utc_now()} BEACON -> {MARKERS['simulated_c2']} | {MARKERS['marker_alpha']}\n", encoding="utf-8")

    trace = {
        "time_utc": utc_now(),
        "sample_id": SAMPLE_ID,
        "campaign": CAMPAIGN,
        "actions": [
            {"type": "create_dir", "path": str(drop_dir)},
            {"type": "write_file", "path": str(payload_path), "note": "harmless text payload with unique markers"},
            {"type": "write_file", "path": str(beacon_log), "note": "simulated beacon log only (no network)"},
        ],
        "markers": MARKERS,
    }
    trace_path = base_dir / "execution_trace.json"
    trace_path.write_text(json.dumps(trace, indent=2), encoding="utf-8")
    return {"base_dir": str(base_dir), "payload_path": str(payload_path), "beacon_log": str(beacon_log), "trace_path": str(trace_path)}

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="ZMFF_test_environment", help="Output folder for safe artifacts")
    ap.add_argument("--cleanup", action="store_true", help="Remove generated artifacts folder")
    args = ap.parse_args()

    out_dir = Path(args.out)
    if args.cleanup:
        if out_dir.exists():
            import shutil
            shutil.rmtree(out_dir)
        print("Cleaned:", out_dir)
    else:
        result = run_simulation(out_dir)
        print("Simulation complete:", result)
