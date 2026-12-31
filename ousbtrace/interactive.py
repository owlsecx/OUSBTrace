

from __future__ import annotations
from .deps import Dict, List, Optional, defaultdict, json, os
from .config import LAST, OUSBTraceConfig, _CFG
from .control_sets import detect_control_set
from .display import _print_anomalies, _print_devices, _print_timeline
from .engine import USBForensicEngine
from .export import save_report
from .output_dir import _select_formats, _select_output_dir
from .print_helpers import banner
from .regf import Hive, HiveError
from .ui import C, RISK_COLOR, clr, plain
from .utils import _bytes_human, _prompt, _prompt_bool, _prompt_choice, _prompt_int, _risk_bar, clear_screen, err, nfo, ok, print_header, row, section, sha1_file, sha256_file, ts_compact, warn
#  INTERACTIVE MODULES
# ══════════════════════════════════════════════════════════════════════════════

def _open_system(path: str) -> Optional[Hive]:
    """Ask nothing, say what is wrong."""
    if not path:
        warn("No path entered.")
        return None
    try:
        return Hive(os.path.expanduser(path))
    except HiveError as e:
        err(str(e))
        return None

def trace(cfg: OUSBTraceConfig, ntuser: List[str]) -> Optional[Dict]:
    """Full analysis of the hives in the settings; None after an error."""
    path = os.path.expanduser(cfg.system_hive)
    hive = _open_system(path)
    if hive is None:
        return None
    hashes = {"sha256": sha256_file(path), "sha1": sha1_file(path)}
    row("Hive",    os.path.basename(path))
    row("Size",    _bytes_human(os.path.getsize(path)), val_color=C.DIM)
    row("SHA-256", hashes["sha256"], val_color=C.DIM)
    row("SHA-1",   hashes["sha1"],   val_color=C.DIM)
    try:
        cs, every = detect_control_set(hive)
    except HiveError as e:
        err(f"{path}: {e}")
        return None
    row("Active CS", cs)
    row("All CS",    ", ".join(every))
    result = USBForensicEngine().analyze(hive, cs, path, hashes, [os.path.expanduser(p) for p in ntuser],
                                         os.path.expanduser(cfg.software_hive), os.path.expanduser(cfg.setupapi_log))
    LAST["result"] = result
    return result

def show_result(result: Dict) -> None:
    stats = result["stats"]
    section("Summary")
    row("Storage devices",   stats["devices"],      val_color=C.GREEN)
    row("USB Enum entries",  stats["usb_enum"])
    row("Mounted volumes",   stats["mount_points"])
    row("Anomalies",         stats["anomalies"], val_color=C.RED if stats["anomalies"] else C.DIM)
    row("Timeline events",   stats["timeline_events"])
    for note in result["notes"]:
        warn(note)
    section("Risk Assessment")
    print("  " + clr("│", C.YELLOW) + "  " + _risk_bar(result["risk_score"]))
    for x in result["risk_factors"]:
        print("  " + clr("│", C.YELLOW) + "  " + clr(f"  {x}", C.DIM))
    _print_devices(result["devices"])
    _print_anomalies(result["anomalies"])

def module_full_trace():
    clear_screen(); banner()
    print_header("Full USB Forensic Trace  —  Comprehensive Analysis")
    print()
    cfg = _CFG
    cfg.system_hive = _prompt("SYSTEM hive path", cfg.system_hive)
    if not cfg.system_hive:
        warn("No path entered.")
        return
    nfo("The next three are optional: Enter keeps what is shown, - leaves it out.")
    for field, label in (("software_hive", "SOFTWARE hive (volume names)"), ("ntuser_hive", "NTUSER.DAT, several with commas (users)"), ("setupapi_log", "setupapi.dev.log (first connections)")):
        answer = _prompt(label, getattr(cfg, field))
        setattr(cfg, field, "" if answer == "-" else answer)
    result = trace(cfg, _ntuser_paths())
    if result is None:
        return
    show_result(result)
    print()
    section("Export Results")
    cfg.output_dir = _select_output_dir(cfg.output_dir)
    _select_formats(cfg)
    print()
    if not any([cfg.save_json, cfg.save_csv, cfg.save_txt, cfg.save_html]):
        warn("No formats selected — skipping export.")
    else:
        save_report(result, cfg, cfg.system_hive)

def _ntuser_paths() -> List[str]:
    return [p.strip() for p in _CFG.ntuser_hive.split(",") if p.strip()]

def module_quick_scan():
    clear_screen(); banner()
    print_header("Quick USBSTOR Scan  —  Fast Triage")
    print()
    cfg  = _CFG
    cfg.system_hive = _prompt("SYSTEM hive path", cfg.system_hive)
    hive = _open_system(cfg.system_hive)
    if hive is None:
        return
    try:
        cs, _ = detect_control_set(hive)
    except HiveError as e:
        err(str(e))
        return
    devices = USBForensicEngine().parse_usbstor(hive, cs)
    ok(f"Found {len(devices)} USB storage devices in {cs}")
    _print_devices(devices)
    nfo("A Full Trace adds anomalies, the timeline and reports.")

def module_timeline():
    clear_screen(); banner()
    print_header("USB Event Timeline")
    print()

    result = LAST["result"]
    if result is None:
        warn("No data — run a Full Trace first.")
        return

    events = result.get("timeline", [])
    if not events:
        warn("No timeline events in current result.")
        return

    limit = _prompt_int("Events to display", min(40, len(events)), 1, len(events))
    order = _prompt_choice("Sort order",
                           ["Chronological (oldest first)", "Reverse (newest first)"])
    shown = list(reversed(events[-limit:])) if "Reverse" in order else events[-limit:]
    _print_timeline(shown, len(shown))
    ok(f"Total timeline events in session: {len(events)}")


def module_anomaly_scan():
    clear_screen(); banner()
    print_header("Anomaly Detection Scan")
    print()

    result = LAST["result"]
    if result is None:
        warn("No data — run a Full Trace first.")
        return

    devices = result.get("devices", [])
    if not devices:
        warn("No devices in current result.")
        return

    anomalies = result["anomalies"]

    if not anomalies:
        ok("No anomalies detected.")
    else:
        _print_anomalies(anomalies, limit=1000)
        print()
        risk_counts: Dict[str, int] = defaultdict(int)
        for a in anomalies:
            risk_counts[a.get("risk", "?")] += 1
        section("Anomaly Summary")
        for risk in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if risk_counts[risk]:
                row(f"  {risk}", risk_counts[risk], val_color=RISK_COLOR.get(risk, C.WHITE))


def module_cs_compare():
    clear_screen(); banner()
    print_header("Control Set Comparison")
    print()

    cfg  = _CFG
    cfg.system_hive = _prompt("SYSTEM hive path", cfg.system_hive)
    hive = _open_system(cfg.system_hive)
    if hive is None:
        return
    try:
        _, all_css = detect_control_set(hive)
    except HiveError as e:
        err(str(e))
        return

    if len(all_css) < 2:
        warn(f"Only {len(all_css)} control set(s) found — need ≥ 2 for comparison.")
        return

    row("Control sets", ", ".join(all_css))
    cs1 = _prompt("First CS",  all_css[0])
    cs2 = _prompt("Second CS", all_css[1] if len(all_css) > 1 else all_css[0])

    wrong = [c for c in (cs1, cs2) if c.lower() not in [x.lower() for x in all_css]]
    if wrong:
        err(f"no such control set: {', '.join(wrong)}")
        return
    changes = USBForensicEngine().compare_control_sets(hive, cs1, cs2)

    added    = changes.get("added", [])
    removed  = changes.get("removed", [])
    modified = changes.get("modified", [])
    total    = len(added) + len(removed) + len(modified)

    section(f"Diff: {cs1}  →  {cs2}")
    row(f"Added in {cs2}",      len(added),    val_color=C.GREEN)
    row(f"Removed from {cs1}",  len(removed),  val_color=C.RED)
    row("Changed",   len(modified), val_color=C.YELLOW)
    row("Total changes",        total)

    for sign, tone, items in (("+", C.GREEN, added), ("-", C.RED, removed)):
        for item in items:
            print("  " + clr(f"[{sign}]", tone) + "  " + clr(plain(item), C.WHITE))
    for item in modified:
        print("  " + clr("[~]", C.YELLOW) + "  " + clr(plain(item["id"]), C.WHITE))
        for field, (old, new) in item["changes"].items():
            print(clr(f"         {field}: {plain(old)} → {plain(new)}", C.DIM))
    if total == 0:
        ok("No differences between control sets.")

    print()
    if _prompt_bool("Export diff to JSON?", default=False):
        cfg.output_dir = _select_output_dir(cfg.output_dir)
        p = os.path.join(os.path.expanduser(cfg.output_dir), f"ousbtr_csdiff_{ts_compact()}.json")
        try:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8", errors="replace") as fh:
                json.dump(changes, fh, indent=2, ensure_ascii=False)
            ok(f"Diff saved  →  {p}")
        except OSError as e:
            err(f"Export failed: {e}")


def module_last_report():
    clear_screen(); banner()
    print_header("Last Session Report")
    print()

    result = LAST["result"]
    if result is None:
        warn("No results in session — run an analysis first.")
        return

    stats = result.get("stats", {})
    meta  = result.get("meta", {})

    section("Session Metadata")
    for k, v in meta.items():
        if v:
            row(k.replace("_", " ").title(), plain(v), val_color=C.DIM)

    section("Statistics")
    for k, v in stats.items():
        row(k.replace("_", " ").title(), v)

    risk = result.get("risk_score")
    if risk is not None:
        section("Risk Assessment")
        print("  " + clr("│", C.YELLOW) + "  " + _risk_bar(risk))
        for f in result.get("risk_factors", []):
            print("  " + clr("│", C.YELLOW) + "  " + clr(f"  {f}", C.DIM))

    anomalies = result.get("anomalies", [])
    if anomalies:
        _print_anomalies(anomalies)

    devices = result.get("devices", [])
    if devices:
        limit = _prompt_int("Devices to display", 20, 1, len(devices))
        _print_devices(devices, limit=limit)


def module_export():
    clear_screen(); banner()
    print_header("Export Report")
    print()

    result = LAST["result"]
    if result is None:
        warn("No results — run an analysis first.")
        return

    cfg = _CFG
    section("Export Configuration")
    cfg.output_dir = _select_output_dir(cfg.output_dir)
    _select_formats(cfg)
    print()

    if not any([cfg.save_json, cfg.save_csv, cfg.save_txt, cfg.save_html]):
        warn("No formats selected.")
        return

    paths = save_report(result, cfg, cfg.system_hive)
    if paths:
        print()
        section("Saved Files")
        for fmt, p in paths.items():
            size = _bytes_human(os.path.getsize(p)) if os.path.isfile(p) else "?"
            row(fmt.upper(), f"{p}  ({size})", val_color=C.GREEN)


def module_settings():
    clear_screen(); banner()
    print_header("Settings & Configuration")
    print()
    cfg = _CFG

    section("Hive Paths")
    row("SYSTEM hive",    cfg.system_hive   or clr("(not set)", C.DIM))
    row("SOFTWARE hive",  cfg.software_hive or clr("(not set)", C.DIM))
    row("NTUSER.DAT",     cfg.ntuser_hive   or clr("(not set)", C.DIM))
    row("SetupAPI.log",   cfg.setupapi_log  or clr("(not set)", C.DIM))

    section("Output Defaults")
    row("Default output dir", cfg.output_dir)
    row("JSON",      "On" if cfg.save_json else "Off")
    row("CSV",       "On" if cfg.save_csv  else "Off")
    row("TXT",       "On" if cfg.save_txt  else "Off")
    row("HTML",      "On" if cfg.save_html else "Off")
    row("Auto-open", "On" if cfg.auto_open else "Off")

    print()
    if not _prompt_bool("Edit settings?"):
        return

    def _ask_hive(label: str, current: str) -> str:
        v = _prompt(f"{label}", current or "")
        if v == "-":
            return ""
        for part in filter(None, map(str.strip, v.split(","))):
            if not os.path.isfile(os.path.expanduser(part)):
                warn(f"File not found: {part}")
        return v

    section("Hive Paths")
    cfg.system_hive   = _ask_hive("SYSTEM hive path",   cfg.system_hive)
    cfg.software_hive = _ask_hive("SOFTWARE hive path", cfg.software_hive)
    cfg.ntuser_hive   = _ask_hive("NTUSER.DAT path",    cfg.ntuser_hive)
    cfg.setupapi_log  = _ask_hive("SetupAPI.log path",  cfg.setupapi_log)

    section("Output Defaults")
    cfg.output_dir = _prompt("Default output directory", cfg.output_dir)
    cfg.save_json  = _prompt_bool("Save JSON by default?",  cfg.save_json)
    cfg.save_csv   = _prompt_bool("Save CSV by default?",   cfg.save_csv)
    cfg.save_txt   = _prompt_bool("Save TXT by default?",   cfg.save_txt)
    cfg.save_html  = _prompt_bool("Save HTML by default?",  cfg.save_html)
    cfg.auto_open  = _prompt_bool("Auto-open HTML report?", cfg.auto_open)
    print()
    ok("Settings updated.")
