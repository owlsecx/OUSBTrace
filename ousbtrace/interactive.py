

from __future__ import annotations
from .deps import Dict, REGISTRY_OK, defaultdict, json, os, threading, time
from .config import _CFG, _LAST_RESULT
from .control_sets import detect_control_set
from .display import _print_anomalies, _print_devices, _print_timeline
from .engine import USBForensicEngine
from .export import save_report
from .logging import _log
from .output_dir import _select_formats, _select_output_dir
from .parser import USBArtifactParser
from .print_helpers import banner
from .registry_handler import TimeoutRegistry
from .ui import C, RISK_COLOR, clr
from .utils import _bytes_human, _prompt, _prompt_bool, _prompt_choice, _prompt_int, _risk_bar, clear_screen, err, nfo, now_str, ok, print_header, row, section, sha1_file, sha256_file, spinner, ts_compact, warn

# ══════════════════════════════════════════════════════════════════════════════
#  INTERACTIVE MODULES
# ══════════════════════════════════════════════════════════════════════════════

def module_full_trace():
    global _LAST_RESULT
    clear_screen(); banner()
    print_header("Full USB Forensic Trace  —  Comprehensive Analysis")
    print()

    if not REGISTRY_OK:
        err("python-registry not installed — pip install python-registry")
        return

    cfg = _CFG
    hive_path = _prompt("SYSTEM hive path", cfg.system_hive or "")
    if not hive_path or not os.path.isfile(hive_path):
        err(f"SYSTEM hive not found: {hive_path}")
        return
    cfg.system_hive = hive_path

    print()
    nfo("Computing integrity hashes…")
    hive_sha256 = sha256_file(hive_path)
    hive_sha1   = sha1_file(hive_path)
    hive_size   = os.path.getsize(hive_path)

    row("Hive",     os.path.basename(hive_path))
    row("Size",     _bytes_human(hive_size), val_color=C.DIM)
    row("SHA-256",  hive_sha256[:32] + "…",  val_color=C.DIM)
    row("SHA-1",    hive_sha1[:32]   + "…",  val_color=C.DIM)
    print()

    stop_evt   = threading.Event()
    rh         = TimeoutRegistry()
    spin_stop  = threading.Event()
    spin_t     = threading.Thread(
        target=spinner, args=("Opening registry hive…", spin_stop), daemon=True)
    spin_t.start()

    try:
        reg = rh.open_hive(hive_path)
        spin_stop.set(); spin_t.join(timeout=1); print()

        cs, all_css = detect_control_set(reg)
        row("Active CS", cs)
        row("All CS",    ", ".join(all_css))
        print()

        engine = USBForensicEngine(rh, stop_evt, cfg.max_devices)

        spin_stop2 = threading.Event()
        spin_t2    = threading.Thread(
            target=spinner,
            args=("Analyzing — USBSTOR · MountedDevices · Enum\\USB · Anomalies…", spin_stop2),
            daemon=True,
        )
        spin_t2.start()
        t0     = time.perf_counter()
        result = engine.analyze(reg, cs, hive_path=hive_path, hive_sha256=hive_sha256)
        elapsed = time.perf_counter() - t0
        spin_stop2.set(); spin_t2.join(timeout=1); print()

    except KeyboardInterrupt:
        spin_stop.set(); spin_stop2.set() if 'spin_stop2' in dir() else None
        warn("Analysis interrupted.")
        return
    except Exception as e:
        spin_stop.set()
        err(f"Analysis failed: {e}")
        _log.exception("Full trace error")
        return

    if not result:
        warn("No results — hive may be empty or unsupported format.")
        return

    _LAST_RESULT = result
    stats = result.get("stats", {})

    print_header("Analysis Results")
    section("Summary")
    row("Elapsed",           f"{elapsed:.2f}s")
    row("USBSTOR devices",   stats.get("devices", 0),      val_color=C.GREEN)
    row("Mount points",      stats.get("mount_points", 0))
    row("USB Enum entries",  stats.get("usb_enum", 0))
    row("Anomalies",         stats.get("anomalies", 0),
        val_color=C.RED if stats.get("anomalies", 0) else C.DIM)
    row("Timeline events",   stats.get("timeline_events", 0))

    section("Risk Assessment")
    print("  " + clr("│", C.YELLOW) + "  " + _risk_bar(result.get("risk_score", 0)))
    for f in result.get("risk_factors", []):
        print("  " + clr("│", C.YELLOW) + "  " + clr(f"  {f}", C.DIM))

    _print_devices(result.get("devices", []))
    _print_anomalies(result.get("anomalies", []))

    print()
    section("Export Results")
    cfg.output_dir = _select_output_dir(cfg.output_dir)
    _select_formats(cfg)
    print()

    if not any([cfg.save_json, cfg.save_csv, cfg.save_txt, cfg.save_html]):
        warn("No formats selected — skipping export.")
    else:
        save_report(result, cfg, hive_path)


def module_quick_scan():
    global _LAST_RESULT
    clear_screen(); banner()
    print_header("Quick USBSTOR Scan  —  Fast Triage")
    print()

    if not REGISTRY_OK:
        err("python-registry not installed.")
        return

    cfg       = _CFG
    hive_path = _prompt("SYSTEM hive path", cfg.system_hive or "")
    if not hive_path or not os.path.isfile(hive_path):
        err("Hive not found.")
        return
    cfg.system_hive = hive_path

    stop_evt = threading.Event()
    rh       = TimeoutRegistry()
    try:
        reg    = rh.open_hive(hive_path)
        cs, _  = detect_control_set(reg)
        engine = USBForensicEngine(rh, stop_evt, cfg.max_devices)
        nfo(f"Scanning USBSTOR in {cs}…")
        t0      = time.perf_counter()
        devices = engine.parse_usbstor(reg, cs)
        elapsed = time.perf_counter() - t0
    except Exception as e:
        err(f"Scan failed: {e}")
        return

    _LAST_RESULT = {
        "devices": devices, "anomalies": [], "mounted": [], "timeline": [],
        "stats": {"devices": len(devices)},
        "risk_score": 0, "severity": "INFO", "risk_factors": [],
        "meta": {"generated_utc": now_str(utc=True), "hive_path": hive_path},
    }
    ok(f"Found {len(devices)} USB storage devices  ({elapsed:.2f}s)")
    _print_devices(devices)

    print()
    if _prompt_bool("Export this scan?", default=False):
        cfg.output_dir = _select_output_dir(cfg.output_dir)
        _select_formats(cfg)
        save_report(_LAST_RESULT, cfg, hive_path)


def module_timeline():
    clear_screen(); banner()
    print_header("USB Event Timeline")
    print()

    if _LAST_RESULT is None:
        warn("No data — run a Full Trace first.")
        return

    events = _LAST_RESULT.get("timeline", [])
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

    if _LAST_RESULT is None:
        warn("No data — run a Full Trace first.")
        return

    devices = _LAST_RESULT.get("devices", [])
    if not devices:
        warn("No devices in current result.")
        return

    nfo(f"Scanning {len(devices)} devices for anomalies…")
    anomalies = USBArtifactParser.detect_anomalies(devices)

    if not anomalies:
        ok("No anomalies detected.")
    else:
        _print_anomalies(anomalies, limit=100)
        print()
        risk_counts: Dict[str, int] = defaultdict(int)
        for a in anomalies:
            risk_counts[a.get("risk", "?")] += 1
        section("Anomaly Summary")
        for risk in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            if risk_counts[risk]:
                row(f"  {risk}", risk_counts[risk], val_color=RISK_COLOR.get(risk, C.WHITE))
        _LAST_RESULT["anomalies"] = anomalies


def module_cs_compare():
    clear_screen(); banner()
    print_header("Control Set Comparison")
    print()

    if not REGISTRY_OK:
        err("python-registry not installed.")
        return

    cfg       = _CFG
    hive_path = _prompt("SYSTEM hive path", cfg.system_hive or "")
    if not hive_path or not os.path.isfile(hive_path):
        err("Hive not found.")
        return

    stop_evt = threading.Event()
    rh       = TimeoutRegistry()
    try:
        reg        = rh.open_hive(hive_path)
        _, all_css = detect_control_set(reg)
    except Exception as e:
        err(f"Cannot open hive: {e}")
        return

    if len(all_css) < 2:
        warn(f"Only {len(all_css)} control set(s) found — need ≥ 2 for comparison.")
        return

    row("Control sets", ", ".join(all_css))
    cs1 = _prompt("First CS",  all_css[0])
    cs2 = _prompt("Second CS", all_css[1] if len(all_css) > 1 else all_css[0])

    engine = USBForensicEngine(rh, stop_evt, cfg.max_devices)
    nfo(f"Comparing {cs1}  vs  {cs2}…")
    try:
        changes = engine.compare_control_sets(reg, cs1, cs2)
    except Exception as e:
        err(f"Comparison failed: {e}")
        return

    added    = changes.get("added", [])
    removed  = changes.get("removed", [])
    modified = changes.get("modified", [])
    total    = len(added) + len(removed) + len(modified)

    section(f"Diff: {cs1}  →  {cs2}")
    row(f"Added in {cs2}",      len(added),    val_color=C.GREEN)
    row(f"Removed from {cs1}",  len(removed),  val_color=C.RED)
    row("Timestamp modified",   len(modified), val_color=C.YELLOW)
    row("Total changes",        total)

    if added:
        print()
        print(clr("  ┌─ Added", C.GREEN))
        for item in added[:25]:
            print("  " + clr("[+]", C.GREEN) + "  " + clr(item[:72], C.WHITE))
    if removed:
        print()
        print(clr("  ┌─ Removed", C.RED))
        for item in removed[:25]:
            print("  " + clr("[-]", C.RED) + "  " + clr(item[:72], C.WHITE))
    if modified:
        print()
        print(clr("  ┌─ Timestamp Modified", C.YELLOW))
        for item in modified[:25]:
            _id = item.get("id", "?")[:55]
            t1  = item.get("ts_cs1", "?")[:19]
            t2  = item.get("ts_cs2", "?")[:19]
            print("  " + clr("[~]", C.YELLOW) + "  " + clr(_id, C.WHITE) +
                  clr(f"  {t1} → {t2}", C.DIM))
    if total == 0:
        ok("No differences between control sets.")

    print()
    if _prompt_bool("Export diff to JSON?", default=False):
        cfg.output_dir = _select_output_dir(cfg.output_dir)
        p = os.path.join(cfg.output_dir, f"ousbtr_csdiff_{ts_compact()}.json")
        try:
            os.makedirs(cfg.output_dir, exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(changes, fh, indent=2, default=str)
            ok(f"Diff saved  →  {p}")
        except Exception as e:
            err(f"Export failed: {e}")


def module_last_report():
    clear_screen(); banner()
    print_header("Last Session Report")
    print()

    if _LAST_RESULT is None:
        warn("No results in session — run an analysis first.")
        return

    stats = _LAST_RESULT.get("stats", {})
    meta  = _LAST_RESULT.get("meta", {})

    section("Session Metadata")
    for k, v in meta.items():
        if v:
            row(k.replace("_", " ").title(), str(v)[:70], val_color=C.DIM)

    section("Statistics")
    for k, v in stats.items():
        row(k.replace("_", " ").title(), v)

    risk = _LAST_RESULT.get("risk_score")
    if risk is not None:
        section("Risk Assessment")
        print("  " + clr("│", C.YELLOW) + "  " + _risk_bar(risk))
        for f in _LAST_RESULT.get("risk_factors", []):
            print("  " + clr("│", C.YELLOW) + "  " + clr(f"  {f}", C.DIM))

    anomalies = _LAST_RESULT.get("anomalies", [])
    if anomalies:
        _print_anomalies(anomalies)

    devices = _LAST_RESULT.get("devices", [])
    if devices:
        limit = _prompt_int("Devices to display", 20, 1, len(devices))
        _print_devices(devices, limit=limit)


def module_export():
    clear_screen(); banner()
    print_header("Export Report")
    print()

    if _LAST_RESULT is None:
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

    paths = save_report(_LAST_RESULT, cfg, cfg.system_hive)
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

    section("Analysis")
    row("Max devices", cfg.max_devices)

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
        if v and not os.path.isfile(v):
            warn(f"File not found: {v}")
        return v or current

    section("Hive Paths")
    cfg.system_hive   = _ask_hive("SYSTEM hive path",   cfg.system_hive)
    cfg.software_hive = _ask_hive("SOFTWARE hive path", cfg.software_hive)
    cfg.ntuser_hive   = _ask_hive("NTUSER.DAT path",    cfg.ntuser_hive)
    cfg.setupapi_log  = _ask_hive("SetupAPI.log path",  cfg.setupapi_log)

    section("Analysis")
    cfg.max_devices = _prompt_int("Max devices", cfg.max_devices, 100, 500000)

    section("Output Defaults")
    cfg.output_dir = _prompt("Default output directory", cfg.output_dir)
    cfg.save_json  = _prompt_bool("Save JSON by default?",  cfg.save_json)
    cfg.save_csv   = _prompt_bool("Save CSV by default?",   cfg.save_csv)
    cfg.save_txt   = _prompt_bool("Save TXT by default?",   cfg.save_txt)
    cfg.save_html  = _prompt_bool("Save HTML by default?",  cfg.save_html)
    cfg.auto_open  = _prompt_bool("Auto-open HTML report?", cfg.auto_open)
    print()
    ok("Settings updated.")
