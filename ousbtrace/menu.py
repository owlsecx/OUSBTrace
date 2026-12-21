

from __future__ import annotations
from .deps import os, sys
from .config import _CFG, _LAST_RESULT
from .help import show_help
from .interactive import module_anomaly_scan, module_cs_compare, module_export, module_full_trace, module_last_report, module_quick_scan, module_settings, module_timeline
from .print_helpers import _hr, banner
from .ui import C, RISK_COLOR, clr
from .utils import clear_screen, err, now_str, pause

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN MENU
# ══════════════════════════════════════════════════════════════════════════════

def main_menu():
    while True:
        clear_screen()
        banner()

        cfg  = _CFG
        devs = _LAST_RESULT.get("stats", {}).get("devices", 0) if _LAST_RESULT else 0
        anom = len(_LAST_RESULT.get("anomalies", []))           if _LAST_RESULT else 0
        risk = _LAST_RESULT.get("risk_score", 0)                if _LAST_RESULT else 0
        sev  = _LAST_RESULT.get("severity", "—")                if _LAST_RESULT else "—"

        dc = C.GREEN if devs > 0 else C.DIM
        ac = C.RED   if anom > 0 else C.DIM
        rc = RISK_COLOR.get(sev, C.DIM)

        print("  " + clr(now_str(utc=True), C.DIM))
        print("  " + clr("Devices: ",   C.DIM) + clr(str(devs), dc) +
              "   " + clr("Anomalies: ", C.DIM) + clr(str(anom), ac) +
              "   " + clr("Risk: ",      C.DIM) + clr(f"{risk:.0f} [{sev}]", rc))
        if cfg.system_hive:
            print("  " + clr("Hive: ", C.DIM) +
                  clr(os.path.basename(cfg.system_hive), C.YELLOW))
        print()

        items = [
            ("1", "Full Trace      ", "Complete SYSTEM hive — all artifacts",              C.GREEN),
            ("2", "Quick Scan      ", "USBSTOR devices only — fast triage",                C.CYAN),
            ("3", "Timeline        ", "Chronological USB event reconstruction",            C.YELLOW),
            ("4", "Anomaly Scan    ", "Detect spoofing · entropy · timestamp tampering",   C.MAGENTA),
            ("5", "Control Set Cmp ", "Diff ControlSet001 vs ControlSet002",               C.ORANGE),
            ("6", "Last Report     ", "View previous analysis in this session",            C.BLUE),
            ("7", "Export          ", "Save results — JSON · CSV · TXT · HTML",            C.DIM + C.WHITE),
            ("8", "Settings        ", "Hive paths · max devices · output dir",             C.DIM + C.WHITE),
        ]
        for num, name, desc, color_code in items:
            print("  " + clr(f"[{num}]", color_code) + "  " +
                  clr(name, C.WHITE) + " " +
                  clr("─ " + desc, C.DIM))
        print()
        print(clr("  [H]", C.YELLOW + C.BOLD) +
              clr("  Help           ", C.WHITE) +
              clr("─ Artifacts · anomalies · risk · export formats", C.DIM))
        print(clr("  [0]", C.RED) +
              clr("  Exit           ", C.WHITE) +
              clr("─ Terminate session", C.DIM))
        print()
        print(_hr())

        try:
            choice = input(clr("\n  [»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            choice = "0"

        if   choice == "0":
            print(clr("\n  [✔]  Session terminated  ·  owlsec.org  🦉\n", C.GREEN))
            sys.exit(0)
        elif choice == "H": clear_screen(); banner(); show_help(); pause()
        elif choice == "1": module_full_trace();   pause()
        elif choice == "2": module_quick_scan();   pause()
        elif choice == "3": module_timeline();     pause()
        elif choice == "4": module_anomaly_scan(); pause()
        elif choice == "5": module_cs_compare();   pause()
        elif choice == "6": module_last_report();  pause()
        elif choice == "7": module_export();       pause()
        elif choice == "8": module_settings();     pause()
        else:
            err("Invalid option — enter 0–8 or H.")
            pause("  [↩] Press Enter to return…")
