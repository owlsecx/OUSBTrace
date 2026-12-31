

from __future__ import annotations
from .ui import C, _term_width, clr, strip_ansi

# ══════════════════════════════════════════════════════════════════════════════
#  HELP — FULL FEATURED
# ══════════════════════════════════════════════════════════════════════════════

def show_help():
    W2 = min(_term_width(), 82)
    inner = W2 - 4

    def _box_line(content: str = "", align: str = "left") -> str:
        raw = strip_ansi(content)
        pad = max(inner - len(raw) - 1, 0)
        if align == "center":
            lp = (inner - len(raw)) // 2
            rp = inner - len(raw) - lp
            return clr("║", C.CYAN) + " " * max(lp,0) + content + " " * max(rp,0) + clr("║", C.CYAN)
        return clr("║", C.CYAN) + " " + content + " " * pad + clr("║", C.CYAN)

    def _box_sep(char="─", left="╠", right="╣"):
        return clr(left + char * (W2 - 2) + right, C.CYAN)

    print()
    print(clr("╔" + "═" * (W2 - 2) + "╗", C.CYAN))
    title_str = "  OUSBTrace 2.0.0  ─  Help & Usage Reference  "
    print(_box_line(clr(title_str.center(inner), C.BOLD + C.WHITE), "center"))
    print(clr("╠" + "═" * (W2 - 2) + "╣", C.CYAN))

    sections = [
        ("DESCRIPTION", [
            ("", "Windows USB forensics via offline registry hive parsing.", None),
            ("", "No live system access — analyze cold forensic images safely.", None),
            ("", "Designed for Debian-based OS forensic toolkits.", None),
        ]),
        ("ANALYSIS MODES", [
            ("[1] Full Trace",      "Comprehensive SYSTEM hive — all artifacts",           C.GREEN),
            ("[2] Quick Scan",      "USBSTOR devices only — fast triage mode",             C.CYAN),
            ("[3] Timeline",        "Chronological USB event reconstruction",              C.YELLOW),
            ("[4] Anomaly Scan",    "Shared serials, placeholder IDs, odd times",       C.MAGENTA),
            ("[5] Control Set Cmp", "Diff ControlSet001 vs ControlSet002",                 C.ORANGE),
            ("[6] Last Report",     "View previous analysis in-session",                   C.BLUE),
            ("[7] Export",          "Save results to chosen formats & directory",          C.WHITE),
            ("[8] Settings",        "Configure hive paths, output dir, formats",            C.DIM + C.WHITE),
            ("[H] Help",            "This screen — full reference",                        C.YELLOW),
            ("[0] Exit",            "Quit — session data cleared",                         C.RED),
        ]),
        ("REGISTRY ARTIFACTS PARSED", [
            ("SYSTEM\\Enum\\USBSTOR",     "Models, serials, first/last connection, names",   C.YELLOW),
            ("SYSTEM\\Enum\\USB",         "VID/PID, serials, times; linked with USBSTOR",     C.YELLOW),
            ("SYSTEM\\MountedDevices",    "Drive letters, volume GUIDs, their devices",  C.CYAN),
            ("SOFTWARE\\…Portable Devices", "Names of the volumes",                          C.CYAN),
            ("NTUSER.DAT MountPoints2",   "Which user opened which volume",               C.MAGENTA),
            ("setupapi.dev.log",            "First connections, in local time",         C.DIM),
        ]),
        ("ANOMALY DETECTION ENGINE", [
            ("Duplicate Serial",    "Different models with the same serial number",         C.RED),
            ("Suspicious VID/PID",  "VID/PID = 0000/FFFF/1234 — placeholder IDs",           C.ORANGE),
            ("Timestamp Anomaly",   "Last connected before it was installed",               C.RED),
            ("No USB Entry",        "Storage device without its entry under Enum\\USB",     C.ORANGE),
            ("Generic Serial",      "Serial that cheap devices share",                      C.DIM),
            ("High Entropy Serial", "Unusually random serial number",                       C.DIM),
            ("Popular VID/PID",     ">50 devices with the same VID:PID",                    C.DIM),
            ("",                    "Only anomalies count for the risk, not the number of devices.", None),
        ]),
        ("RISK SCORING ENGINE", [
            ("CRITICAL  >= 75", "Immediate investigation required",    C.RED + C.BOLD),
            ("HIGH      >= 55", "Significant indicators present",      C.RED),
            ("MEDIUM    >= 35", "Moderate risk — review recommended",  C.YELLOW),
            ("LOW       >= 15", "Minor indicators noted",              C.GREEN),
            ("INFO      <  15", "No significant findings",             C.CYAN),
        ]),
        ("EXPORT FORMATS", [
            ("JSON", "Full structured data — machine readable, complete",   C.CYAN),
            ("CSV",  "Device list tabular — importable to Excel/Sheets",    C.GREEN),
            ("TXT",  "Human-readable plaintext report with full metadata",  C.WHITE),
            ("HTML", "Interactive browser report with search & filtering",  C.MAGENTA),
        ]),
        ("OUTPUT DIRECTORY — INTERACTIVE SELECTION", [
            ("Numbered list", "Pick from preset paths at each export",        C.GREEN + C.BOLD),
            ("Custom [C]",    "Type any absolute or relative path manually",  C.YELLOW),
            ("Default",       "./ousbtr_results/ used if Enter pressed",      C.DIM),
            ("Timestamped",   "Files: ousbtr_YYYYMMDD_HHMMSS.{ext}",         C.DIM),
        ]),
        ("CHAIN OF CUSTODY", [
            ("SHA-256 + SHA-1",    "Hive hashes computed on open — in all reports", C.YELLOW),
            ("Analysis Timestamp", "UTC time recorded in every export",              C.DIM),
            ("Platform / Version", "OS and tool version embedded in reports",        C.DIM),
            ("Evidence Integrity", "Hives are only read, nothing is written beside them",         C.GREEN),
        ]),
        ("COMMAND LINE", [
            ("OUSBTrace SYSTEM",     "Analyse and show; more with the options:",            C.GREEN),
            ("--ntuser FILE",        "NTUSER.DAT of a user, may be repeated",               C.CYAN),
            ("--software FILE",      "SOFTWARE hive",                                       C.CYAN),
            ("--setupapi FILE",      "setupapi.dev.log",                                    C.CYAN),
            ("-o, --output DIR",     "Save JSON, CSV, TXT and HTML there",                  C.CYAN),
            ("--json / --html FILE", "JSON to the screen / one page to FILE",               C.CYAN),
            ("--help --version",     "This screen / the version;  --self-test tries samples", C.CYAN),
            ("Exit code",            "0 done, 1 not readable or not saved, 2 wrong option", C.DIM),
        ]),
        ("KEYBOARD SHORTCUTS", [
            ("Ctrl+C", "Interrupt current operation safely", C.ORANGE),
            ("Enter",  "Confirm / continue after pause",     C.DIM),
        ]),
    ]

    for title, items in sections:
        print(_box_sep())
        print(_box_line(clr("  ┌─ " + title, C.YELLOW + C.BOLD)))
        print(_box_line())
        for label, desc, lc in items:
            if label:
                ltext   = clr(label, lc) if lc else label
                content = ltext + clr("  —  ", C.DIM) + clr(desc, C.WHITE)
                raw_len = len(strip_ansi(ltext)) + 5 + len(strip_ansi(desc))
                pad     = max(inner - raw_len - 1, 0)
                print(clr("║", C.CYAN) + "  " + content + " " * pad + clr("║", C.CYAN))
            else:
                content = clr("  " + desc, C.DIM + C.WHITE)
                pad     = max(inner - len(strip_ansi(content)), 0)
                print(clr("║", C.CYAN) + content + " " * pad + clr("║", C.CYAN))
        print(_box_line())

    print(clr("╚" + "═" * (W2 - 2) + "╝", C.CYAN))
    print()
    print(clr("  ⚠  FOR AUTHORISED FORENSIC USE ONLY  ·  owlsec.org  ·  khaled.s.haddad", C.DIM))
    print()
