

from __future__ import annotations
from .deps import List, os
from .config import OUSBTraceConfig
from .ui import C, clr
from .utils import ok, section

# ══════════════════════════════════════════════════════════════════════════════
#  OUTPUT DIRECTORY SELECTION  (interactive — core requirement)
# ══════════════════════════════════════════════════════════════════════════════

def _select_output_dir(current: str = "") -> str:
    print()
    section("Output Directory Selection")

    presets = []
    if current and current != "ousbtr_results":
        presets.append(current)
    presets += [
        "ousbtr_results",
        os.path.expanduser("~/Desktop/ousbtr_results"),
        os.path.expanduser("~/Documents/ousbtr_results"),
        "/tmp/ousbtr_results",
    ]

    seen:   set       = set()
    unique: List[str] = []
    for o in presets:
        if o not in seen:
            seen.add(o)
            unique.append(o)

    print()
    print(clr("  Choose output directory for saved results:", C.WHITE + C.BOLD))
    print()
    for i, opt in enumerate(unique, 1):
        exists_tag = clr("  ← exists", C.DIM + C.GREEN) if os.path.isdir(opt) else ""
        print(clr(f"    [{i}]", C.CYAN) + " " + clr(opt, C.WHITE) + exists_tag)
    print(clr(f"    [C]", C.YELLOW) + " " + clr("Custom — enter path manually", C.WHITE))
    print()

    try:
        raw = input(clr("  [»] Choice (number or C): ", C.YELLOW)).strip()
    except EOFError:
        print()
        raw = ""

    if raw.upper() == "C":
        try:
            custom = input(clr("  [»] Enter full path: ", C.YELLOW)).strip()
        except EOFError:
            print()
            custom = ""
        if custom:
            return custom
        return unique[0]

    try:
        idx = int(raw) - 1
        if 0 <= idx < len(unique):
            return unique[idx]
    except (ValueError, IndexError):
        pass

    return unique[0]


def _select_formats(cfg: OUSBTraceConfig) -> None:
    print()
    section("Export Format Selection")
    print()
    print(clr("  Toggle formats — enter number to switch ON/OFF:", C.WHITE + C.BOLD))

    while True:
        print()
        fmt_states = [
            ("1", "JSON",  cfg.save_json),
            ("2", "CSV",   cfg.save_csv),
            ("3", "TXT",   cfg.save_txt),
            ("4", "HTML",  cfg.save_html),
        ]
        for num, label, enabled in fmt_states:
            state_c = C.GREEN if enabled else C.RED
            state_t = "✔ ENABLED " if enabled else "✘ DISABLED"
            print(clr(f"    [{num}]", C.CYAN) + " " +
                  clr(f"{label:<6}", C.WHITE) + "  " +
                  clr(state_t, state_c))
        print()
        print(clr("    [A]", C.GREEN)  + " Enable all")
        print(clr("    [N]", C.RED)    + " Disable all")
        print(clr("    [D]", C.YELLOW) + " Done — confirm selection")
        print()
        try:
            raw = input(clr("  [»] Toggle (1-4 / A / N / D): ", C.YELLOW)).strip().upper()
        except EOFError:
            print()
            break

        if   raw == "D": break
        elif raw == "A": cfg.save_json = cfg.save_csv = cfg.save_txt = cfg.save_html = True
        elif raw == "N": cfg.save_json = cfg.save_csv = cfg.save_txt = cfg.save_html = False
        elif raw == "1": cfg.save_json = not cfg.save_json
        elif raw == "2": cfg.save_csv  = not cfg.save_csv
        elif raw == "3": cfg.save_txt  = not cfg.save_txt
        elif raw == "4": cfg.save_html = not cfg.save_html

    enabled_list = [
        f for f, en in [("JSON", cfg.save_json), ("CSV", cfg.save_csv),
                         ("TXT", cfg.save_txt),  ("HTML", cfg.save_html)] if en
    ]
    ok(f"Formats: {', '.join(enabled_list) if enabled_list else 'None selected'}")
