

from __future__ import annotations
from .deps import Any, List, datetime, hashlib, os, sys, threading, time, timezone
from .print_helpers import _hr
from .ui import C, RISK_COLOR, clr

# ══════════════════════════════════════════════════════════════════════════════
#  GENERAL UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def pause(msg: str = "\n  [↩] Press Enter to continue..."):
    try:
        input(clr(msg, C.YELLOW))
    except EOFError:
        print()


def print_header(title: str):
    print()
    print(_hr())
    print(clr("  " + title, C.BOLD + C.CYAN))
    print(_hr())


def section(title: str):
    print()
    print(clr("  ┌─ " + title, C.YELLOW + C.BOLD))


def row(key: str, val: Any, width: int = 28, val_color: str = C.WHITE):
    pad = width - len(str(key))
    print("  " + clr("│", C.YELLOW) + "  " +
          clr(str(key) + ":" + " " * max(pad, 1), C.CYAN) +
          clr(str(val), val_color))


def ok(msg: str):
    print("  " + clr("[✔]", C.GREEN) + "  " + clr(msg, C.WHITE))


def err(msg: str):
    print("  " + clr("[✘]", C.RED + C.BOLD) + "  " + clr(msg, C.RED))


def warn(msg: str):
    print("  " + clr("[!]", C.ORANGE) + "  " + clr(msg, C.YELLOW))


def nfo(msg: str):
    print("  " + clr("[*]", C.CYAN) + "  " + clr(msg, C.DIM + C.WHITE))


def spinner(msg: str, stop_evt: threading.Event):
    chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    i = 0
    while not stop_evt.is_set():
        sys.stdout.write(f"\r  {clr(chars[i % len(chars)], C.CYAN)}  {clr(msg, C.DIM)}   ")
        sys.stdout.flush()
        time.sleep(0.08)
        i += 1
    sys.stdout.write("\r" + " " * (len(msg) + 10) + "\r")
    sys.stdout.flush()


def now_str(utc: bool = False) -> str:
    if utc:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ts_compact() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _prompt(label: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    sys.stdout.write(clr("  [»] ", C.YELLOW) + clr(f"{label}{hint}: ", C.WHITE))
    sys.stdout.flush()
    try:
        val = input().strip()
    except EOFError:
        print()
        val = ""
    return val if val else default


def _prompt_int(label: str, default: int, lo: int = 1, hi: int = 999999) -> int:
    raw = _prompt(label, str(default))
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def _prompt_bool(label: str, default: bool = False) -> bool:
    d   = "Y/n" if default else "y/N"
    try:
        raw = input(clr("  [»] ", C.YELLOW) + clr(f"{label} [{d}]: ", C.WHITE)).strip().lower()
    except EOFError:
        print()
        raw = ""
    if not raw:
        return default
    return raw in ("y", "yes", "1", "true")


def _prompt_choice(label: str, options: List[str]) -> str:
    print()
    print(clr(f"  {label}", C.YELLOW + C.BOLD))
    for i, opt in enumerate(options, 1):
        print(clr(f"    [{i}]", C.CYAN) + " " + clr(opt, C.WHITE))
    try:
        raw = input(clr("  [»] Choice: ", C.YELLOW)).strip()
    except EOFError:
        print()
        raw = ""
    try:
        idx = int(raw) - 1
        if 0 <= idx < len(options):
            return options[idx]
    except (ValueError, IndexError):
        pass
    return options[0]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "error"


def sha1_file(path: str) -> str:
    h = hashlib.sha1()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return "error"


def _risk_bar(score: float, width: int = 24) -> str:
    filled = int(score / 100 * width)
    bar    = "█" * filled + "░" * (width - filled)
    sev    = _severity(score)
    rc     = RISK_COLOR.get(sev, C.WHITE)
    return (clr(f"[{bar}]", rc) +
            clr(f"  {score:.1f}/100", rc) +
            clr(f"  ◀ {sev}", rc))


def _severity(score: float) -> str:
    if score >= 75: return "CRITICAL"
    if score >= 55: return "HIGH"
    if score >= 35: return "MEDIUM"
    if score >= 15: return "LOW"
    return "INFO"


def _bytes_human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"
